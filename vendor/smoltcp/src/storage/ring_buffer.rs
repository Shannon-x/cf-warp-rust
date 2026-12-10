// Some of the functions in ring buffer is marked as #[must_use]. It notes that
// these functions may have side effects, and it's implemented by [RFC 1940].
// [RFC 1940]: https://github.com/rust-lang/rust/issues/43302

use core::cmp;
use managed::ManagedSlice;

#[cfg(feature = "alloc")]
use alloc::{sync::Arc, vec::Vec};
#[cfg(feature = "alloc")]
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::storage::Resettable;

use super::{Empty, Full};

/// [cf-warp-rust] The first allocation of an elastic ring buffer, in elements.
#[cfg(feature = "alloc")]
const ELASTIC_MIN_ALLOC: usize = 4096;

/// [cf-warp-rust] A memory budget shared by any number of elastic ring buffers.
///
/// An elastic buffer asks the budget before it grows past its floor and gives
/// the memory back when it shrinks or is dropped. Once the budget is spent,
/// buffers stop growing: they keep working with the storage they have, and
/// [`RingBuffer::window`] reports only what can really be stored.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone)]
pub struct BufferBudget(Arc<BudgetInner>);

#[cfg(feature = "alloc")]
#[derive(Debug)]
struct BudgetInner {
    limit: usize,
    used: AtomicUsize,
    denied: AtomicUsize,
}

#[cfg(feature = "alloc")]
impl BufferBudget {
    /// Create a budget of `limit` bytes.
    pub fn new(limit: usize) -> BufferBudget {
        BufferBudget(Arc::new(BudgetInner {
            limit,
            used: AtomicUsize::new(0),
            denied: AtomicUsize::new(0),
        }))
    }

    /// The size of the budget, in bytes.
    pub fn limit(&self) -> usize {
        self.0.limit
    }

    /// Bytes currently held by buffers. Can exceed [`Self::limit`], because
    /// growth up to a buffer's floor is always granted.
    pub fn used(&self) -> usize {
        self.0.used.load(Ordering::Relaxed)
    }

    /// Bytes that can still be granted.
    pub fn available(&self) -> usize {
        self.0.limit.saturating_sub(self.used())
    }

    /// How many times a buffer wanted to grow and could not.
    pub fn denied(&self) -> usize {
        self.0.denied.load(Ordering::Relaxed)
    }

    /// Take `bytes` out of the budget for memory that is not an elastic ring
    /// buffer but should count against the same limit. Returns `false`, and
    /// takes nothing, when that much is not available. Whatever is taken must
    /// be given back with [`Self::release`].
    pub fn try_reserve(&self, bytes: usize) -> bool {
        let used = &self.0.used;
        let mut current = used.load(Ordering::Relaxed);
        loop {
            let total = match current.checked_add(bytes) {
                Some(total) if total <= self.0.limit => total,
                _ => return false,
            };
            match used.compare_exchange_weak(current, total, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn force_charge(&self, bytes: usize) {
        self.0.used.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Give back `bytes` taken with [`Self::try_reserve`].
    pub fn release(&self, bytes: usize) {
        self.0.used.fetch_sub(bytes, Ordering::Relaxed);
    }
}

/// [cf-warp-rust] What makes a ring buffer elastic: its storage starts empty,
/// grows up to `limit` when elements are enqueued and shrinks on [`RingBuffer::trim`].
#[cfg(feature = "alloc")]
#[derive(Debug)]
struct Elastic<T> {
    /// The capacity the buffer presents to its user.
    limit: usize,
    /// Growth up to this size is granted even when the budget is spent, so
    /// that a buffer can always make progress.
    floor: usize,
    /// The highest fill level since the last trim.
    peak: usize,
    /// Replace the storage with one of the given size, moving the element at
    /// `read_at` to the front and keeping ring order.
    relocate: fn(&mut Vec<T>, usize, usize),
    charge: Charge,
}

/// Bytes charged to a budget; returned when dropped.
#[cfg(feature = "alloc")]
#[derive(Debug)]
struct Charge {
    budget: Option<BufferBudget>,
    bytes: usize,
}

#[cfg(feature = "alloc")]
impl Drop for Charge {
    fn drop(&mut self) {
        if let Some(budget) = &self.budget {
            budget.release(self.bytes);
        }
    }
}

#[cfg(feature = "alloc")]
impl<T> Elastic<T> {
    /// Pay for growing the storage from `phys` to `target` elements.
    fn pay(&mut self, phys: usize, target: usize) -> bool {
        let unit = core::mem::size_of::<T>();
        let bytes = (target - phys) * unit;
        if let Some(budget) = &self.charge.budget {
            // The part below the floor is always granted.
            let forced = (cmp::min(cmp::max(self.floor, phys), target) - phys) * unit;
            let asked = bytes - forced;
            if asked > 0 && !budget.try_reserve(asked) {
                return false;
            }
            budget.force_charge(forced);
        }
        self.charge.bytes += bytes;
        true
    }

    fn refund(&mut self, elements: usize) {
        let bytes = elements * core::mem::size_of::<T>();
        if let Some(budget) = &self.charge.budget {
            budget.release(bytes);
        }
        self.charge.bytes -= bytes;
    }
}

#[cfg(feature = "alloc")]
fn relocate_octets(storage: &mut Vec<u8>, read_at: usize, target: usize) {
    let phys = storage.len();
    let keep = cmp::min(phys, target);
    let mut fresh = alloc::vec![0u8; target];
    if keep > 0 {
        let head = cmp::min(phys - read_at, keep);
        fresh[..head].copy_from_slice(&storage[read_at..read_at + head]);
        fresh[head..keep].copy_from_slice(&storage[..keep - head]);
    }
    *storage = fresh;
}

/// A ring buffer.
///
/// This ring buffer implementation provides many ways to interact with it:
///
///   * Enqueueing or dequeueing one element from corresponding side of the buffer;
///   * Enqueueing or dequeueing a slice of elements from corresponding side of the buffer;
///   * Accessing allocated and unallocated areas directly.
///
/// It is also zero-copy; all methods provide references into the buffer's storage.
/// Note that all references are mutable; it is considered more important to allow
/// in-place processing than to protect from accidental mutation.
///
/// This implementation is suitable for both simple uses such as a FIFO queue
/// of UDP packets, and advanced ones such as a TCP reassembly buffer.
#[derive(Debug)]
pub struct RingBuffer<'a, T: 'a> {
    storage: ManagedSlice<'a, T>,
    read_at: usize,
    length: usize,
    /// [cf-warp-rust] `Some` for an elastic buffer, see [`RingBuffer::elastic`].
    /// The storage is then only as large as the buffer has needed so far, and
    /// every index is taken modulo the storage size, not the capacity.
    #[cfg(feature = "alloc")]
    elastic: Option<Elastic<T>>,
}

#[cfg(feature = "alloc")]
impl<'a> RingBuffer<'a, u8> {
    /// [cf-warp-rust] Create an elastic ring buffer of octets.
    ///
    /// It behaves like a ring buffer with a capacity of `limit`, but owns no
    /// storage until something is enqueued. The storage then grows in powers
    /// of two, and [`trim`](Self::trim) gives it back once it is no longer
    /// needed. Growth past `floor` octets is charged to `budget`, if there is
    /// one, and refused when the budget is spent.
    pub fn elastic(limit: usize, floor: usize, budget: Option<BufferBudget>) -> RingBuffer<'a, u8> {
        RingBuffer {
            storage: ManagedSlice::Owned(Vec::new()),
            read_at: 0,
            length: 0,
            elastic: Some(Elastic {
                limit,
                floor: cmp::min(floor, limit),
                peak: 0,
                relocate: relocate_octets,
                charge: Charge { budget, bytes: 0 },
            }),
        }
    }
}

impl<'a, T: 'a> RingBuffer<'a, T> {
    /// Create a ring buffer with the given storage.
    ///
    /// During creation, every element in `storage` is reset.
    pub fn new<S>(storage: S) -> RingBuffer<'a, T>
    where
        S: Into<ManagedSlice<'a, T>>,
    {
        RingBuffer {
            storage: storage.into(),
            read_at: 0,
            length: 0,
            #[cfg(feature = "alloc")]
            elastic: None,
        }
    }

    /// Clear the ring buffer.
    pub fn clear(&mut self) {
        self.read_at = 0;
        self.length = 0;
    }

    /// Return the maximum number of elements in the ring buffer.
    pub fn capacity(&self) -> usize {
        #[cfg(feature = "alloc")]
        if let Some(elastic) = &self.elastic {
            return elastic.limit;
        }
        self.storage.len()
    }

    /// [cf-warp-rust] Return the number of elements the storage holds right now.
    /// Equal to the capacity unless the buffer is elastic.
    pub fn allocated(&self) -> usize {
        self.storage.len()
    }

    /// Free elements in the storage as it is now.
    fn room(&self) -> usize {
        self.storage.len() - self.length
    }

    /// How many elements the storage could grow by right now.
    fn growable(&self) -> usize {
        #[cfg(feature = "alloc")]
        if let Some(elastic) = &self.elastic {
            let phys = self.storage.len();
            let granted = match &elastic.charge.budget {
                Some(budget) => budget.available() / cmp::max(core::mem::size_of::<T>(), 1),
                None => usize::MAX,
            };
            let below_floor = elastic.floor.saturating_sub(phys);
            return cmp::min(elastic.limit - phys, cmp::max(granted, below_floor));
        }
        0
    }

    /// [cf-warp-rust] Try to make room for `extra` more elements past the last
    /// allocated one, and return whether there is room for all of them.
    ///
    /// A buffer with fixed storage never changes; an elastic buffer grows, up
    /// to its capacity and as far as its budget allows. Growing moves the
    /// contents, including elements written with
    /// [`write_unallocated`](Self::write_unallocated) that are not enqueued yet.
    pub fn reserve(&mut self, extra: usize) -> bool {
        #[cfg(feature = "alloc")]
        if self.elastic.is_some() {
            self.grow(extra);
        }
        extra <= self.room()
    }

    #[cfg(feature = "alloc")]
    fn grow(&mut self, extra: usize) {
        let Some(elastic) = self.elastic.as_mut() else {
            return;
        };
        let ManagedSlice::Owned(storage) = &mut self.storage else {
            return;
        };
        let phys = storage.len();
        let want = cmp::min(self.length.saturating_add(extra), elastic.limit);
        elastic.peak = cmp::max(elastic.peak, want);
        if want <= phys {
            return;
        }
        // Powers of two, so that a buffer that fills up gradually is moved
        // only a few times.
        let rounded = cmp::min(
            cmp::max(
                want.checked_next_power_of_two().unwrap_or(want),
                ELASTIC_MIN_ALLOC,
            ),
            elastic.limit,
        );
        let target = if elastic.pay(phys, rounded) {
            rounded
        } else if elastic.pay(phys, want) {
            want
        } else {
            if let Some(budget) = &elastic.charge.budget {
                budget.0.denied.fetch_add(1, Ordering::Relaxed);
            }
            // The budget is spent. Growth up to the floor is still granted.
            let floor = cmp::min(elastic.floor, want);
            if floor <= phys || !elastic.pay(phys, floor) {
                return;
            }
            floor
        };
        (elastic.relocate)(storage, self.read_at, target);
        self.read_at = 0;
    }

    /// [cf-warp-rust] Shrink the storage of an elastic buffer to what it has
    /// needed since the previous call, and return the number of elements freed.
    ///
    /// A buffer that stayed empty gives up its storage altogether. Elements
    /// that were written with [`write_unallocated`](Self::write_unallocated)
    /// but not enqueued may be lost, so do not call this while there are any.
    pub fn trim(&mut self) -> usize {
        #[cfg(feature = "alloc")]
        if let Some(elastic) = self.elastic.as_mut() {
            let keep = cmp::max(elastic.peak, self.length);
            elastic.peak = self.length;
            let ManagedSlice::Owned(storage) = &mut self.storage else {
                return 0;
            };
            let phys = storage.len();
            let target = if keep == 0 {
                0
            } else {
                cmp::min(
                    cmp::max(
                        keep.checked_next_power_of_two().unwrap_or(keep),
                        ELASTIC_MIN_ALLOC,
                    ),
                    elastic.limit,
                )
            };
            if target >= phys {
                return 0;
            }
            (elastic.relocate)(storage, self.read_at, target);
            self.read_at = 0;
            elastic.refund(phys - target);
            return phys - target;
        }
        0
    }

    /// Record the fill level for the next [`trim`](Self::trim).
    fn note_fill(&mut self) {
        #[cfg(feature = "alloc")]
        if let Some(elastic) = self.elastic.as_mut() {
            elastic.peak = cmp::max(elastic.peak, self.length);
        }
    }

    /// Clear the ring buffer, and reset every element.
    pub fn reset(&mut self)
    where
        T: Resettable,
    {
        self.clear();
        for elem in self.storage.iter_mut() {
            elem.reset();
        }
    }

    /// Return the current number of elements in the ring buffer.
    pub fn len(&self) -> usize {
        self.length
    }

    /// Return the number of elements that can be added to the ring buffer.
    ///
    /// [cf-warp-rust] For an elastic buffer this is the free part of the
    /// capacity, or less when its budget does not allow the storage to grow
    /// that far.
    pub fn window(&self) -> usize {
        cmp::min(
            self.capacity() - self.len(),
            self.room().saturating_add(self.growable()),
        )
    }

    /// Return the largest number of elements that can be added to the buffer
    /// without wrapping around (i.e. in a single `enqueue_many` call).
    pub fn contiguous_window(&self) -> usize {
        cmp::min(self.room(), self.storage.len() - self.get_idx(self.length))
    }

    /// Query whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Query whether the buffer is full.
    pub fn is_full(&self) -> bool {
        self.window() == 0
    }

    /// Shorthand for `(self.read + idx) % self.storage.len()` with an
    /// additional check to ensure that the storage is not empty.
    fn get_idx(&self, idx: usize) -> usize {
        let len = self.storage.len();
        if len > 0 {
            (self.read_at + idx) % len
        } else {
            0
        }
    }

    /// Shorthand for `(self.read + idx) % self.storage.len()` with no
    /// additional checks to ensure the storage is not empty.
    fn get_idx_unchecked(&self, idx: usize) -> usize {
        (self.read_at + idx) % self.storage.len()
    }
}

/// This is the "discrete" ring buffer interface: it operates with single elements,
/// and boundary conditions (empty/full) are errors.
impl<'a, T: 'a> RingBuffer<'a, T> {
    /// Call `f` with a single buffer element, and enqueue the element if `f`
    /// returns successfully, or return `Err(Full)` if the buffer is full.
    pub fn enqueue_one_with<'b, R, E, F>(&'b mut self, f: F) -> Result<Result<R, E>, Full>
    where
        F: FnOnce(&'b mut T) -> Result<R, E>,
    {
        if self.room() == 0 && !self.reserve(1) {
            return Err(Full);
        }

        let index = self.get_idx_unchecked(self.length);
        let res = f(&mut self.storage[index]);
        if res.is_ok() {
            self.length += 1;
            #[cfg(feature = "alloc")]
            if let Some(elastic) = self.elastic.as_mut() {
                elastic.peak = cmp::max(elastic.peak, self.length);
            }
        }
        Ok(res)
    }

    /// Enqueue a single element into the buffer, and return a reference to it,
    /// or return `Err(Full)` if the buffer is full.
    ///
    /// This function is a shortcut for `ring_buf.enqueue_one_with(Ok)`.
    pub fn enqueue_one(&mut self) -> Result<&mut T, Full> {
        self.enqueue_one_with(Ok)?
    }

    /// Call `f` with a single buffer element, and dequeue the element if `f`
    /// returns successfully, or return `Err(Empty)` if the buffer is empty.
    pub fn dequeue_one_with<'b, R, E, F>(&'b mut self, f: F) -> Result<Result<R, E>, Empty>
    where
        F: FnOnce(&'b mut T) -> Result<R, E>,
    {
        if self.is_empty() {
            return Err(Empty);
        }

        let next_at = self.get_idx_unchecked(1);
        let res = f(&mut self.storage[self.read_at]);

        if res.is_ok() {
            self.length -= 1;
            self.read_at = next_at;
        }
        Ok(res)
    }

    /// Dequeue an element from the buffer, and return a reference to it,
    /// or return `Err(Empty)` if the buffer is empty.
    ///
    /// This function is a shortcut for `ring_buf.dequeue_one_with(Ok)`.
    pub fn dequeue_one(&mut self) -> Result<&mut T, Empty> {
        self.dequeue_one_with(Ok)?
    }
}

/// This is the "continuous" ring buffer interface: it operates with element slices,
/// and boundary conditions (empty/full) simply result in empty slices.
impl<'a, T: 'a> RingBuffer<'a, T> {
    /// Call `f` with the largest contiguous slice of unallocated buffer elements,
    /// and enqueue the amount of elements returned by `f`.
    ///
    /// # Panics
    /// This function panics if the amount of elements returned by `f` is larger
    /// than the size of the slice passed into it.
    pub fn enqueue_many_with<'b, R, F>(&'b mut self, f: F) -> (usize, R)
    where
        F: FnOnce(&'b mut [T]) -> (usize, R),
    {
        if self.room() == 0 {
            // [cf-warp-rust] The caller does not say how much it has, so an
            // elastic buffer whose storage is used up grows by one step.
            self.reserve(1);
        }
        self.enqueue_contiguous_with(f)
    }

    /// `enqueue_many_with` on the storage as it is, without growing it.
    fn enqueue_contiguous_with<'b, R, F>(&'b mut self, f: F) -> (usize, R)
    where
        F: FnOnce(&'b mut [T]) -> (usize, R),
    {
        if self.length == 0 {
            // Ring is currently empty. Reset `read_at` to optimize
            // for contiguous space.
            self.read_at = 0;
        }

        let write_at = self.get_idx(self.length);
        let max_size = self.contiguous_window();
        let (size, result) = f(&mut self.storage[write_at..write_at + max_size]);
        assert!(size <= max_size);
        self.length += size;
        #[cfg(feature = "alloc")]
        if let Some(elastic) = self.elastic.as_mut() {
            elastic.peak = cmp::max(elastic.peak, self.length);
        }
        (size, result)
    }

    /// Enqueue a slice of elements up to the given size into the buffer,
    /// and return a reference to them.
    ///
    /// This function may return a slice smaller than the given size
    /// if the free space in the buffer is not contiguous.
    #[must_use]
    pub fn enqueue_many(&mut self, size: usize) -> &mut [T] {
        self.reserve(size);
        self.enqueue_contiguous_with(|buf| {
            let size = cmp::min(size, buf.len());
            (size, &mut buf[..size])
        })
        .1
    }

    /// Enqueue as many elements from the given slice into the buffer as possible,
    /// and return the amount of elements that could fit.
    #[must_use]
    pub fn enqueue_slice(&mut self, data: &[T]) -> usize
    where
        T: Copy,
    {
        self.reserve(data.len());
        let (size_1, data) = self.enqueue_contiguous_with(|buf| {
            let size = cmp::min(buf.len(), data.len());
            buf[..size].copy_from_slice(&data[..size]);
            (size, &data[size..])
        });
        let (size_2, ()) = self.enqueue_contiguous_with(|buf| {
            let size = cmp::min(buf.len(), data.len());
            buf[..size].copy_from_slice(&data[..size]);
            (size, ())
        });
        size_1 + size_2
    }

    /// Call `f` with the largest contiguous slice of allocated buffer elements,
    /// and dequeue the amount of elements returned by `f`.
    ///
    /// # Panics
    /// This function panics if the amount of elements returned by `f` is larger
    /// than the size of the slice passed into it.
    pub fn dequeue_many_with<'b, R, F>(&'b mut self, f: F) -> (usize, R)
    where
        F: FnOnce(&'b mut [T]) -> (usize, R),
    {
        let capacity = self.storage.len();
        let max_size = cmp::min(self.len(), capacity - self.read_at);
        let (size, result) = f(&mut self.storage[self.read_at..self.read_at + max_size]);
        assert!(size <= max_size);
        self.read_at = if capacity > 0 {
            (self.read_at + size) % capacity
        } else {
            0
        };
        self.length -= size;
        (size, result)
    }

    /// Dequeue a slice of elements up to the given size from the buffer,
    /// and return a reference to them.
    ///
    /// This function may return a slice smaller than the given size
    /// if the allocated space in the buffer is not contiguous.
    #[must_use]
    pub fn dequeue_many(&mut self, size: usize) -> &mut [T] {
        self.dequeue_many_with(|buf| {
            let size = cmp::min(size, buf.len());
            (size, &mut buf[..size])
        })
        .1
    }

    /// Dequeue as many elements from the buffer into the given slice as possible,
    /// and return the amount of elements that could fit.
    #[must_use]
    pub fn dequeue_slice(&mut self, data: &mut [T]) -> usize
    where
        T: Copy,
    {
        let (size_1, data) = self.dequeue_many_with(|buf| {
            let size = cmp::min(buf.len(), data.len());
            data[..size].copy_from_slice(&buf[..size]);
            (size, &mut data[size..])
        });
        let (size_2, ()) = self.dequeue_many_with(|buf| {
            let size = cmp::min(buf.len(), data.len());
            data[..size].copy_from_slice(&buf[..size]);
            (size, ())
        });
        size_1 + size_2
    }
}

/// This is the "random access" ring buffer interface: it operates with element slices,
/// and allows to access elements of the buffer that are not adjacent to its head or tail.
impl<'a, T: 'a> RingBuffer<'a, T> {
    /// Return the largest contiguous slice of unallocated buffer elements starting
    /// at the given offset past the last allocated element, and up to the given size.
    #[must_use]
    pub fn get_unallocated(&mut self, offset: usize, mut size: usize) -> &mut [T] {
        self.reserve(offset.saturating_add(size));
        let start_at = self.get_idx(self.length + offset);
        // We can't access past the end of unallocated data.
        if offset > self.room() {
            return &mut [];
        }
        // We can't enqueue more than there is free space.
        let clamped_window = self.room() - offset;
        if size > clamped_window {
            size = clamped_window
        }
        // We can't contiguously enqueue past the end of the storage.
        let until_end = self.storage.len() - start_at;
        if size > until_end {
            size = until_end
        }

        &mut self.storage[start_at..start_at + size]
    }

    /// Write as many elements from the given slice into unallocated buffer elements
    /// starting at the given offset past the last allocated element, and return
    /// the amount written.
    #[must_use]
    pub fn write_unallocated(&mut self, offset: usize, data: &[T]) -> usize
    where
        T: Copy,
    {
        let (size_1, offset, data) = {
            let slice = self.get_unallocated(offset, data.len());
            let slice_len = slice.len();
            slice.copy_from_slice(&data[..slice_len]);
            (slice_len, offset + slice_len, &data[slice_len..])
        };
        let size_2 = {
            let slice = self.get_unallocated(offset, data.len());
            let slice_len = slice.len();
            slice.copy_from_slice(&data[..slice_len]);
            slice_len
        };
        size_1 + size_2
    }

    /// Enqueue the given number of unallocated buffer elements.
    ///
    /// # Panics
    /// Panics if the number of elements given exceeds the number of unallocated elements.
    pub fn enqueue_unallocated(&mut self, count: usize) {
        assert!(count <= self.room());
        self.length += count;
        self.note_fill();
    }

    /// Return the largest contiguous slice of allocated buffer elements starting
    /// at the given offset past the first allocated element, and up to the given size.
    #[must_use]
    pub fn get_allocated(&self, offset: usize, mut size: usize) -> &[T] {
        let start_at = self.get_idx(offset);
        // We can't read past the end of the allocated data.
        if offset > self.length {
            return &mut [];
        }
        // We can't read more than we have allocated.
        let clamped_length = self.length - offset;
        if size > clamped_length {
            size = clamped_length
        }
        // We can't contiguously dequeue past the end of the storage.
        let until_end = self.storage.len() - start_at;
        if size > until_end {
            size = until_end
        }

        &self.storage[start_at..start_at + size]
    }

    /// Read as many elements from allocated buffer elements into the given slice
    /// starting at the given offset past the first allocated element, and return
    /// the amount read.
    #[must_use]
    pub fn read_allocated(&mut self, offset: usize, data: &mut [T]) -> usize
    where
        T: Copy,
    {
        let (size_1, offset, data) = {
            let slice = self.get_allocated(offset, data.len());
            data[..slice.len()].copy_from_slice(slice);
            (slice.len(), offset + slice.len(), &mut data[slice.len()..])
        };
        let size_2 = {
            let slice = self.get_allocated(offset, data.len());
            data[..slice.len()].copy_from_slice(slice);
            slice.len()
        };
        size_1 + size_2
    }

    /// Dequeue the given number of allocated buffer elements.
    ///
    /// # Panics
    /// Panics if the number of elements given exceeds the number of allocated elements.
    pub fn dequeue_allocated(&mut self, count: usize) {
        assert!(count <= self.len());
        self.length -= count;
        self.read_at = self.get_idx(count);
    }
}

impl<'a, T: 'a> From<ManagedSlice<'a, T>> for RingBuffer<'a, T> {
    fn from(slice: ManagedSlice<'a, T>) -> RingBuffer<'a, T> {
        RingBuffer::new(slice)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_buffer_length_changes() {
        let mut ring = RingBuffer::new(vec![0; 2]);
        assert!(ring.is_empty());
        assert!(!ring.is_full());
        assert_eq!(ring.len(), 0);
        assert_eq!(ring.capacity(), 2);
        assert_eq!(ring.window(), 2);

        ring.length = 1;
        assert!(!ring.is_empty());
        assert!(!ring.is_full());
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.capacity(), 2);
        assert_eq!(ring.window(), 1);

        ring.length = 2;
        assert!(!ring.is_empty());
        assert!(ring.is_full());
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.capacity(), 2);
        assert_eq!(ring.window(), 0);
    }

    #[test]
    fn test_buffer_enqueue_dequeue_one_with() {
        let mut ring = RingBuffer::new(vec![0; 5]);
        assert_eq!(
            ring.dequeue_one_with(|_| -> Result::<(), ()> { unreachable!() }),
            Err(Empty)
        );

        ring.enqueue_one_with(Ok::<_, ()>).unwrap().unwrap();
        assert!(!ring.is_empty());
        assert!(!ring.is_full());

        for i in 1..5 {
            ring.enqueue_one_with(|e| Ok::<_, ()>(*e = i))
                .unwrap()
                .unwrap();
            assert!(!ring.is_empty());
        }
        assert!(ring.is_full());
        assert_eq!(
            ring.enqueue_one_with(|_| -> Result::<(), ()> { unreachable!() }),
            Err(Full)
        );

        for i in 0..5 {
            assert_eq!(
                ring.dequeue_one_with(|e| Ok::<_, ()>(*e)).unwrap().unwrap(),
                i
            );
            assert!(!ring.is_full());
        }
        assert_eq!(
            ring.dequeue_one_with(|_| -> Result::<(), ()> { unreachable!() }),
            Err(Empty)
        );
        assert!(ring.is_empty());
    }

    #[test]
    fn test_buffer_enqueue_dequeue_one() {
        let mut ring = RingBuffer::new(vec![0; 5]);
        assert_eq!(ring.dequeue_one(), Err(Empty));

        ring.enqueue_one().unwrap();
        assert!(!ring.is_empty());
        assert!(!ring.is_full());

        for i in 1..5 {
            *ring.enqueue_one().unwrap() = i;
            assert!(!ring.is_empty());
        }
        assert!(ring.is_full());
        assert_eq!(ring.enqueue_one(), Err(Full));

        for i in 0..5 {
            assert_eq!(*ring.dequeue_one().unwrap(), i);
            assert!(!ring.is_full());
        }
        assert_eq!(ring.dequeue_one(), Err(Empty));
        assert!(ring.is_empty());
    }

    #[test]
    fn test_buffer_enqueue_many_with() {
        let mut ring = RingBuffer::new(vec![b'.'; 12]);

        assert_eq!(
            ring.enqueue_many_with(|buf| {
                assert_eq!(buf.len(), 12);
                buf[0..2].copy_from_slice(b"ab");
                (2, true)
            }),
            (2, true)
        );
        assert_eq!(ring.len(), 2);
        assert_eq!(&ring.storage[..], b"ab..........");

        ring.enqueue_many_with(|buf| {
            assert_eq!(buf.len(), 12 - 2);
            buf[0..4].copy_from_slice(b"cdXX");
            (2, ())
        });
        assert_eq!(ring.len(), 4);
        assert_eq!(&ring.storage[..], b"abcdXX......");

        ring.enqueue_many_with(|buf| {
            assert_eq!(buf.len(), 12 - 4);
            buf[0..4].copy_from_slice(b"efgh");
            (4, ())
        });
        assert_eq!(ring.len(), 8);
        assert_eq!(&ring.storage[..], b"abcdefgh....");

        for _ in 0..4 {
            *ring.dequeue_one().unwrap() = b'.';
        }
        assert_eq!(ring.len(), 4);
        assert_eq!(&ring.storage[..], b"....efgh....");

        ring.enqueue_many_with(|buf| {
            assert_eq!(buf.len(), 12 - 8);
            buf[0..4].copy_from_slice(b"ijkl");
            (4, ())
        });
        assert_eq!(ring.len(), 8);
        assert_eq!(&ring.storage[..], b"....efghijkl");

        ring.enqueue_many_with(|buf| {
            assert_eq!(buf.len(), 4);
            buf[0..4].copy_from_slice(b"abcd");
            (4, ())
        });
        assert_eq!(ring.len(), 12);
        assert_eq!(&ring.storage[..], b"abcdefghijkl");

        for _ in 0..4 {
            *ring.dequeue_one().unwrap() = b'.';
        }
        assert_eq!(ring.len(), 8);
        assert_eq!(&ring.storage[..], b"abcd....ijkl");
    }

    #[test]
    fn test_buffer_enqueue_many() {
        let mut ring = RingBuffer::new(vec![b'.'; 12]);

        ring.enqueue_many(8).copy_from_slice(b"abcdefgh");
        assert_eq!(ring.len(), 8);
        assert_eq!(&ring.storage[..], b"abcdefgh....");

        ring.enqueue_many(8).copy_from_slice(b"ijkl");
        assert_eq!(ring.len(), 12);
        assert_eq!(&ring.storage[..], b"abcdefghijkl");
    }

    #[test]
    fn test_buffer_enqueue_slice() {
        let mut ring = RingBuffer::new(vec![b'.'; 12]);

        assert_eq!(ring.enqueue_slice(b"abcdefgh"), 8);
        assert_eq!(ring.len(), 8);
        assert_eq!(&ring.storage[..], b"abcdefgh....");

        for _ in 0..4 {
            *ring.dequeue_one().unwrap() = b'.';
        }
        assert_eq!(ring.len(), 4);
        assert_eq!(&ring.storage[..], b"....efgh....");

        assert_eq!(ring.enqueue_slice(b"ijklabcd"), 8);
        assert_eq!(ring.len(), 12);
        assert_eq!(&ring.storage[..], b"abcdefghijkl");
    }

    #[test]
    fn test_buffer_dequeue_many_with() {
        let mut ring = RingBuffer::new(vec![b'.'; 12]);

        assert_eq!(ring.enqueue_slice(b"abcdefghijkl"), 12);

        assert_eq!(
            ring.dequeue_many_with(|buf| {
                assert_eq!(buf.len(), 12);
                assert_eq!(buf, b"abcdefghijkl");
                buf[..4].copy_from_slice(b"....");
                (4, true)
            }),
            (4, true)
        );
        assert_eq!(ring.len(), 8);
        assert_eq!(&ring.storage[..], b"....efghijkl");

        ring.dequeue_many_with(|buf| {
            assert_eq!(buf, b"efghijkl");
            buf[..4].copy_from_slice(b"....");
            (4, ())
        });
        assert_eq!(ring.len(), 4);
        assert_eq!(&ring.storage[..], b"........ijkl");

        assert_eq!(ring.enqueue_slice(b"abcd"), 4);
        assert_eq!(ring.len(), 8);

        ring.dequeue_many_with(|buf| {
            assert_eq!(buf, b"ijkl");
            buf[..4].copy_from_slice(b"....");
            (4, ())
        });
        ring.dequeue_many_with(|buf| {
            assert_eq!(buf, b"abcd");
            buf[..4].copy_from_slice(b"....");
            (4, ())
        });
        assert_eq!(ring.len(), 0);
        assert_eq!(&ring.storage[..], b"............");
    }

    #[test]
    fn test_buffer_dequeue_many() {
        let mut ring = RingBuffer::new(vec![b'.'; 12]);

        assert_eq!(ring.enqueue_slice(b"abcdefghijkl"), 12);

        {
            let buf = ring.dequeue_many(8);
            assert_eq!(buf, b"abcdefgh");
            buf.copy_from_slice(b"........");
        }
        assert_eq!(ring.len(), 4);
        assert_eq!(&ring.storage[..], b"........ijkl");

        {
            let buf = ring.dequeue_many(8);
            assert_eq!(buf, b"ijkl");
            buf.copy_from_slice(b"....");
        }
        assert_eq!(ring.len(), 0);
        assert_eq!(&ring.storage[..], b"............");
    }

    #[test]
    fn test_buffer_dequeue_slice() {
        let mut ring = RingBuffer::new(vec![b'.'; 12]);

        assert_eq!(ring.enqueue_slice(b"abcdefghijkl"), 12);

        {
            let mut buf = [0; 8];
            assert_eq!(ring.dequeue_slice(&mut buf[..]), 8);
            assert_eq!(&buf[..], b"abcdefgh");
            assert_eq!(ring.len(), 4);
        }

        assert_eq!(ring.enqueue_slice(b"abcd"), 4);

        {
            let mut buf = [0; 8];
            assert_eq!(ring.dequeue_slice(&mut buf[..]), 8);
            assert_eq!(&buf[..], b"ijklabcd");
            assert_eq!(ring.len(), 0);
        }
    }

    #[test]
    fn test_buffer_get_unallocated() {
        let mut ring = RingBuffer::new(vec![b'.'; 12]);

        assert_eq!(ring.get_unallocated(16, 4), b"");

        {
            let buf = ring.get_unallocated(0, 4);
            buf.copy_from_slice(b"abcd");
        }
        assert_eq!(&ring.storage[..], b"abcd........");

        let buf_enqueued = ring.enqueue_many(4);
        assert_eq!(buf_enqueued.len(), 4);
        assert_eq!(ring.len(), 4);

        {
            let buf = ring.get_unallocated(4, 8);
            buf.copy_from_slice(b"ijkl");
        }
        assert_eq!(&ring.storage[..], b"abcd....ijkl");

        ring.enqueue_many(8).copy_from_slice(b"EFGHIJKL");
        ring.dequeue_many(4).copy_from_slice(b"abcd");
        assert_eq!(ring.len(), 8);
        assert_eq!(&ring.storage[..], b"abcdEFGHIJKL");

        {
            let buf = ring.get_unallocated(0, 8);
            buf.copy_from_slice(b"ABCD");
        }
        assert_eq!(&ring.storage[..], b"ABCDEFGHIJKL");
    }

    #[test]
    fn test_buffer_write_unallocated() {
        let mut ring = RingBuffer::new(vec![b'.'; 12]);
        ring.enqueue_many(6).copy_from_slice(b"abcdef");
        ring.dequeue_many(6).copy_from_slice(b"ABCDEF");

        assert_eq!(ring.write_unallocated(0, b"ghi"), 3);
        assert_eq!(ring.get_unallocated(0, 3), b"ghi");

        assert_eq!(ring.write_unallocated(3, b"jklmno"), 6);
        assert_eq!(ring.get_unallocated(3, 3), b"jkl");

        assert_eq!(ring.write_unallocated(9, b"pqrstu"), 3);
        assert_eq!(ring.get_unallocated(9, 3), b"pqr");
    }

    #[test]
    fn test_buffer_get_allocated() {
        let mut ring = RingBuffer::new(vec![b'.'; 12]);

        assert_eq!(ring.get_allocated(16, 4), b"");
        assert_eq!(ring.get_allocated(0, 4), b"");

        let len_enqueued = ring.enqueue_slice(b"abcd");
        assert_eq!(ring.get_allocated(0, 8), b"abcd");
        assert_eq!(len_enqueued, 4);

        let len_enqueued = ring.enqueue_slice(b"efghijkl");
        ring.dequeue_many(4).copy_from_slice(b"....");
        assert_eq!(ring.get_allocated(4, 8), b"ijkl");
        assert_eq!(len_enqueued, 8);

        let len_enqueued = ring.enqueue_slice(b"abcd");
        assert_eq!(ring.get_allocated(4, 8), b"ijkl");
        assert_eq!(len_enqueued, 4);
    }

    #[test]
    fn test_buffer_read_allocated() {
        let mut ring = RingBuffer::new(vec![b'.'; 12]);
        ring.enqueue_many(12).copy_from_slice(b"abcdefghijkl");

        let mut data = [0; 6];
        assert_eq!(ring.read_allocated(0, &mut data[..]), 6);
        assert_eq!(&data[..], b"abcdef");

        ring.dequeue_many(6).copy_from_slice(b"ABCDEF");
        ring.enqueue_many(3).copy_from_slice(b"mno");

        let mut data = [0; 6];
        assert_eq!(ring.read_allocated(3, &mut data[..]), 6);
        assert_eq!(&data[..], b"jklmno");

        let mut data = [0; 6];
        assert_eq!(ring.read_allocated(6, &mut data[..]), 3);
        assert_eq!(&data[..], b"mno\x00\x00\x00");
    }

    #[test]
    fn test_buffer_with_no_capacity() {
        let mut no_capacity: RingBuffer<u8> = RingBuffer::new(vec![]);

        // Call all functions that calculate the remainder against rx_buffer.capacity()
        // with a backing storage with a length of 0.
        assert_eq!(no_capacity.get_unallocated(0, 0), &[]);
        assert_eq!(no_capacity.get_allocated(0, 0), &[]);
        no_capacity.dequeue_allocated(0);
        assert_eq!(no_capacity.enqueue_many(0), &[]);
        assert_eq!(no_capacity.enqueue_one(), Err(Full));
        assert_eq!(no_capacity.contiguous_window(), 0);
    }

    /// Use the buffer a bit. Then empty it and put in an item of
    /// maximum size. By detecting a length of 0, the implementation
    /// can reset the current buffer position.
    #[test]
    fn test_buffer_write_wholly() {
        let mut ring = RingBuffer::new(vec![b'.'; 8]);
        ring.enqueue_many(2).copy_from_slice(b"ab");
        ring.enqueue_many(2).copy_from_slice(b"cd");
        assert_eq!(ring.len(), 4);
        let buf_dequeued = ring.dequeue_many(4);
        assert_eq!(buf_dequeued, b"abcd");
        assert_eq!(ring.len(), 0);

        let large = ring.enqueue_many(8);
        assert_eq!(large.len(), 8);
    }

    // [cf-warp-rust] Elastic buffers.

    fn pattern(len: usize, seed: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 7 + seed) % 251) as u8).collect()
    }

    #[test]
    fn test_elastic_starts_without_storage() {
        let ring = RingBuffer::elastic(65536, 4096, None);
        assert_eq!(ring.capacity(), 65536);
        assert_eq!(ring.allocated(), 0);
        assert_eq!(ring.window(), 65536);
        assert!(ring.is_empty());
        assert!(!ring.is_full());
    }

    #[test]
    fn test_elastic_grows_in_powers_of_two() {
        let mut ring = RingBuffer::elastic(65536, 4096, None);
        assert_eq!(ring.enqueue_slice(b"abc"), 3);
        assert_eq!(ring.allocated(), ELASTIC_MIN_ALLOC);

        let data = pattern(5000, 1);
        assert_eq!(ring.enqueue_slice(&data), 5000);
        assert_eq!(ring.allocated(), 8192);
        assert_eq!(ring.window(), 65536 - 5003);

        let data = pattern(70000, 2);
        assert_eq!(ring.enqueue_slice(&data), 65536 - 5003);
        assert_eq!(ring.allocated(), 65536);
        assert!(ring.is_full());
        assert_eq!(ring.enqueue_slice(b"x"), 0);
    }

    #[test]
    fn test_elastic_capacity_need_not_be_a_power_of_two() {
        let mut ring = RingBuffer::elastic(5000, 0, None);
        let data = pattern(6000, 3);
        assert_eq!(ring.enqueue_slice(&data), 5000);
        assert_eq!(ring.allocated(), 5000);
        let mut out = vec![0; 6000];
        assert_eq!(ring.dequeue_slice(&mut out), 5000);
        assert_eq!(&out[..5000], &data[..5000]);
    }

    #[test]
    fn test_elastic_keeps_wrapped_contents_when_growing() {
        let mut ring = RingBuffer::elastic(65536, 0, None);
        let first = pattern(4096, 4);
        assert_eq!(ring.enqueue_slice(&first), 4096);
        // Move the read position, so that the next octets wrap around.
        let mut out = vec![0; 3000];
        assert_eq!(ring.dequeue_slice(&mut out), 3000);
        assert_eq!(&out[..], &first[..3000]);
        let second = pattern(2000, 5);
        assert_eq!(ring.enqueue_slice(&second), 2000);
        assert_eq!(ring.allocated(), 4096);
        assert_eq!(ring.read_at, 3000);

        // Now grow while wrapped.
        let third = pattern(9000, 6);
        assert_eq!(ring.enqueue_slice(&third), 9000);
        assert_eq!(ring.allocated(), 16384);
        assert_eq!(ring.len(), 1096 + 2000 + 9000);

        let mut expected = first[3000..].to_vec();
        expected.extend_from_slice(&second);
        expected.extend_from_slice(&third);
        let mut out = vec![0; expected.len()];
        assert_eq!(ring.dequeue_slice(&mut out), expected.len());
        assert_eq!(out, expected);
    }

    #[test]
    fn test_elastic_keeps_unallocated_writes_when_growing() {
        let mut ring = RingBuffer::elastic(65536, 0, None);
        assert_eq!(ring.enqueue_slice(&pattern(4000, 7)), 4000);
        let mut out = vec![0; 3900];
        assert_eq!(ring.dequeue_slice(&mut out), 3900);

        // Out-of-order data: 50 octets missing, then 100 octets.
        let late = pattern(100, 8);
        assert_eq!(ring.write_unallocated(50, &late), 100);
        // More out-of-order data further on forces the storage to grow.
        let later = pattern(6000, 9);
        assert_eq!(ring.write_unallocated(150, &later), 6000);
        assert_eq!(ring.allocated(), 8192);

        // The hole is filled and everything becomes readable.
        let hole = pattern(50, 10);
        assert_eq!(ring.write_unallocated(0, &hole), 50);
        ring.enqueue_unallocated(50 + 100 + 6000);

        let mut expected = pattern(4000, 7)[3900..].to_vec();
        expected.extend_from_slice(&hole);
        expected.extend_from_slice(&late);
        expected.extend_from_slice(&later);
        let mut out = vec![0; expected.len()];
        assert_eq!(ring.dequeue_slice(&mut out), expected.len());
        assert_eq!(out, expected);
    }

    #[test]
    fn test_elastic_closure_and_single_element_interfaces_grow() {
        let mut ring = RingBuffer::elastic(16384, 0, None);
        *ring.enqueue_one().unwrap() = 7;
        assert_eq!(ring.allocated(), ELASTIC_MIN_ALLOC);
        let (size, ()) = ring.enqueue_many_with(|buf| {
            assert_eq!(buf.len(), ELASTIC_MIN_ALLOC - 1);
            (buf.len(), ())
        });
        assert_eq!(size, ELASTIC_MIN_ALLOC - 1);
        // Full storage, but not a full buffer: one more step.
        let (size, ()) = ring.enqueue_many_with(|buf| {
            assert_eq!(buf.len(), ELASTIC_MIN_ALLOC);
            (1, ())
        });
        assert_eq!(size, 1);
        assert_eq!(ring.allocated(), 2 * ELASTIC_MIN_ALLOC);
        assert_eq!(
            ring.enqueue_many(100_000).len(),
            16384 - ELASTIC_MIN_ALLOC - 1
        );
        assert_eq!(ring.enqueue_one(), Err(Full));
    }

    #[test]
    fn test_elastic_trim_frees_an_idle_buffer() {
        let mut ring = RingBuffer::elastic(65536, 4096, None);
        let data = pattern(40000, 11);
        assert_eq!(ring.enqueue_slice(&data), 40000);
        assert_eq!(ring.allocated(), 65536);
        let mut out = vec![0; 40000];
        assert_eq!(ring.dequeue_slice(&mut out), 40000);

        // Used since the last trim: kept.
        assert_eq!(ring.trim(), 0);
        assert_eq!(ring.allocated(), 65536);
        // Not used since: given back entirely.
        assert_eq!(ring.trim(), 65536);
        assert_eq!(ring.allocated(), 0);
        assert_eq!(ring.window(), 65536);

        // And it comes back when needed.
        assert_eq!(ring.enqueue_slice(&data[..10]), 10);
        assert_eq!(ring.allocated(), ELASTIC_MIN_ALLOC);
        let mut out = vec![0; 10];
        assert_eq!(ring.dequeue_slice(&mut out), 10);
        assert_eq!(&out[..], &data[..10]);
    }

    #[test]
    fn test_elastic_trim_shrinks_to_recent_need_and_keeps_contents() {
        let mut ring = RingBuffer::elastic(65536, 4096, None);
        let big = pattern(60000, 12);
        assert_eq!(ring.enqueue_slice(&big), 60000);
        let mut out = vec![0; 60000];
        assert_eq!(ring.dequeue_slice(&mut out), 60000);
        assert_eq!(ring.trim(), 0);

        // A small amount that wraps around the end of the large storage.
        assert_eq!(ring.read_at, 60000);
        let small = pattern(9000, 13);
        assert_eq!(ring.enqueue_slice(&small), 9000);
        assert_eq!(ring.trim(), 65536 - 16384);
        assert_eq!(ring.allocated(), 16384);
        assert_eq!(ring.len(), 9000);

        let mut out = vec![0; 9000];
        assert_eq!(ring.dequeue_slice(&mut out), 9000);
        assert_eq!(out, small);
    }

    #[test]
    fn test_elastic_budget_limits_growth() {
        let budget = BufferBudget::new(10000);
        let mut a = RingBuffer::elastic(65536, 4096, Some(budget.clone()));
        let mut b = RingBuffer::elastic(65536, 4096, Some(budget.clone()));
        assert_eq!(a.window(), 10000);

        // 8192 fits in the budget.
        assert_eq!(a.enqueue_slice(&pattern(8000, 14)), 8000);
        assert_eq!(a.allocated(), 8192);
        assert_eq!(budget.used(), 8192);
        assert_eq!(budget.available(), 10000 - 8192);
        assert_eq!(a.window(), 192 + 10000 - 8192);

        // `b` gets its floor although that goes past the budget...
        assert_eq!(b.window(), 4096);
        assert_eq!(b.enqueue_slice(&pattern(6000, 15)), 4096);
        assert_eq!(b.allocated(), 4096);
        assert_eq!(budget.used(), 8192 + 4096);
        assert_eq!(budget.available(), 0);
        assert!(b.is_full());
        assert_eq!(budget.denied(), 1);

        // ...and `a` cannot grow any more, only fill what it has.
        assert_eq!(a.window(), 192);
        assert_eq!(a.enqueue_slice(&pattern(1000, 16)), 192);
        assert!(a.is_full());
        assert!(!a.reserve(1));

        // Memory comes back when a buffer is trimmed or dropped.
        let mut out = vec![0; 8192];
        assert_eq!(a.dequeue_slice(&mut out), 8192);
        a.trim();
        assert_eq!(a.trim(), 8192);
        assert_eq!(budget.used(), 4096);
        assert_eq!(b.window(), 10000 - 4096);
        drop(b);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn test_elastic_budget_grants_exact_size_when_rounding_does_not_fit() {
        let budget = BufferBudget::new(5000);
        let mut ring = RingBuffer::elastic(65536, 0, Some(budget.clone()));
        // 4500 rounds to 8192, which the budget refuses; 4500 itself fits.
        assert_eq!(ring.enqueue_slice(&pattern(4500, 17)), 4500);
        assert_eq!(ring.allocated(), 4500);
        assert_eq!(budget.used(), 4500);
        assert_eq!(budget.denied(), 0);
    }

    #[test]
    fn test_fixed_buffer_ignores_reserve_and_trim() {
        let mut ring = RingBuffer::new(vec![0u8; 8]);
        assert!(ring.reserve(8));
        assert!(!ring.reserve(9));
        assert_eq!(ring.enqueue_slice(b"abcd"), 4);
        assert!(!ring.reserve(5));
        assert_eq!(ring.trim(), 0);
        assert_eq!(ring.trim(), 0);
        assert_eq!(ring.allocated(), 8);
        assert_eq!(ring.capacity(), 8);
    }
}
