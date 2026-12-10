//! 中继缓冲池。
//!
//! 每条 SOCKS5 连接有上行、下行两个中继任务，各需要一块缓冲把数据从一边读出来
//! 再写到另一边。v0.5.x 及之前每个任务启动时就分配一块 `relay_buffer_size` 的
//! 缓冲并一直拿着，几万条连接里绝大多数是空闲的，这些缓冲白白占着内存。
//!
//! 现在任务只在确实有数据可读时才从池里取一块，读不到数据就还回去：
//!
//! - 池里留着最近归还的缓冲，取还都不经过分配器；
//! - 取出的缓冲计入全部连接共用的内存预算（和 TCP 收发缓冲是同一个）；
//! - 预算用完时改给一块 [`SMALL_RELAY_BUFFER`] 字节的小缓冲，不计入预算。转发
//!   变慢（每次系统调用搬的数据少了），但不会停，内存也不会越过预算太多。

use crate::metrics::M_RELAY_BUFFER_SMALL;
use metrics::counter;
use parking_lot::Mutex;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use wireguard_netstack::BufferBudget;

/// 内存预算用完时给中继任务的缓冲大小。
pub(crate) const SMALL_RELAY_BUFFER: usize = 4096;

/// 池里最多留多少字节的空闲缓冲，超出的直接释放。
const MAX_IDLE_BYTES: usize = 16 * 1024 * 1024;

pub(crate) struct RelayBufferPool {
    size: usize,
    budget: Option<BufferBudget>,
    idle: Mutex<Vec<Box<[u8]>>>,
    max_idle: usize,
}

impl RelayBufferPool {
    /// `size` 是每块缓冲的字节数；`budget` 为 `None` 时不限总量。
    pub(crate) fn new(size: usize, budget: Option<BufferBudget>) -> Arc<Self> {
        let size = size.max(SMALL_RELAY_BUFFER);
        Arc::new(Self {
            size,
            budget,
            idle: Mutex::new(Vec::new()),
            max_idle: (MAX_IDLE_BYTES / size).max(1),
        })
    }

    /// 取一块缓冲。预算内给 `size` 字节，预算用完时给一块小的。
    pub(crate) fn get(self: &Arc<Self>) -> RelayBuffer {
        if let Some(budget) = &self.budget {
            if !budget.try_reserve(self.size) {
                counter!(M_RELAY_BUFFER_SMALL).increment(1);
                return RelayBuffer {
                    data: vec![0u8; SMALL_RELAY_BUFFER].into_boxed_slice(),
                    pool: None,
                };
            }
        }
        let recycled = self.idle.lock().pop();
        RelayBuffer {
            data: recycled.unwrap_or_else(|| vec![0u8; self.size].into_boxed_slice()),
            pool: Some(self.clone()),
        }
    }

    #[cfg(test)]
    fn idle_count(&self) -> usize {
        self.idle.lock().len()
    }
}

/// 从 [`RelayBufferPool`] 取出的一块缓冲，drop 时归还。
pub(crate) struct RelayBuffer {
    data: Box<[u8]>,
    /// `Some`：整块缓冲，来自池并计入了预算；`None`：预算用完时的小缓冲。
    pool: Option<Arc<RelayBufferPool>>,
}

impl Deref for RelayBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.data
    }
}

impl DerefMut for RelayBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

impl Drop for RelayBuffer {
    fn drop(&mut self) {
        let Some(pool) = self.pool.take() else {
            return;
        };
        if let Some(budget) = &pool.budget {
            budget.release(pool.size);
        }
        let mut idle = pool.idle.lock();
        if idle.len() < pool.max_idle {
            idle.push(std::mem::take(&mut self.data));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffers_are_recycled_through_the_pool() {
        let pool = RelayBufferPool::new(32 * 1024, None);
        let first = pool.get();
        assert_eq!(first.len(), 32 * 1024);
        let address = first.as_ptr();
        drop(first);
        assert_eq!(pool.idle_count(), 1);
        let second = pool.get();
        assert_eq!(second.as_ptr(), address, "归还的缓冲应当被复用");
        assert_eq!(pool.idle_count(), 0);
    }

    #[test]
    fn buffers_count_against_the_shared_budget() {
        let budget = BufferBudget::new(80 * 1024);
        let pool = RelayBufferPool::new(32 * 1024, Some(budget.clone()));
        let a = pool.get();
        let b = pool.get();
        assert_eq!(budget.used(), 64 * 1024);
        assert_eq!((a.len(), b.len()), (32 * 1024, 32 * 1024));

        // 预算只剩 16 KiB，放不下第三块：给小缓冲，不计入预算。
        let mut c = pool.get();
        assert_eq!(c.len(), SMALL_RELAY_BUFFER);
        assert_eq!(budget.used(), 64 * 1024);
        c[0] = 1;
        drop(c);
        assert_eq!(budget.used(), 64 * 1024);
        assert_eq!(pool.idle_count(), 0, "小缓冲不进池");

        drop(a);
        assert_eq!(budget.used(), 32 * 1024);
        assert_eq!(pool.get().len(), 32 * 1024);
        drop(b);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn idle_buffers_are_capped() {
        let pool = RelayBufferPool::new(1024 * 1024, None);
        let held: Vec<_> = (0..20).map(|_| pool.get()).collect();
        drop(held);
        assert_eq!(pool.idle_count(), 16);
    }

    #[test]
    fn tiny_configured_size_is_raised_to_the_small_buffer() {
        let pool = RelayBufferPool::new(1024, None);
        assert_eq!(pool.get().len(), SMALL_RELAY_BUFFER);
    }
}
