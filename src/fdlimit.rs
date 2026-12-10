//! 文件描述符上限。
//!
//! 每条 SOCKS5 连接占一个文件描述符：客户端那一侧的 TCP socket（隧道那一侧在
//! 用户态协议栈里，不占）。上限不够时 `accept` 会以 EMFILE 失败，表现为新连接
//! 时通时不通，而日志里只有 accept 重试——所以启动时就把软上限提到硬上限，
//! 仍然不够的话把并发上限收到描述符放得下的数，并把原因讲清楚。

/// 留给连接以外用途的描述符：监听 socket、WireGuard 的 UDP socket、epoll、
/// 日志、metrics 端口、系统 DNS 解析，以及 UDP ASSOCIATE 各自的 UDP socket。
pub const RESERVED_FDS: usize = 512;

/// 上限很小时（比如 1024）不能照搬 [`RESERVED_FDS`]，那样连接只剩一半可用。
/// 这时按上限的八分之一留，至少留这么多。
const MIN_RESERVED_FDS: usize = 32;

/// 硬上限是「无限」而内核不接受把软上限设成无限时（macOS），依次尝试的值。
/// 10240 是 macOS 的 `OPEN_MAX`，默认配置下一定可用。
#[cfg(unix)]
const FALLBACK_SOFT_LIMITS: [u64; 4] = [1 << 20, 1 << 16, 10_240, 4_096];

/// 把软上限提到硬上限，返回提升后的软上限。
///
/// 很多环境的软上限只有 1024 甚至 256（交互式 shell、部分容器运行时、macOS），
/// 硬上限却高得多；把软上限提上去不需要任何权限。拿不到上限（非 Unix）时返回
/// `None`，无上限时返回 `usize::MAX`。
#[cfg(unix)]
pub fn raise_nofile_limit() -> Option<usize> {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};

    let limit = getrlimit(Resource::Nofile);
    let to_usize = |value: Option<u64>| match value {
        Some(value) => usize::try_from(value).unwrap_or(usize::MAX),
        None => usize::MAX,
    };
    if limit.current == limit.maximum {
        return Some(to_usize(limit.current));
    }
    let set_soft = |current: Option<u64>| {
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current,
                maximum: limit.maximum,
            },
        )
        .is_ok()
    };
    if !set_soft(limit.maximum) {
        // macOS 的硬上限常是「无限」，内核却不接受把软上限设成无限（真正的
        // 上限是 kern.maxfilesperproc）。从大到小试几个确定的值，取第一个
        // 内核接受的；都不行就保持原来的软上限。
        let current = limit.current.unwrap_or(u64::MAX);
        let ceiling = limit.maximum.unwrap_or(u64::MAX);
        let _ = FALLBACK_SOFT_LIMITS
            .into_iter()
            .filter(|&candidate| candidate > current && candidate <= ceiling)
            .any(|candidate| set_soft(Some(candidate)));
    }
    Some(to_usize(getrlimit(Resource::Nofile).current))
}

#[cfg(not(unix))]
pub fn raise_nofile_limit() -> Option<usize> {
    None
}

/// 文件描述符上限为 `nofile` 时最多能放行多少条并发连接。
pub fn connection_capacity(nofile: usize) -> usize {
    let reserved = RESERVED_FDS.min((nofile / 8).max(MIN_RESERVED_FDS));
    nofile.saturating_sub(reserved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_leaves_room_for_the_program_itself() {
        assert_eq!(connection_capacity(65_535), 65_535 - RESERVED_FDS);
        assert_eq!(connection_capacity(4096), 4096 - RESERVED_FDS);
        assert_eq!(connection_capacity(usize::MAX), usize::MAX - RESERVED_FDS);
        // 上限很小时只留八分之一，至少 32 个。
        assert_eq!(connection_capacity(1024), 1024 - 128);
        assert_eq!(connection_capacity(256), 256 - 32);
        assert_eq!(connection_capacity(100), 68);
        assert_eq!(connection_capacity(10), 0);
    }

    #[cfg(unix)]
    #[test]
    fn soft_limit_is_raised_and_hard_limit_untouched() {
        use rustix::process::{getrlimit, Resource};

        let before = getrlimit(Resource::Nofile);
        let raised = raise_nofile_limit().expect("unix has a descriptor limit");
        let after = getrlimit(Resource::Nofile);
        assert_eq!(after.maximum, before.maximum, "硬上限不应被改动");
        assert!(after.current >= before.current);
        match after.current {
            Some(current) => assert_eq!(raised as u64, current),
            None => assert_eq!(raised, usize::MAX),
        }
        // 再调一次没有变化。
        assert_eq!(raise_nofile_limit(), Some(raised));
    }
}
