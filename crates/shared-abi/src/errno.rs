// SPDX-License-Identifier: GPL-2.0-only
//! Linux error codes (negative values).

/// Subset of Linux errno values returned directly by kernel-side `ioctl` handlers.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Errno {
    /// Operation not permitted.
    EPERM = 1,
    /// Bad file descriptor.
    EBADF = 9,
    /// Try again.
    EAGAIN = 11,
    /// Permission denied.
    EACCES = 13,
    /// Invalid argument.
    EINVAL = 22,
    /// No space left on device.
    ENOSPC = 28,
    /// Result too large.
    ERANGE = 34,
    /// Function not implemented.
    ENOSYS = 38,
    /// File name too long.
    ENAMETOOLONG = 36,
}

impl Errno {
    /// Return the negated Linux errno value.
    pub const fn as_i32(self) -> i32 {
        -(self as i32)
    }
}
