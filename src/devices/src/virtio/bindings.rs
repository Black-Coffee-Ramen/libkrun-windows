#![allow(clippy::missing_safety_doc)]
use libc;

pub const LINUX_EACCES: libc::c_int = 13;
pub const LINUX_ENODATA: libc::c_int = 61;
pub const LINUX_ENOSYS: libc::c_int = 38;
pub const LINUX_ENOTEMPTY: libc::c_int = 39;

pub const LINUX_O_APPEND: libc::c_int = 1024;
pub const LINUX_O_CLOEXEC: libc::c_int = 0x80000;
pub const LINUX_O_DIRECT: libc::c_int = 0x4000;
pub const LINUX_O_DIRECTORY: libc::c_int = 0x10000;
pub const LINUX_O_LARGEFILE: libc::c_int = 0;
pub const LINUX_O_NOFOLLOW: libc::c_int = 0x20000;
pub const LINUX_O_CREAT: libc::c_int = 64;
pub const LINUX_O_EXCL: libc::c_int = 128;
pub const LINUX_O_NOCTTY: libc::c_int = 256;
pub const LINUX_O_NONBLOCK: libc::c_int = 2048;
pub const LINUX_O_SYNC: libc::c_int = 1052672;
pub const LINUX_O_TRUNC: libc::c_int = 512;
pub const LINUX_O_RSYNC: libc::c_int = 1052672;
pub const LINUX_O_DSYNC: libc::c_int = 4096;
pub const LINUX_O_ASYNC: libc::c_int = 0x2000;

pub const LINUX_RENAME_NOREPLACE: libc::c_int = 1 << 0;
pub const LINUX_RENAME_EXCHANGE: libc::c_int = 1 << 1;
pub const LINUX_RENAME_WHITEOUT: libc::c_int = 1 << 2;

pub const LINUX_XATTR_CREATE: libc::c_int = 1;
pub const LINUX_XATTR_REPLACE: libc::c_int = 2;

pub const LINUX_FALLOC_FL_ALLOCATE_RANGE: libc::c_int = 0;
pub const LINUX_FALLOC_FL_KEEP_SIZE: libc::c_int = 1;
pub const LINUX_FALLOC_FL_PUNCH_HOLE: libc::c_int = 2;

#[cfg(target_os = "macos")]
pub use libc::stat as stat64;

#[cfg(target_os = "windows")]
#[repr(C)]
#[derive(Copy, Clone)]
pub struct stat64 {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_atime: i64,
    pub st_mtime: i64,
    pub st_ctime: i64,
    pub st_blksize: i32,
    pub st_blocks: i64,
    pub st_atime_nsec: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime_nsec: i64,
}
#[cfg(target_os = "linux")]
pub use libc::stat64;

#[cfg(target_os = "macos")]
pub use libc::off_t as off64_t;
#[cfg(target_os = "windows")]
pub type off64_t = i64;
#[cfg(target_os = "linux")]
pub use libc::off64_t;

#[cfg(target_os = "macos")]
pub use libc::statvfs as statvfs64;

#[cfg(target_os = "windows")]
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct statvfs64 {
    pub f_bsize: u64,
    pub f_frsize: u64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_favail: u64,
    pub f_fsid: u64,
    pub f_flag: u64,
    pub f_namemax: u64,
}
#[cfg(target_os = "linux")]
#[cfg(not(target_os = "windows"))]
pub use libc::statvfs64;

#[cfg(target_os = "macos")]
pub use libc::ino_t as ino64_t;
#[cfg(target_os = "windows")]
pub type ino64_t = u64;
#[cfg(target_os = "linux")]
pub use libc::ino64_t;

#[cfg(target_os = "linux")]
#[cfg(not(target_os = "windows"))]
pub unsafe fn pread64(
    fd: libc::c_int,
    buf: *mut libc::c_void,
    count: libc::size_t,
    offset: off64_t,
) -> libc::ssize_t {
    unsafe { libc::pread64(fd, buf, count, offset) }
}
#[cfg(target_os = "macos")]
pub unsafe fn pread64(
    fd: libc::c_int,
    buf: *mut libc::c_void,
    count: libc::size_t,
    offset: off64_t,
) -> libc::ssize_t {
    unsafe { libc::pread(fd, buf, count, offset) }
}
#[cfg(target_os = "windows")]
pub unsafe fn pread64(
    _fd: libc::c_int,
    _buf: *mut libc::c_void,
    _count: libc::size_t,
    _offset: off64_t,
) -> libc::ssize_t {
    -1
}

#[cfg(target_os = "linux")]
#[cfg(not(target_os = "windows"))]
pub unsafe fn preadv64(
    fd: libc::c_int,
    iov: *const iovec,
    iovcnt: libc::c_int,
    offset: off64_t,
) -> libc::ssize_t {
    unsafe { libc::preadv64(fd, iov, iovcnt, offset) }
}
#[cfg(target_os = "macos")]
pub unsafe fn preadv64(
    fd: libc::c_int,
    iov: *const iovec,
    iovcnt: libc::c_int,
    offset: off64_t,
) -> libc::ssize_t {
    unsafe { libc::preadv(fd, iov, iovcnt, offset) }
}
#[cfg(target_os = "windows")]
pub unsafe fn preadv64(
    _fd: libc::c_int,
    _iov: *const iovec,
    _iovcnt: libc::c_int,
    _offset: off64_t,
) -> libc::ssize_t {
    -1
}

#[cfg(target_os = "linux")]
pub unsafe fn pwrite64(
    fd: libc::c_int,
    buf: *const libc::c_void,
    count: libc::size_t,
    offset: off64_t,
) -> libc::ssize_t {
    unsafe { libc::pwrite64(fd, buf, count, offset) }
}
#[cfg(target_os = "macos")]
pub unsafe fn pwrite64(
    fd: libc::c_int,
    buf: *const libc::c_void,
    count: libc::size_t,
    offset: off64_t,
) -> libc::ssize_t {
    unsafe { libc::pwrite(fd, buf, count, offset) }
}
#[cfg(target_os = "windows")]
pub unsafe fn pwrite64(
    _fd: libc::c_int,
    _buf: *const libc::c_void,
    _count: libc::size_t,
    _offset: off64_t,
) -> libc::ssize_t {
    -1
}

#[cfg(target_os = "linux")]
pub unsafe fn pwritev64(
    fd: libc::c_int,
    iov: *const iovec,
    iovcnt: libc::c_int,
    offset: off64_t,
) -> libc::ssize_t {
    unsafe { libc::pwritev64(fd, iov, iovcnt, offset) }
}
#[cfg(target_os = "macos")]
pub unsafe fn pwritev64(
    fd: libc::c_int,
    iov: *const iovec,
    iovcnt: libc::c_int,
    offset: off64_t,
) -> libc::ssize_t {
    unsafe { libc::pwritev(fd, iov, iovcnt, offset) }
}
#[cfg(target_os = "windows")]
pub unsafe fn pwritev64(
    _fd: libc::c_int,
    _iov: *const iovec,
    _iovcnt: libc::c_int,
    _offset: off64_t,
) -> libc::ssize_t {
    -1
}

#[cfg(target_os = "linux")]
pub unsafe fn fstatat64(
    dirfd: libc::c_int,
    pathname: *const libc::c_char,
    buf: *mut stat64,
    flags: libc::c_int,
) -> libc::c_int {
    unsafe { libc::fstatat64(dirfd, pathname, buf, flags) }
}
#[cfg(target_os = "macos")]
pub unsafe fn fstatat64(
    dirfd: libc::c_int,
    pathname: *const libc::c_char,
    buf: *mut stat64,
    flags: libc::c_int,
) -> libc::c_int {
    unsafe { libc::fstatat(dirfd, pathname, buf, flags) }
}
#[cfg(target_os = "windows")]
pub unsafe fn fstatat64(
    _dirfd: libc::c_int,
    _pathname: *const libc::c_char,
    _buf: *mut stat64,
    _flags: libc::c_int,
) -> libc::c_int {
    -1
}

#[cfg(target_os = "linux")]
pub unsafe fn fallocate64(
    fd: libc::c_int,
    mode: libc::c_int,
    offset: off64_t,
    len: off64_t,
) -> libc::c_int {
    unsafe { libc::fallocate64(fd, mode, offset, len) }
}
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub unsafe fn fallocate64(
    _fd: libc::c_int,
    _mode: libc::c_int,
    _offset: off64_t,
    _len: off64_t,
) -> libc::c_int {
    -LINUX_ENOSYS
}

#[cfg(target_os = "linux")]
pub unsafe fn ftruncate64(fd: libc::c_int, length: off64_t) -> libc::c_int {
    unsafe { libc::ftruncate64(fd, length) }
}
#[cfg(target_os = "macos")]
pub unsafe fn ftruncate64(fd: libc::c_int, length: off64_t) -> libc::c_int {
    unsafe { libc::ftruncate(fd, length) }
}
#[cfg(target_os = "windows")]
pub unsafe fn ftruncate64(fd: libc::c_int, length: off64_t) -> libc::c_int {
    -1
}

#[cfg(target_os = "linux")]
pub unsafe fn lseek64(fd: libc::c_int, offset: off64_t, whence: libc::c_int) -> off64_t {
    unsafe { libc::lseek64(fd, offset, whence) }
}
#[cfg(target_os = "macos")]
pub unsafe fn lseek64(fd: libc::c_int, offset: off64_t, whence: libc::c_int) -> off64_t {
    unsafe { libc::lseek(fd, offset, whence) }
}
#[cfg(target_os = "windows")]
pub unsafe fn lseek64(fd: libc::c_int, offset: off64_t, whence: libc::c_int) -> off64_t {
    -1
}

#[cfg(target_os = "macos")]
pub unsafe fn statvfs64(path: *const libc::c_char, buf: *mut statvfs64) -> libc::c_int {
    unsafe { libc::statvfs(path, buf) }
}
#[cfg(target_os = "windows")]
pub unsafe fn statvfs64(path: *const libc::c_char, buf: *mut statvfs64) -> libc::c_int {
    -1
}

#[cfg(target_os = "linux")]
pub unsafe fn fstatvfs64(fd: libc::c_int, buf: *mut statvfs64) -> libc::c_int {
    unsafe { libc::fstatvfs64(fd, buf) }
}
#[cfg(target_os = "macos")]
pub unsafe fn fstatvfs64(fd: libc::c_int, buf: *mut statvfs64) -> libc::c_int {
    unsafe { libc::fstatvfs(fd, buf) }
}
#[cfg(target_os = "windows")]
pub unsafe fn fstatvfs64(fd: libc::c_int, buf: *mut statvfs64) -> libc::c_int {
    -1
}

#[cfg(target_os = "linux")]
pub unsafe fn mknodat(
    dirfd: libc::c_int,
    pathname: *const libc::c_char,
    mode: libc::mode_t,
    dev: libc::dev_t,
) -> libc::c_int {
    unsafe { libc::mknodat(dirfd, pathname, mode, dev) }
}
#[cfg(target_os = "macos")]
pub unsafe fn mknodat(
    dirfd: libc::c_int,
    pathname: *const libc::c_char,
    mode: libc::mode_t,
    dev: libc::dev_t,
) -> libc::c_int {
    unsafe { libc::mknodat(dirfd, pathname, mode, dev) }
}
#[cfg(target_os = "windows")]
pub unsafe fn mknodat(
    _dirfd: libc::c_int,
    _pathname: *const libc::c_char,
    _mode: u32,
    _dev: u64,
) -> libc::c_int {
    -LINUX_ENOSYS
}

#[cfg(target_os = "windows")]
#[repr(C)]
pub struct iovec {
    pub iov_base: *mut libc::c_void,
    pub iov_len: libc::size_t,
}

#[cfg(target_os = "windows")]
pub type mode_t = u32;

pub const LINUX_ENOTBLK: libc::c_int = 15;
pub const LINUX_ESOCKTNOSUPPORT: libc::c_int = 94;
pub const LINUX_EPFNOSUPPORT: libc::c_int = 96;

pub const LINUX_ESHUTDOWN: libc::c_int = 108;
pub const LINUX_ETOOMANYREFS: libc::c_int = 109;
pub const LINUX_EHOSTDOWN: libc::c_int = 112;
pub const LINUX_EUSERS: libc::c_int = 87;
pub const LINUX_EDQUOT: libc::c_int = 122;
pub const LINUX_ESTALE: libc::c_int = 116;
pub const LINUX_EREMOTE: libc::c_int = 66;

pub const LINUX_S_IFMT: u32 = 0o170000;
pub const LINUX_S_IFDIR: u32 = 0o040000;
pub const LINUX_S_IFREG: u32 = 0o100000;
pub const LINUX_S_IFLNK: u32 = 0o120000;

// #[cfg(any(target_os = "macos", target_os = "linux"))]