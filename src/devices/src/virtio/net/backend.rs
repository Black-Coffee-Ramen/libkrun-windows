use std::io;
#[cfg(unix)]
use std::os::fd::RawFd;
#[cfg(windows)]
use utils::windows::RawFd;

#[allow(dead_code)]
#[derive(Debug)]
pub enum ConnectError {
    #[cfg(unix)]
    InvalidAddress(nix::Error),
    #[cfg(unix)]
    CreateSocket(nix::Error),
    #[cfg(unix)]
    Binding(nix::Error),
    #[cfg(unix)]
    SendingMagic(nix::Error),
    // Tap backend errors.
    #[cfg(unix)]
    OpenNetTun(nix::Error),
    #[cfg(unix)]
    TunSetIff(io::Error),
    #[cfg(unix)]
    TunSetVnetHdrSz(io::Error),
    #[cfg(unix)]
    TunSetOffload(io::Error),
    #[cfg(windows)]
    UserNat(io::Error),
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum ReadError {
    /// Nothing was written
    NothingRead,
    /// Another internal error occurred
    #[cfg(unix)]
    Internal(nix::Error),
    #[cfg(windows)]
    Internal(io::Error),
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum WriteError {
    /// Nothing was written, you can drop the frame or try to resend it later
    NothingWritten,
    /// Part of the buffer was written, the write has to be finished using try_finish_write
    PartialWrite,
    /// Passt doesnt seem to be running (received EPIPE)
    ProcessNotRunning,
    /// Another internal error occurred
    #[cfg(unix)]
    Internal(nix::Error),
    #[cfg(windows)]
    Internal(io::Error),
}

pub trait NetBackend {
    fn read_frame(&mut self, buf: &mut [u8]) -> Result<usize, ReadError>;
    fn write_frame(&mut self, hdr_len: usize, buf: &mut [u8]) -> Result<(), WriteError>;
    fn has_unfinished_write(&self) -> bool;
    fn try_finish_write(&mut self, hdr_len: usize, buf: &[u8]) -> Result<(), WriteError>;
    fn raw_socket_fd(&self) -> RawFd;

    /// Delay in microseconds before retrying after NothingWritten.
    /// Returns 0 if no delay-based retry is needed (e.g. on Linux where
    /// EAGAIN + EPOLLET handles retries via writable events).
    #[allow(dead_code)]
    fn write_retry_delay_us(&self) -> u64 {
        0
    }
}

/// A cheaply-cloneable, deferred constructor for a [`NetBackend`], used by
/// [`super::device::VirtioNetBackend::UserNat`]. The concrete backend (e.g.
/// `aegis-net`'s userspace NAT engine) holds live sockets/state and so can't
/// itself be `Clone`, but `VirtioNetBackend` has to be (`Net::activate`
/// clones it); this lets the caller that builds the config (`krun-libkrun`)
/// hand over an opaque, `Clone`-safe way to build the real backend on demand,
/// without `krun-devices` naming the concrete backend type.
#[cfg(windows)]
pub type NetBackendFactory =
    std::sync::Arc<dyn Fn() -> Result<Box<dyn NetBackend + Send>, ConnectError> + Send + Sync>;
