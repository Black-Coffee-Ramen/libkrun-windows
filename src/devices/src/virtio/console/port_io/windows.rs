use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, ErrorKind, IsTerminal};
use std::mem::MaybeUninit;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, OwnedHandle, RawHandle};
use utils::eventfd::EventFd;
use utils::windows::{AsRawFd, ConsoleInput};
use vm_memory::VolatileSlice;
use vm_memory::bitmap::Bitmap;
use windows_sys::Win32::{
    Foundation::FALSE,
    Storage::FileSystem::{ReadFile, WriteFile},
    System::{
        Console::{CONSOLE_SCREEN_BUFFER_INFO, GetConsoleScreenBufferInfo},
        Threading::{INFINITE, WaitForMultipleObjects, WaitForSingleObject},
    },
};

use super::{PortInput, PortInputEmpty, PortOutput, PortTerminalProperties};

pub fn input_to_handle_dup(
    handle: *mut core::ffi::c_void,
) -> io::Result<Box<dyn PortInput + Send>> {
    let owned = dup_handle(handle)?;
    // A real console input handle is read through `ReadConsoleInputW`: with
    // `ENABLE_VIRTUAL_TERMINAL_INPUT` set, `ReadFile` does not reliably deliver
    // single key-downs. A redirected pipe/file keeps the plain `ReadFile` path.
    if ConsoleInput::is_console(owned.as_raw_handle()) {
        Ok(Box::new(PortInputConsole::new(owned)))
    } else {
        Ok(Box::new(PortInputHandle(owned)))
    }
}

pub fn term_handle(
    handle: *mut core::ffi::c_void,
) -> io::Result<Box<dyn PortTerminalProperties + Send + Sync>> {
    assert!(
        unsafe { BorrowedHandle::borrow_raw(handle).is_terminal() },
        "Expected handle {handle:?}, to be a tty, to query the window size!"
    );
    let handle = dup_handle(handle)?;
    Ok(Box::new(PortTerminalPropertiesHandle(handle)))
}

pub fn input_empty() -> Result<Box<dyn PortInput + Send>, io::Error> {
    Ok(Box::new(PortInputEmpty {}))
}

pub fn output_file(file: File) -> Result<Box<dyn PortOutput + Send>, io::Error> {
    output_to_handle_dup(file.as_raw_handle())
}

pub fn output_to_handle_dup(
    handle: *mut core::ffi::c_void,
) -> Result<Box<dyn PortOutput + Send>, io::Error> {
    // We skip make_non_blocking() on Windows and rely on the background
    // tx_thread to safely execute a blocking write.
    let owned_handle = dup_handle(handle)?;
    Ok(Box::new(PortOutputHandle(owned_handle)))
}

struct PortInputHandle(OwnedHandle);

impl AsRawHandle for PortInputHandle {
    fn as_raw_handle(&self) -> RawHandle {
        self.0.as_raw_handle()
    }
}

impl PortInput for PortInputHandle {
    fn read_volatile(&mut self, buf: &mut VolatileSlice) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).map_err(|_| {
            io::Error::new(ErrorKind::InvalidInput, "buffer length exceeds u32::MAX")
        })?;
        let mut bytes_read: u32 = 0;
        let ret = unsafe {
            ReadFile(
                self.as_raw_handle(),
                buf.ptr_guard_mut().as_ptr(),
                len,
                &mut bytes_read,
                std::ptr::null_mut(),
            )
        };
        if ret == 0 {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::BrokenPipe {
                return Ok(0);
            }
            if err.kind() != ErrorKind::WouldBlock {
                // We don't know if a partial read might have happened, so mark everything as dirty
                buf.bitmap().mark_dirty(0, buf.len());
            }
            Err(err)
        } else {
            let n = bytes_read as usize;
            buf.bitmap().mark_dirty(0, n);
            Ok(n)
        }
    }

    fn wait_until_readable(&self, stopfd: Option<&EventFd>) {
        let mut handles = vec![self.as_raw_handle()];
        if let Some(s) = stopfd {
            handles.push(s.as_raw_fd());
        }
        wait_for_handles(&handles);
    }
}

/// A console input handle, drained via `ReadConsoleInputW` and translated to a
/// terminal byte stream. `pending` holds bytes a `ReadConsoleInputW` batch
/// produced that did not fit the guest descriptor of the call that fetched
/// them.
struct PortInputConsole {
    _handle: OwnedHandle,
    console: ConsoleInput,
    pending: VecDeque<u8>,
}

impl PortInputConsole {
    fn new(handle: OwnedHandle) -> Self {
        let console = ConsoleInput::new(handle.as_raw_handle());
        Self {
            _handle: handle,
            console,
            pending: VecDeque::new(),
        }
    }
}

impl PortInput for PortInputConsole {
    fn read_volatile(&mut self, buf: &mut VolatileSlice) -> io::Result<usize> {
        if self.pending.is_empty() {
            let mut bytes = Vec::new();
            self.console.drain(&mut bytes)?;
            self.pending.extend(bytes);
        }
        if self.pending.is_empty() {
            return Err(io::Error::from(ErrorKind::WouldBlock));
        }
        let n = self.pending.len().min(buf.len());
        let dst = buf.ptr_guard_mut().as_ptr();
        for (i, byte) in self.pending.drain(..n).enumerate() {
            // SAFETY: `dst` guards at least `buf.len() >= n` writable bytes.
            unsafe { dst.add(i).write_volatile(byte) };
        }
        buf.bitmap().mark_dirty(0, n);
        Ok(n)
    }

    fn wait_until_readable(&self, stopfd: Option<&EventFd>) {
        let mut handles = vec![self._handle.as_raw_handle()];
        if let Some(s) = stopfd {
            handles.push(s.as_raw_fd());
        }
        wait_for_handles(&handles);
    }
}

impl PortInput for PortInputEmpty {
    fn read_volatile(&mut self, _buf: &mut VolatileSlice) -> Result<usize, io::Error> {
        Ok(0)
    }

    fn wait_until_readable(&self, stopfd: Option<&EventFd>) {
        let handles: Vec<_> = stopfd.iter().map(|s| s.as_raw_fd()).collect();
        wait_for_handles(&handles);
    }
}

struct PortOutputHandle(OwnedHandle);

impl AsRawHandle for PortOutputHandle {
    fn as_raw_handle(&self) -> RawHandle {
        self.0.as_raw_handle()
    }
}

impl PortOutput for PortOutputHandle {
    fn write_volatile(&mut self, buf: &VolatileSlice) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).map_err(|_| {
            io::Error::new(ErrorKind::InvalidInput, "buffer length exceeds u32::MAX")
        })?;
        let mut bytes_written: u32 = 0;
        let ret = unsafe {
            WriteFile(
                self.as_raw_handle(),
                buf.ptr_guard().as_ptr(),
                len,
                &mut bytes_written,
                std::ptr::null_mut(),
            )
        };
        if ret == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(bytes_written as usize)
        }
    }

    fn wait_until_writable(&self) {
        // Because WriteFile is blocking, `write_volatile` will natively pause the
        // thread until space is available. It will never return io::ErrorKind::WouldBlock.
        // Therefore, `process_tx` will never invoke this function on Windows.
    }
}

struct PortTerminalPropertiesHandle(OwnedHandle);

impl PortTerminalProperties for PortTerminalPropertiesHandle {
    fn get_win_size(&self) -> (u16, u16) {
        let mut info = MaybeUninit::<CONSOLE_SCREEN_BUFFER_INFO>::uninit();
        let ret = unsafe { GetConsoleScreenBufferInfo(self.0.as_raw_handle(), info.as_mut_ptr()) };
        if ret == 0 {
            log::error!(
                "GetConsoleScreenBufferInfo failed: {}",
                io::Error::last_os_error()
            );
            return (0, 0);
        }
        let info = unsafe { info.assume_init() };

        let cols = (info.srWindow.Right - info.srWindow.Left + 1) as u16;
        let rows = (info.srWindow.Bottom - info.srWindow.Top + 1) as u16;
        (cols, rows)
    }
}

fn dup_handle(raw: *mut core::ffi::c_void) -> Result<OwnedHandle, io::Error> {
    let borrowed = unsafe { BorrowedHandle::borrow_raw(raw) };
    borrowed.try_clone_to_owned()
}

/// Block until at least one of the given Windows HANDLEs becomes signaled.
fn wait_for_handles(handles: &[*mut core::ffi::c_void]) {
    match handles.len() {
        0 => std::thread::sleep(std::time::Duration::MAX),
        1 => unsafe {
            WaitForSingleObject(handles[0], INFINITE);
        },
        n => unsafe {
            WaitForMultipleObjects(n as u32, handles.as_ptr(), FALSE, INFINITE);
        },
    }
}
