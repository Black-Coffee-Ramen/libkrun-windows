//! Reliable character-at-a-time reader for a Windows console *input* handle.
//!
//! A console left in `ENABLE_VIRTUAL_TERMINAL_INPUT` mode does not reliably
//! hand single key-down events to `ReadFile`/`ReadConsole`: a keystroke's
//! bytes can sit unread until another input record arrives, which shows up as
//! "typed characters appear only after pressing another key". Reading the raw
//! `INPUT_RECORD` stream with `ReadConsoleInputW` and translating it here
//! sidesteps that path. A redirected pipe/file is not a console and must keep
//! the plain read path -- [`ConsoleInput::is_console`] is the discriminator.

use std::io;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetNumberOfConsoleInputEvents, INPUT_RECORD, KEY_EVENT, ReadConsoleInputW,
};
use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};

const RECORD_BATCH: usize = 32;
const MAX_REPEAT: u16 = 512;

/// Translates a console input-record stream into terminal input bytes.
pub struct ConsoleInput {
    handle: HANDLE,
    hi_surrogate: Option<u16>,
}

// SAFETY: a Windows console handle is a process-wide kernel handle, valid to
// use from any thread; a `ConsoleInput` is owned by a single reader thread.
unsafe impl Send for ConsoleInput {}

impl ConsoleInput {
    /// Whether `handle` refers to a console input buffer (as opposed to a
    /// redirected pipe or file, whose existing plain read path is correct and
    /// must be kept).
    #[allow(clippy::not_unsafe_ptr_arg_deref)] // HANDLE is an opaque token, not dereferenced here
    pub fn is_console(handle: HANDLE) -> bool {
        let mut mode = 0u32;
        // GetConsoleMode succeeds only for real console handles.
        unsafe { GetConsoleMode(handle, &mut mode) != 0 }
    }

    #[allow(clippy::not_unsafe_ptr_arg_deref)] // HANDLE is an opaque token, only stored here
    pub fn new(handle: HANDLE) -> Self {
        Self {
            handle,
            hi_surrogate: None,
        }
    }

    /// Consume every currently-pending console input record and append the
    /// translated bytes to `out`. Never blocks. Non-key and key-up records are
    /// consumed and ignored. Returns the number of records consumed (0 means
    /// nothing was pending).
    pub fn drain(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
        let mut pending = 0u32;
        if unsafe { GetNumberOfConsoleInputEvents(self.handle, &mut pending) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if pending == 0 {
            return Ok(0);
        }

        // SAFETY: INPUT_RECORD is plain data; a zeroed value is valid and every
        // element read back below is written by ReadConsoleInputW first.
        let mut records: [INPUT_RECORD; RECORD_BATCH] = unsafe { std::mem::zeroed() };
        let want = pending.min(RECORD_BATCH as u32);
        let mut got = 0u32;
        if unsafe { ReadConsoleInputW(self.handle, records.as_mut_ptr(), want, &mut got) } == 0 {
            return Err(io::Error::last_os_error());
        }

        for rec in records.iter().take(got as usize) {
            if u32::from(rec.EventType) != KEY_EVENT {
                self.hi_surrogate = None;
                continue;
            }
            // SAFETY: EventType == KEY_EVENT selects the KeyEvent union arm.
            let ke = unsafe { rec.Event.KeyEvent };
            if ke.bKeyDown == 0 {
                continue;
            }
            let unicode = unsafe { ke.uChar.UnicodeChar };
            let repeat = ke.wRepeatCount.clamp(1, MAX_REPEAT);
            for _ in 0..repeat {
                self.push_key(unicode, ke.wVirtualKeyCode, out);
            }
        }
        Ok(got as usize)
    }

    /// Block until at least one byte of input is produced, appending it (and
    /// anything that arrived with it) to `out`. Returns once `out` has grown;
    /// errors are real console failures (the caller should stop the reader).
    pub fn read_blocking(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        loop {
            // WAIT_OBJECT_0 == 0; anything else is abandoned/failed -> give up.
            if unsafe { WaitForSingleObject(self.handle, INFINITE) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let before = out.len();
            self.drain(out)?;
            if out.len() != before {
                return Ok(());
            }
            // Only non-character records were pending (focus/resize/key-up).
        }
    }

    fn push_key(&mut self, unicode: u16, vk: u16, out: &mut Vec<u8>) {
        if unicode == 0 {
            self.hi_surrogate = None;
            if let Some(seq) = vt_for_vk(vk) {
                out.extend_from_slice(seq);
            }
            return;
        }
        if (0xD800..=0xDBFF).contains(&unicode) {
            self.hi_surrogate = Some(unicode);
            return;
        }
        let scalar = if (0xDC00..=0xDFFF).contains(&unicode) {
            match self.hi_surrogate.take() {
                Some(hi) => {
                    0x1_0000 + (((u32::from(hi) - 0xD800) << 10) | (u32::from(unicode) - 0xDC00))
                }
                None => return,
            }
        } else {
            self.hi_surrogate = None;
            u32::from(unicode)
        };
        if let Some(c) = char::from_u32(scalar) {
            let mut b = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
        }
    }
}

/// VT escape for a non-character navigation/function key, matching what a
/// terminal in `ENABLE_VIRTUAL_TERMINAL_INPUT` mode would have emitted.
fn vt_for_vk(vk: u16) -> Option<&'static [u8]> {
    Some(match vk {
        0x25 => b"\x1b[D".as_slice(), // VK_LEFT
        0x26 => b"\x1b[A",            // VK_UP
        0x27 => b"\x1b[C",            // VK_RIGHT
        0x28 => b"\x1b[B",            // VK_DOWN
        0x24 => b"\x1b[H",            // VK_HOME
        0x23 => b"\x1b[F",            // VK_END
        0x2D => b"\x1b[2~",           // VK_INSERT
        0x2E => b"\x1b[3~",           // VK_DELETE
        0x21 => b"\x1b[5~",           // VK_PRIOR  (Page Up)
        0x22 => b"\x1b[6~",           // VK_NEXT   (Page Down)
        0x70 => b"\x1bOP",            // VK_F1
        0x71 => b"\x1bOQ",            // VK_F2
        0x72 => b"\x1bOR",            // VK_F3
        0x73 => b"\x1bOS",            // VK_F4
        0x74 => b"\x1b[15~",          // VK_F5
        0x75 => b"\x1b[17~",          // VK_F6
        0x76 => b"\x1b[18~",          // VK_F7
        0x77 => b"\x1b[19~",          // VK_F8
        0x78 => b"\x1b[20~",          // VK_F9
        0x79 => b"\x1b[21~",          // VK_F10
        0x7A => b"\x1b[23~",          // VK_F11
        0x7B => b"\x1b[24~",          // VK_F12
        _ => return None,
    })
}
