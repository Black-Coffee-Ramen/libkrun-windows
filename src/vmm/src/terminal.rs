#[cfg(unix)]
use nix::sys::termios::{LocalFlags, SetArg, Termios, cfmakeraw, tcgetattr, tcsetattr};
#[cfg(unix)]
use std::os::fd::BorrowedFd;

#[cfg(windows)]
use std::io;
#[cfg(windows)]
use utils::windows::SendHandle;
#[cfg(windows)]
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_EXTENDED_FLAGS, ENABLE_LINE_INPUT, ENABLE_MOUSE_INPUT,
    ENABLE_PROCESSED_INPUT, ENABLE_QUICK_EDIT_MODE, ENABLE_VIRTUAL_TERMINAL_INPUT,
    ENABLE_WINDOW_INPUT, GetConsoleMode, SetConsoleMode,
};
#[must_use]
#[cfg(unix)]
pub struct TerminalMode(Termios);

#[must_use]
#[cfg(windows)]
pub struct TerminalMode(CONSOLE_MODE);

#[cfg(unix)]
pub fn term_set_raw_mode(
    term: BorrowedFd,
    handle_signals_by_terminal: bool,
) -> Result<TerminalMode, nix::Error> {
    let mut termios = tcgetattr(term)?;
    let old_state = termios.clone();

    cfmakeraw(&mut termios);

    if handle_signals_by_terminal {
        termios.local_flags |= LocalFlags::ISIG;
    }

    tcsetattr(term, SetArg::TCSANOW, &termios)?;
    Ok(TerminalMode(old_state))
}

#[cfg(unix)]
pub fn term_restore_mode(term: BorrowedFd, restore: &TerminalMode) -> Result<(), nix::Error> {
    tcsetattr(term, SetArg::TCSANOW, &restore.0)
}

#[cfg(windows)]
pub fn term_set_raw_mode(
    term: SendHandle,
    handle_signals_by_terminal: bool,
) -> Result<TerminalMode, io::Error> {
    let handle = term.as_raw_handle();
    let mut mode: CONSOLE_MODE = 0;

    let ret = unsafe { GetConsoleMode(handle, &mut mode) };
    if ret == 0 {
        return Err(io::Error::last_os_error());
    }

    let old_state = mode;

    mode &= !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT);

    if handle_signals_by_terminal {
        mode |= ENABLE_PROCESSED_INPUT;
    } else {
        mode &= !ENABLE_PROCESSED_INPUT;
    }

    mode |= ENABLE_VIRTUAL_TERMINAL_INPUT;

    // QuickEdit mode (on by default in a classic conhost window) puts the console into
    // text-selection mode on a stray click/focus event, which suspends ReadFile/
    // ReadConsoleInput from returning *any* further input until the selection is
    // dismissed (Enter/Esc/right-click) -- indistinguishable from "typed input does
    // nothing". Mouse/window events would otherwise also show up as spurious readiness
    // wake-ups on this handle for events that carry no character data at all. None of
    // this is useful for a serial line, so disable all of it; ENABLE_EXTENDED_FLAGS is
    // required by SetConsoleMode for the ENABLE_QUICK_EDIT_MODE bit to take effect.
    mode &= !(ENABLE_QUICK_EDIT_MODE | ENABLE_MOUSE_INPUT | ENABLE_WINDOW_INPUT);
    mode |= ENABLE_EXTENDED_FLAGS;

    let ret = unsafe { SetConsoleMode(handle, mode) };
    if ret == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(TerminalMode(old_state))
}

#[cfg(windows)]
pub fn term_restore_mode(term: SendHandle, restore: &TerminalMode) -> Result<(), io::Error> {
    let handle = term.as_raw_handle();
    let ret = unsafe { SetConsoleMode(handle, restore.0) };
    if ret == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
