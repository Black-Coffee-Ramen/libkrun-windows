// Copyright 2026 Red Hat, Inc.
// SPDX-License-Identifier: Apache-2.0

//! ICMP echo (ping) for the userspace NAT backend, via the unprivileged
//! `IcmpSendEcho2Ex` Win32 API. Real ICMP raw sockets require
//! administrator rights on Windows; this API exists specifically so
//! ordinary user-mode applications can send pings without it.

use std::net::Ipv4Addr;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex,
};

const TIMEOUT_MS: u32 = 2000;

/// Sends a single ICMP echo request to `dst` with `payload` as the request
/// data, blocking until a reply arrives or `TIMEOUT_MS` elapses. Returns the
/// reply's data payload on success.
pub fn echo(dst: Ipv4Addr, payload: &[u8]) -> Option<Vec<u8>> {
    let handle: HANDLE = unsafe { IcmpCreateFile() };
    if handle.is_null() || handle as isize == -1 {
        return None;
    }

    let dst_addr = u32::from_ne_bytes(dst.octets());

    let reply_size = std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 8;
    let mut reply_buf = vec![0u8; reply_size];

    let count = unsafe {
        IcmpSendEcho2Ex(
            handle,
            ptr::null_mut(),
            None,
            ptr::null(),
            0,
            dst_addr,
            payload.as_ptr() as *const _,
            payload.len() as u16,
            ptr::null_mut(),
            reply_buf.as_mut_ptr() as *mut _,
            reply_size as u32,
            TIMEOUT_MS,
        )
    };

    unsafe {
        IcmpCloseHandle(handle);
    }

    if count == 0 {
        return None;
    }

    // SAFETY: `reply_buf` was sized and filled by IcmpSendEcho2Ex above,
    // which returned a nonzero reply count. `reply.Data` points somewhere
    // inside `reply_buf` (Windows lays the reply data out after the fixed
    // header, but doesn't guarantee the exact offset), so it's read via the
    // pointer the API gave us rather than an assumed offset.
    let reply = unsafe { &*(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY) };
    if reply.Status != 0 || reply.Data.is_null() {
        return None;
    }
    let data_size = reply.DataSize as usize;
    Some(unsafe { std::slice::from_raw_parts(reply.Data as *const u8, data_size).to_vec() })
}
