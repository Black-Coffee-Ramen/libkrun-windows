// Copyright 2026 Red Hat, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Minimal Intel 8253/8254 Programmable Interval Timer emulation.
//!
//! Covers the three counter channels and the mode/command register (ports 0x40-0x43) and
//! the NMI status/control register (port 0x61) that gates and reports channel 2's output.
//! These live at non-adjacent bus ranges, so [`Pit`] and [`PitSpeakerPort`] are separate
//! [`BusDevice`]s sharing the same underlying counters; register both.
//!
//! Guests use this combination for early boot delay-loop calibration (e.g. Linux's
//! `quick_pit_calibrate`), which needs channel 2's counter to actually decrease in step
//! with real elapsed time rather than reading back a frozen value.
//!
//! Only binary counting, and the read/write access modes actually used by such calibration
//! loops (latch, lobyte-only, hibyte-only, lobyte/hibyte) are implemented. No interrupt is
//! raised on terminal count.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::bus::BusDevice;

const PIT_FREQUENCY_HZ: u64 = 1_193_182;

#[derive(Clone, Copy, PartialEq, Eq)]
enum AccessMode {
    LatchCount,
    LowByte,
    HighByte,
    LowThenHigh,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ByteOrder {
    Low,
    High,
}

struct Channel {
    access_mode: AccessMode,
    reload_value: u16,
    write_low_byte: Option<u8>,
    read_next: ByteOrder,
    latched_count: Option<u16>,
    start: Option<Instant>,
    gate: bool,
}

impl Channel {
    fn new(gate: bool) -> Self {
        Channel {
            access_mode: AccessMode::LowThenHigh,
            reload_value: 0,
            write_low_byte: None,
            read_next: ByteOrder::Low,
            latched_count: None,
            start: None,
            gate,
        }
    }

    fn current_count(&self) -> u16 {
        let Some(start) = self.start else {
            return self.reload_value;
        };
        let effective_reload = if self.reload_value == 0 {
            0x1_0000u32
        } else {
            self.reload_value as u32
        };
        let elapsed_ticks =
            (start.elapsed().as_nanos() * PIT_FREQUENCY_HZ as u128 / 1_000_000_000) as u32;
        effective_reload.saturating_sub(elapsed_ticks).min(0xffff) as u16
    }

    fn set_access_mode(&mut self, mode: AccessMode) {
        self.access_mode = mode;
        self.write_low_byte = None;
        self.read_next = ByteOrder::Low;
        self.latched_count = None;
    }

    fn latch(&mut self) {
        if self.latched_count.is_none() {
            self.latched_count = Some(self.current_count());
        }
    }

    fn write_byte(&mut self, byte: u8) {
        match self.access_mode {
            AccessMode::LowByte => {
                self.reload_value = byte as u16;
                self.reload();
            }
            AccessMode::HighByte => {
                self.reload_value = (byte as u16) << 8;
                self.reload();
            }
            AccessMode::LowThenHigh => match self.write_low_byte.take() {
                None => self.write_low_byte = Some(byte),
                Some(low) => {
                    self.reload_value = u16::from_le_bytes([low, byte]);
                    self.reload();
                }
            },
            AccessMode::LatchCount => {}
        }
    }

    fn reload(&mut self) {
        self.start = if self.gate { Some(Instant::now()) } else { None };
    }

    fn read_byte(&mut self) -> u8 {
        let count = self.latched_count.unwrap_or_else(|| self.current_count());
        let [low, high] = count.to_le_bytes();

        match self.access_mode {
            AccessMode::LowByte => {
                self.latched_count = None;
                low
            }
            AccessMode::HighByte => {
                self.latched_count = None;
                high
            }
            AccessMode::LowThenHigh => match self.read_next {
                ByteOrder::Low => {
                    self.read_next = ByteOrder::High;
                    low
                }
                ByteOrder::High => {
                    self.read_next = ByteOrder::Low;
                    self.latched_count = None;
                    high
                }
            },
            AccessMode::LatchCount => {
                self.latched_count = None;
                low
            }
        }
    }

    fn set_gate(&mut self, gate: bool) {
        if gate == self.gate {
            return;
        }
        self.gate = gate;
        if gate {
            self.start = Some(Instant::now());
        } else {
            self.reload_value = self.current_count();
            self.start = None;
        }
    }
}

struct PitState {
    channels: [Channel; 3],
    speaker_enabled: bool,
}

impl PitState {
    fn write_command(&mut self, command: u8) {
        let channel = (command >> 6) & 0b11;
        let access = (command >> 4) & 0b11;

        let Some(channel) = self.channels.get_mut(channel as usize) else {
            return; // channel 3 (read-back command) is not implemented.
        };

        match access {
            0b00 => channel.latch(),
            0b01 => channel.set_access_mode(AccessMode::LowByte),
            0b10 => channel.set_access_mode(AccessMode::HighByte),
            0b11 => channel.set_access_mode(AccessMode::LowThenHigh),
            _ => unreachable!(),
        }
    }

    /// Port 0x61 (NMI status/control): bit0 gates channel 2's counter, bit1 enables the
    /// speaker, bit5 (read-only) reflects channel 2's output (high once it has counted
    /// down through its full reload value since the gate was last enabled).
    fn read_speaker_port(&mut self) -> u8 {
        let channel2 = &self.channels[2];
        let out2 = channel2.start.is_some() && channel2.current_count() == 0;
        (channel2.gate as u8) | ((self.speaker_enabled as u8) << 1) | ((out2 as u8) << 5)
    }

    fn write_speaker_port(&mut self, value: u8) {
        self.speaker_enabled = value & 0b10 != 0;
        self.channels[2].set_gate(value & 0b01 != 0);
    }
}

/// PIT channel data (ports 0x40-0x42) and mode/command register (port 0x43).
pub struct Pit(Arc<Mutex<PitState>>);

/// The NMI status/control register (port 0x61) that gates and reports channel 2, shares
/// state with a [`Pit`] via [`Pit::speaker_port`].
pub struct PitSpeakerPort(Arc<Mutex<PitState>>);

impl Pit {
    pub fn new() -> Self {
        Pit(Arc::new(Mutex::new(PitState {
            channels: [Channel::new(true), Channel::new(true), Channel::new(false)],
            speaker_enabled: false,
        })))
    }

    pub fn speaker_port(&self) -> PitSpeakerPort {
        PitSpeakerPort(self.0.clone())
    }
}

impl Default for Pit {
    fn default() -> Self {
        Self::new()
    }
}

impl BusDevice for Pit {
    fn read(&mut self, _vcpuid: u64, offset: u64, data: &mut [u8]) {
        if data.len() != 1 {
            return;
        }
        let Ok(mut state) = self.0.lock() else { return };
        if let Some(channel) = (offset < 3).then(|| &mut state.channels[offset as usize]) {
            data[0] = channel.read_byte();
        }
    }

    fn write(&mut self, _vcpuid: u64, offset: u64, data: &[u8]) {
        if data.len() != 1 {
            return;
        }
        let Ok(mut state) = self.0.lock() else { return };
        match offset {
            0..=2 => state.channels[offset as usize].write_byte(data[0]),
            3 => state.write_command(data[0]),
            _ => {}
        }
    }
}

impl BusDevice for PitSpeakerPort {
    fn read(&mut self, _vcpuid: u64, offset: u64, data: &mut [u8]) {
        if data.len() != 1 || offset != 0 {
            return;
        }
        if let Ok(mut state) = self.0.lock() {
            data[0] = state.read_speaker_port();
        }
    }

    fn write(&mut self, _vcpuid: u64, offset: u64, data: &[u8]) {
        if data.len() != 1 || offset != 0 {
            return;
        }
        if let Ok(mut state) = self.0.lock() {
            state.write_speaker_port(data[0]);
        }
    }
}
