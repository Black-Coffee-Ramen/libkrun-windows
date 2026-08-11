// Copyright 2025 Red Hat, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::cmp::min;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::bus::BusDevice;

const INDEX_MASK: u8 = 0x7f;
const INDEX_OFFSET: u64 = 0x0;
const DATA_OFFSET: u64 = 0x1;
const DATA_LEN: usize = 128;

const REG_SECONDS: usize = 0x00;
const REG_MINUTES: usize = 0x02;
const REG_HOURS: usize = 0x04;
const REG_DAY_OF_WEEK: usize = 0x06;
const REG_DAY_OF_MONTH: usize = 0x07;
const REG_MONTH: usize = 0x08;
const REG_YEAR: usize = 0x09;
const REG_STATUS_A: usize = 0x0a;
const REG_STATUS_B: usize = 0x0b;
const REG_STATUS_D: usize = 0x0d;
const REG_CENTURY: usize = 0x32;

pub struct Cmos {
    index: u8,
    data: [u8; DATA_LEN],
}

impl Cmos {
    pub fn new(mem_below_4g: u64, mem_above_4g: u64) -> Cmos {
        debug!("cmos: mem_below_4g={mem_below_4g} mem_above_4g={mem_above_4g}");

        let mut data = [0u8; DATA_LEN];

        // Extended memory from 16 MB to 4 GB in units of 64 KB
        let ext_mem = min(
            0xFFFF,
            mem_below_4g.saturating_sub(16 * 1024 * 1024) / (64 * 1024),
        );
        data[0x34] = ext_mem as u8;
        data[0x35] = (ext_mem >> 8) as u8;

        // High memory (> 4GB) in units of 64 KB
        let high_mem = min(0xFFFFFF, mem_above_4g / (64 * 1024));
        data[0x5b] = high_mem as u8;
        data[0x5c] = (high_mem >> 8) as u8;
        data[0x5d] = (high_mem >> 16) as u8;

        // Seed the RTC time-of-day registers from the host's real UTC clock
        // at VM start. The guest's `rtc_cmos` driver reads these once at
        // boot to set the initial system clock; left all-zero (the prior
        // behavior), every guest boots with an unset RTC that the driver
        // doesn't even consider valid -- Status Register B's 24-hour bit
        // was never set either, which is exactly why the guest kernel log
        // shows an `rtc_cmos: only 24-hr supported` warning.
        write_time_of_day(&mut data);

        Cmos { index: 0, data }
    }
}

fn write_time_of_day(data: &mut [u8; DATA_LEN]) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let days = (now.as_secs() / 86400) as i64;
    let secs_of_day = now.as_secs() % 86400;
    let (year, month, day) = civil_from_days(days);
    // 1970-01-01 (day 0) was a Thursday; RTC day-of-week is 1=Sunday..7=Saturday.
    let weekday = (days + 4).rem_euclid(7) as u8 + 1;

    data[REG_SECONDS] = to_bcd((secs_of_day % 60) as u8);
    data[REG_MINUTES] = to_bcd(((secs_of_day / 60) % 60) as u8);
    data[REG_HOURS] = to_bcd(((secs_of_day / 3600) % 24) as u8);
    data[REG_DAY_OF_WEEK] = weekday;
    data[REG_DAY_OF_MONTH] = to_bcd(day as u8);
    data[REG_MONTH] = to_bcd(month as u8);
    data[REG_YEAR] = to_bcd((year % 100) as u8);
    data[REG_CENTURY] = to_bcd((year / 100) as u8);

    // Status Register B: 24-hour mode (bit1) + BCD, not binary, format
    // (bit2=0); DST/alarm/periodic-interrupt/SET-mode bits all off.
    data[REG_STATUS_B] = 0x02;
    // Status Register A: no update in progress, no periodic interrupt rate
    // selected (this device never raises RTC interrupts).
    data[REG_STATUS_A] = 0x00;
    // Status Register D: VRT (valid RAM/time) set, so the guest doesn't
    // treat this as a dead/battery-less RTC with garbage contents.
    data[REG_STATUS_D] = 0x80;
}

fn to_bcd(val: u8) -> u8 {
    ((val / 10) << 4) | (val % 10)
}

/// Howard Hinnant's `civil_from_days`: converts a day count since the Unix
/// epoch into a proleptic-Gregorian (year, month, day). Hand-rolled instead
/// of pulling in a calendar crate for a value computed once per VM start.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

impl BusDevice for Cmos {
    fn read(&mut self, _vcpuid: u64, offset: u64, data: &mut [u8]) {
        if data.len() != 1 {
            error!("cmos: unsupported read length");
            return;
        }

        data[0] = match offset {
            INDEX_OFFSET => {
                debug!("cmos: read index offset");
                self.index
            }
            DATA_OFFSET => {
                debug!("cmos: read data offset from index={:x}", self.index);
                self.data[(self.index & INDEX_MASK) as usize]
            }
            _ => {
                debug!("cmos: unsupported read offset");
                0
            }
        };
    }

    fn write(&mut self, _vcpuid: u64, offset: u64, data: &[u8]) {
        if data.len() != 1 {
            error!("cmos: unsupported write length");
            return;
        }

        match offset {
            INDEX_OFFSET => {
                debug!("cmos: update index");
                self.index = data[0] & INDEX_MASK;
            }
            _ => debug!("cmos: ignoring unsupported write to CMOS"),
        }
    }
}
