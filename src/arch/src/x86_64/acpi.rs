// Copyright 2026 Red Hat, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Minimal ACPI tables (RSDP, XSDT, FADT, DSDT, MADT) for guests that require ACPI to
//! discover the IOAPIC/local APICs and therefore get a working timer interrupt route.
//!
//! Distro kernels increasingly ship with `CONFIG_X86_MPPARSE` disabled (Alpine's `virt`
//! kernel among them) and rely solely on the ACPI MADT for CPU/IOAPIC topology, so the
//! legacy `mptable` this workspace already writes goes unread. Without a MADT, Linux
//! falls back to a "NULL legacy PIC" with no working IRQ0 route at all and hangs during
//! timer calibration. This mirrors what real hypervisors advertise: a local APIC per
//! vCPU and one IOAPIC at the standard 0xfec0_0000 address (see
//! `devices::legacy::ioapic::IOAPIC_BASE`), which `attach_legacy_devices` on Windows
//! wires onto the MMIO bus.

use std::mem;

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use super::layout::RSDP_ADDR;

type Result<T> = crate::Result<T>;

const IOAPIC_BASE: u32 = 0xfec0_0000;
const LOCAL_APIC_BASE: u32 = 0xfee0_0000;

// Tables are laid out sequentially in the BIOS ROM area (0xe0000-0xfffff), which is
// mapped guest memory but marked reserved (not "usable") in the E820 map, exactly like
// on real firmware. 0x200 per table leaves ample room for the largest one (MADT, which
// grows with vCPU count).
const XSDT_ADDR: u64 = RSDP_ADDR + 0x40;
const FADT_ADDR: u64 = RSDP_ADDR + 0x100;
const DSDT_ADDR: u64 = RSDP_ADDR + 0x300;
const MADT_ADDR: u64 = RSDP_ADDR + 0x400;

fn checksum(bytes: &[u8]) -> u8 {
    (!bytes.iter().fold(0u8, |acc, b| acc.wrapping_add(*b))).wrapping_add(1)
}

fn write_checked(mem: &GuestMemoryMmap, addr: GuestAddress, bytes: &mut [u8], checksum_offset: usize) {
    bytes[checksum_offset] = 0;
    let sum = checksum(bytes);
    bytes[checksum_offset] = sum;
    mem.write_slice(bytes, addr).unwrap();
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct SdtHeader {
    signature: [u8; 4],
    length: u32,
    revision: u8,
    checksum: u8,
    oem_id: [u8; 6],
    oem_table_id: [u8; 8],
    oem_revision: u32,
    creator_id: [u8; 4],
    creator_revision: u32,
}

fn sdt_header(signature: &[u8; 4], length: u32, revision: u8) -> SdtHeader {
    SdtHeader {
        signature: *signature,
        length,
        revision,
        checksum: 0,
        oem_id: *b"KRUNWN",
        oem_table_id: *b"KRUNTABL",
        oem_revision: 1,
        creator_id: *b"KRUN",
        creator_revision: 1,
    }
}

fn as_bytes<T: Copy>(v: &T) -> Vec<u8> {
    let size = mem::size_of::<T>();
    let ptr = v as *const T as *const u8;
    // SAFETY: `v` is valid for `size` bytes; all fields of these ACPI structs are POD.
    unsafe { std::slice::from_raw_parts(ptr, size) }.to_vec()
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Rsdp {
    signature: [u8; 8],
    checksum: u8,
    oem_id: [u8; 6],
    revision: u8,
    rsdt_address: u32,
    length: u32,
    xsdt_address: u64,
    extended_checksum: u8,
    reserved: [u8; 3],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct GenericAddress {
    space_id: u8,
    bit_width: u8,
    bit_offset: u8,
    access_width: u8,
    address: u64,
}

impl Default for GenericAddress {
    fn default() -> Self {
        GenericAddress {
            space_id: 0,
            bit_width: 0,
            bit_offset: 0,
            access_width: 0,
            address: 0,
        }
    }
}

/// ACPI 6.x FADT (revision 6, 276 bytes). Everything power-management related is left
/// zeroed: we don't emulate PM1x/GPE/ACPI-timer hardware, only the pieces guests need to
/// get a working IOAPIC/timer route (the DSDT and MADT pointers).
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Fadt {
    header: SdtHeader,
    facs: u32,
    dsdt: u32,
    model: u8,
    preferred_profile: u8,
    sci_interrupt: u16,
    smi_command: u32,
    acpi_enable: u8,
    acpi_disable: u8,
    s4_bios_request: u8,
    pstate_control: u8,
    pm1a_event_block: u32,
    pm1b_event_block: u32,
    pm1a_control_block: u32,
    pm1b_control_block: u32,
    pm2_control_block: u32,
    pm_timer_block: u32,
    gpe0_block: u32,
    gpe1_block: u32,
    pm1_event_length: u8,
    pm1_control_length: u8,
    pm2_control_length: u8,
    pm_timer_length: u8,
    gpe0_block_length: u8,
    gpe1_block_length: u8,
    gpe1_base: u8,
    cst_control: u8,
    c2_latency: u16,
    c3_latency: u16,
    flush_size: u16,
    flush_stride: u16,
    duty_offset: u8,
    duty_width: u8,
    day_alarm: u8,
    month_alarm: u8,
    century: u8,
    boot_flags: u16,
    reserved: u8,
    flags: u32,
    reset_register: GenericAddress,
    reset_value: u8,
    arm_boot_flags: u16,
    minor_revision: u8,
    xfacs: u64,
    xdsdt: u64,
    xpm1a_event_block: GenericAddress,
    xpm1b_event_block: GenericAddress,
    xpm1a_control_block: GenericAddress,
    xpm1b_control_block: GenericAddress,
    xpm2_control_block: GenericAddress,
    xpm_timer_block: GenericAddress,
    xgpe0_block: GenericAddress,
    xgpe1_block: GenericAddress,
    sleep_control: GenericAddress,
    sleep_status: GenericAddress,
    hypervisor_id: u64,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct MadtLocalApic {
    kind: u8,
    length: u8,
    processor_id: u8,
    apic_id: u8,
    lapic_flags: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct MadtIoApic {
    kind: u8,
    length: u8,
    id: u8,
    reserved: u8,
    address: u32,
    global_irq_base: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct MadtInterruptOverride {
    kind: u8,
    length: u8,
    bus: u8,
    source_irq: u8,
    global_irq: u32,
    inti_flags: u16,
}

/// Writes RSDP + XSDT + FADT + DSDT + MADT describing `num_cpus` local APICs and one
/// IOAPIC at the standard address, with the legacy IRQ0 -> GSI2 override every PC BIOS
/// advertises.
pub fn setup_acpi_tables(mem: &GuestMemoryMmap, num_cpus: u8) -> Result<()> {
    // DSDT: header only (no AML bytecode). ACPICA accepts an empty namespace; nothing
    // in the boot path this targets touches DSDT-defined devices/methods.
    let mut dsdt = as_bytes(&sdt_header(b"DSDT", mem::size_of::<SdtHeader>() as u32, 2));
    write_checked(mem, GuestAddress(DSDT_ADDR), &mut dsdt, 9);

    // MADT: local APIC address + flags, then one Local APIC entry per vCPU, one IOAPIC
    // entry, and the standard ISA IRQ0 -> GSI2 override.
    let madt_len = mem::size_of::<SdtHeader>()
        + 4 // local apic address
        + 4 // flags
        + mem::size_of::<MadtLocalApic>() * num_cpus as usize
        + mem::size_of::<MadtIoApic>()
        + mem::size_of::<MadtInterruptOverride>();
    let mut madt = as_bytes(&sdt_header(b"APIC", madt_len as u32, 5));
    madt.extend_from_slice(&LOCAL_APIC_BASE.to_le_bytes());
    madt.extend_from_slice(&0u32.to_le_bytes()); // flags: no dual-8259 (we emulate none)
    for cpu_id in 0..num_cpus {
        madt.extend_from_slice(&as_bytes(&MadtLocalApic {
            kind: 0,
            length: mem::size_of::<MadtLocalApic>() as u8,
            processor_id: cpu_id,
            apic_id: cpu_id,
            lapic_flags: 1, // enabled
        }));
    }
    madt.extend_from_slice(&as_bytes(&MadtIoApic {
        kind: 1,
        length: mem::size_of::<MadtIoApic>() as u8,
        id: num_cpus + 1,
        reserved: 0,
        address: IOAPIC_BASE,
        global_irq_base: 0,
    }));
    madt.extend_from_slice(&as_bytes(&MadtInterruptOverride {
        kind: 2,
        length: mem::size_of::<MadtInterruptOverride>() as u8,
        bus: 0, // ISA
        source_irq: 0,
        global_irq: 2,
        inti_flags: 0, // conforms to bus spec: edge-triggered, active-high
    }));
    debug_assert_eq!(madt.len(), madt_len);
    write_checked(mem, GuestAddress(MADT_ADDR), &mut madt, 9);

    // FADT, pointing at the DSDT. Every PM/GPE/timer register block is left zeroed:
    // we don't emulate that hardware and the guest doesn't need it to get IOAPIC/LAPIC
    // routing working.
    let fadt = Fadt {
        header: sdt_header(b"FACP", mem::size_of::<Fadt>() as u32, 6),
        facs: 0,
        dsdt: DSDT_ADDR as u32,
        model: 0,
        preferred_profile: 0,
        sci_interrupt: 0,
        smi_command: 0,
        acpi_enable: 0,
        acpi_disable: 0,
        s4_bios_request: 0,
        pstate_control: 0,
        pm1a_event_block: 0,
        pm1b_event_block: 0,
        pm1a_control_block: 0,
        pm1b_control_block: 0,
        pm2_control_block: 0,
        pm_timer_block: 0,
        gpe0_block: 0,
        gpe1_block: 0,
        pm1_event_length: 0,
        pm1_control_length: 0,
        pm2_control_length: 0,
        pm_timer_length: 0,
        gpe0_block_length: 0,
        gpe1_block_length: 0,
        gpe1_base: 0,
        cst_control: 0,
        c2_latency: 0,
        c3_latency: 0,
        flush_size: 0,
        flush_stride: 0,
        duty_offset: 0,
        duty_width: 0,
        day_alarm: 0,
        month_alarm: 0,
        century: 0,
        // No 8042, no legacy ISA/LPC devices, no VGA, no MSI/ASPM restriction: matches
        // the hardware this port actually emulates, so the guest doesn't waste time
        // probing devices that aren't there.
        boot_flags: 0,
        reserved: 0,
        flags: 0,
        reset_register: GenericAddress::default(),
        reset_value: 0,
        arm_boot_flags: 0,
        minor_revision: 0,
        xfacs: 0,
        xdsdt: DSDT_ADDR,
        xpm1a_event_block: GenericAddress::default(),
        xpm1b_event_block: GenericAddress::default(),
        xpm1a_control_block: GenericAddress::default(),
        xpm1b_control_block: GenericAddress::default(),
        xpm2_control_block: GenericAddress::default(),
        xpm_timer_block: GenericAddress::default(),
        xgpe0_block: GenericAddress::default(),
        xgpe1_block: GenericAddress::default(),
        sleep_control: GenericAddress::default(),
        sleep_status: GenericAddress::default(),
        hypervisor_id: 0,
    };
    let mut fadt_bytes = as_bytes(&fadt);
    write_checked(mem, GuestAddress(FADT_ADDR), &mut fadt_bytes, 9);

    // XSDT: header + 64-bit pointers to FADT and MADT.
    let xsdt_len = mem::size_of::<SdtHeader>() + 8 * 2;
    let mut xsdt = as_bytes(&sdt_header(b"XSDT", xsdt_len as u32, 1));
    xsdt.extend_from_slice(&FADT_ADDR.to_le_bytes());
    xsdt.extend_from_slice(&MADT_ADDR.to_le_bytes());
    write_checked(mem, GuestAddress(XSDT_ADDR), &mut xsdt, 9);

    // RSDP: the entry point the guest scans for in the 0xe0000-0xfffff BIOS ROM area.
    let rsdp = Rsdp {
        signature: *b"RSD PTR ",
        checksum: 0,
        oem_id: *b"KRUNWN",
        revision: 2,
        rsdt_address: 0,
        length: mem::size_of::<Rsdp>() as u32,
        xsdt_address: XSDT_ADDR,
        extended_checksum: 0,
        reserved: [0; 3],
    };
    let mut rsdp_bytes = as_bytes(&rsdp);
    // The RSDP has two independent checksums: the first covers only the first 20
    // bytes (ACPI 1.0 compatibility, field at offset 8), the second covers the whole
    // 36-byte ACPI 2.0+ structure (field at offset 32). Neither is `write_checked`'s
    // single-checksum shape.
    rsdp_bytes[8] = 0;
    rsdp_bytes[8] = checksum(&rsdp_bytes[..20]);
    rsdp_bytes[32] = 0;
    let full_checksum = checksum(&rsdp_bytes);
    rsdp_bytes[32] = full_checksum;
    mem.write_slice(&rsdp_bytes, GuestAddress(RSDP_ADDR)).unwrap();

    Ok(())
}
