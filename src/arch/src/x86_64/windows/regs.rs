// Copyright 2026 Red Hat, Inc.
// SPDX-License-Identifier: Apache-2.0

use vm_memory::{Address, ByteValued, Bytes, GuestAddress, GuestMemory, GuestMemoryMmap};

use super::super::gdt::{gdt_entry, segment_from_gdt, SegmentDescriptor};
use super::super::layout::{
    AP_TRAMPOLINE_START, BOOT_STACK_POINTER, CMDLINE_START, RESET_VECTOR_SEV_AP, ZERO_PAGE_START,
};
pub use super::super::regs::Error;
use super::super::regs::{
    BootSegments, BOOT_GDT_OFFSET, EFER_LMA, EFER_LME, X86_CR0_PE,
    compute_page_tables,
};
use whp::WhpVcpu;  // Added import
use windows_sys::Win32::System::Hypervisor::*;

type Result<T> = std::result::Result<T, Error>;

const KERNEL_ENTRY_START: u64 = 0x0100_0000;

// PVH boot protocol (Xen public headers, xen/arch-x86/hvm/start_info.h). Placed in the
// unused low-memory gap between the boot page tables (ending at 0xc000) and the kernel
// load address (0x1000000).
const PVH_MEMMAP_OFFSET: u64 = 0xc000;
const PVH_START_INFO_OFFSET: u64 = 0xc100;
const XEN_HVM_START_MAGIC_VALUE: u32 = 0x336ec578;
const XEN_HVM_MEMMAP_TYPE_RAM: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HvmStartInfo {
    magic: u32,
    version: u32,
    flags: u32,
    nr_modules: u32,
    modlist_paddr: u64,
    cmdline_paddr: u64,
    rsdp_paddr: u64,
    memmap_paddr: u64,
    memmap_entries: u32,
    reserved: u32,
}
unsafe impl ByteValued for HvmStartInfo {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HvmMemmapTableEntry {
    addr: u64,
    size: u64,
    type_: u32,
    reserved: u32,
}
unsafe impl ByteValued for HvmMemmapTableEntry {}

/// Writes a minimal `hvm_start_info` (plus a single-entry memory map describing all of
/// guest RAM) and points EBX at it, per the PVH boot protocol. `pvh_start_xen` reads this
/// instead of the legacy `boot_params`/RSI convention.
fn setup_pvh_start_info(mem: &GuestMemoryMmap, vcpu: &WhpVcpu) -> Result<()> {
    let memmap = HvmMemmapTableEntry {
        addr: 0,
        size: mem.last_addr().raw_value() + 1,
        type_: XEN_HVM_MEMMAP_TYPE_RAM,
        reserved: 0,
    };
    mem.write_obj(memmap, GuestAddress(PVH_MEMMAP_OFFSET))
        .map_err(|_| Error::WritePvhStartInfo)?;

    let start_info = HvmStartInfo {
        magic: XEN_HVM_START_MAGIC_VALUE,
        version: 1,
        // The legacy boot_params/cmdline setup in configure_system() is skipped for PVH
        // boots (that path is Linux/KVM-only), but load_cmdline() still unconditionally
        // writes the assembled command line string to CMDLINE_START before vCPUs start;
        // just point PVH's own cmdline field at the same bytes.
        cmdline_paddr: CMDLINE_START,
        memmap_paddr: PVH_MEMMAP_OFFSET,
        memmap_entries: 1,
        ..Default::default()
    };
    mem.write_obj(start_info, GuestAddress(PVH_START_INFO_OFFSET))
        .map_err(|_| Error::WritePvhStartInfo)?;

    vcpu.set_registers64([(WHvX64RegisterRbx, PVH_START_INFO_OFFSET)])
        .map_err(Error::SetWhpRegisters)?;

    eprintln!(
        "[WHP regs] PVH hvm_start_info written at 0x{PVH_START_INFO_OFFSET:x}, memmap at 0x{PVH_MEMMAP_OFFSET:x} (0..0x{:x}), EBX set",
        memmap.size,
    );

    Ok(())
}

/// Configure base registers for a given CPU.
///
/// # Arguments
///
/// * `vcpu` - Structure for the VCPU that holds the WHP VCPU.
/// * `boot_ip` - Starting instruction pointer.
pub fn setup_regs(vcpu: &whp::WhpVcpu, boot_ip: u64) -> Result<()> {
    if vcpu.index() == 0 {
        let entry_ip = if boot_ip == 0 {
            KERNEL_ENTRY_START
        } else {
            boot_ip
        };
        eprintln!(
            "[WHP regs] BSP requested boot_ip=0x{boot_ip:016x} entry_ip=0x{entry_ip:016x} rsi_boot_params=0x{ZERO_PAGE_START:016x}"
        );
        vcpu.set_registers64([
            (WHvX64RegisterRflags, 0x0000_0000_0000_0002u64),
            (WHvX64RegisterRip, entry_ip),
            (WHvX64RegisterRsp, BOOT_STACK_POINTER),
            (WHvX64RegisterRbp, BOOT_STACK_POINTER),
            (WHvX64RegisterRsi, ZERO_PAGE_START),
        ])
        .map_err(Error::SetWhpRegisters)?;

        let [rflags, rip, rsp, rbp, rsi] = vcpu
            .get_registers64([
                WHvX64RegisterRflags,
                WHvX64RegisterRip,
                WHvX64RegisterRsp,
                WHvX64RegisterRbp,
                WHvX64RegisterRsi,
            ])
            .map_err(Error::GetWhpRegisters)?;
        eprintln!(
            "[WHP regs] BSP base rflags=0x{rflags:016x} rip=0x{rip:016x} rsp=0x{rsp:016x} rbp=0x{rbp:016x} rsi=0x{rsi:016x}"
        );
        if rip != entry_ip {
            eprintln!(
                "[WHP regs] WARNING: BSP RIP is 0x{rip:016x}, not entry_ip 0x{entry_ip:016x}"
            );
        }
        if rsi != ZERO_PAGE_START {
            eprintln!(
                "[WHP regs] WARNING: RSI boot_params is 0x{rsi:016x}, expected 0x{ZERO_PAGE_START:016x}"
            );
        }

        Ok(())
    } else {
        let rip = if cfg!(feature = "tee") {
            RESET_VECTOR_SEV_AP
        } else {
            AP_TRAMPOLINE_START
        };

        eprintln!(
            "[WHP regs] AP{} requested rip=0x{rip:016x}",
            vcpu.index()
        );
        vcpu.set_registers64([
            (WHvX64RegisterRflags, 0x0000_0000_0000_0002u64),
            (WHvX64RegisterRip, rip),
        ])
        .map_err(Error::SetWhpRegisters)?;

        let [rflags, actual_rip] = vcpu
            .get_registers64([WHvX64RegisterRflags, WHvX64RegisterRip])
            .map_err(Error::GetWhpRegisters)?;
        eprintln!(
            "[WHP regs] AP{} base rflags=0x{rflags:016x} rip=0x{actual_rip:016x}",
            vcpu.index()
        );

        Ok(())
    }
}

/// Configures the segment registers and system page tables for a given CPU.
///
/// # Arguments
///
/// * `mem` - The memory that will be passed to the guest.
/// * `vcpu` - Structure for the VCPU that holds the WHP VCPU.
pub fn setup_sregs(mem: &GuestMemoryMmap, vcpu: &whp::WhpVcpu, pvh: bool) -> Result<()> {
    if vcpu.index() != 0 {
        if cfg!(feature = "tee") {
            return Ok(());
        }
        return setup_ap_segments(vcpu);
    }

    if pvh {
        setup_pvh_start_info(mem, vcpu)?;
    }

    let segs = compute_windows_boot_segments(mem)?;
    let pt = compute_page_tables(mem)?;
    let pml4e: u64 = mem
        .read_obj(GuestAddress(pt.cr3))
        .map_err(|_| Error::WritePML4Address)?;
    let pdpte: u64 = mem
        .read_obj(GuestAddress(0xa000))
        .map_err(|_| Error::WritePDPTEAddress)?;
    let pde_0: u64 = mem
        .read_obj(GuestAddress(0xb000))
        .map_err(|_| Error::WritePDEAddress)?;
    let kernel_pde_addr = 0xb000 + ((0x0100_0000u64 >> 21) * 8);
    let kernel_pde: u64 = mem
        .read_obj(GuestAddress(kernel_pde_addr))
        .map_err(|_| Error::WritePDEAddress)?;
    eprintln!(
        "[WHP regs] BSP GDT base=0x{:016x} limit=0x{:04x} CS selector=0x{:04x} base=0x{:016x} limit=0x{:08x} type=0x{:x} l={} db={} present={}",
        segs.gdt_base,
        segs.gdt_limit,
        segs.code_seg.selector,
        segs.code_seg.base,
        segs.code_seg.limit,
        segs.code_seg.type_,
        segs.code_seg.l,
        segs.code_seg.db,
        segs.code_seg.present,
    );
    if segs.code_seg.l != 0 || segs.code_seg.db != 1 {
        eprintln!(
            "[WHP regs] WARNING: CS is not a 32-bit protected-mode code segment for startup_32"
        );
    }
    eprintln!(
        "[WHP regs] BSP page tables cr3=0x{:016x} pml4e=0x{pml4e:016x} pdpte=0x{pdpte:016x} pde[0]=0x{pde_0:016x} pde[kernel@0x01000000]=0x{kernel_pde:016x}",
        pt.cr3
    );

    let to_segment = |seg: &SegmentDescriptor| -> WHV_REGISTER_VALUE {
        let mut v: WHV_REGISTER_VALUE = unsafe { std::mem::zeroed() };
        let s = unsafe { &mut v.Segment };
        s.Base = seg.base;
        s.Limit = seg.limit;
        s.Selector = seg.selector;
        s.Anonymous.Anonymous._bitfield = (seg.type_ as u16)
            | ((seg.s as u16) << 4)
            | ((seg.dpl as u16) << 5)
            | ((seg.present as u16) << 7)
            | ((seg.avl as u16) << 12)
            | ((seg.l as u16) << 13)
            | ((seg.db as u16) << 14)
            | ((seg.g as u16) << 15);
        v
    };

    let to_table = |base: u64, limit: u16| -> WHV_REGISTER_VALUE {
        let mut v: WHV_REGISTER_VALUE = unsafe { std::mem::zeroed() };
        let t = unsafe { &mut v.Table };
        t.Base = base;
        t.Limit = limit;
        v
    };

    let to_reg64 = |val: u64| -> WHV_REGISTER_VALUE {
        let mut v: WHV_REGISTER_VALUE = unsafe { std::mem::zeroed() };
        v.Reg64 = val;
        v
    };

    let [cr0, cr4, efer] = vcpu
        .get_registers64([WHvX64RegisterCr0, WHvX64RegisterCr4, WHvX64RegisterEfer])
        .map_err(Error::GetWhpRegisters)?;
    // Land the BSP in 32-bit protected mode with paging off, matching what
    // startup_32 expects. EFER.LME is enabled (long mode allowed) but
    // EFER.LMA and CR0.PG stay clear here; the kernel enables paging itself
    // and the processor sets LMA as a side effect. Setting LMA up front
    // while CS is a 32-bit segment is an inconsistent guest state (CS.L
    // must be 1 whenever EFER.LMA is 1) and WHP does not reproduce it
    // reliably, which was misdecoding the first bytes of startup_32.
    let new_cr0 = cr0 | X86_CR0_PE;
    let new_cr4 = cr4 | pt.cr4_bits;
    let new_efer = efer | EFER_LME;

    vcpu.set_registers([
        (WHvX64RegisterCs, to_segment(&segs.code_seg)),
        (WHvX64RegisterDs, to_segment(&segs.data_seg)),
        (WHvX64RegisterEs, to_segment(&segs.data_seg)),
        (WHvX64RegisterFs, to_segment(&segs.data_seg)),
        (WHvX64RegisterGs, to_segment(&segs.data_seg)),
        (WHvX64RegisterSs, to_segment(&segs.data_seg)),
        (WHvX64RegisterTr, to_segment(&segs.tss_seg)),
        (WHvX64RegisterGdtr, to_table(segs.gdt_base, segs.gdt_limit)),
        (WHvX64RegisterIdtr, to_table(segs.idt_base, segs.idt_limit)),
        (WHvX64RegisterCr0, to_reg64(new_cr0)),
        (WHvX64RegisterCr3, to_reg64(pt.cr3)),
        (WHvX64RegisterCr4, to_reg64(new_cr4)),
        (WHvX64RegisterEfer, to_reg64(new_efer)),
    ])
    .map_err(Error::SetWhpRegisters)?;

    let [actual_cr0, actual_cr3, actual_cr4, actual_efer] = vcpu
        .get_registers64([
            WHvX64RegisterCr0,
            WHvX64RegisterCr3,
            WHvX64RegisterCr4,
            WHvX64RegisterEfer,
        ])
        .map_err(Error::GetWhpRegisters)?;
    eprintln!(
        "[WHP regs] BSP control cr0=0x{actual_cr0:016x} cr3=0x{actual_cr3:016x} cr4=0x{actual_cr4:016x} efer=0x{actual_efer:016x}"
    );
    eprintln!(
        "[WHP regs] BSP control bits cr0.PE={} cr0.PG={} cr4.PAE={} efer.LME={} efer.LMA={}",
        actual_cr0 & super::super::regs::X86_CR0_PE != 0,
        actual_cr0 & super::super::regs::X86_CR0_PG != 0,
        actual_cr4 & super::super::regs::X86_CR4_PAE != 0,
        actual_efer & EFER_LME != 0,
        actual_efer & EFER_LMA != 0,
    );

    let [cs_readback] = vcpu
        .get_registers([WHvX64RegisterCs])
        .map_err(Error::GetWhpRegisters)?;
    let cs_seg = unsafe { cs_readback.Segment };
    eprintln!(
        "[WHP regs] BSP CS readback immediately after set: sel=0x{:04x} base=0x{:016x} limit=0x{:08x} attr=0x{:04x}",
        cs_seg.Selector,
        cs_seg.Base,
        cs_seg.Limit,
        unsafe { cs_seg.Anonymous.Anonymous._bitfield },
    );

    Ok(())
}

// The shared BOOT_IDT_OFFSET sits right after the 4-entry (32-byte) GDT the
// Linux/macOS paths use. The Windows table has an extra entry (40 bytes), so
// reusing BOOT_IDT_OFFSET here would land the IDT write on top of the TSS
// descriptor. Place it after the Windows table instead.
const WINDOWS_BOOT_IDT_OFFSET: u64 = BOOT_GDT_OFFSET + 40;

fn compute_windows_boot_segments(mem: &GuestMemoryMmap) -> Result<BootSegments> {
    let gdt_table = [
        gdt_entry(0, 0, 0),                // NULL
        gdt_entry(0xa09b, 0, 0xfffff),     // 64-bit CODE
        gdt_entry(0xc09b, 0, 0xffff_ffff), // 32-bit CODE for Linux startup_32
        gdt_entry(0xc093, 0, 0xffff_ffff), // DATA
        gdt_entry(0x808b, 0, 0xfffff),     // TSS
    ];

    for (index, entry) in gdt_table.iter().enumerate() {
        mem.write_obj(
            *entry,
            GuestAddress(BOOT_GDT_OFFSET + (index * std::mem::size_of::<u64>()) as u64),
        )
        .map_err(|_| Error::WriteGDT)?;
    }

    mem.write_obj(0u64, GuestAddress(WINDOWS_BOOT_IDT_OFFSET))
        .map_err(|_| Error::WriteIDT)?;

    Ok(BootSegments {
        code_seg: segment_from_gdt(gdt_table[2], 2),
        data_seg: segment_from_gdt(gdt_table[3], 3),
        tss_seg: segment_from_gdt(gdt_table[4], 4),
        gdt_base: BOOT_GDT_OFFSET,
        gdt_limit: std::mem::size_of_val(&gdt_table) as u16 - 1,
        idt_base: WINDOWS_BOOT_IDT_OFFSET,
        idt_limit: std::mem::size_of::<u64>() as u16 - 1,
    })
}

/// Reset CS.base to 0 for an AP vCPU so that RIP addresses land in low
/// memory rather than at the default reset CS.base of 0xFFFF_0000.
/// All other segment registers and control registers stay at their
/// power-on defaults (real mode).
fn setup_ap_segments(vcpu: &whp::WhpVcpu) -> Result<()> {
    let [mut value] = vcpu
        .get_registers([WHvX64RegisterCs])
        .map_err(Error::GetWhpRegisters)?;
    value.Segment.Base = 0;
    value.Segment.Selector = 0;
    vcpu.set_registers([(WHvX64RegisterCs, value)])
        .map_err(Error::SetWhpRegisters)
}

#[cfg(test)]
mod tests {
    use super::super::super::regs::{BOOT_GDT_OFFSET, X86_CR0_PG, X86_CR4_PAE};
    use super::*;
    use std::ffi::c_void;
    use std::sync::Arc;
    use vm_memory::{Bytes, GuestAddress, GuestMemory, GuestMemoryMmap};
    use whp::{WhpVcpu, WhpVm};

    const GUEST_MEM_SIZE: usize = 0x10000;

    fn create_vm_and_vcpu(vcpu_count: u32) -> (Arc<WhpVm>, WhpVcpu) {
        let vm = Arc::new(WhpVm::new(vcpu_count).unwrap());
        let vcpu = WhpVcpu::new(vm.clone(), 0).unwrap();
        (vm, vcpu)
    }

    fn create_vm_with_memory() -> (Arc<WhpVm>, WhpVcpu, GuestMemoryMmap) {
        let gm = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), GUEST_MEM_SIZE)]).unwrap();
        let vm = Arc::new(WhpVm::new(1).unwrap());

        let host_addr = gm.get_host_address(GuestAddress(0)).unwrap();
        unsafe {
            vm.map_memory(host_addr as *mut c_void, 0, GUEST_MEM_SIZE as u64)
                .unwrap();
        }

        let vcpu = WhpVcpu::new(vm.clone(), 0).unwrap();
        (vm, vcpu, gm)
    }

    #[test]
    fn test_setup_regs_bsp() {
        let (_vm, vcpu) = create_vm_and_vcpu(1);
        let boot_ip: u64 = 0x1_0000;
        setup_regs(&vcpu, boot_ip).unwrap();

        let [rflags, rip, rsp, rbp, rsi] = vcpu
            .get_registers64([
                WHvX64RegisterRflags,
                WHvX64RegisterRip,
                WHvX64RegisterRsp,
                WHvX64RegisterRbp,
                WHvX64RegisterRsi,
            ])
            .unwrap();

        assert_eq!(rflags & 0x2, 0x2);
        assert_eq!(rip, boot_ip);
        assert_eq!(rsp, BOOT_STACK_POINTER);
        assert_eq!(rbp, BOOT_STACK_POINTER);
        assert_eq!(rsi, ZERO_PAGE_START);
    }

    #[test]
    fn test_setup_regs_ap() {
        let vm = Arc::new(WhpVm::new(2).unwrap());
        let _bsp = WhpVcpu::new(vm.clone(), 0).unwrap();
        let ap = WhpVcpu::new(vm.clone(), 1).unwrap();

        setup_regs(&ap, 0).unwrap();

        let [rflags, rip] = ap
            .get_registers64([WHvX64RegisterRflags, WHvX64RegisterRip])
            .unwrap();

        assert_eq!(rflags & 0x2, 0x2);
        let expected_rip = if cfg!(feature = "tee") {
            RESET_VECTOR_SEV_AP
        } else {
            AP_TRAMPOLINE_START
        };
        assert_eq!(rip, expected_rip);
    }

    #[test]
    fn test_setup_sregs() {
        let (_vm, vcpu, gm) = create_vm_with_memory();
        setup_sregs(&gm, &vcpu, false).unwrap();

        let read_u64 = |offset: u64| -> u64 { gm.read_obj(GuestAddress(offset)).unwrap() };

        // Verify GDT was written to guest memory: NULL, 64-bit CODE,
        // 32-bit CODE (used for the startup_32 entry), DATA, TSS.
        assert_eq!(0x0, read_u64(BOOT_GDT_OFFSET));
        assert_eq!(0x00af_9b00_0000_ffff, read_u64(BOOT_GDT_OFFSET + 8));
        assert_eq!(0x00cf_9b00_0000_ffff, read_u64(BOOT_GDT_OFFSET + 16));
        assert_eq!(0x00cf_9300_0000_ffff, read_u64(BOOT_GDT_OFFSET + 24));
        assert_eq!(0x008f_8b00_0000_ffff, read_u64(BOOT_GDT_OFFSET + 32));
        assert_eq!(0x0, read_u64(BOOT_GDT_OFFSET + 40));

        // Verify control registers
        let [cr0, cr3, cr4, efer] = vcpu
            .get_registers64([
                WHvX64RegisterCr0,
                WHvX64RegisterCr3,
                WHvX64RegisterCr4,
                WHvX64RegisterEfer,
            ])
            .unwrap();

        assert!(cr0 & X86_CR0_PE != 0, "Protected mode not enabled");
        assert!(cr0 & X86_CR0_PG == 0, "Paging should not be enabled yet");
        assert_eq!(cr3, 0x9000, "CR3 should point to PML4");
        assert!(cr4 & X86_CR4_PAE != 0, "PAE not enabled");
        assert!(efer & EFER_LME != 0, "Long mode not enabled");
        assert!(efer & EFER_LMA == 0, "Long mode should not be active yet");

        // Verify CS segment via structured register read. It must be the
        // 32-bit protected-mode entry (selector 0x10) that startup_32
        // expects, consistent with EFER.LMA being clear above.
        let [cs_val] = vcpu.get_registers([WHvX64RegisterCs]).unwrap();
        let cs = unsafe { cs_val.Segment };
        assert_eq!(cs.Base, 0);
        assert_eq!(cs.Selector, 0x10);

        // Verify page tables in guest memory
        assert_eq!(0xa003, read_u64(0x9000)); // PML4 -> PDPTE
        assert_eq!(0xb003, read_u64(0xa000)); // PDPTE -> PDE
        for i in 0..512u64 {
            assert_eq!((i << 21) + 0x83, read_u64(0xb000 + (i * 8)));
        }
    }

    #[test]
    fn test_setup_ap_segments() {
        let vm = Arc::new(WhpVm::new(2).unwrap());
        let _bsp = WhpVcpu::new(vm.clone(), 0).unwrap();
        let ap = WhpVcpu::new(vm.clone(), 1).unwrap();

        setup_ap_segments(&ap).unwrap();

        let [cs_val] = ap.get_registers([WHvX64RegisterCs]).unwrap();
        let cs = unsafe { cs_val.Segment };
        assert_eq!(cs.Base, 0);
        assert_eq!(cs.Selector, 0);
    }
}