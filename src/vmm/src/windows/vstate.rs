// Copyright 2026 Red Hat, Inc.
// SPDX-License-Identifier: Apache-2.0

#![cfg(target_os = "windows")]

use std::ffi::c_void;
use std::fmt::{Display, Formatter};
use std::io;
use std::mem;
use std::result;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use arch::x86_64::windows::{msr, regs};
use log::{debug, error, info, warn};
use vm_memory::{
    Address, Bytes, GuestAddress, GuestMemory, GuestMemoryError, GuestMemoryMmap, GuestMemoryRegion,
};
use whp::{
    check_hypervisor, InterruptDestinationMode, InterruptRequest, InterruptTriggerMode,
    InterruptType, VcpuExitReason, WhpEmulator, WhpVcpu, WhpVm,
};

use windows_sys::Win32::Foundation::{E_FAIL, S_OK};
use windows_sys::Win32::System::Hypervisor::{
    WHV_EMULATOR_CALLBACKS, WHV_EMULATOR_IO_ACCESS_INFO, WHV_EMULATOR_MEMORY_ACCESS_INFO,
    WHV_REGISTER_NAME, WHV_REGISTER_VALUE, WHV_TRANSLATE_GVA_FLAGS, WHV_TRANSLATE_GVA_RESULT,
    WHV_TRANSLATE_GVA_RESULT_CODE,
    WHvX64RegisterCr0, WHvX64RegisterCr2, WHvX64RegisterCr3, WHvX64RegisterCr4,
    WHvX64RegisterCs, WHvX64RegisterDs, WHvX64RegisterEfer, WHvX64RegisterEs, WHvX64RegisterFs,
    WHvX64RegisterGdtr, WHvX64RegisterGs, WHvX64RegisterIdtr,
    WHvX64RegisterR10, WHvX64RegisterR11, WHvX64RegisterR12, WHvX64RegisterR13,
    WHvX64RegisterR14, WHvX64RegisterR15, WHvX64RegisterR8, WHvX64RegisterR9,
    WHvX64RegisterRax, WHvX64RegisterRbp, WHvX64RegisterRbx, WHvX64RegisterRcx,
    WHvX64RegisterRdi, WHvX64RegisterRdx, WHvX64RegisterRflags, WHvX64RegisterRip,
    WHvX64RegisterRsi, WHvX64RegisterRsp, WHvX64RegisterSs,
    WHvGetVirtualProcessorRegisters, WHvSetVirtualProcessorRegisters, WHvTranslateGva,
};

use crate::vmm_config::machine_config::{CpuFeaturesTemplate, VmConfig};

/// Result type used by the Windows vCPU/VM backend.
pub type Result<T> = result::Result<T, Error>;

/// Exit reason reported by WHP.
pub type VcpuExit = VcpuExitReason;

/// Events that can be sent to a vCPU thread.
#[derive(Debug)]
pub enum VcpuEvent {
    Pause,
    Resume,
}

/// Responses reported by a vCPU thread.
#[derive(Debug, Eq, PartialEq)]
pub enum VcpuResponse {
    Paused,
    Resumed,
    Exited(u8),
}

/// Handle used by the VMM to communicate with a vCPU thread.
pub struct VcpuHandle {
    event_sender: Sender<VcpuEvent>,
    response_receiver: Receiver<VcpuResponse>,
    vcpu_thread: Option<thread::JoinHandle<()>>,
}

impl Drop for VcpuHandle {
    fn drop(&mut self) {
        if let Some(handle) = self.vcpu_thread.take() {
            let _ = handle.join();
        }
    }
}

impl VcpuHandle {
    fn new(
        event_sender: Sender<VcpuEvent>,
        response_receiver: Receiver<VcpuResponse>,
        vcpu_thread: thread::JoinHandle<()>,
    ) -> Self {
        Self {
            event_sender,
            response_receiver,
            vcpu_thread: Some(vcpu_thread),
        }
    }

    pub fn send_event(&self, event: VcpuEvent) -> Result<()> {
        self.event_sender.send(event).expect("event channel closed");
        Ok(())
    }

    pub fn response_receiver(&self) -> &Receiver<VcpuResponse> {
        &self.response_receiver
    }
}

/// Windows-specific VMM error wrapper.
#[derive(Debug)]
pub enum Error {
    /// WHP is unavailable on this host.
    HypervisorUnavailable(whp::Error),
    /// Guest memory initialization failed.
    GuestMemory(GuestMemoryError),
    /// Guest memory is required before vCPU creation or configuration.
    GuestMemoryNotInitialized,
    /// Requested vCPU id is out of range for this partition.
    InvalidVcpuId { cpu_id: u32, vcpu_count: u32 },
    /// VM creation failed.
    VmCreate(whp::Error),
    /// Mapping guest memory into the partition failed.
    MemoryMap(whp::Error),
    /// Unmapping guest memory during teardown failed.
    MemoryUnmap(whp::Error),
    /// vCPU creation failed.
    VcpuCreate(whp::Error),
    /// vCPU run failed.
    VcpuRun(whp::Error),
    /// vCPU interrupt injection failed.
    Interrupt(whp::Error),
    /// Register setup failed.
    Regs(regs::Error),
    /// The vCPU thread could not be spawned.
    VcpuSpawn(io::Error),
    /// Emulator or instruction emulation failed.
    Emulator(whp::Error),
    /// MSR setup failed.
    Msr(msr::Error),
    /// Exit handling was asked to process an unsupported WHP exit.
    UnsupportedExit(VcpuExit),
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        use Error::*;

        match self {
            HypervisorUnavailable(e) => write!(f, "WHP is unavailable on this host: {e:?}"),
            GuestMemory(e) => write!(f, "Guest memory error: {e:?}"),
            GuestMemoryNotInitialized => write!(f, "Guest memory is not initialized"),
            InvalidVcpuId { cpu_id, vcpu_count } => {
                write!(f, "Invalid vCPU id {cpu_id}; partition has {vcpu_count} vCPUs")
            }
            VmCreate(e) => write!(f, "Cannot create WHP partition: {e:?}"),
            MemoryMap(e) => write!(f, "Cannot map guest memory into WHP partition: {e:?}"),
            MemoryUnmap(e) => write!(f, "Cannot unmap guest memory from WHP partition: {e:?}"),
            VcpuCreate(e) => write!(f, "Cannot create WHP vCPU: {e:?}"),
            VcpuRun(e) => write!(f, "Cannot run WHP vCPU: {e:?}"),
            Interrupt(e) => write!(f, "Cannot inject interrupt into WHP vCPU: {e:?}"),
            Regs(e) => write!(f, "Cannot configure vCPU registers: {e:?}"),
            Msr(e) => write!(f, "Cannot configure vCPU MSRs: {e:?}"),
            VcpuSpawn(e) => write!(f, "Cannot spawn vCPU thread: {e}"),
            Emulator(e) => write!(f, "WHP instruction emulation failed: {e:?}"),
            UnsupportedExit(exit) => write!(f, "Unsupported WHP exit: {exit:?}"),
        }
    }
}

/// Tracks a guest physical mapping so it can be removed before the partition is dropped.
#[derive(Clone, Copy, Debug)]
struct MemoryMapping {
    guest_addr: u64,
    size: u64,
}

/// Windows WHP VM wrapper.
///
/// The VM owns the WHP partition and the mapped guest-memory layout. vCPUs are created from the
/// shared WHP partition handle and are expected to outlive the VM object itself.
pub struct Vm {
    whp_vm: Arc<WhpVm>,
    guest_memory: Option<Arc<GuestMemoryMmap>>,
    mappings: Vec<MemoryMapping>,
    vcpu_count: u32,
    halted_flags: Vec<Arc<AtomicBool>>,
}

impl Vm {
    /// Creates a new WHP-backed VM partition.
    ///
    /// WHP availability is checked up front so callers get a deterministic error on hosts that
    /// do not expose the Windows Hypervisor Platform.
    pub fn new(vm_config: &VmConfig) -> Result<Self> {
        eprintln!("[Vm::new] Checking hypervisor availability...");
        check_hypervisor().map_err(Error::HypervisorUnavailable)?;

        let vcpu_count = u32::from(vm_config.vcpu_count.unwrap_or(1));
        eprintln!("[Vm::new] Creating WHP partition with {} vCPUs", vcpu_count);
        let whp_vm = Arc::new(WhpVm::new(vcpu_count).map_err(Error::VmCreate)?);
        eprintln!("[Vm::new] WHP partition created successfully");

        let halted_flags = (0..vcpu_count).map(|_| Arc::new(AtomicBool::new(false))).collect();

        Ok(Self {
            whp_vm,
            guest_memory: None,
            mappings: Vec::new(),
            vcpu_count,
            halted_flags,
        })
    }

    /// Returns the shared halted-state flag for `cpu_id`, set while that vCPU is blocked in
    /// `WHvRunVirtualProcessor` after a HLT exit and cleared as soon as it is run again.
    fn halted_flag(&self, cpu_id: u32) -> Arc<AtomicBool> {
        self.halted_flags[cpu_id as usize].clone()
    }

    /// Stores the guest memory reference and maps all existing regions into the WHP partition.
    ///
    /// Windows guests still rely on a conventional guest-memory layout, so the memory object is
    /// retained by the VM and cloned into each vCPU for register/setup helpers that need it.
    pub fn memory_init(&mut self, guest_memory: &GuestMemoryMmap) -> Result<()> {
        eprintln!("[Vm::memory_init] Initializing guest memory...");
        let guest_memory = Arc::new(guest_memory.clone());

        for region in guest_memory.iter() {
            let host_addr = guest_memory
                .get_host_address(region.start_addr())
                .expect("guest memory region must have a host mapping");
            eprintln!("[Vm::memory_init] Mapping region: GPA 0x{:x}, size 0x{:x}, host 0x{:p}",
                region.start_addr().raw_value(), region.len(), host_addr);
            self.map_memory(region.start_addr().raw_value(), region.len(), host_addr)?;
        }

        self.guest_memory = Some(guest_memory);
        eprintln!("[Vm::memory_init] Guest memory initialization complete");
        Ok(())
    }

    /// Maps a single guest physical range into the partition.
    pub fn map_memory(&mut self, guest_addr: u64, size: u64, host_addr: *mut u8) -> Result<()> {
        eprintln!("[Vm::map_memory] Mapping GPA 0x{:x} size 0x{:x}", guest_addr, size);
        unsafe {
            self.whp_vm
                .map_memory(host_addr.cast(), guest_addr, size)
                .map_err(Error::MemoryMap)?;
        }

        self.mappings.push(MemoryMapping { guest_addr, size });
        eprintln!("[Vm::map_memory] Mapping complete");
        Ok(())
    }

    fn guest_memory_region_bounds(
        &self,
        guest_addr: GuestAddress,
    ) -> Result<(u64, u64, *mut u8)> {
        let guest_memory = self
            .guest_memory
            .as_ref()
            .ok_or(Error::GuestMemoryNotInitialized)?;
        let region = guest_memory
            .find_region(guest_addr)
            .ok_or(Error::GuestMemory(GuestMemoryError::InvalidGuestAddress(
                guest_addr,
            )))?;
        let region_start = region.start_addr().raw_value();
        let region_len = region.len();
        let host_addr = guest_memory
            .get_host_address(guest_addr)
            .map_err(Error::GuestMemory)?;

        Ok((region_start, region_len, host_addr))
    }

    /// Reads bytes from a guest physical address into `buf`.
    pub fn read_guest_memory(&self, guest_addr: u64, buf: &mut [u8]) -> Result<usize> {
        let guest_addr = GuestAddress(guest_addr);
        let (region_start, region_len, host_addr) = self.guest_memory_region_bounds(guest_addr)?;
        let offset = guest_addr.raw_value() - region_start;
        let available = (region_len - offset) as usize;
        let len = buf.len().min(available);

        unsafe {
            let src = slice::from_raw_parts(host_addr.cast::<u8>(), len);
            buf[..len].copy_from_slice(src);
        }

        Ok(len)
    }

    /// Writes `data` to a guest physical address.
    pub fn write_guest_memory(&self, guest_addr: u64, data: &[u8]) -> Result<()> {
        let guest_addr = GuestAddress(guest_addr);
        let (region_start, region_len, host_addr) = self.guest_memory_region_bounds(guest_addr)?;
        let offset = guest_addr.raw_value() - region_start;
        let available = (region_len - offset) as usize;
        if data.len() > available {
            return Err(Error::GuestMemory(GuestMemoryError::PartialBuffer {
                expected: data.len(),
                completed: available,
            }));
        }

        unsafe {
            let dst = slice::from_raw_parts_mut(host_addr.cast::<u8>(), data.len());
            dst.copy_from_slice(data);
        }

        Ok(())
    }

    /// Creates a new virtual processor attached to this partition.
    pub fn create_vcpu(&self, cpu_id: u32) -> Result<Vcpu> {
        eprintln!("[Vm::create_vcpu] Creating vCPU {}", cpu_id);
        if cpu_id >= self.vcpu_count {
            return Err(Error::InvalidVcpuId {
                cpu_id,
                vcpu_count: self.vcpu_count,
            });
        }

        let guest_memory = self
            .guest_memory
            .as_ref()
            .cloned()
            .ok_or(Error::GuestMemoryNotInitialized)?;

        let vcpu = Vcpu::new(self, cpu_id, guest_memory)?;
        eprintln!("[Vm::create_vcpu] vCPU {} created successfully", cpu_id);
        Ok(vcpu)
    }

    /// Returns a clone of the underlying WHP VM handle.
    pub fn whp_vm(&self) -> Arc<WhpVm> {
        self.whp_vm.clone()
    }

    /// Returns the raw WHP partition handle for callers that need the low-level API.
    pub fn whp_partition_handle(&self) -> windows_sys::Win32::System::Hypervisor::WHV_PARTITION_HANDLE {
        self.whp_vm.partition_handle()
    }

    /// Starts a background thread that periodically fires the legacy PIT/IRQ0 timer
    /// interrupt on `cpu_id`, injected directly as vector 32 (Linux's `IRQ0_VECTOR`, the
    /// fixed vector ISA IRQ 0 is assigned during early boot regardless of whether
    /// delivery later moves from the legacy PIC to the IOAPIC).
    ///
    /// `WHvCancelRunVirtualProcessor` aborts whatever `WHvRunVirtualProcessor` call is in
    /// progress, not just a halted one. Canceling unconditionally on every tick was
    /// observed to abort the guest mid-instruction while it was busy (e.g. inside
    /// `calibrate_delay`'s counting loop with interrupts disabled), which never let that
    /// loop complete: `jiffies` stayed pinned at a single value across thousands of
    /// `Canceled` exits. Only cancel when [`Vm::halted_flag`] shows the vCPU is actually
    /// parked in `WHvRunVirtualProcessor` after a HLT exit — the case `cancel_vcpu` exists
    /// for — so a busy vCPU is left alone and simply picks up the interrupt on its next
    /// natural exit.
    pub fn start_pit_timer(&self, cpu_id: u32) -> PitTimerHandle {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let whp_vm = self.whp_vm.clone();
        let halted = self.halted_flag(cpu_id);
        let thread = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(10));
                if thread_stop.load(Ordering::Relaxed) {
                    break;
                }
                if let Err(e) = whp_vm.request_interrupt(&InterruptRequest {
                    interrupt_type: InterruptType::Fixed,
                    destination_mode: InterruptDestinationMode::Physical,
                    trigger_mode: InterruptTriggerMode::Edge,
                    destination: cpu_id,
                    vector: PIT_IRQ0_VECTOR,
                }) {
                    eprintln!("[pit_timer] request_interrupt failed: {e:?}");
                }
                if halted.load(Ordering::Relaxed) {
                    whp_vm.cancel_vcpu(cpu_id);
                }
            }
        });
        PitTimerHandle {
            stop,
            thread: Some(thread),
        }
    }
}

const PIT_IRQ0_VECTOR: u32 = 32;

/// Handle for the background thread started by [`Vm::start_pit_timer`]. Dropping it stops
/// the thread and joins it.
pub struct PitTimerHandle {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for PitTimerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        // Tear down guest mappings first so the partition can be deleted after all GPA ranges are
        // released. WHP keeps the partition alive until the last Arc<WhpVm> is dropped.
        for mapping in self.mappings.iter().rev() {
            let hr = unsafe {
                windows_sys::Win32::System::Hypervisor::WHvUnmapGpaRange(
                    self.whp_partition_handle(),
                    mapping.guest_addr,
                    mapping.size,
                )
            };
            if hr != windows_sys::Win32::Foundation::S_OK {
                error!(
                    "WHvUnmapGpaRange(gpa=0x{:x}, size=0x{:x}) failed: HRESULT 0x{hr:08x}",
                    mapping.guest_addr, mapping.size
                );
            }
        }
    }
}

/// Windows WHP vCPU wrapper.
///
/// The vCPU owns the WHP processor handle and keeps a cloned reference to guest memory so the x86
/// Windows register helpers can synthesize the required paging and segment state.
pub struct Vcpu {
    whp_vcpu: WhpVcpu,
    cpu_id: u32,
    guest_memory: Arc<GuestMemoryMmap>,
    mmio_bus: Option<devices::Bus>,
    io_bus: Option<devices::Bus>,
    is_halted: Arc<AtomicBool>,
}

impl Vcpu {
    /// Creates a new virtual processor for the given WHP partition.
    pub fn new(vm: &Vm, cpu_id: u32, guest_memory: Arc<GuestMemoryMmap>) -> Result<Self> {
        eprintln!("[Vcpu::new] Creating vCPU {}", cpu_id);
        let whp_vcpu = WhpVcpu::new(vm.whp_vm.clone(), cpu_id).map_err(Error::VcpuCreate)?;
        eprintln!("[Vcpu::new] vCPU {} WHP handle created", cpu_id);

        Ok(Self {
            whp_vcpu,
            cpu_id,
            guest_memory,
            mmio_bus: None,
            io_bus: None,
            is_halted: vm.halted_flag(cpu_id),
        })
    }

    /// Applies the initial Windows x86_64 register and MSR state.
    ///
    /// The Windows x86_64 helpers build the bootstrap GDT/IDT, page tables, and baseline MSRs
    /// expected by the guest.
    pub fn configure(&mut self, config: &VcpuConfig, entry_addr: u64, pvh: bool) -> Result<()> {
        eprintln!("[Vcpu::configure] Configuring vCPU {}", self.cpu_id);
        let _ = config.cpu_template;

        eprintln!("[Vcpu::configure] Setting up MSRs...");
        msr::setup_msrs(&self.whp_vcpu).map_err(Error::Msr)?;
        eprintln!("[Vcpu::configure] MSRs configured");

        eprintln!("[Vcpu::configure] Setting up segment registers...");
        regs::setup_sregs(&self.guest_memory, &self.whp_vcpu, pvh).map_err(Error::Regs)?;
        eprintln!("[Vcpu::configure] Segment registers configured");

        eprintln!("[Vcpu::configure] Setting up general registers...");
        regs::setup_regs(&self.whp_vcpu, entry_addr).map_err(Error::Regs)?;
        eprintln!("[Vcpu::configure] General registers configured");

        eprintln!("[Vcpu::configure] vCPU {} configuration complete", self.cpu_id);
        Ok(())
    }

    /// Runs the vCPU until WHP reports an exit.
    pub fn run(&mut self) -> Result<VcpuExit> {
        // Only actually blocked in WHvRunVirtualProcessor from here until the next exit,
        // so this is where cancel_vcpu stops being a no-op for a halted vCPU.
        self.is_halted.store(false, Ordering::Relaxed);
        eprintln!("[vCPU {}] ENTERING run() - calling whp_vcpu.run()", self.cpu_id);
        let result = self.whp_vcpu.run().map_err(Error::VcpuRun);
        
        match &result {
            Ok(exit) => eprintln!("[vCPU {}] EXIT from run(): {:?}", self.cpu_id, exit),
            Err(e) => eprintln!("[vCPU {}] ERROR from run(): {:?}", self.cpu_id, e),
        }
        
        result
    }

    /// Sets the MMIO bus used to route device exits.
    pub fn set_mmio_bus(&mut self, bus: devices::Bus) {
        self.mmio_bus = Some(bus);
    }

    /// Sets the port-I/O bus used to route device exits.
    pub fn set_io_bus(&mut self, bus: devices::Bus) {
        self.io_bus = Some(bus);
    }

    fn emulator_callbacks() -> WHV_EMULATOR_CALLBACKS {
        WHV_EMULATOR_CALLBACKS {
            Size: mem::size_of::<WHV_EMULATOR_CALLBACKS>() as u32,
            Reserved: 0,
            WHvEmulatorIoPortCallback: Some(Self::emulator_io_port_callback),
            WHvEmulatorMemoryCallback: Some(Self::emulator_memory_callback),
            WHvEmulatorGetVirtualProcessorRegisters: Some(Self::emulator_get_regs_callback),
            WHvEmulatorSetVirtualProcessorRegisters: Some(Self::emulator_set_regs_callback),
            WHvEmulatorTranslateGvaPage: Some(Self::emulator_translate_gva_page_callback),
        }
    }

    fn create_emulator(&self) -> Result<WhpEmulator> {
        WhpEmulator::new(Self::emulator_callbacks()).map_err(Error::Emulator)
    }

    unsafe extern "system" fn emulator_io_port_callback(
        context: *const c_void,
        io_access: *mut WHV_EMULATOR_IO_ACCESS_INFO,
    ) -> i32 {
        let vcpu = unsafe { &mut *(context as *mut Vcpu) };
        let Some(bus) = vcpu.io_bus.as_ref() else {
            eprintln!("[vCPU {}] IO port callback: no IO bus", vcpu.cpu_id);
            return E_FAIL;
        };
        let access = unsafe { &mut *io_access };
        let size = access.AccessSize as usize;
        let mut data = access.Data.to_le_bytes();
        if size == 0 || size > data.len() {
            eprintln!("[vCPU {}] IO port callback: invalid size {}", vcpu.cpu_id, size);
            return E_FAIL;
        }

        let is_write = access.Direction != 0;
        let port = access.Port;
        let value = access.Data;

        eprintln!("[vCPU {}] IO {} port 0x{:x} size {} value 0x{:x}",
            vcpu.cpu_id,
            if is_write { "WRITE" } else { "READ" },
            port, size, value
        );

        let handled = if is_write {
            bus.write(vcpu.cpu_id as u64, access.Port as u64, &data[..size])
        } else {
            let handled = bus.read(vcpu.cpu_id as u64, access.Port as u64, &mut data[..size]);
            if handled {
                access.Data = u32::from_le_bytes(data);
            }
            handled
        };

        if handled && port == 0x3f8 && is_write {
            let byte = (value & 0xff) as u8;
            if byte != 0 && byte != 0x0D {
                eprint!("{}", byte as char);
            }
        }

        if !handled {
            // No device is registered at this port (e.g. PCI config space we don't
            // emulate). Real hardware/firmware treats unmapped I/O space as reads of
            // all-ones and ignored writes rather than faulting the guest, so do the
            // same instead of killing the vCPU over an unimplemented device.
            eprintln!("[vCPU {}] IO port 0x{:x} unhandled, ignoring", vcpu.cpu_id, port);
            if !is_write {
                access.Data = u32::MAX >> (8 * (data.len() - size));
            }
        }

        S_OK
    }

    unsafe extern "system" fn emulator_memory_callback(
        context: *const c_void,
        memory_access: *mut WHV_EMULATOR_MEMORY_ACCESS_INFO,
    ) -> i32 {
        let vcpu = unsafe { &mut *(context as *mut Vcpu) };
        let Some(bus) = vcpu.mmio_bus.as_ref() else {
            eprintln!("[vCPU {}] MMIO callback: no MMIO bus", vcpu.cpu_id);
            return E_FAIL;
        };
        let access = unsafe { &mut *memory_access };
        let size = access.AccessSize as usize;
        if size == 0 || size > access.Data.len() {
            eprintln!("[vCPU {}] MMIO callback: invalid size {}", vcpu.cpu_id, size);
            return E_FAIL;
        }

        eprintln!("[vCPU {}] MMIO {} gpa 0x{:x} size {}",
            vcpu.cpu_id,
            if access.Direction != 0 { "WRITE" } else { "READ" },
            access.GpaAddress, size
        );

        let handled = if access.Direction != 0 {
            bus.write(vcpu.cpu_id as u64, access.GpaAddress, &access.Data[..size])
        } else {
            bus.read(vcpu.cpu_id as u64, access.GpaAddress, &mut access.Data[..size])
        };

        if !handled {
            // No device is mapped at this GPA. Treat it like real hardware's
            // implementation-defined behavior for an unmapped MMIO decode
            // (reads as all-ones, writes ignored) instead of killing the vCPU.
            eprintln!(
                "[vCPU {}] MMIO gpa 0x{:x} unhandled, ignoring",
                vcpu.cpu_id, access.GpaAddress
            );
            if access.Direction == 0 {
                access.Data[..size].fill(0xff);
            }
        }

        S_OK
    }

    unsafe extern "system" fn emulator_get_regs_callback(
        context: *const c_void,
        register_names: *const WHV_REGISTER_NAME,
        register_count: u32,
        register_values: *mut WHV_REGISTER_VALUE,
    ) -> i32 {
        let vcpu = unsafe { &mut *(context as *mut Vcpu) };
        let names = unsafe { slice::from_raw_parts(register_names, register_count as usize) };
        let values =
            unsafe { slice::from_raw_parts_mut(register_values, register_count as usize) };
        unsafe {
            WHvGetVirtualProcessorRegisters(
                vcpu.whp_vcpu.partition_handle(),
                vcpu.cpu_id,
                names.as_ptr(),
                register_count,
                values.as_mut_ptr(),
            )
        }
    }

    unsafe extern "system" fn emulator_set_regs_callback(
        context: *const c_void,
        register_names: *const WHV_REGISTER_NAME,
        register_count: u32,
        register_values: *const WHV_REGISTER_VALUE,
    ) -> i32 {
        let vcpu = unsafe { &mut *(context as *mut Vcpu) };
        let names = unsafe { slice::from_raw_parts(register_names, register_count as usize) };
        let values = unsafe { slice::from_raw_parts(register_values, register_count as usize) };
        unsafe {
            WHvSetVirtualProcessorRegisters(
                vcpu.whp_vcpu.partition_handle(),
                vcpu.cpu_id,
                names.as_ptr(),
                register_count,
                values.as_ptr(),
            )
        }
    }

    unsafe extern "system" fn emulator_translate_gva_page_callback(
        context: *const c_void,
        gva_page: u64,
        translate_flags: WHV_TRANSLATE_GVA_FLAGS,
        translation_result: *mut WHV_TRANSLATE_GVA_RESULT_CODE,
        gpa_page: *mut u64,
    ) -> i32 {
        let vcpu = unsafe { &mut *(context as *mut Vcpu) };
        let mut result = WHV_TRANSLATE_GVA_RESULT::default();
        let hr = unsafe {
            WHvTranslateGva(
                vcpu.whp_vcpu.partition_handle(),
                vcpu.cpu_id,
                gva_page,
                translate_flags,
                &mut result,
                gpa_page,
            )
        };
        unsafe {
            *translation_result = result.ResultCode;
        }
        hr
    }

    fn dump_unrecoverable_exception(&self) {
        let exception = self.whp_vcpu.exception_exit_info();
        let byte_count = usize::from(exception.instruction_byte_count)
            .min(exception.instruction_bytes.len());
        eprintln!(
            "[vCPU {}] exit_context raw_reason={} exit_rip=0x{:016x} instr_len={} vp_bitfield=0x{:02x}",
            self.cpu_id,
            self.whp_vcpu.raw_exit_reason(),
            self.whp_vcpu.exit_rip(),
            self.whp_vcpu.instruction_length(),
            self.whp_vcpu.vp_context_bitfield(),
        );
        eprintln!(
            "[vCPU {}] exception type=0x{:02x} info=0x{:08x} error_code=0x{:08x} parameter=0x{:016x} instruction_byte_count={}",
            self.cpu_id,
            exception.exception_type,
            exception.exception_info,
            exception.error_code,
            exception.exception_parameter,
            exception.instruction_byte_count,
        );
        eprintln!(
            "[vCPU {}] exception instruction bytes: {:02x?}",
            self.cpu_id,
            &exception.instruction_bytes[..byte_count],
        );

        if let Ok(segs) = self.whp_vcpu.get_registers([
            WHvX64RegisterCs,
            WHvX64RegisterSs,
            WHvX64RegisterDs,
            WHvX64RegisterEs,
            WHvX64RegisterFs,
            WHvX64RegisterGs,
            WHvX64RegisterGdtr,
            WHvX64RegisterIdtr,
        ]) {
            let [cs, ss, ds, es, fs, gs, gdtr, idtr] = segs;
            for (name, v) in [("CS", cs), ("SS", ss), ("DS", ds), ("ES", es), ("FS", fs), ("GS", gs)] {
                let s = unsafe { v.Segment };
                eprintln!(
                    "[vCPU {}] {name} sel=0x{:04x} base=0x{:016x} limit=0x{:08x} attr=0x{:04x}",
                    self.cpu_id,
                    s.Selector,
                    s.Base,
                    s.Limit,
                    unsafe { s.Anonymous.Anonymous._bitfield },
                );
            }
            let g = unsafe { gdtr.Table };
            let i = unsafe { idtr.Table };
            eprintln!(
                "[vCPU {}] GDTR base=0x{:016x} limit=0x{:04x}  IDTR base=0x{:016x} limit=0x{:04x}",
                self.cpu_id, g.Base, g.Limit, i.Base, i.Limit,
            );
        }

        let regs = self.whp_vcpu.get_registers64([
            WHvX64RegisterRip,
            WHvX64RegisterRsp,
            WHvX64RegisterRbp,
            WHvX64RegisterRax,
            WHvX64RegisterRbx,
            WHvX64RegisterRcx,
            WHvX64RegisterRdx,
            WHvX64RegisterRsi,
            WHvX64RegisterRdi,
            WHvX64RegisterR8,
            WHvX64RegisterR9,
            WHvX64RegisterR10,
            WHvX64RegisterR11,
            WHvX64RegisterR12,
            WHvX64RegisterR13,
            WHvX64RegisterR14,
            WHvX64RegisterR15,
            WHvX64RegisterCr0,
            WHvX64RegisterCr2,
            WHvX64RegisterCr3,
            WHvX64RegisterCr4,
            WHvX64RegisterRflags,
        ]);

        match regs {
            Ok(regs) => {
                eprintln!(
                    "[vCPU {}] GPR rip=0x{:016x} rsp=0x{:016x} rbp=0x{:016x}",
                    self.cpu_id, regs[0], regs[1], regs[2]
                );
                eprintln!(
                    "[vCPU {}] GPR rax=0x{:016x} rbx=0x{:016x} rcx=0x{:016x} rdx=0x{:016x}",
                    self.cpu_id, regs[3], regs[4], regs[5], regs[6]
                );
                eprintln!(
                    "[vCPU {}] GPR rsi=0x{:016x} rdi=0x{:016x} r8=0x{:016x} r9=0x{:016x}",
                    self.cpu_id, regs[7], regs[8], regs[9], regs[10]
                );
                eprintln!(
                    "[vCPU {}] GPR r10=0x{:016x} r11=0x{:016x} r12=0x{:016x} r13=0x{:016x}",
                    self.cpu_id, regs[11], regs[12], regs[13], regs[14]
                );
                eprintln!(
                    "[vCPU {}] GPR r14=0x{:016x} r15=0x{:016x}",
                    self.cpu_id, regs[15], regs[16]
                );
                eprintln!(
                    "[vCPU {}] CTRL cr0=0x{:016x} cr2=0x{:016x} cr3=0x{:016x} cr4=0x{:016x} rflags=0x{:016x}",
                    self.cpu_id, regs[17], regs[18], regs[19], regs[20], regs[21]
                );
                eprintln!("[vCPU {}] CR2 (fault addr): 0x{:016x}", self.cpu_id, regs[18]);

                let rip = regs[0];
                let rsp = regs[1];
                let rbp = regs[2];

                let mut code_bytes = [0u8; 16];
                let mut ok = true;
                for (i, byte) in code_bytes.iter_mut().enumerate() {
                    match self.guest_memory.read_obj::<u8>(GuestAddress(rip + i as u64)) {
                        Ok(b) => *byte = b,
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    eprintln!(
                        "[vCPU {}] live guest memory at RIP: {:02x?}",
                        self.cpu_id, code_bytes
                    );
                }

                eprintln!("[vCPU {}] stack dump from RSP (rbp=0x{:016x}):", self.cpu_id, rbp);
                for i in 0..32u64 {
                    let addr = rsp + i * 8;
                    match self.guest_memory.read_obj::<u64>(GuestAddress(addr)) {
                        Ok(val) => eprintln!(
                            "[vCPU {}]   [rsp+0x{:03x}] 0x{:016x} = 0x{:016x}",
                            self.cpu_id, i * 8, addr, val
                        ),
                        Err(_) => {
                            eprintln!(
                                "[vCPU {}]   [rsp+0x{:03x}] 0x{:016x} = <unreadable>",
                                self.cpu_id, i * 8, addr
                            );
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("[vCPU {}] failed to dump registers: {e:?}", self.cpu_id);
            }
        }
    }

    /// Handles a WHP exit by servicing CPU state transitions and basic device traps.
    ///
    /// Device routing is intentionally lightweight here: the Windows backend is wired into the
    /// existing bus abstractions, but the builder integration that feeds the final device handler
    /// set is still a separate step.
    pub fn handle_exit(
        &mut self,
        exit: VcpuExit,
        device_handlers: &DeviceHandlers,
    ) -> Result<()> {
        if self.mmio_bus.is_none() {
            self.mmio_bus = Some(device_handlers.mmio_bus.clone());
        }
        if self.io_bus.is_none() {
            self.io_bus = Some(device_handlers.io_bus.clone());
        }

        match exit {
            VcpuExitReason::CpuidAccess => {
                eprintln!("[vCPU {}] CPUID ACCESS - this is the FIRST exit the kernel should make", self.cpu_id);
                let cpuid = self.whp_vcpu.cpuid_exit_info();
                eprintln!("[vCPU {}] CPUID eax=0x{:x} ecx=0x{:x}",
                    self.cpu_id, cpuid.default_eax, cpuid.default_ecx);
                self.whp_vcpu
                    .complete_cpuid(
                        cpuid.default_eax,
                        cpuid.default_ebx,
                        cpuid.default_ecx,
                        cpuid.default_edx,
                    )
                    .map_err(Error::VcpuRun)?;
                eprintln!("[vCPU {}] CPUID completed", self.cpu_id);
            }
            VcpuExitReason::MsrAccess => {
                let msr = self.whp_vcpu.msr_exit_info();
                eprintln!("[vCPU {}] MSR ACCESS: 0x{:x} (write={}) - kernel is probing MSRs", 
                    self.cpu_id, msr.msr_number, msr.is_write);
                
                if msr.is_write {
                    // For writes, advance RIP past the WRMSR instruction
                    eprintln!("[vCPU {}] MSR write 0x{:x} - advancing RIP", self.cpu_id, msr.msr_number);
                    self.whp_vcpu.advance_rip().map_err(|e| {
                        eprintln!("[vCPU {}] MSR write advance failed: {:?}", self.cpu_id, e);
                        Error::VcpuRun(e)
                    })?;
                } else {
                    // For reads, return 0 (crude but lets kernel continue)
                    eprintln!("[vCPU {}] MSR read 0x{:x} - returning 0", self.cpu_id, msr.msr_number);
                    self.whp_vcpu.complete_msr_read(0, 0).map_err(|e| {
                        eprintln!("[vCPU {}] MSR read complete failed: {:?}", self.cpu_id, e);
                        Error::VcpuRun(e)
                    })?;
                }
                eprintln!("[vCPU {}] MSR handling complete", self.cpu_id);
            }
            VcpuExitReason::InterruptWindow => {
                eprintln!("[vCPU {}] INTERRUPT WINDOW - vCPU ready for interrupts", self.cpu_id);
                self.whp_vcpu
                    .clear_interrupt_window()
                    .map_err(Error::VcpuRun)?;
            }
            VcpuExitReason::IoPortAccess => {
                eprintln!("[vCPU {}] IO PORT ACCESS - port={:?}", self.cpu_id, self.whp_vcpu.io_port_access_context());
                debug!("WHP I/O port access exit on vCPU {}", self.cpu_id);
                let emulator = self.create_emulator()?;
                unsafe {
                    emulator
                        .try_io_emulation(
                            self as *mut _ as *const c_void,
                            self.whp_vcpu.vp_exit_context(),
                            self.whp_vcpu.io_port_access_context(),
                        )
                        .map_err(Error::Emulator)?;
                }
                eprintln!("[vCPU {}] IO port emulation complete", self.cpu_id);
            }
            VcpuExitReason::MemoryAccess => {
                eprintln!("[vCPU {}] MMIO ACCESS - gpa={:?}", self.cpu_id, self.whp_vcpu.memory_access_context());
                debug!("WHP MMIO access exit on vCPU {}", self.cpu_id);
                let emulator = self.create_emulator()?;
                unsafe {
                    emulator
                        .try_mmio_emulation(
                            self as *mut _ as *const c_void,
                            self.whp_vcpu.vp_exit_context(),
                            self.whp_vcpu.memory_access_context(),
                        )
                        .map_err(Error::Emulator)?;
                }
                eprintln!("[vCPU {}] MMIO emulation complete", self.cpu_id);
            }
            VcpuExitReason::Halt => {
                eprintln!("[vCPU {}] HALT - vCPU stopped (HLT instruction)", self.cpu_id);
                info!("WHP vCPU {} stopped: {exit:?}", self.cpu_id);
                self.is_halted.store(true, Ordering::Relaxed);
            }
            VcpuExitReason::Canceled => {
                // jiffies_64, from System.map-virt; only valid for this specific kernel build.
                const JIFFIES_GPA: u64 = 0x24079c0;
                let jiffies = self.guest_memory.read_obj::<u64>(GuestAddress(JIFFIES_GPA)).ok();
                if let Ok([rip, rflags]) = self
                    .whp_vcpu
                    .get_registers64([WHvX64RegisterRip, WHvX64RegisterRflags])
                {
                    eprintln!(
                        "[vCPU {}] CANCELED - rip=0x{:016x} rflags=0x{:016x} IF={} jiffies={:?}",
                        self.cpu_id,
                        rip,
                        rflags,
                        rflags & 0x200 != 0,
                        jiffies,
                    );
                } else {
                    eprintln!("[vCPU {}] CANCELED - vCPU was canceled", self.cpu_id);
                }
                info!("WHP vCPU {} canceled", self.cpu_id);
            }
            VcpuExitReason::Exception => {
                let info = self.whp_vcpu.exception_exit_info();
                eprintln!(
                    "[vCPU {}] EXCEPTION vector={} ({}) error_code=0x{:x} parameter=0x{:016x}",
                    self.cpu_id,
                    info.exception_type,
                    exception_vector_name(info.exception_type),
                    info.error_code,
                    info.exception_parameter,
                );
                self.dump_unrecoverable_exception();
                eprintln!("[vCPU {}] Sleeping 10s for analysis...", self.cpu_id);
                std::thread::sleep(std::time::Duration::from_secs(10));
                warn!("WHP vCPU {} hit exception vector {}", self.cpu_id, info.exception_type);
                return Err(Error::UnsupportedExit(exit));
            }
            VcpuExitReason::UnrecoverableException => {
                eprintln!("[vCPU {}] UNRECOVERABLE EXCEPTION!", self.cpu_id);
                self.dump_unrecoverable_exception();
                eprintln!("[vCPU {}] Sleeping 10s for analysis...", self.cpu_id);
                std::thread::sleep(std::time::Duration::from_secs(10));
                warn!("WHP vCPU {} exited with unrecoverable exception", self.cpu_id);
                return Err(Error::UnsupportedExit(exit));
            }
            VcpuExitReason::InvalidVpRegisterValue => {
                eprintln!("[vCPU {}] INVALID VP REGISTER VALUE!", self.cpu_id);
                warn!("WHP vCPU {} had invalid VP register value", self.cpu_id);
                return Err(Error::UnsupportedExit(exit));
            }
            VcpuExitReason::UnsupportedFeature => {
                eprintln!("[vCPU {}] UNSUPPORTED FEATURE!", self.cpu_id);
                warn!("WHP vCPU {} encountered unsupported feature", self.cpu_id);
                return Err(Error::UnsupportedExit(exit));
            }
            VcpuExitReason::Unknown(code) => {
                eprintln!("[vCPU {}] UNKNOWN EXIT CODE: 0x{:x}", self.cpu_id, code);
                return Err(Error::UnsupportedExit(exit));
            }
        }

        Ok(())
    }

    /// Starts the vCPU on its own thread and returns a control handle.
    pub fn start_threaded(self) -> Result<VcpuHandle> {
        let cpu_id = self.cpu_id; // Capture cpu_id before moving self
        eprintln!("[Vcpu::start_threaded] Starting vCPU {} on thread", cpu_id);
        let (event_sender, event_receiver) = mpsc::channel();
        let (response_sender, response_receiver) = mpsc::channel();
        let vcpu_thread = thread::Builder::new()
            .name(format!("fc_vcpu {}", cpu_id))
            .spawn(move || self.run_loop(event_receiver, response_sender))
            .map_err(Error::VcpuSpawn)?;

        eprintln!("[Vcpu::start_threaded] vCPU {} thread spawned", cpu_id);
        Ok(VcpuHandle::new(event_sender, response_receiver, vcpu_thread))
    }

    /// Windows does not use signals to kick vCPUs.
    pub fn register_kick_signal_handler() {}

    /// Injects an interrupt into this vCPU.
    pub fn inject_interrupt(&mut self, vector: u8) -> Result<()> {
        eprintln!("[vCPU {}] Injecting interrupt vector {}", self.cpu_id, vector);
        self.whp_vcpu
            .vm()
            .request_interrupt(&InterruptRequest {
                interrupt_type: InterruptType::Fixed,
                destination_mode: InterruptDestinationMode::Physical,
                trigger_mode: InterruptTriggerMode::Edge,
                destination: self.cpu_id,
                vector: u32::from(vector),
            })
            .map_err(Error::Interrupt)?;

        // Wake the vCPU if it is blocked in HLT so the injected interrupt can be observed.
        // If it's mid-execution instead, canceling would only abort real work for no
        // benefit, so leave it to pick up the interrupt on its next natural exit.
        if self.is_halted.load(Ordering::Relaxed) {
            self.whp_vcpu.vm().cancel_vcpu(self.cpu_id);
        }
        Ok(())
    }

    fn run_loop(
        mut self,
        event_receiver: Receiver<VcpuEvent>,
        response_sender: Sender<VcpuResponse>,
    ) {
        eprintln!("[vCPU {}] THREAD STARTED - entering run loop", self.cpu_id);

        if let Ok([cs, cr0, efer]) = self.whp_vcpu.get_registers([
            WHvX64RegisterCs,
            WHvX64RegisterCr0,
            WHvX64RegisterEfer,
        ]) {
            let s = unsafe { cs.Segment };
            eprintln!(
                "[vCPU {}] PRE-RUN state: CS sel=0x{:04x} attr=0x{:04x}  cr0=0x{:016x}  efer=0x{:016x}",
                self.cpu_id,
                s.Selector,
                unsafe { s.Anonymous.Anonymous._bitfield },
                unsafe { cr0.Reg64 },
                unsafe { efer.Reg64 },
            );
        }

        loop {
            let handlers = DeviceHandlers {
                mmio_bus: self.mmio_bus.clone().unwrap_or_default(),
                io_bus: self.io_bus.clone().unwrap_or_default(),
            };
            
            eprintln!("[vCPU {}] Calling run()", self.cpu_id);
            match self.run() {
                Ok(exit) => {
                    eprintln!("[vCPU {}] Handling exit: {:?}", self.cpu_id, exit);
                    if self.handle_exit(exit, &handlers).is_err() {
                        eprintln!("[vCPU {}] Exit handling failed, exiting thread", self.cpu_id);
                        let _ = response_sender.send(VcpuResponse::Exited(1));
                        break;
                    }
                }
                Err(e) => {
                    eprintln!("[vCPU {}] Run failed: {:?}, exiting thread", self.cpu_id, e);
                    let _ = response_sender.send(VcpuResponse::Exited(1));
                    break;
                }
            }

            match event_receiver.try_recv() {
                Ok(VcpuEvent::Pause) => {
                    eprintln!("[vCPU {}] Pausing", self.cpu_id);
                    let _ = response_sender.send(VcpuResponse::Paused);
                }
                Ok(VcpuEvent::Resume) => {
                    eprintln!("[vCPU {}] Resuming", self.cpu_id);
                    let _ = response_sender.send(VcpuResponse::Resumed);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    eprintln!("[vCPU {}] Event channel disconnected, exiting thread", self.cpu_id);
                    let _ = response_sender.send(VcpuResponse::Exited(0));
                    break;
                }
            }
        }
        
        eprintln!("[vCPU {}] THREAD EXITING", self.cpu_id);
    }

    /// Returns the guest CPU index.
    pub fn cpu_id(&self) -> u32 {
        self.cpu_id
    }
}

fn exception_vector_name(vector: u8) -> &'static str {
    match vector {
        0 => "#DE",
        1 => "#DB",
        2 => "NMI",
        3 => "#BP",
        4 => "#OF",
        5 => "#BR",
        6 => "#UD",
        7 => "#NM",
        8 => "#DF",
        10 => "#TS",
        11 => "#NP",
        12 => "#SS",
        13 => "#GP",
        14 => "#PF",
        16 => "#MF",
        17 => "#AC",
        18 => "#MC",
        19 => "#XM",
        _ => "unknown",
    }
}

/// Device bus bundle used by the Windows vCPU exit handler.
///
/// The Windows backend keeps MMIO and port-I/O routing separate so the future builder wiring can
/// hand in the same bus layout used by the other platforms.
#[derive(Clone, Default)]
pub struct DeviceHandlers {
    pub mmio_bus: devices::Bus,
    pub io_bus: devices::Bus,
}

/// Encapsulates configuration parameters for the guest vCPUs.
#[derive(Debug, Eq, PartialEq)]
pub struct VcpuConfig {
    /// Number of guest vCPUs.
    pub vcpu_count: u8,
    /// Enable hyperthreading in the CPUID configuration.
    pub ht_enabled: bool,
    /// CPUID template to use.
    pub cpu_template: Option<CpuFeaturesTemplate>,
}