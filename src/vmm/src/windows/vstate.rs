// Copyright 2026 Red Hat, Inc.
// SPDX-License-Identifier: Apache-2.0

#![cfg(target_os = "windows")]

use std::ffi::c_void;
use std::fmt::{Display, Formatter};
use std::io;
use std::mem;
use std::result;
use std::slice;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::thread;

use arch::x86_64::windows::{msr, regs};
use log::{debug, error, info, warn};
use vm_memory::{Address, GuestMemory, GuestMemoryError, GuestMemoryMmap, GuestMemoryRegion};
use whp::{
    check_hypervisor, InterruptDestinationMode, InterruptRequest, InterruptTriggerMode,
    InterruptType, VcpuExitReason, WhpEmulator, WhpVcpu, WhpVm,
};

use windows_sys::Win32::Foundation::{E_FAIL, S_OK};
use windows_sys::Win32::System::Hypervisor::{
    WHV_EMULATOR_CALLBACKS, WHV_EMULATOR_IO_ACCESS_INFO, WHV_EMULATOR_MEMORY_ACCESS_INFO,
    WHV_REGISTER_NAME, WHV_REGISTER_VALUE, WHV_TRANSLATE_GVA_FLAGS, WHV_TRANSLATE_GVA_RESULT,
    WHV_TRANSLATE_GVA_RESULT_CODE,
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
}

impl Vm {
    /// Creates a new WHP-backed VM partition.
    ///
    /// WHP availability is checked up front so callers get a deterministic error on hosts that
    /// do not expose the Windows Hypervisor Platform.
    pub fn new(vm_config: &VmConfig) -> Result<Self> {
        check_hypervisor().map_err(Error::HypervisorUnavailable)?;

        let vcpu_count = u32::from(vm_config.vcpu_count.unwrap_or(1));
        let whp_vm = Arc::new(WhpVm::new(vcpu_count).map_err(Error::VmCreate)?);

        Ok(Self {
            whp_vm,
            guest_memory: None,
            mappings: Vec::new(),
            vcpu_count,
        })
    }

    /// Stores the guest memory reference and maps all existing regions into the WHP partition.
    ///
    /// Windows guests still rely on a conventional guest-memory layout, so the memory object is
    /// retained by the VM and cloned into each vCPU for register/setup helpers that need it.
    pub fn memory_init(&mut self, guest_memory: &GuestMemoryMmap) -> Result<()> {
        let guest_memory = Arc::new(guest_memory.clone());

        for region in guest_memory.iter() {
            let host_addr = guest_memory
                .get_host_address(region.start_addr())
                .expect("guest memory region must have a host mapping");
            self.map_memory(region.start_addr().raw_value(), region.len(), host_addr)?;
        }

        self.guest_memory = Some(guest_memory);
        Ok(())
    }

    /// Maps a single guest physical range into the partition.
    pub fn map_memory(&mut self, guest_addr: u64, size: u64, host_addr: *mut u8) -> Result<()> {
        unsafe {
            self.whp_vm
                .map_memory(host_addr.cast(), guest_addr, size)
                .map_err(Error::MemoryMap)?;
        }

        self.mappings.push(MemoryMapping { guest_addr, size });
        Ok(())
    }

    /// Creates a new virtual processor attached to this partition.
    pub fn create_vcpu(&self, cpu_id: u32) -> Result<Vcpu> {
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

        Vcpu::new(self, cpu_id, guest_memory)
    }

    /// Returns a clone of the underlying WHP VM handle.
    pub fn whp_vm(&self) -> Arc<WhpVm> {
        self.whp_vm.clone()
    }

    /// Returns the raw WHP partition handle for callers that need the low-level API.
    pub fn whp_partition_handle(&self) -> windows_sys::Win32::System::Hypervisor::WHV_PARTITION_HANDLE {
        self.whp_vm.partition_handle()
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
}

impl Vcpu {
    /// Creates a new virtual processor for the given WHP partition.
    pub fn new(vm: &Vm, cpu_id: u32, guest_memory: Arc<GuestMemoryMmap>) -> Result<Self> {
        let whp_vcpu = WhpVcpu::new(vm.whp_vm.clone(), cpu_id).map_err(Error::VcpuCreate)?;

        Ok(Self {
            whp_vcpu,
            cpu_id,
            guest_memory,
            mmio_bus: None,
            io_bus: None,
        })
    }

    /// Applies the initial Windows x86_64 register and MSR state.
    ///
    /// The Windows x86_64 helpers build the bootstrap GDT/IDT, page tables, and baseline MSRs
    /// expected by the guest. The exact RIP will be finalized by the higher-level builder in the
    /// next integration step.
    pub fn configure(&mut self, config: &VcpuConfig) -> Result<()> {
        let _ = config.cpu_template;

        msr::setup_msrs(&self.whp_vcpu).map_err(Error::Msr)?;
        regs::setup_sregs(&self.guest_memory, &self.whp_vcpu).map_err(Error::Regs)?;
        regs::setup_regs(&self.whp_vcpu, 0).map_err(Error::Regs)?;

        Ok(())
    }

    /// Runs the vCPU until WHP reports an exit.
    pub fn run(&mut self) -> Result<VcpuExit> {
        self.whp_vcpu.run().map_err(Error::VcpuRun)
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
            return E_FAIL;
        };
        let access = unsafe { &mut *io_access };
        let size = access.AccessSize as usize;
        let mut data = access.Data.to_le_bytes();
        if size == 0 || size > data.len() {
            return E_FAIL;
        }

        let ok = if access.Direction != 0 {
            bus.write(vcpu.cpu_id as u64, access.Port as u64, &data[..size])
        } else {
            let ok = bus.read(vcpu.cpu_id as u64, access.Port as u64, &mut data[..size]);
            if ok {
                access.Data = u32::from_le_bytes(data);
            }
            ok
        };

        if ok {
            S_OK
        } else {
            E_FAIL
        }
    }

    unsafe extern "system" fn emulator_memory_callback(
        context: *const c_void,
        memory_access: *mut WHV_EMULATOR_MEMORY_ACCESS_INFO,
    ) -> i32 {
        let vcpu = unsafe { &mut *(context as *mut Vcpu) };
        let Some(bus) = vcpu.mmio_bus.as_ref() else {
            return E_FAIL;
        };
        let access = unsafe { &mut *memory_access };
        let size = access.AccessSize as usize;
        if size == 0 || size > access.Data.len() {
            return E_FAIL;
        }

        let ok = if access.Direction != 0 {
            bus.write(vcpu.cpu_id as u64, access.GpaAddress, &access.Data[..size])
        } else {
            let ok = bus.read(vcpu.cpu_id as u64, access.GpaAddress, &mut access.Data[..size]);
            ok
        };

        if ok {
            S_OK
        } else {
            E_FAIL
        }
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
                let cpuid = self.whp_vcpu.cpuid_exit_info();
                self.whp_vcpu
                    .complete_cpuid(
                        cpuid.default_eax,
                        cpuid.default_ebx,
                        cpuid.default_ecx,
                        cpuid.default_edx,
                    )
                    .map_err(Error::VcpuRun)?;
            }
            VcpuExitReason::MsrAccess => {
                let msr = self.whp_vcpu.msr_exit_info();
                if msr.is_write {
                    self.whp_vcpu.advance_rip().map_err(Error::VcpuRun)?;
                } else {
                    self.whp_vcpu
                        .complete_msr_read(msr.rax, msr.rdx)
                        .map_err(Error::VcpuRun)?;
                }
            }
            VcpuExitReason::InterruptWindow => {
                self.whp_vcpu
                    .clear_interrupt_window()
                    .map_err(Error::VcpuRun)?;
            }
            VcpuExitReason::IoPortAccess => {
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
            }
            VcpuExitReason::MemoryAccess => {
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
            }
            VcpuExitReason::Halt | VcpuExitReason::Canceled => {
                info!("WHP vCPU {} stopped: {exit:?}", self.cpu_id);
            }
            VcpuExitReason::UnrecoverableException
            | VcpuExitReason::InvalidVpRegisterValue
            | VcpuExitReason::UnsupportedFeature
            | VcpuExitReason::Unknown(_) => {
                warn!("WHP vCPU {} exited with {exit:?}", self.cpu_id);
                return Err(Error::UnsupportedExit(exit));
            }
        }

        Ok(())
    }

    /// Starts the vCPU on its own thread and returns a control handle.
    pub fn start_threaded(self) -> Result<VcpuHandle> {
        let (event_sender, event_receiver) = mpsc::channel();
        let (response_sender, response_receiver) = mpsc::channel();
        let vcpu_thread = thread::Builder::new()
            .name(format!("fc_vcpu {}", self.cpu_id))
            .spawn(move || self.run_loop(event_receiver, response_sender))
            .map_err(Error::VcpuSpawn)?;

        Ok(VcpuHandle::new(event_sender, response_receiver, vcpu_thread))
    }

    /// Windows does not use signals to kick vCPUs.
    pub fn register_kick_signal_handler() {}

    /// Injects an interrupt into this vCPU.
    pub fn inject_interrupt(&mut self, vector: u8) -> Result<()> {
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
        self.whp_vcpu.vm().cancel_vcpu(self.cpu_id);
        Ok(())
    }

    fn run_loop(
        mut self,
        event_receiver: Receiver<VcpuEvent>,
        response_sender: Sender<VcpuResponse>,
    ) {
        loop {
            let handlers = DeviceHandlers {
                mmio_bus: self.mmio_bus.clone().unwrap_or_default(),
                io_bus: self.io_bus.clone().unwrap_or_default(),
            };
            match self.run() {
                Ok(exit) => {
                    if self.handle_exit(exit, &handlers).is_err() {
                        let _ = response_sender.send(VcpuResponse::Exited(1));
                        break;
                    }
                }
                Err(_) => {
                    let _ = response_sender.send(VcpuResponse::Exited(1));
                    break;
                }
            }

            match event_receiver.try_recv() {
                Ok(VcpuEvent::Pause) => {
                    let _ = response_sender.send(VcpuResponse::Paused);
                }
                Ok(VcpuEvent::Resume) => {
                    let _ = response_sender.send(VcpuResponse::Resumed);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    let _ = response_sender.send(VcpuResponse::Exited(0));
                    break;
                }
            }
        }
    }

    /// Returns the guest CPU index.
    pub fn cpu_id(&self) -> u32 {
        self.cpu_id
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
