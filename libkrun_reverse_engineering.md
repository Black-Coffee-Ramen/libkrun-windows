# libkrun Reverse Engineering Handbook

This document is a maintainer-oriented map of the repository as it exists now.
It is written from the top of the architecture down to the implementation details
that matter for extending or porting the system, with a specific focus on what
already exists for Windows/WHP and what still blocks a native Windows host port.

## What libkrun is

libkrun is a guest-isolation library with a C ABI. A caller configures a VM-like
environment, then hands control to the library, which creates guest memory,
instantiates a hypervisor backend, wires devices, loads the guest payload, and
starts the virtual CPUs.

The important design point is that libkrun is not a single hypervisor. It is a
layered system:

1. `libkrun` exposes the API and owns the public configuration state.
2. `vmm` turns that configuration into a bootable microVM.
3. `arch` prepares architecture-specific boot state and register layouts.
4. `devices` implements the guest-visible device model.
5. `utils` provides portability primitives such as event objects, polling, and
   handle/FD wrappers.
6. Backend crates such as `hvf` and `whp` wrap platform hypervisor APIs.

The Windows story is real, but incomplete: the repository contains a substantial
WHP backend and several Windows-specific device/runtime shims, yet the core VMM
crate still lacks a true Windows virtualization-state backend.

## High-level architecture map

```text
libkrun
├── Public API and C ABI
├── VM configuration and startup
├── VMM core
├── Architecture setup
├── Device model
├── Utilities and OS abstractions
├── Hypervisor backends
├── Guest init payload
├── GPU/display/input integration
├── AWS Nitro enclave path
└── Tests and examples
```

## Top-level directory responsibilities

### `include/`
Public C headers. This is the caller contract, not an implementation detail.
`include/libkrun.h` is the main ABI surface, with companion headers for display
and input backends.

### `src/libkrun/`
The exported `cdylib`. It stores per-context configuration, owns the public
entry points such as `krun_create_ctx()` and `krun_start_enter()`, loads
`libkrunfw` when needed, and calls into `vmm`.

### `src/vmm/`
The microVM orchestrator. It translates configuration into guest memory,
devices, vCPU state, kernel boot state, and event-loop wiring.

### `src/devices/`
The guest-facing device model: legacy devices, virtio transport, queue logic,
and all device-specific workers and backends.

### `src/arch/`
Architecture-specific guest setup. This is where register state, boot
structures, page tables, FDT/SMBIOS, and CPU feature exposure live.

### `src/kernel/`
Kernel image loading and command-line assembly.

### `src/utils/`
Cross-platform runtime utilities: eventfd/epoll equivalents, handle wrappers,
thread-safe descriptors, time helpers, signals, and worker-message plumbing.

### `src/hvf/`
macOS Hypervisor.framework bindings and wrappers.

### `src/whp/`
Windows Hypervisor Platform bindings and wrappers.

### `src/rutabaga_gfx/`
GPU resource and cross-domain memory plumbing used by virtio-gpu.

### `src/display/` and `src/input/`
FFI-friendly wrapper crates that let host display and input backends plug into
libkrun through generated C-compatible vtables.

### `src/cpuid/`
x86 CPUID filtering and feature policy.

### `src/smbios/`
SMBIOS table generation.

### `src/init_blob/`
Embeds the guest init binary into the host library when that feature is enabled.

### `src/aws_nitro/`
Specialized AWS Nitro Enclave path.

### `init/`
Guest PID 1. This is not the host-side launcher; it is the code that runs inside
the guest image.

### `tests/`
Integration tests and the separate test workspace.

## Architecture index

| Module | Responsibility | Depends On | Used By |
|---|---|---|---|
| `libkrun` | Public C ABI, context management, startup entry points | `vmm`, `devices`, `utils`, `kernel`, `arch`, optional `hvf`, optional `whp` | External callers |
| `vmm` | VM construction, boot flow, device attachment, worker orchestration | `arch`, `devices`, `kernel`, `utils`, `polly`, hypervisor crates | `libkrun` |
| `devices` | Legacy + virtio device model, transport, workers | `utils`, `vm-memory`, backend crates | `vmm` |
| `arch` | Boot memory layout and register setup by ISA | `arch_gen`, `utils`, `smbios`, backend crates | `vmm` |
| `kernel` | Guest image and command-line loading | `vm-memory`, `linux-loader` | `vmm` |
| `utils` | Event and descriptor abstractions across OSes | `vmm-sys-util`, OS-specific crates | Almost everything |
| `hvf` | macOS VM/vCPU backend | `arch`, `libloading`, Hypervisor.framework | `vmm`, `devices`, `arch` |
| `whp` | Windows VM/vCPU/backend wrapper | `windows-sys` | `arch`, `devices` |
| `rutabaga_gfx` | GPU resource management and host memory mapping | `vulkan`, `vulkano`, platform OS backends | `devices::virtio::gpu` |
| `display` | Display backend FFI bridge | generated headers | `libkrun`, `vmm`, `devices` |
| `input` | Input backend FFI bridge | generated headers | `libkrun`, `vmm`, `devices` |
| `cpuid` | x86 CPUID shaping | `kvm-bindings` | `vmm`, `arch` |
| `smbios` | SMBIOS table builder | `vm-memory` | `arch` |
| `init_blob` | Embedded init image | build script | `libkrun` |
| `aws_nitro` | Nitro enclave runtime | Linux-specific enclave APIs | `libkrun` |

## Dependency graph

```mermaid
graph TD
  libkrun --> vmm
  libkrun --> devices
  libkrun --> utils
  libkrun --> kernel
  libkrun --> arch
  libkrun --> cpuid
  libkrun --> smbios
  libkrun --> init_blob
  libkrun --> hvf
  libkrun --> whp
  libkrun --> aws_nitro

  vmm --> arch
  vmm --> devices
  vmm --> kernel
  vmm --> utils
  vmm --> polly

  devices --> utils
  devices --> rutabaga_gfx
  devices --> display
  devices --> input

  arch --> arch_gen
  arch --> utils
  arch --> smbios
  arch --> whp
  arch --> hvf

  rutabaga_gfx --> utils
  rutabaga_gfx --> display
```

## Execution flow

The normal runtime path is:

1. Caller creates a context in `libkrun`.
2. Caller sets memory, vCPUs, kernel payload, devices, and console/input
   configuration.
3. `krun_start_enter()` builds `VmResources` and calls `vmm::builder::build_microvm()`.
4. `build_microvm()` chooses payload type, creates guest memory, loads the kernel
   or firmware, configures the architecture, attaches devices, and builds the
   `Vmm`.
5. The VMM creates the hypervisor VM object and vCPU objects.
6. Worker threads start for devices that need them.
7. The guest boots, executes the embedded or external init, and runs the
   workload.
8. VM exits are handled by the vCPU/backend loop and by the event manager.
9. Shutdown tears down worker threads, restores terminal modes, and releases
   backend objects.

Reverse question:

* Who owns `GuestMemoryMmap`? The `Vmm` does, and device workers clone or borrow
  it as needed.
* Who creates virtio devices? `vmm::builder`.
* Who owns the hypervisor partition/VM? The backend-specific `vstate::Vm`.
* Who drives device event dispatch? `polly::event_manager::EventManager`.

```mermaid
flowchart TD
  A[Public API call] --> B[libkrun context state]
  B --> C[build_microvm]
  C --> D[create guest memory]
  D --> E[load kernel / payload]
  E --> F[configure arch state]
  F --> G[attach devices]
  G --> H[create Vm backend]
  H --> I[create vCPUs]
  I --> J[start worker threads]
  J --> K[run event loop]
  K --> L[guest exits / device IRQs / shutdown]
```

## Public API layer

### Why it exists

`src/libkrun/src/lib.rs` is the ABI boundary. It exists so callers do not need
to know anything about internal Rust types or the VMM architecture.

### What it owns

It owns a `ContextConfig` per context ID. That config stores:

* resource settings (`VmResources`)
* kernel/payload selection
* console and serial config
* block/net/vsock/gpu/input options
* TEE/AWS Nitro special state
* selected runtime paths and environment strings

### Why this file is large

The public API is deliberately flat. It exposes a lot of configuration knobs,
and each knob is a C ABI function because the callers are external.

### Key implementation points

* `krun_create_ctx()` creates a context and inserts it into a global map.
* `krun_start_enter()` drains the context, builds a VM, and never returns on
  success.
* The file contains Windows variants for console and port handle plumbing.
* `libkrun` can load `libkrunfw` or use embedded `init_blob`.

### Windows significance

The public API already accepts Windows handles for console and port plumbing.
That means the ABI surface is not the blocker. The blocker is the backend
implementation below it.

## VMM core

### `src/vmm/src/lib.rs`

This is the central orchestration type. `Vmm` owns:

* guest memory
* architecture memory info
* kernel command line
* vCPU handles
* the backend VM object
* exit observers
* the MMIO and legacy device managers

The crate is split by backend:

* Linux uses `linux/vstate.rs`
* macOS uses `macos/vstate.rs`
* There is no `windows/vstate.rs` yet

That absence is the main reason the Windows backend is not end-to-end.

### `src/vmm/src/builder.rs`

This is the boot pipeline:

* choose payload type
* load kernel or firmware
* create guest memory
* configure command line
* attach legacy and virtio devices
* create vCPUs
* start workers

It already contains Windows-specific console handle paths, but the core VMM
type it depends on still assumes Linux/macOS virtualization state.

### `src/vmm/src/resources.rs`

This is the configuration carrier.
It normalizes all caller input into a single structure the builder can consume.

Important point for Windows:

* the file already has Windows handle-shaped console and port config structs
* this is configuration-only, not backend execution

### `src/vmm/src/device_manager/*`

The device managers manage MMIO mapping, IRQ assignment, and shared-memory
layout for devices.

* `legacy.rs` handles legacy I/O port devices on x86_64.
* `shm.rs` allocates guest SHM ranges for fs and gpu.
* `kvm/mmio.rs` handles Linux KVM registration.
* `hvf/mmio.rs` handles macOS HVF registration.

There is no `windows/mmio.rs` yet. WHP-specific interrupt routing exists in the
device crate instead.

### `src/vmm/src/linux/*` and `src/vmm/src/macos/*`

These are the backend-specific virtualization-state implementations.

* Linux `vstate` is KVM-heavy and manages VM/vCPU/ioctl state.
* macOS `vstate` is HVF-heavy and manages Hypervisor.framework state.
* Windows has no equivalent module, which is the key missing abstraction.

## Architecture layer

### `src/arch/src/lib.rs`

This module defines `ArchMemoryInfo` and dispatches by ISA.
Its job is to tell the VMM where guest RAM, MMIO space, firmware, initrd, and
architecture-specific metadata belong.

### `src/arch/src/x86_64/*`

This is the most relevant ISA for WHP.

* `layout.rs` defines boot addresses and sizes.
* `regs.rs` builds GDT/IDT and page tables.
* `msr.rs` builds MSR state.
* `interrupts.rs` and `mptable.rs` support x86 interrupt and topology setup.
* `linux/*` contains KVM-specific register/MSR handling.
* `windows/*` contains WHP-specific register/MSR setup.

Why this matters:

The Windows x86 path already knows how to write the guest boot state. The missing
piece is wiring those helpers into a real Windows `vstate` backend.

### `src/arch/src/x86_64/windows/*`

These files are not stubs.

* `regs.rs` sets BSP/AP registers, segments, control registers, and page tables.
* `msr.rs` programs the WHP MSR set.
* `mod.rs` just re-exports the Windows submodules.

This is reusable code.

### `src/arch/src/aarch64/*` and `src/arch/src/riscv64/*`

These are Linux/macOS-oriented architecture helpers for their respective guest
ISAs. They are not the direct path for Windows host support, but they establish
the structure pattern used by x86_64.

## Hypervisor backends

### KVM

Linux backend. It is ioctl-heavy and deeply integrated with the Linux kernel.

### HVF

macOS backend. It is smaller than KVM in surface area but still backend-specific
and has its own VM/vCPU lifecycle.

### WHP

Windows backend. This is the most important new code for the Windows port.
It already exists as a real implementation, not a placeholder.

#### WHP responsibilities

* check hypervisor availability
* create partition
* configure processor count and emulation properties
* synthesize CPUID leaves
* map guest memory
* inject interrupts
* create and run vCPUs
* expose exit contexts for CPUID, MSR, MMIO, and IO port exits
* wrap the built-in instruction emulator

#### WHP status

Substantial and usable on its own, but not yet integrated into a Windows VMM
backend.

#### WHP design detail

WHP does not automatically provide the Hyper-V CPUID leaves the guest expects.
The code synthesizes them manually. That is why the backend spends a lot of time
assembling CPUID data before setup is finalized.

```mermaid
graph TD
  KVM --> Linux
  HVF --> macOS
  WHP --> Windows
  VMM --> backend
  backend --> KVM
  backend --> HVF
  backend --> WHP
```

## VCPU analysis

### Lifecycle

Create VM -> create vCPU -> configure registers -> configure MSRs/CPUID ->
start run loop -> handle exits -> inject interrupts -> shutdown.

### KVM/HVF/WHP comparison

| Operation | KVM | HVF | WHP |
|---|---|---|---|
| Create VM | `KVM_CREATE_VM` | `hv_vm_create()` | `WHvCreatePartition()` |
| Create vCPU | `KVM_CREATE_VCPU` | `hv_vcpu_create()` | `WHvCreateVirtualProcessor()` |
| Map memory | `KVM_SET_USER_MEMORY_REGION` | `hv_vm_map()` / `hv_vm_unmap()` | `WHvMapGpaRange()` |
| Set registers | `KVM_SET_REGS`/`SET_SREGS` | `hv_vcpu_write_register()` | `WHvSetVirtualProcessorRegisters()` |
| Read registers | `KVM_GET_REGS` | `hv_vcpu_read_register()` | `WHvGetVirtualProcessorRegisters()` |
| MSRs | `KVM_SET_MSRS`/`GET_MSRS` | system-register path on arm64 | WHP register set plus exits |
| CPUID | `KVM_GET_SUPPORTED_CPUID` | backend-specific | synthetic CPUID table |
| Interrupts | irqchip/irqfd/ioctl | `hv_vcpu_set_pending_interrupt()` | `WHvRequestInterrupt()` |
| Run loop | `KVM_RUN` | `hv_vcpu_run()` | `WHvRunVirtualProcessor()` |
| Exit handling | ioctl exit reason | `VcpuExit` enum | `VcpuExitReason` enum |

### WHP vCPU path

`WhpVcpu` is a real backend object. It tracks the exit context, offers helpers
for CPUID and MSR completion, and provides register get/set convenience APIs.

What is still missing is the layer that presents WHP through the same runtime
interfaces the rest of `vmm` expects on Linux/macOS.

## Memory analysis

libkrun memory is guest physical memory backed by host mappings.

Important concepts:

* Guest physical memory: the address space the guest kernel sees
* Host virtual memory: the actual host process memory holding guest RAM
* Memory slots / regions: chunks registered with the hypervisor
* MMIO: guest address space used for device registers
* Shared memory: special regions used by fs/gpu and cross-domain resources

Linux and macOS use backend-specific memory registration APIs.
WHP maps the host address range into GPA space with `WHvMapGpaRange()`.

Windows-specific limitation:

`rutabaga_gfx` has Windows descriptor and shared-memory plumbing, but some of its
core mapping helpers still return `Unsupported`. That affects GPU viability.

## Device model

### Legacy devices

Legacy devices are bus-attached, not pure virtio. They are the compatibility layer
for early serial, RTC, GPIO, and interrupt controller behavior.

### Virtio

Virtio devices implement a common trait and negotiate features through queues and
config space.

### Device attachment

`vmm::builder` constructs each device, wraps it in the relevant transport, and
inserts it into the MMIO or legacy bus.

### Interrupt routing

This is backend-specific:

* Linux x86 uses KVM IOAPIC paths.
* macOS uses HVF irqchip paths.
* Windows x86 uses `WhpIoapic` + `WhpVm::request_interrupt()`.

## Virtio subsystem

### Block

Guest disk I/O backed by host files or block devices. The worker pulls requests
from the queue, reads or writes the backing file, and returns status.

Windows note:

The device logic is portable enough to be useful, but the host-side file and
memory mapping assumptions must still be verified on Windows.

### Filesystem

virtio-fs is one of the strongest Windows ports in this tree. It includes:

* generic FUSE protocol handling
* read-only wrapper
* null filesystem
* virtual entries for in-memory files and directories
* Linux, macOS, and Windows passthrough backends

Windows status:

substantial and functional, but not perfect. The code explicitly documents a
symlink limitation: arbitrary absolute guest paths need LX-style reparse-point
handling to avoid Win32 path resolution.

### Console

Console support is portable and realistic.
Windows handle-based console plumbing exists in both the public API and the
port I/O layer.

### Net

Net is still Linux/macOS-oriented.
The transport backends are Unix socket and tap based. There is no Windows host
backend yet.

### GPU

GPU depends on `rutabaga_gfx`, display backends, host graphics memory mapping,
and shared-memory support.

Windows status:

partial. The higher layers exist, but the memory mapping and shared-memory
abstractions are not fully implemented.

### Input

Input is an FFI-backed host input pipeline. The device side is portable, but the
host backends come from caller-supplied C/Rust integration.

### RNG

Simple and portable.

### Balloon

Portable and already has Windows-specific `DiscardVirtualMemory()` handling.

### Vsock

Substantial but host-transport specific. The current backend is socket/muxer
based and still assumes Unix-style transports.

### Vhost-user

Frontend support exists, but the implementation is Unix socket based and is not
usable as a Windows host backend without additional transport work.

```mermaid
graph TD
  Bus --> Legacy
  Bus --> Virtio
  Virtio --> Block
  Virtio --> Fs
  Virtio --> Console
  Virtio --> Net
  Virtio --> Gpu
  Virtio --> Input
  Virtio --> Rng
  Virtio --> Balloon
  Virtio --> Vsock
  Virtio --> VhostUser
```

## Windows analysis

### What already exists

* `src/whp/`: real WHP partition, vCPU, emulator, CPUID, MSR, memory, and
  interrupt handling.
* `src/arch/src/x86_64/windows/`: real register and MSR setup.
* `src/utils/src/windows/`: eventfd and epoll equivalents, handle wrappers.
* `src/devices/src/virtio/console/port_io/windows.rs`: console handle I/O.
* `src/devices/src/virtio/fs/windows/`: substantial Windows virtio-fs backend.
* `src/devices/src/legacy/ioapic_whp.rs`: WHP IRQ injection path.
* `src/rutabaga_gfx/src/rutabaga_os/sys/windows/`: Windows OS primitives for GPU.

### What is partial

* `src/rutabaga_gfx`: Windows shared memory and mapping helpers are not fully
  implemented.
* `src/devices/src/virtio/fs/windows/passthrough.rs`: symlink semantics still
  need a reparse-point implementation for full Linux-like behavior.
* `src/libkrun`: Windows ABI glue exists, but the runtime backend still lacks a
  proper Windows VMM path.

### What is missing

* `vmm/src/windows/vstate.rs` or equivalent.
* Integration of WHP into `vmm::builder` and `Vmm`.
* Windows-native implementations for net, vsock, and vhost-user transports.
* Full GPU memory-sharing path.
* Windows integration tests that drive the full stack.

### Can it boot anything today?

The repository has enough pieces to make a Windows x86_64 boot path plausible,
but not enough integrated code to claim production readiness. The main reason is
that the VMM core is still split only across Linux and macOS backends.

## Platform support matrix

| Component | Linux | macOS | Windows | Status | Notes |
|---|---:|---:|---:|---|---|
| Memory mapping | Yes | Yes | Partial | Backend-dependent | WHP maps GPA ranges, but the shared-memory/GPU layer is incomplete |
| Event abstraction | Yes | Yes | Yes | Production-ready | `utils::eventfd` and `utils::epoll` have Windows equivalents |
| Interrupt controller | Yes | Yes | Partial | Backend-dependent | `WhpIoapic` exists, but the full VMM wiring is missing |
| VM/vCPU backend | Yes | Yes | Partial | Incomplete integration | WHP exists; `vmm` lacks a Windows `vstate` backend |
| Virtio-fs | Yes | Yes | Yes | Mostly ready | Windows passthrough exists with one important symlink limitation |
| Virtio-console | Yes | Yes | Yes | Ready | Handle-based port I/O is implemented |
| Networking | Yes | Yes | No | Missing | Only Unix/tap backends exist |
| GPU | Yes | Yes | Partial | Incomplete | Windows OS primitives exist, but shared memory/mapping is incomplete |
| Input | Yes | Yes | Partial | FFI-backed | The device pipeline is present; host backend integration depends on caller code |
| Kernel loader | Yes | Yes | Yes | Ready | Loader logic is platform-neutral enough |
| CPUID | Yes | Yes | Yes | Ready for x86_64 | WHP synthesizes Hyper-V leaves manually |
| MSRs | Yes | Yes | Yes | Mostly ready | WHP register programming exists |
| Device manager | Yes | Yes | Partial | Missing backend layer | Windows needs VMM integration |
| Vhost-user | Yes | No | No | Missing | Unix socket model only |
| Vsock | Yes | Yes | No | Missing | Unix-oriented transport |
| Balloon | Yes | Yes | Yes | Ready-ish | Windows discard path exists |
| TEE/SNP/TDX | Yes | No | No | Linux-only | Not part of the Windows port path |

## Hypervisor analysis

### KVM

KVM is the most complete backend in the repository, but it is tightly coupled to
Linux ioctls and Linux guest-memory registration semantics.

### HVF

HVF is a real backend with its own VM and vCPU lifecycle. It is smaller than KVM
and more specialized for Apple’s framework.

### WHP

WHP is the Windows backend. It already does the hard hypervisor work:

* capability checks
* partition creation
* CPUID synthesis
* memory mapping
* emulator setup
* interrupt injection
* vCPU run loop

What remains is wiring that backend into the generic VMM runtime.

## VCPU and register setup details

### `arch/x86_64/windows/regs.rs`

This file exists because WHP still needs the guest to start in a very specific
state:

* BSP gets RIP, RSP, RBP, RSI, and RFLAGS
* APs get their trampoline entry point
* segment registers and page tables are written in the guest memory image
* control registers are patched with paging and long-mode state

### `arch/x86_64/windows/msr.rs`

This file programs the WHP MSR register set:

* sysenter MSRs
* STAR/CSTAR/SFMASK/LSTAR
* TSC
* MTRR default type

The tests in this file are important because they prove the WHP register setter
round-trips the same values that the code wrote.

### `whp::WhpVcpu`

This object is the run-loop anchor. It:

* creates the virtual processor
* runs until an exit occurs
* exposes exit context decoding
* reads/writes registers in bulk
* completes CPUID/MSR exits
* advances RIP after handled exits

## Memory model details

libkrun treats guest RAM as a set of mapped regions whose host backing must stay
alive for the duration of VM execution.

Important distinctions:

* Host virtual address: what the hypervisor maps
* Guest physical address: what the guest sees
* MMIO range: device registers, not RAM
* SHM range: shared region for fs/gpu data

Windows work still needed:

* validate the core guest-memory backing strategy on Windows
* finish GPU shared-memory support in rutabaga
* make sure all file-backed memory regions are compatible with WHP and any
  Windows-specific resource passing path

## Linux API dependencies and Windows equivalents

| Linux primitive | Purpose | Windows equivalent | Difficulty |
|---|---|---|---|
| `/dev/kvm` | hypervisor control | WHP partition API | Already abstracted by `whp` |
| `ioctl` | VM/vCPU configuration | `WHv*` calls | Medium, already wrapped in WHP |
| `eventfd` | wakeup counter | manual-reset `Event` object | Already implemented |
| `epoll` | readiness loop | IOCP + wait-completion packets | Already implemented |
| `mmap` | guest memory / shared memory | file mapping / virtual allocations | Medium |
| `memfd_create` | anonymous shared backing | file mapping / section objects | Medium |
| `futex` | fast thread sync | Win32 wait primitives | Usually avoidable here |
| `clone` | thread/process creation | `CreateThread`/Rust threads | Mostly hidden by Rust |
| `AF_UNIX` | local sockets | Windows AF_UNIX or named pipes | Not yet wired here |
| `procfs` | runtime discovery | Win32 system info APIs | Usually replaceable |
| `seccomp` | syscall filtering | none | Not part of Windows port |

## Maintainability review

### Clean areas

* `utils` is a good portability layer.
* `whp` is a clear backend wrapper and does not leak too much Windows API detail.
* `arch/x86_64/windows` is small and focused.
* `devices::virtio::console` has a workable separation between port abstraction,
  worker logic, and host I/O.

### Tight coupling

* `vmm` still assumes Linux/macOS backend selection in core types.
* `device_manager` is split by Linux/macOS VMM backends, not by a first-class
  hypervisor trait.
* GPU and network paths are still coupled to transport-specific assumptions.

### Refactoring opportunity

The strongest next step is a trait-based virtualization-state abstraction:

```text
trait HypervisorBackend {
    fn create_vm(...)
    fn create_vcpu(...)
    fn map_memory(...)
    fn set_registers(...)
    fn set_msrs(...)
    fn run_vcpu(...)
    fn inject_irq(...)
    fn destroy(...)
}
```

Then:

* KVM backend implements the Linux path
* HVF backend implements the macOS path
* WHP backend implements the Windows path

That trait should live at the VMM boundary, not inside device code.

## Windows porting roadmap

### Phase 1: Freeze the architecture map

Done by this document. The goal is to stop guessing where functionality lives.

### Phase 2: Separate the VMM backend trait

Extract a real `vstate` trait or module boundary so Windows can plug in without
copying Linux/macOS logic.

### Phase 3: Wire WHP into the VMM core

Use `WhpVm`, `WhpVcpu`, and WHP interrupt APIs from the VMM startup path.

### Phase 4: Add Windows VMM state

Implement `src/vmm/src/windows/vstate.rs` or equivalent.

### Phase 5: Finish guest memory and SHM behavior

Validate memory mapping, file-backed regions, and resource sharing on Windows.

### Phase 6: Integrate device backends

* console: already mostly there
* fs: mostly there
* network: missing
* vsock: missing
* vhost-user: missing
* GPU: partial

### Phase 7: Boot a Linux guest

Get a minimal x86_64 Linux guest to reach PID 1.

### Phase 8: Boot Azure Linux

Make the guest root filesystem and init path match the production target.

### Phase 9: Harden and test

Add Windows integration tests, VM-exit tests, and device-level tests.

### Effort estimate

* Core WHP integration: medium
* Device backend completion: medium to high
* GPU path: high
* Networking/vsock: high
* Test harnessing: medium

## Final Windows status report

* Existing Windows abstractions: yes
* Existing filesystem support: yes, substantial
* Existing event abstraction: yes
* Existing register support: yes
* Existing memory abstraction: partial
* WHP backend complete as a standalone crate: mostly yes
* WHP integrated into VMM: no
* Missing VCPU integration in VMM: yes
* Missing VM-exit integration in VMM: yes
* Missing interrupt routing integration in VMM: yes
* Linux guest boot on Windows: not yet end-to-end
* Integration tests: missing
* Production readiness: not yet

## File-by-file appendix

This appendix lists every source file in the workspace and gives it a role and
status. Small glue files are summarized briefly because their behavior is mostly
defined by the modules they re-export.

### `include/`

* `include/libkrun.h`: main public ABI; production contract.
* `include/libkrun_display.h`: display backend ABI; production contract.
* `include/libkrun_input.h`: input backend ABI; production contract.

### `init/`

* `init/Cargo.toml`: guest init crate manifest; Linux/FreeBSD guest-side only.
* `init/src/main.rs`: guest PID 1 entry point; boot-time workload launcher.
* `init/src/config.rs`: reads krun config; guest-side.
* `init/src/dhcp.rs`: guest networking setup; Linux guest-side.
* `init/src/env.rs`: applies environment and hostname; guest-side.
* `init/src/exec.rs`: workload exec path; guest-side.
* `init/src/freebsd.rs`: FreeBSD-specific guest helpers; guest-side.
* `init/src/fs.rs`: guest filesystem setup; guest-side.
* `init/src/timesync.rs`: guest time sync; optional feature.
* `init/aws-nitro/*`: C init for Nitro enclaves; specialized guest path.

### `src/libkrun/`

* `src/libkrun/Cargo.toml`: public ABI crate manifest; production.
* `src/libkrun/build.rs`: soname/install-name generation; production.
* `src/libkrun/src/lib.rs`: public API and context manager; production, but Windows runtime path still depends on missing VMM backend.

### `src/vmm/`

* `src/vmm/Cargo.toml`: VMM crate manifest; production.
* `src/vmm/build.rs`: build-time plumbing; production.
* `src/vmm/src/lib.rs`: VMM core state and error model; production on Linux/macOS, Windows path incomplete.
* `src/vmm/src/builder.rs`: boot pipeline and device assembly; production on Linux/macOS, partially prepared for Windows.
* `src/vmm/src/resources.rs`: resource/config carrier; production.
* `src/vmm/src/device_manager/mod.rs`: device manager dispatch; production.
* `src/vmm/src/device_manager/legacy.rs`: legacy device bus management; x86-only.
* `src/vmm/src/device_manager/shm.rs`: shared memory allocator; production.
* `src/vmm/src/device_manager/kvm/mmio.rs`: Linux MMIO registration; Linux-only.
* `src/vmm/src/device_manager/hvf/mmio.rs`: macOS MMIO registration; macOS-only.
* `src/vmm/src/linux/mod.rs`: Linux backend module root; Linux-only.
* `src/vmm/src/linux/vstate.rs`: KVM virtualization state; Linux-only.
* `src/vmm/src/linux/tee/mod.rs`: Linux TEE branch root; Linux-only.
* `src/vmm/src/linux/tee/inteltdx.rs`: Intel TDX support; Linux-only.
* `src/vmm/src/linux/tee/amdsnp/mod.rs`: AMD SNP support root; Linux-only.
* `src/vmm/src/linux/tee/amdsnp/launch/*`: SNP launch helpers; Linux-only.
* `src/vmm/src/macos/mod.rs`: macOS backend root; macOS-only.
* `src/vmm/src/macos/vstate.rs`: HVF virtualization state; macOS-only.
* `src/vmm/src/signal_handler.rs`: signal handling; Linux-only runtime behavior.
* `src/vmm/src/terminal.rs`: terminal raw-mode helpers; portable but OS-sensitive.
* `src/vmm/src/worker.rs`: shared worker orchestration; used by gpu/fs/tee paths.
* `src/vmm/src/vmm_config/*`: configuration types and validation; production.

### `src/devices/`

* `src/devices/Cargo.toml`: device crate manifest; production.
* `src/devices/src/lib.rs`: device crate root; production.
* `src/devices/src/bus.rs`: address-space bus; production.
* `src/devices/src/fdt/*`: FDT support for arm/riscv; architecture-specific.
* `src/devices/src/legacy/mod.rs`: legacy device root; production.
* `src/devices/src/legacy/irqchip.rs`: irqchip trait and wrapper; production.
* `src/devices/src/legacy/ioapic.rs`: x86 IOAPIC core; production.
* `src/devices/src/legacy/ioapic_kvm.rs`: Linux IOAPIC backend; Linux-only.
* `src/devices/src/legacy/ioapic_whp.rs`: WHP IOAPIC backend; real Windows support, not yet fully integrated.
* `src/devices/src/legacy/hvfgicv3.rs`: HVF GIC backend; macOS-only.
* `src/devices/src/legacy/kvmioapic.rs`: KVM IOAPIC backend; Linux-only.
* `src/devices/src/legacy/kvmgicv2.rs`: KVM GICv2 backend; Linux-only.
* `src/devices/src/legacy/kvmgicv3.rs`: KVM GICv3 backend; Linux-only.
* `src/devices/src/legacy/kvmaia.rs`: RISC-V AIA backend; Linux-only.
* `src/devices/src/legacy/gic*.rs`: GIC support layers; architecture-specific.
* `src/devices/src/legacy/i8042.rs`: PS/2 controller; x86-only.
* `src/devices/src/legacy/rtc_pl031.rs`: RTC device; arm-only.
* `src/devices/src/legacy/x86_64/*`: x86 serial/CMOS support; x86-only.
* `src/devices/src/legacy/aarch64/*`: arm serial/GPIO support; arm-only.
* `src/devices/src/legacy/riscv64/*`: RISC-V serial support; riscv-only.
* `src/devices/src/virtio/mod.rs`: virtio root and traits; production.
* `src/devices/src/virtio/device.rs`: virtio trait definitions; production.
* `src/devices/src/virtio/queue.rs`: virtqueue implementation; production.
* `src/devices/src/virtio/mmio.rs`: MMIO transport; production.
* `src/devices/src/virtio/descriptor_utils.rs`: descriptor walkers; production.
* `src/devices/src/virtio/file_traits.rs`: file abstraction helpers; production.
* `src/devices/src/virtio/linux_errno.rs`: Linux errno mapping; production.
* `src/devices/src/virtio/balloon/*`: balloon device; production, Windows discard support present.
* `src/devices/src/virtio/block/*`: block device; production.
* `src/devices/src/virtio/console/*`: console device, workers, port I/O; production and Windows-aware.
* `src/devices/src/virtio/fs/*`: virtio-fs device, workers, server, filesystem backends; substantial and Windows-aware.
* `src/devices/src/virtio/gpu/*`: virtio-gpu device and worker; substantial, Windows support partial via rutabaga.
* `src/devices/src/virtio/input/*`: virtio-input device and workers; production.
* `src/devices/src/virtio/net/*`: virtio-net device and transports; Linux/macOS-oriented, no Windows backend.
* `src/devices/src/virtio/rng/*`: virtio-rng device; production.
* `src/devices/src/virtio/vhost_user/*`: vhost-user frontend wrapper; Unix socket based, not Windows-ready.
* `src/devices/src/virtio/vsock/*`: virtio-vsock device and muxer; strong but transport is not Windows-ready.

### `src/arch/`

* `src/arch/Cargo.toml`: arch crate manifest; production.
* `src/arch/src/lib.rs`: ISA dispatch and shared boot memory info; production.
* `src/arch/src/x86_64/lib.rs`-equivalent module tree:
  * `layout.rs`: boot addresses, sizes, reset vector; production.
  * `regs.rs`: common x86 boot setup; production.
  * `msr.rs`: common x86 MSR setup; production.
  * `gdt.rs`: descriptor helpers; production.
  * `interrupts.rs`: x86 interrupt setup; production.
  * `mptable.rs`: MP table generation; production.
  * `linux/*`: KVM-specific x86 setup; Linux-only.
  * `windows/*`: WHP-specific x86 setup; real and reusable.
* `src/arch/src/aarch64/*`: arm boot/setup; Linux/macOS backend support.
* `src/arch/src/riscv64/*`: RISC-V boot/setup; Linux backend support.

### `src/kernel/`

* `src/kernel/Cargo.toml`: kernel loader manifest; production.
* `src/kernel/src/lib.rs`: kernel loader root; production.
* `src/kernel/src/cmdline/mod.rs`: command-line assembly; production.
* `src/kernel/src/loader/mod.rs`: image loading interfaces; production.

### `src/utils/`

* `src/utils/Cargo.toml`: utility crate manifest; production.
* `src/utils/src/lib.rs`: utility re-exports and platform dispatch; production.
* `src/utils/src/byte_order.rs`: endian helpers; production.
* `src/utils/src/pollable_channel.rs`: channel-to-poll bridge; production.
* `src/utils/src/sized_vec.rs`: sized vector helper; production.
* `src/utils/src/sm.rs`: state machine helper; production.
* `src/utils/src/syscall.rs`: syscall helpers; production.
* `src/utils/src/time.rs`: time helpers; production.
* `src/utils/src/worker_message.rs`: worker control messages; production.
* `src/utils/src/rand.rs`: x86 randomness helpers; architecture-specific.
* `src/utils/src/signal.rs`: Linux signal helpers; Linux-only.
* `src/utils/src/linux/*`: Linux epoll/eventfd wrappers; production on Linux.
* `src/utils/src/macos/*`: macOS epoll/eventfd wrappers; production on macOS.
* `src/utils/src/windows/*`: Windows handle wrappers, eventfd, epoll, NT bindings; production and very important for WHP.

### `src/hvf/`

* `src/hvf/Cargo.toml`: HVF wrapper manifest; production.
* `src/hvf/src/lib.rs`: HVF VM/vCPU wrapper; production on macOS.
* `src/hvf/src/bindings.rs`: raw framework bindings; production.

### `src/whp/`

* `src/whp/Cargo.toml`: WHP wrapper manifest; production.
* `src/whp/src/lib.rs`: WHP VM/vCPU/emulator wrapper; substantial and reusable.

### `src/rutabaga_gfx/`

* `src/rutabaga_gfx/Cargo.toml`: GPU wrapper manifest; production.
* `src/rutabaga_gfx/build.rs`: pkg-config probing; production.
* `src/rutabaga_gfx/src/lib.rs`: public rutabaga API surface; production.
* `src/rutabaga_gfx/src/macros.rs`: helper macros; production.
* `src/rutabaga_gfx/src/cross_domain/*`: cross-domain protocol and sys wrappers; production on Unix, stubbed where appropriate.
* `src/rutabaga_gfx/src/generated/*`: generated renderer bindings; production.
* `src/rutabaga_gfx/src/gfxstream*.rs`: gfxstream integration and stub; feature-dependent.
* `src/rutabaga_gfx/src/renderer_utils.rs`: renderer helpers; production where enabled.
* `src/rutabaga_gfx/src/rutabaga_core.rs`: core GPU object model; production.
* `src/rutabaga_gfx/src/rutabaga_2d.rs`: 2D path; production.
* `src/rutabaga_gfx/src/rutabaga_gralloc/*`: gralloc abstractions and backends; Windows support partial.
* `src/rutabaga_gfx/src/rutabaga_os/*`: OS descriptor/memory/shm abstractions; Windows subset partially implemented.
* `src/rutabaga_gfx/src/rutabaga_snapshot.rs`: snapshot helpers; production.
* `src/rutabaga_gfx/src/rutabaga_utils.rs`: utility constants and helpers; production.
* `src/rutabaga_gfx/src/virgl_renderer.rs`: virglrenderer wrapper; production.
* `src/rutabaga_gfx/ffi/*`: C FFI layer and tests; production interface layer.

### `src/display/`

* `src/display/build.rs`: generated header bindings; production.
* `src/display/src/lib.rs`: display backend ABI bridge; production.
* `src/display/src/c_to_rust.rs`: C-to-Rust adapter; production.
* `src/display/src/rust_to_c.rs`: Rust-to-C adapter; production.

### `src/input/`

* `src/input/build.rs`: generated input header bindings; production.
* `src/input/src/lib.rs`: input backend ABI bridge and bitmap helper; production.
* `src/input/src/c_to_rust.rs`: C-to-Rust adapter; production.
* `src/input/src/rust_to_c.rs`: Rust-to-C adapter; production.

### `src/smbios/`

* `src/smbios/Cargo.toml`: SMBIOS manifest; production.
* `src/smbios/src/lib.rs`: SMBIOS table writer; production.
* `src/smbios/src/table.rs`: SMBIOS structure definitions; production.

### `src/cpuid/`

* `src/cpuid/Cargo.toml`: CPUID manifest; production.
* `src/cpuid/src/lib.rs`: CPUID filtering entry point; production.
* `src/cpuid/src/common.rs`: shared CPUID helpers; production.
* `src/cpuid/src/bit_helper.rs`: bit manipulation helpers; production.
* `src/cpuid/src/brand_string.rs`: brand string support; production.
* `src/cpuid/src/cpu_leaf.rs`: leaf helpers; production.
* `src/cpuid/src/template/*`: CPU template presets; production.
* `src/cpuid/src/transformer/*`: vendor-specific CPUID transformers; production.

### `src/init_blob/`

* `src/init_blob/Cargo.toml`: init blob manifest; production.
* `src/init_blob/build.rs`: builds and embeds the guest init binary; production.
* `src/init_blob/src/lib.rs`: exposes `INIT_BINARY`; production.

### `src/aws_nitro/`

* `src/aws_nitro/Cargo.toml`: Nitro manifest; specialized.
* `src/aws_nitro/src/lib.rs`: Nitro enclave entry point; Linux-only specialized path.
* `src/aws_nitro/src/error.rs`: Nitro error definitions; specialized.
* `src/aws_nitro/src/enclave/*`: enclave proxy and argument helpers; specialized.

### `tests/`

* `tests/Cargo.toml`: integration-test workspace manifest.
* The rest of `tests/` contains integration coverage for device and runtime
  behavior; useful for validating any Windows port once a backend exists.

