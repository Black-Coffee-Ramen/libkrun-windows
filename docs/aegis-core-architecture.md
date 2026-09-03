# Aegis Core architecture (Windows)

This is the actual, implemented path — not a proposed or hypothetical design.

```
Windows
   │
   ▼
Aegis Core
aegis-core.exe
   │
   │ direct native C ABI
   ▼
libkrun.dll
   │
   ▼
libkrun VMM
   │
   ▼
Windows Hypervisor Platform
   │
   ▼
Linux VM
   │
   ├── Linux kernel
   ├── rootfs
   └── sandbox/workload
```

`aegis-core.exe` and `krun-bin.exe` currently compile the same
`krun-bin/src/main.rs` (see `krun-bin/Cargo.toml`'s two `[[bin]]` targets).
`aegis-core` is the formal Aegis Core entry-point name; no additional
HTTP/API layer is involved in the Core → libkrun path. `main.rs` declares
libkrun's C ABI directly (`#[link(name = "krun.dll")] extern "C" { ... }`)
and calls it in-process — `krun_create_ctx`, `krun_set_kernel`,
`krun_add_disk`, `krun_add_net_usernat`, `krun_set_exec`,
`krun_start_enter`, and so on — with no socket, RPC, or subprocess between
Aegis Core and libkrun.

`aegis-server` (a separate, optional Node.js HTTP layer) may still exist
for remote job dispatch from another machine; it spawns `krun-bin.exe` as
a subprocess and is outside this diagram's boundary. It does not sit
between Aegis Core and libkrun.
