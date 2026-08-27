use std::ffi::{CString, c_void};
use std::path::{Path, PathBuf};
use std::ptr;
#[cfg(windows)]
use std::sync::atomic::{AtomicU32, Ordering};

#[link(name = "krun.dll")]
extern "C" {
    fn krun_init_log(target_fd: i32, level: u32, style: u32, options: u32) -> i32;
    fn krun_create_ctx() -> i32;
    fn krun_set_vm_config(ctx_id: u32, num_vcpus: u8, ram_mib: u32) -> i32;
    fn krun_set_kernel(
        ctx_id: u32,
        kernel_path: *const i8,
        kernel_format: u32,
        initramfs_path: *const i8,
        cmdline: *const i8,
    ) -> i32;
    fn krun_add_disk(
        ctx_id: u32,
        block_id: *const i8,
        disk_path: *const i8,
        read_only: bool,
    ) -> i32;
    fn krun_set_root_disk_remount(
        ctx_id: u32,
        device: *const i8,
        fstype: *const i8,
        options: *const i8,
    ) -> i32;
    fn krun_add_net_usernat(ctx_id: u32, c_mac: *const u8, features: u32, flags: u32) -> i32;
    fn krun_add_net_egress_rule(ctx_id: u32, c_cidr: *const i8, action: u32) -> i32;
    fn krun_add_net_egress_host_rule(ctx_id: u32, c_pattern: *const i8, action: u32) -> i32;
    fn krun_set_net_gateway_proxy_port(ctx_id: u32, port: u16) -> i32;
    fn krun_add_virtiofs(ctx_id: u32, c_tag: *const i8, c_path: *const i8) -> i32;
    fn krun_set_exec(
        ctx_id: u32,
        exec_path: *const i8,
        argv: *const *const i8,
        envp: *const *const i8,
    ) -> i32;
    fn krun_add_virtio_console_default(
        ctx_id: u32,
        input_handle: *mut c_void,
        output_handle: *mut c_void,
        err_handle: *mut c_void,
    ) -> i32;
    #[cfg(windows)]
    fn krun_flush_disks(ctx_id: u32) -> i32;
    fn krun_start_enter(ctx_id: u32) -> i32;
}

/// Set once the VM created by this process has a live `ctx_id`, so
/// `console_ctrl_handler` has something to flush; `u32::MAX` is not a valid
/// `ctx_id` (see `krun_create_ctx`), so it doubles as "no VM running yet".
#[cfg(windows)]
static ACTIVE_CTX_ID: AtomicU32 = AtomicU32::new(u32::MAX);

/// Windows gives a process no cleanup chance at all on Ctrl+C/window-close
/// unless it installs one of these: with none registered (the case before
/// this handler existed), CTRL_C_EVENT/CTRL_CLOSE_EVENT go straight to the
/// OS's default action (`ExitProcess`), which tears the process down without
/// running Rust's normal `Drop` glue -- silently skipping the `Writeback`
/// disk-flush-on-drop that already exists for a *clean* shutdown. This is a
/// best-effort mitigation, not a full fix: it flushes whatever writes had
/// already completed by the time the signal arrived, but it cannot stop or
/// wait for a write the guest triggered that's actively in flight on the
/// block worker thread at that exact instant -- only real guest-cooperative
/// shutdown (which this VM has no mechanism for) could guarantee that.
/// Always returns FALSE so Windows proceeds with its normal handling
/// (default termination, or the next handler in the chain) immediately
/// afterward -- this handler's only job is to run its flush first.
#[cfg(windows)]
unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    };
    if matches!(
        ctrl_type,
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT
            | CTRL_SHUTDOWN_EVENT
    ) {
        let ctx_id = ACTIVE_CTX_ID.load(Ordering::Acquire);
        if ctx_id != u32::MAX {
            eprintln!("[*] Shutdown signal {ctrl_type} received, flushing disks before exit...");
            let ret = unsafe { krun_flush_disks(ctx_id) };
            if ret < 0 {
                eprintln!("[*] krun_flush_disks failed with {ret}");
            } else {
                eprintln!("[*] Disks flushed.");
            }
        }
    }
    0
}

const NET_FLAG_DHCP_CLIENT: u32 = 1 << 1;
const KRUN_EGRESS_DENY: u32 = 0;
const KRUN_EGRESS_ALLOW: u32 = 1;

const KRUN_LOG_TARGET_DEFAULT: i32 = -1;
const KRUN_LOG_LEVEL_WARN: u32 = 2;
const KRUN_LOG_STYLE_AUTO: u32 = 0;

const KERNEL_FORMAT_RAW: u32 = 0;
const KERNEL_FORMAT_ELF: u32 = 1;
const KERNEL_FORMAT_BZIMAGE: u32 = 6;

fn check(ret: i32, operation: &str) {
    if ret < 0 {
        panic!("{operation} failed with libkrun error {ret}");
    }
}

fn cstring(s: &str) -> CString {
    CString::new(s).unwrap_or_else(|e| panic!("invalid C string {s:?}: {e}"))
}

fn path_cstring(p: &Path) -> CString {
    let canonical = p
        .canonicalize()
        .unwrap_or_else(|e| panic!("cannot resolve path {}: {e}", p.display()));
    cstring(&canonical.to_string_lossy())
}

/// Sniffs a kernel image's format from its own magic bytes so `--format` can be omitted
/// for the common cases (a real distro bzImage or a plain ELF vmlinux).
fn detect_kernel_format(path: &Path) -> u32 {
    let data = std::fs::read(path)
        .unwrap_or_else(|e| panic!("cannot read kernel {}: {e}", path.display()));

    if data.len() >= 4 && &data[0..4] == b"\x7fELF" {
        return KERNEL_FORMAT_ELF;
    }
    // Linux boot protocol: 'HdrS' magic at offset 0x202, boot sector signature 0xAA55 at 0x1FE.
    if data.len() >= 0x206 && &data[0x202..0x206] == b"HdrS" {
        return KERNEL_FORMAT_BZIMAGE;
    }

    KERNEL_FORMAT_RAW
}

struct Args {
    kernel: PathBuf,
    format: Option<u32>,
    initrd: Option<PathBuf>,
    cmdline: Option<String>,
    disk: Option<PathBuf>,
    attach_disk: Option<PathBuf>,
    network: bool,
    /// (cidr, action) pairs in the order given on the command line, applied
    /// in that order via repeated `--allow-cidr`/`--deny-cidr` flags.
    egress_rules: Vec<(String, u32)>,
    /// (hostname pattern, action) pairs, applied in order via repeated
    /// `--allow-host`/`--deny-host` flags. See `krun_add_net_egress_host_rule`.
    host_egress_rules: Vec<(String, u32)>,
    /// Port on the virtual gateway to hairpin to host loopback, set via
    /// `--gateway-proxy-port`. See `krun_set_net_gateway_proxy_port`.
    gateway_proxy_port: Option<u16>,
    /// (tag, host path) pairs, added in order via repeated `--virtiofs
    /// tag=path`. See `krun_add_virtiofs`.
    virtiofs: Vec<(String, PathBuf)>,
    vcpus: u8,
    ram_mib: u32,
    /// Guest-relative path to the executable to run as the workload, set via
    /// `--exec`. Without it the VM just boots whatever the disk/kernel's own
    /// default entrypoint is, as before.
    exec: Option<String>,
    /// Extra argv entries for `exec`, appended in order via repeated `--arg`.
    exec_args: Vec<String>,
}

fn print_usage() {
    eprintln!(
        "Usage: krun-bin.exe --kernel <path> [--format raw|elf|bzimage] [--initrd <path>] \
         [--cmdline <string>] [--disk <path>] [--attach-disk <path>] [--network] \
         [--allow-cidr <cidr>]... [--deny-cidr <cidr>]... [--vcpus N] [--mem MiB]\n\n\
         --disk attaches a virtio-blk disk and remounts it as the final root.\n\
         --attach-disk only attaches a virtio-blk disk, useful for Alpine boot media.\n\
         --network adds a virtio-net device backed by an in-process userspace NAT (DHCP, \
         outbound TCP/UDP/ICMP; no driver install or admin rights needed) and tells the guest \
         to DHCP-configure it.\n\
         --allow-cidr/--deny-cidr (repeatable, require --network) restrict which destinations \
         the guest can reach. A deny match always wins; adding at least one --allow-cidr \
         switches from default-allow (only denied destinations are blocked) to default-deny \
         (only allowed destinations, minus any denied, are reachable). With neither flag, \
         every destination is reachable.\n\
         --allow-host/--deny-host <pattern> (repeatable, require --network) restrict TCP \
         connections to port 443 by the hostname the guest's TLS ClientHello presents (SNI), \
         independent of --allow-cidr/--deny-cidr and better suited to CDN-backed services with \
         no stable IP range -- e.g. --allow-host api.github.com --allow-host api.anthropic.com. \
         <pattern> is a lowercase hostname or a \"*.\" wildcard suffix (subdomains only). Same \
         default-allow/default-deny convention as --allow-cidr; a ClientHello with no SNI, or \
         non-TLS traffic on port 443, is denied whenever any --allow-host/--deny-host is given.\n\
         --gateway-proxy-port <port> (requires --network) hairpins a guest connection to the \
         virtual gateway on <port> to this same port on the host's own loopback -- lets the \
         guest reach a host-side proxy without knowing the host's real address. Any other \
         connection to the gateway is refused.\n\
         --virtiofs <tag>=<path> (repeatable) exposes host directory <path> to the guest as a \
         virtio-fs device named <tag>; the guest must still mount it itself (mount -t virtiofs \
         <tag> <mountpoint>).\n\
         --exec <path> runs <path> (guest-relative) as the workload instead of the disk's own \
         default entrypoint; --arg <value> (repeatable) appends to its argv. The guest process's \
         environment is auto-collected from this process's own environment (envp=NULL), so \
         whatever env krun-bin.exe itself was launched with is what the workload sees.\n\n\
         With no arguments, boots the bundled WHP smoke-test payload (payload.bin)."
    );
}

fn parse_args() -> Option<Args> {
    let mut kernel: Option<PathBuf> = None;
    let mut format: Option<u32> = None;
    let mut initrd: Option<PathBuf> = None;
    let mut cmdline: Option<String> = None;
    let mut disk: Option<PathBuf> = None;
    let mut attach_disk: Option<PathBuf> = None;
    let mut network = false;
    let mut egress_rules: Vec<(String, u32)> = Vec::new();
    let mut host_egress_rules: Vec<(String, u32)> = Vec::new();
    let mut gateway_proxy_port: Option<u16> = None;
    let mut virtiofs: Vec<(String, PathBuf)> = Vec::new();
    let mut vcpus: u8 = 1;
    let mut ram_mib: u32 = 512;
    let mut exec: Option<String> = None;
    let mut exec_args: Vec<String> = Vec::new();

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut next = || {
            it.next()
                .unwrap_or_else(|| panic!("{arg} requires a value"))
        };
        match arg.as_str() {
            "--kernel" => kernel = Some(PathBuf::from(next())),
            "--format" => {
                format = Some(match next().as_str() {
                    "raw" => KERNEL_FORMAT_RAW,
                    "elf" => KERNEL_FORMAT_ELF,
                    "bzimage" => KERNEL_FORMAT_BZIMAGE,
                    other => panic!("unknown --format {other} (expected raw|elf|bzimage)"),
                })
            }
            "--initrd" => initrd = Some(PathBuf::from(next())),
            "--cmdline" => cmdline = Some(next()),
            "--disk" => disk = Some(PathBuf::from(next())),
            "--attach-disk" => attach_disk = Some(PathBuf::from(next())),
            "--network" => network = true,
            "--allow-cidr" => egress_rules.push((next(), KRUN_EGRESS_ALLOW)),
            "--deny-cidr" => egress_rules.push((next(), KRUN_EGRESS_DENY)),
            "--allow-host" => host_egress_rules.push((next(), KRUN_EGRESS_ALLOW)),
            "--deny-host" => host_egress_rules.push((next(), KRUN_EGRESS_DENY)),
            "--gateway-proxy-port" => {
                gateway_proxy_port = Some(next().parse().expect("--gateway-proxy-port must be a port number"))
            }
            "--virtiofs" => {
                let spec = next();
                let (tag, path) = spec
                    .split_once('=')
                    .unwrap_or_else(|| panic!("--virtiofs must be <tag>=<path>, got {spec:?}"));
                virtiofs.push((tag.to_string(), PathBuf::from(path)));
            }
            "--vcpus" => vcpus = next().parse().expect("--vcpus must be a number"),
            "--mem" => ram_mib = next().parse().expect("--mem must be a number (MiB)"),
            "--exec" => exec = Some(next()),
            "--arg" => exec_args.push(next()),
            "-h" | "--help" => {
                print_usage();
                return None;
            }
            other => panic!("unknown argument: {other}"),
        }
    }

    let kernel = kernel?;
    if !egress_rules.is_empty() && !network {
        panic!("--allow-cidr/--deny-cidr require --network");
    }
    if !host_egress_rules.is_empty() && !network {
        panic!("--allow-host/--deny-host require --network");
    }
    if gateway_proxy_port.is_some() && !network {
        panic!("--gateway-proxy-port requires --network");
    }
    if !exec_args.is_empty() && exec.is_none() {
        panic!("--arg requires --exec");
    }
    Some(Args {
        kernel,
        format,
        initrd,
        cmdline,
        disk,
        attach_disk,
        network,
        egress_rules,
        host_egress_rules,
        gateway_proxy_port,
        virtiofs,
        vcpus,
        ram_mib,
        exec,
        exec_args,
    })
}

fn main() {
    #[cfg(windows)]
    unsafe {
        if windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
            Some(console_ctrl_handler),
            1,
        ) == 0
        {
            eprintln!(
                "[*] Warning: SetConsoleCtrlHandler failed, Ctrl+C/close won't flush disks first"
            );
        }

        // Set console output code page to UTF-8 (65001) to correctly render guest output
        if windows_sys::Win32::System::Console::SetConsoleOutputCP(65001) == 0 {
            eprintln!("[*] Warning: SetConsoleOutputCP(65001) failed");
        }
        windows_sys::Win32::System::Console::SetConsoleCP(65001);
    }

    // WARN by default: DHCP/TCP/egress info!-level logging in usernat.rs is
    // useful for debugging networking, but shares this same console with
    // the guest's own interactive output (its serial TTY), so at INFO it
    // interleaves multiple log lines into every connection the guest opens.
    // Set RUST_LOG=info (or trace) to bring it back when actually debugging.
    unsafe {
        krun_init_log(
            KRUN_LOG_TARGET_DEFAULT,
            KRUN_LOG_LEVEL_WARN,
            KRUN_LOG_STYLE_AUTO,
            0,
        );
    }

    let args = match parse_args() {
        Some(args) => args,
        None => {
            // Fall back to the bundled WHP smoke-test payload for backward compatibility
            // with the original no-argument invocation.
            let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
            let payload = workspace_root.join("payload.bin");
            if !payload.exists() {
                print_usage();
                std::process::exit(1);
            }
            Args {
                kernel: payload,
                format: Some(KERNEL_FORMAT_RAW),
                initrd: None,
                cmdline: None,
                disk: None,
                attach_disk: None,
                network: false,
                egress_rules: Vec::new(),
                host_egress_rules: Vec::new(),
                gateway_proxy_port: None,
                virtiofs: Vec::new(),
                vcpus: 1,
                ram_mib: 256,
                exec: None,
                exec_args: Vec::new(),
            }
        }
    };

    println!("[*] Creating WHP microVM context...");
    let ctx_ret = unsafe { krun_create_ctx() };
    check(ctx_ret, "krun_create_ctx");
    let ctx_id = ctx_ret as u32;
    println!("[*] Context ID: {}", ctx_id);
    #[cfg(windows)]
    ACTIVE_CTX_ID.store(ctx_id, Ordering::Release);

    // The default kernel cmdline this whole VM boots with (baked into vmm's
    // `DEFAULT_KERNEL_CMDLINE`, not something krun-bin controls) already
    // says `console=hvc0 console=ttyS0`, expecting a virtio-console device
    // to exist at hvc0. Without ever attaching one, the guest kernel spends
    // its boot probing a device that was never registered -- producing no
    // console output at all, not even early boot messages, regardless of
    // --exec/--disk/--network. This wires hvc0 to this process's own
    // stdio, same as legacy ttyS0 already defaults to when unconfigured
    // (see vmm's builder.rs), so the platform's own intended default
    // actually works.
    {
        use windows_sys::Win32::System::Console::{
            GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        let (input, output, err) = unsafe {
            (
                GetStdHandle(STD_INPUT_HANDLE),
                GetStdHandle(STD_OUTPUT_HANDLE),
                GetStdHandle(STD_ERROR_HANDLE),
            )
        };
        check(
            unsafe {
                krun_add_virtio_console_default(
                    ctx_id,
                    input as *mut c_void,
                    output as *mut c_void,
                    err as *mut c_void,
                )
            },
            "krun_add_virtio_console_default",
        );
    }

    println!(
        "[*] Setting {} vCPU(s), {} MiB RAM...",
        args.vcpus, args.ram_mib
    );
    check(
        unsafe { krun_set_vm_config(ctx_id, args.vcpus, args.ram_mib) },
        "krun_set_vm_config",
    );

    let format = args.format.unwrap_or_else(|| detect_kernel_format(&args.kernel));
    println!(
        "[*] Kernel: {} (format={})",
        args.kernel.display(),
        format
    );

    let kernel_c = path_cstring(&args.kernel);
    let initrd_c = args.initrd.as_deref().map(path_cstring);
    let cmdline_c = args.cmdline.as_deref().map(cstring);

    if let Some(initrd) = &args.initrd {
        println!("[*] Initrd: {}", initrd.display());
    }
    if let Some(cmdline) = &args.cmdline {
        println!("[*] Cmdline: {cmdline}");
    }

    check(
        unsafe {
            krun_set_kernel(
                ctx_id,
                kernel_c.as_ptr(),
                format,
                initrd_c.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
                cmdline_c.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            )
        },
        "krun_set_kernel",
    );

    if let Some(disk) = &args.disk {
        println!("[*] Disk: {} (root, /dev/vda)", disk.display());
        let disk_c = path_cstring(disk);
        let block_id = cstring("vda");
        check(
            unsafe { krun_add_disk(ctx_id, block_id.as_ptr(), disk_c.as_ptr(), false) },
            "krun_add_disk",
        );

        let device = cstring("/dev/vda");
        check(
            unsafe { krun_set_root_disk_remount(ctx_id, device.as_ptr(), ptr::null(), ptr::null()) },
            "krun_set_root_disk_remount",
        );
    }

    if let Some(disk) = &args.attach_disk {
        println!("[*] Disk: {} (attached, /dev/vda)", disk.display());
        let disk_c = path_cstring(disk);
        let block_id = cstring("vda");
        check(
            unsafe { krun_add_disk(ctx_id, block_id.as_ptr(), disk_c.as_ptr(), true) },
            "krun_add_disk",
        );
    }

    for (tag, path) in &args.virtiofs {
        println!("[*] Virtiofs: {} -> {}", path.display(), tag);
        let tag_c = cstring(tag);
        let path_c = path_cstring(path);
        check(
            unsafe { krun_add_virtiofs(ctx_id, tag_c.as_ptr(), path_c.as_ptr()) },
            "krun_add_virtiofs",
        );
    }

    if args.network {
        println!("[*] Network: usernat (DHCP, outbound TCP/UDP/ICMP)");
        for (cidr, action) in &args.egress_rules {
            let verb = if *action == KRUN_EGRESS_ALLOW { "allow" } else { "deny" };
            println!("[*] Egress rule: {verb} {cidr}");
            let cidr_c = cstring(cidr);
            check(
                unsafe { krun_add_net_egress_rule(ctx_id, cidr_c.as_ptr(), *action) },
                "krun_add_net_egress_rule",
            );
        }
        for (host, action) in &args.host_egress_rules {
            let verb = if *action == KRUN_EGRESS_ALLOW { "allow" } else { "deny" };
            println!("[*] Egress host rule: {verb} {host}");
            let host_c = cstring(host);
            check(
                unsafe { krun_add_net_egress_host_rule(ctx_id, host_c.as_ptr(), *action) },
                "krun_add_net_egress_host_rule",
            );
        }
        if let Some(port) = args.gateway_proxy_port {
            println!("[*] Gateway proxy port: {port} -> host loopback:{port}");
            check(
                unsafe { krun_set_net_gateway_proxy_port(ctx_id, port) },
                "krun_set_net_gateway_proxy_port",
            );
        }
        // Locally-administered MAC (02:...), fixed since only one guest NIC exists per VM.
        let mac: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        check(
            unsafe {
                krun_add_net_usernat(ctx_id, mac.as_ptr(), 0, NET_FLAG_DHCP_CLIENT)
            },
            "krun_add_net_usernat",
        );
    }

    if let Some(exec_path) = &args.exec {
        println!("[*] Exec: {} {:?}", exec_path, args.exec_args);
        let exec_c = cstring(exec_path);
        // argv[0] is the program itself, same convention as execve(2).
        let argv_cstrings: Vec<CString> = std::iter::once(exec_path.as_str())
            .chain(args.exec_args.iter().map(String::as_str))
            .map(cstring)
            .collect();
        let mut argv_ptrs: Vec<*const i8> =
            argv_cstrings.iter().map(|c| c.as_ptr()).collect();
        argv_ptrs.push(ptr::null());
        check(
            // envp=NULL: libkrun auto-collects this process's own environment
            // for the guest workload, so whatever spawned krun-bin.exe with a
            // given env is what the workload sees -- no separate passthrough
            // mechanism needed.
            unsafe { krun_set_exec(ctx_id, exec_c.as_ptr(), argv_ptrs.as_ptr(), ptr::null()) },
            "krun_set_exec",
        );
    }

    println!("[*] Starting VM...");
    let ret = unsafe { krun_start_enter(ctx_id) };
    println!("[*] VM exited with code: {}", ret);
}
