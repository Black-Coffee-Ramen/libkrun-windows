use std::ffi::CString;
use std::path::PathBuf;
use std::ptr;

#[link(name = "krun.dll")]
extern "C" {
    fn krun_create_ctx() -> i32;
    fn krun_set_vm_config(ctx_id: u32, num_vcpus: u8, ram_mib: u32) -> i32;
    fn krun_set_kernel(
        ctx_id: u32,
        kernel_path: *const i8,
        kernel_format: u32,
        initramfs_path: *const i8,
        cmdline: *const i8,
    ) -> i32;
    fn krun_start_enter(ctx_id: u32) -> i32;
}

fn check(ret: i32, operation: &str) {
    if ret < 0 {
        panic!("{operation} failed with libkrun error {ret}");
    }
}

fn main() {
    println!("[*] Creating WHP microVM context...");
    let ctx_ret = unsafe { krun_create_ctx() };
    check(ctx_ret, "krun_create_ctx");
    let ctx_id = ctx_ret as u32;
    println!("[*] Context ID: {}", ctx_id);

    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");

    // Use the enhanced payload
    let kernel_path = workspace_root.join("payload.bin").canonicalize().unwrap();
    let kernel = CString::new(kernel_path.to_string_lossy().as_ref()).unwrap();

    println!("[*] Setting 1 vCPU, 256 MB RAM...");
    check(unsafe { krun_set_vm_config(ctx_id, 1, 256) }, "krun_set_vm_config");

    println!("[*] Setting kernel: {:?}", kernel);
    check(
        unsafe { krun_set_kernel(ctx_id, kernel.as_ptr(), 0, ptr::null(), ptr::null()) },
        "krun_set_kernel",
    );

    println!("[*] Starting VM - you should see: 'Hello from libkrun on Windows!'");
    let ret = unsafe { krun_start_enter(ctx_id) };
    println!("[*] VM exited with code: {}", ret);
}
