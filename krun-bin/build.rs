use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let workspace_dir = manifest_dir.parent().unwrap();
    let profile = env::var("PROFILE").unwrap();
    let target_dir = workspace_dir.join("target").join(profile);

    println!("cargo:rustc-link-search=native={}", target_dir.display());
    println!(
        "cargo:rustc-link-search=native={}",
        target_dir.join("deps").display()
    );
}
