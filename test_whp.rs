use krun_whp;

fn main() {
    match krun_whp::check_hypervisor() {
        Ok(()) => println!("WHP hypervisor is available!"),
        Err(e) => println!("WHP error: {:?}", e),
    }
}
