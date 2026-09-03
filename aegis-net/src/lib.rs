//! AEGIS-specific virtio-net functionality (Windows userspace NAT, egress
//! filtering, SNI-based hostname rules, DNS response shaping, ICMP).
//!
//! This crate has no upstream libkrun lineage. It implements `krun-devices`'
//! `NetBackend` trait (see `devices::virtio::net::backend`) and is wired in
//! by `krun-libkrun` (`src/libkrun/src/lib.rs`); `krun-devices` itself does
//! not depend on this crate.

#[macro_use]
extern crate log;

pub mod egress;
pub mod sni;
pub mod dnscache;
pub mod icmp_win;
pub mod usernat;
