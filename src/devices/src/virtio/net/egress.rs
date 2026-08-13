// Copyright 2026 Red Hat, Inc.
// SPDX-License-Identifier: Apache-2.0

//! IP/CIDR-based egress filtering for the userspace NAT backend (Windows).
//!
//! Enforced entirely on the host side, before a new flow's real socket is
//! created: the guest has no way to see or bypass this, since all of its
//! traffic already has to pass through `usernat.rs` to reach anything.
//!
//! Filtering is IP/CIDR-only. SNI/hostname-based filtering (parsing the TLS
//! ClientHello to filter by the name a client actually asked for, rather
//! than whatever IP that name happened to resolve to) is a real, more
//! precise feature, but adds real complexity -- not implemented here.

use std::net::Ipv4Addr;

/// An IPv4 network in CIDR notation (`a.b.c.d/n`).
#[derive(Clone, Copy, Debug)]
pub struct Cidr {
    network: Ipv4Addr,
    prefix_len: u32,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (addr, len) = s
            .split_once('/')
            .ok_or_else(|| format!("{s:?}: expected CIDR notation (a.b.c.d/n)"))?;
        let network: Ipv4Addr = addr
            .parse()
            .map_err(|e| format!("{s:?}: invalid IPv4 address: {e}"))?;
        let prefix_len: u32 = len
            .parse()
            .map_err(|e| format!("{s:?}: invalid prefix length: {e}"))?;
        if prefix_len > 32 {
            return Err(format!("{s:?}: prefix length must be 0-32"));
        }
        Ok(Cidr { network, prefix_len })
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        if self.prefix_len == 0 {
            return true;
        }
        let mask = u32::MAX << (32 - self.prefix_len);
        (u32::from(ip) & mask) == (u32::from(self.network) & mask)
    }
}

/// Destination allow/deny rules for outbound guest connections.
///
/// An explicit `deny` match always wins. An empty `allow` list means "no
/// allowlist configured": everything not denied is allowed (a default-allow
/// blocklist, suitable for experimentation/observability). A non-empty
/// `allow` list switches to default-deny: only destinations matching it
/// (and not also matching `deny`) are permitted -- the model to use when
/// this is meant as a real sandbox boundary. With both lists empty
/// (the default), every destination is allowed, identical to the behavior
/// before this policy existed.
#[derive(Clone, Debug, Default)]
pub struct EgressPolicy {
    allow: Vec<Cidr>,
    deny: Vec<Cidr>,
}

impl EgressPolicy {
    pub fn new(allow: Vec<Cidr>, deny: Vec<Cidr>) -> Self {
        EgressPolicy { allow, deny }
    }

    pub fn is_allowed(&self, ip: Ipv4Addr) -> bool {
        if self.deny.iter().any(|c| c.contains(ip)) {
            return false;
        }
        self.allow.is_empty() || self.allow.iter().any(|c| c.contains(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_allows_everything() {
        let policy = EgressPolicy::default();
        assert!(policy.is_allowed(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(policy.is_allowed(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn deny_only_blocks_matches() {
        let deny = vec![Cidr::parse("1.1.1.1/32").unwrap()];
        let policy = EgressPolicy::new(vec![], deny);
        assert!(!policy.is_allowed(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(policy.is_allowed(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn allow_switches_to_default_deny() {
        let allow = vec![Cidr::parse("10.0.0.0/8").unwrap()];
        let policy = EgressPolicy::new(allow, vec![]);
        assert!(policy.is_allowed(Ipv4Addr::new(10, 1, 2, 3)));
        assert!(!policy.is_allowed(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn deny_wins_within_an_allowed_range() {
        let allow = vec![Cidr::parse("10.0.0.0/8").unwrap()];
        let deny = vec![Cidr::parse("10.1.2.3/32").unwrap()];
        let policy = EgressPolicy::new(allow, deny);
        assert!(policy.is_allowed(Ipv4Addr::new(10, 9, 9, 9)));
        assert!(!policy.is_allowed(Ipv4Addr::new(10, 1, 2, 3)));
    }
}
