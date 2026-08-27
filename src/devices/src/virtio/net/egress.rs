// Copyright 2026 Red Hat, Inc.
// SPDX-License-Identifier: Apache-2.0

//! IP/CIDR and hostname-based egress filtering for the userspace NAT backend
//! (Windows).
//!
//! Enforced entirely on the host side, before a new flow's real socket is
//! created: the guest has no way to see or bypass this, since all of its
//! traffic already has to pass through `usernat.rs` to reach anything.
//!
//! IP/CIDR rules are checked immediately, at SYN time, for every protocol.
//! Hostname rules exist because CDN-backed services (github.com,
//! anthropic.com, ...) don't have a stable IP set a CIDR allowlist could
//! pin to -- they're checked against the SNI extension of a port-443 flow's
//! TLS ClientHello instead (see `sni.rs`), which `usernat.rs` has to buffer
//! the guest's initial bytes for before it can decide. They're a separate,
//! additive dimension: an outbound connection can be denied by either set of
//! rules, and CIDR rules still apply as normal to everything that isn't a
//! port-443 TCP flow (DNS, ICMP, other TCP ports).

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

/// One hostname rule: either an exact match (`"api.github.com"`) or a
/// leading-wildcard suffix match (`"*.github.com"`, matching any subdomain
/// but not the bare domain itself -- add both explicitly if that's needed).
/// Matching is case-insensitive; both the pattern and the host being checked
/// are lowercased first.
fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => host.ends_with(suffix) && host.len() > suffix.len() && host.as_bytes()[host.len() - suffix.len() - 1] == b'.',
        None => host == pattern,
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
///
/// `allow_hosts`/`deny_hosts` follow the identical convention, one level up
/// the stack (hostname rather than IP), and are independent of the CIDR
/// lists: a hostname allowlist doesn't make CIDR rules default-deny, and
/// vice versa.
#[derive(Clone, Debug, Default)]
pub struct EgressPolicy {
    allow: Vec<Cidr>,
    deny: Vec<Cidr>,
    allow_hosts: Vec<String>,
    deny_hosts: Vec<String>,
}

impl EgressPolicy {
    pub fn new(allow: Vec<Cidr>, deny: Vec<Cidr>, allow_hosts: Vec<String>, deny_hosts: Vec<String>) -> Self {
        EgressPolicy {
            allow,
            deny,
            allow_hosts,
            deny_hosts,
        }
    }

    pub fn is_allowed(&self, ip: Ipv4Addr) -> bool {
        if self.deny.iter().any(|c| c.contains(ip)) {
            return false;
        }
        self.allow.is_empty() || self.allow.iter().any(|c| c.contains(ip))
    }

    /// Whether any hostname rule is configured at all -- callers use this to
    /// decide whether a port-443 flow needs to wait for its SNI before a
    /// decision can be made, or can just fall back to the IP-based decision
    /// above (unchanged, zero-cost path for setups with no hostname rules).
    pub fn has_hostname_rules(&self) -> bool {
        !self.allow_hosts.is_empty() || !self.deny_hosts.is_empty()
    }

    pub fn is_hostname_allowed(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        let matches = |p: &String| host_matches(&p.to_ascii_lowercase(), &host);
        if self.deny_hosts.iter().any(matches) {
            return false;
        }
        self.allow_hosts.is_empty() || self.allow_hosts.iter().any(matches)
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
        let policy = EgressPolicy::new(vec![], deny, vec![], vec![]);
        assert!(!policy.is_allowed(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(policy.is_allowed(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn allow_switches_to_default_deny() {
        let allow = vec![Cidr::parse("10.0.0.0/8").unwrap()];
        let policy = EgressPolicy::new(allow, vec![], vec![], vec![]);
        assert!(policy.is_allowed(Ipv4Addr::new(10, 1, 2, 3)));
        assert!(!policy.is_allowed(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn deny_wins_within_an_allowed_range() {
        let allow = vec![Cidr::parse("10.0.0.0/8").unwrap()];
        let deny = vec![Cidr::parse("10.1.2.3/32").unwrap()];
        let policy = EgressPolicy::new(allow, deny, vec![], vec![]);
        assert!(policy.is_allowed(Ipv4Addr::new(10, 9, 9, 9)));
        assert!(!policy.is_allowed(Ipv4Addr::new(10, 1, 2, 3)));
    }

    #[test]
    fn default_has_no_hostname_rules() {
        assert!(!EgressPolicy::default().has_hostname_rules());
    }

    #[test]
    fn hostname_allowlist_is_default_deny() {
        let policy = EgressPolicy::new(
            vec![],
            vec![],
            vec!["api.github.com".into(), "api.anthropic.com".into()],
            vec![],
        );
        assert!(policy.has_hostname_rules());
        assert!(policy.is_hostname_allowed("api.github.com"));
        assert!(policy.is_hostname_allowed("api.anthropic.com"));
        assert!(!policy.is_hostname_allowed("example.com"));
    }

    #[test]
    fn hostname_wildcard_matches_subdomains_only() {
        let policy = EgressPolicy::new(vec![], vec![], vec!["*.github.com".into()], vec![]);
        assert!(policy.is_hostname_allowed("api.github.com"));
        assert!(policy.is_hostname_allowed("raw.githubusercontent.com.github.com"));
        assert!(!policy.is_hostname_allowed("github.com"));
        assert!(!policy.is_hostname_allowed("notgithub.com"));
    }

    #[test]
    fn hostname_deny_wins_within_an_allowed_wildcard() {
        let policy = EgressPolicy::new(
            vec![],
            vec![],
            vec!["*.github.com".into()],
            vec!["evil.github.com".into()],
        );
        assert!(policy.is_hostname_allowed("api.github.com"));
        assert!(!policy.is_hostname_allowed("evil.github.com"));
    }

    #[test]
    fn hostname_matching_is_case_insensitive() {
        let policy = EgressPolicy::new(vec![], vec![], vec!["API.GitHub.com".into()], vec![]);
        assert!(policy.is_hostname_allowed("api.github.com"));
    }
}
