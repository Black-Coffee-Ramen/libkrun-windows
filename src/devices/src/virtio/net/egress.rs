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
//! rules.
//!
//! A hostname *allowlist* (`allow_hosts`) is meant as a closed egress
//! boundary. Only TCP port 443 carries a usable plaintext SNI, so every
//! other flow -- non-443 TCP, all UDP (QUIC on UDP/443 included), ICMP --
//! is un-inspectable and, left alone, would be a way around `--allow-host`.
//! When a hostname allowlist is configured those flows therefore go through
//! [`EgressPolicy::is_allowed_without_hostname`], which denies anything not
//! covered by an explicit CIDR `allow` rule instead of default-allowing it.
//! With no hostname allowlist that method is identical to
//! [`EgressPolicy::is_allowed`], so IP/CIDR-only setups are unaffected.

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

/// The one canonical form for a hostname, used everywhere egress compares
/// them: the SNI from a ClientHello, the `--allow-host`/`--deny-host`
/// patterns, and the DNS-binding cache keys (`super::dnscache`). Lowercases
/// ASCII and strips a single trailing dot (the DNS root label -- never
/// present in a real SNI, but a guest could send one, and a DNS question
/// name is decoded without it). Keeping this in one place is what prevents
/// the SNI parser, the policy, and the DNS cache from disagreeing on
/// whether two spellings of a name are the same name.
pub fn normalize_host(h: &str) -> String {
    h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase()
}

/// One hostname rule: either an exact match (`"api.github.com"`) or a
/// leading-wildcard suffix match (`"*.github.com"`, matching any subdomain
/// but not the bare domain itself -- add both explicitly if that's needed).
/// Matching is case-insensitive; both the pattern and the host being checked
/// are normalized first.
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

    /// Whether an explicit `deny` CIDR rule blocks `ip`. A deny match always
    /// wins, regardless of any allow rule or hostname policy.
    pub fn is_denied(&self, ip: Ipv4Addr) -> bool {
        self.deny.iter().any(|c| c.contains(ip))
    }

    pub fn is_allowed(&self, ip: Ipv4Addr) -> bool {
        if self.is_denied(ip) {
            return false;
        }
        self.allow.is_empty() || self.allow.iter().any(|c| c.contains(ip))
    }

    /// Egress verdict for a flow that carries no hostname this policy can
    /// check: non-443 TCP, any UDP (QUIC on UDP/443 included), ICMP. `deny`
    /// still wins and an explicit `allow` CIDR still permits the
    /// destination. The single difference from [`is_allowed`] is the
    /// empty-`allow` case: once a hostname allowlist exists it is a closed
    /// boundary, so a flow that can't be matched against it and isn't
    /// covered by any CIDR `allow` rule is denied rather than
    /// default-allowed -- otherwise a guest could sidestep `--allow-host`
    /// entirely via port 80, an arbitrary TCP port, or UDP. With no
    /// hostname allowlist this is exactly [`is_allowed`].
    pub fn is_allowed_without_hostname(&self, ip: Ipv4Addr) -> bool {
        if self.is_denied(ip) {
            return false;
        }
        if !self.allow.is_empty() {
            return self.allow.iter().any(|c| c.contains(ip));
        }
        !self.has_hostname_allowlist()
    }

    /// Whether any hostname rule is configured at all -- callers use this to
    /// decide whether a port-443 flow needs to wait for its SNI before a
    /// decision can be made, or can just fall back to the IP-based decision
    /// above (unchanged, zero-cost path for setups with no hostname rules).
    pub fn has_hostname_rules(&self) -> bool {
        !self.allow_hosts.is_empty() || !self.deny_hosts.is_empty()
    }

    /// Whether a hostname *allowlist* (not merely a deny list) is configured.
    /// This is what turns egress into a closed boundary: a non-empty
    /// `allow_hosts` means "only these names", an intent that has to extend
    /// to un-inspectable flows or it is trivially bypassable. A bare
    /// `deny_hosts` list keeps the default-allow model (there is nothing to
    /// match a non-443 flow against without SNI/IP binding, which this
    /// increment does not implement), so it does not trip this.
    pub fn has_hostname_allowlist(&self) -> bool {
        !self.allow_hosts.is_empty()
    }

    pub fn is_hostname_allowed(&self, host: &str) -> bool {
        let host = normalize_host(host);
        let matches = |p: &String| host_matches(&normalize_host(p), &host);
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

    #[test]
    fn normalize_host_lowercases_and_strips_one_trailing_dot() {
        assert_eq!(normalize_host("API.GitHub.COM"), "api.github.com");
        assert_eq!(normalize_host("api.github.com."), "api.github.com");
        assert_eq!(normalize_host("api.github.com"), "api.github.com");
        // only one trailing dot is a root label; a doubled dot is left as-is
        // (it will simply never match a real name).
        assert_eq!(normalize_host("api.github.com.."), "api.github.com.");
    }

    #[test]
    fn hostname_match_is_trailing_dot_insensitive() {
        let policy = EgressPolicy::new(vec![], vec![], vec!["api.github.com".into()], vec![]);
        assert!(policy.is_hostname_allowed("api.github.com."));
        let dotted = EgressPolicy::new(vec![], vec![], vec!["api.github.com.".into()], vec![]);
        assert!(dotted.is_hostname_allowed("api.github.com"));
    }

    // --- un-inspectable flows (non-443 TCP, UDP, ICMP) ---

    #[test]
    fn without_hostname_policy_uninspectable_matches_is_allowed() {
        // No hostname allowlist: is_allowed_without_hostname must behave
        // exactly like is_allowed so IP/CIDR-only setups don't change.
        let open = EgressPolicy::default();
        assert!(open.is_allowed_without_hostname(Ipv4Addr::new(203, 0, 113, 5)));

        let deny = EgressPolicy::new(
            vec![],
            vec![Cidr::parse("203.0.113.0/24").unwrap()],
            vec![],
            vec![],
        );
        assert!(!deny.is_allowed_without_hostname(Ipv4Addr::new(203, 0, 113, 5)));
        assert!(deny.is_allowed_without_hostname(Ipv4Addr::new(198, 51, 100, 1)));

        let allow = EgressPolicy::new(
            vec![Cidr::parse("10.0.0.0/8").unwrap()],
            vec![],
            vec![],
            vec![],
        );
        assert!(allow.is_allowed_without_hostname(Ipv4Addr::new(10, 1, 2, 3)));
        assert!(!allow.is_allowed_without_hostname(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn hostname_allowlist_denies_uninspectable_flows_by_default() {
        // The e2e policy shape: --allow-host only, no CIDR rules. Port 80,
        // an odd TCP port, UDP, QUIC on UDP/443 -- all reach this check with
        // some destination IP and must be denied.
        let policy = EgressPolicy::new(
            vec![],
            vec![],
            vec!["api.github.com".into(), "api.anthropic.com".into()],
            vec![],
        );
        assert!(policy.has_hostname_allowlist());
        assert!(!policy.is_allowed_without_hostname(Ipv4Addr::new(140, 82, 112, 3)));
        assert!(!policy.is_allowed_without_hostname(Ipv4Addr::new(1, 1, 1, 1)));
        // is_allowed (the 443/SNI-less path) is unchanged and still
        // default-allow -- the tightening is only on the un-inspectable path.
        assert!(policy.is_allowed(Ipv4Addr::new(140, 82, 112, 3)));
    }

    #[test]
    fn hostname_allowlist_still_honors_explicit_cidr_allow() {
        // A deliberately configured CIDR allowance must keep working for
        // un-inspectable flows even while a hostname allowlist is active.
        let policy = EgressPolicy::new(
            vec![Cidr::parse("192.0.2.0/24").unwrap()],
            vec![],
            vec!["api.github.com".into()],
            vec![],
        );
        assert!(policy.is_allowed_without_hostname(Ipv4Addr::new(192, 0, 2, 10)));
        assert!(!policy.is_allowed_without_hostname(Ipv4Addr::new(203, 0, 113, 10)));
    }

    #[test]
    fn hostname_allowlist_cidr_deny_still_wins_for_uninspectable() {
        let policy = EgressPolicy::new(
            vec![Cidr::parse("192.0.2.0/24").unwrap()],
            vec![Cidr::parse("192.0.2.66/32").unwrap()],
            vec!["api.github.com".into()],
            vec![],
        );
        assert!(policy.is_allowed_without_hostname(Ipv4Addr::new(192, 0, 2, 10)));
        assert!(!policy.is_allowed_without_hostname(Ipv4Addr::new(192, 0, 2, 66)));
    }

    #[test]
    fn bare_hostname_denylist_does_not_close_uninspectable_flows() {
        // Only --deny-host, no allow list: default-allow intent is kept for
        // un-inspectable flows (see has_hostname_allowlist doc).
        let policy = EgressPolicy::new(vec![], vec![], vec![], vec!["evil.example".into()]);
        assert!(policy.has_hostname_rules());
        assert!(!policy.has_hostname_allowlist());
        assert!(policy.is_allowed_without_hostname(Ipv4Addr::new(203, 0, 113, 9)));
    }

    #[test]
    fn is_denied_reports_explicit_deny_matches() {
        let policy = EgressPolicy::new(
            vec![],
            vec![Cidr::parse("100.64.0.0/10").unwrap()],
            vec![],
            vec![],
        );
        assert!(policy.is_denied(Ipv4Addr::new(100, 64, 1, 1)));
        assert!(!policy.is_denied(Ipv4Addr::new(8, 8, 8, 8)));
    }
}
