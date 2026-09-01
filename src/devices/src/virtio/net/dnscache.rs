// Copyright 2026 Red Hat, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Hostname -> resolved-IPv4 binding cache for the userspace NAT backend
//! (Windows), used to close the SNI/destination-IP mismatch bypass.
//!
//! `usernat` already gates a port-443 flow on the hostname its TLS
//! ClientHello presents (SNI). On its own that is not enough: a guest can
//! `connect(attacker_ip:443)` and still send `SNI = api.github.com`, and if
//! that name is allowed the flow was approved and then wired to the
//! guest-chosen `attacker_ip`. The SNI string alone proved nothing about
//! where the bytes were actually going.
//!
//! This module records, for every DNS response the NAT engine relays back
//! from the resolver it handed the guest via DHCP, the `A` records it
//! contained keyed by the question name. `usernat::resolve_pending` then
//! requires the flow's destination IP to be one of those recently-resolved
//! addresses for the SNI name before opening the real socket.
//!
//! ## Trust model
//!
//! The response bytes are read from a `UdpSocket` that `usernat` has
//! `connect()`ed to the configured resolver (`DNS_IP:53`). A connected UDP
//! socket only delivers datagrams from that peer, so these bytes come from
//! the real resolver, not from the guest. Under a hostname allowlist that
//! resolver is also the *only* `udp/53` destination the egress policy
//! permits, so every lookup the guest can make is observed here.
//!
//! What is trusted: "the resolver answered question name `H` with these `A`
//! records". What is **not** trusted: anything the guest asserts. The guest
//! chooses `H`, but `H` must independently pass [`EgressPolicy`], and the
//! guest cannot make the resolver return an arbitrary address for a name it
//! does not control -- and a name it *does* control will not be on the
//! allowlist. Binding is keyed on the question name, so a resolution for
//! `evil.example` can never authorize `api.github.com`.
//!
//! Addresses in private / loopback / link-local / documentation ranges are
//! never recorded, so a malicious authoritative server for an allowlisted
//! name cannot use this path to rebind the guest onto an internal target.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use super::egress::{normalize_host, EgressPolicy};

/// TTL clamp. The binding only has to outlive the `connect()` that follows
/// the lookup by a small margin; it must never pin a stale mapping for
/// long, and must not be discarded so fast a normal resolve→connect races
/// it. A resolver TTL outside this range is clamped into it.
const TTL_MIN: Duration = Duration::from_secs(1);
const TTL_MAX: Duration = Duration::from_secs(1800);

/// Hard caps: an untrusted guest drives which names get resolved and how
/// many answers each carries, so both are bounded.
const MAX_HOSTS: usize = 512;
const MAX_IPS_PER_HOST: usize = 16;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

struct Binding {
    ip: Ipv4Addr,
    expires: Instant,
}

/// `normalized hostname -> [(A address, expiry)]`, most recent response
/// wins. See the module docs.
#[derive(Default)]
pub struct DnsCache {
    hosts: HashMap<String, Vec<Binding>>,
}

impl DnsCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `ip` is a currently-unexpired `A` address the resolver
    /// returned for `host` (normalized) in its most recent response.
    pub fn is_bound(&self, host: &str, ip: Ipv4Addr, now: Instant) -> bool {
        self.hosts
            .get(&normalize_host(host))
            .is_some_and(|bs| bs.iter().any(|b| b.ip == ip && b.expires > now))
    }

    /// Drop expired bindings and any host left with none. Cheap; called from
    /// the engine's periodic housekeeping.
    pub fn reap(&mut self, now: Instant) {
        self.hosts.retain(|_, bs| {
            bs.retain(|b| b.expires > now);
            !bs.is_empty()
        });
    }

    /// Parse one DNS response received from the trusted resolver socket and
    /// record its `A` records against the question name. Any parse failure,
    /// non-response, error RCODE, or absent/again-empty answer set is a
    /// silent no-op: a malformed or empty response never creates or extends
    /// an authorization.
    pub fn record_response(&mut self, msg: &[u8], now: Instant) {
        let Some(parsed) = parse_dns_response(msg) else {
            return;
        };
        let name = normalize_host(&parsed.qname);
        if name.is_empty() {
            return;
        }
        let addrs: Vec<Ipv4Addr> = parsed
            .ips
            .into_iter()
            .filter(|ip| is_bindable_dst(*ip))
            .take(MAX_IPS_PER_HOST)
            .collect();
        if addrs.is_empty() {
            return;
        }

        let expires = now + parsed.min_ttl.clamp(TTL_MIN, TTL_MAX);

        if !self.hosts.contains_key(&name) && self.hosts.len() >= MAX_HOSTS {
            self.reap(now);
            if self.hosts.len() >= MAX_HOSTS {
                if let Some(victim) = self
                    .hosts
                    .iter()
                    .min_by_key(|(_, bs)| bs.iter().map(|b| b.expires).max())
                    .map(|(k, _)| k.clone())
                {
                    self.hosts.remove(&victim);
                }
            }
        }

        let mut set: Vec<Binding> = Vec::with_capacity(addrs.len());
        for ip in addrs {
            if !set.iter().any(|b| b.ip == ip) {
                set.push(Binding { ip, expires });
            }
        }
        self.hosts.insert(name, set);
    }
}

/// Only global unicast addresses are worth binding. Excluding the private /
/// loopback / link-local / documentation / broadcast / unspecified ranges
/// keeps the SNI path from being usable for DNS-rebinding onto an internal
/// target even if an allowlisted name's authoritative server is hostile.
fn is_bindable_dst(ip: Ipv4Addr) -> bool {
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast())
}

struct DnsResponse {
    qname: String,
    ips: Vec<Ipv4Addr>,
    min_ttl: Duration,
}

/// Minimal RFC 1035 response reader: header sanity, the single question
/// name, and the `A` records in the answer section with their least TTL.
/// Everything else (CNAME and other RR types, authority/additional
/// sections, name-compression targets) is walked by length only. Returns
/// `None` on anything malformed or unexpected -- never panics, never loops
/// forever on a crafted compression pointer.
fn parse_dns_response(msg: &[u8]) -> Option<DnsResponse> {
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let qr = flags & 0x8000 != 0;
    let rcode = flags & 0x000f;
    let truncated = flags & 0x0200 != 0;
    if !qr || truncated || rcode != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);
    if qdcount != 1 || ancount == 0 {
        return None;
    }

    let mut pos = 12usize;
    let (qname, after_qname) = read_name(msg, pos)?;
    pos = after_qname;
    let qtype = be16(msg, pos)?;
    let _qclass = be16(msg, pos + 2)?;
    pos += 4;
    if qtype != TYPE_A {
        return None;
    }

    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        let (_owner, after_owner) = read_name(msg, pos)?;
        pos = after_owner;
        let rtype = be16(msg, pos)?;
        let rclass = be16(msg, pos + 2)?;
        let ttl = be32(msg, pos + 4)?;
        let rdlen = be16(msg, pos + 8)? as usize;
        pos += 10;
        let rdata = msg.get(pos..pos.checked_add(rdlen)?)?;
        pos += rdlen;
        if rtype == TYPE_A && rclass == CLASS_IN && rdlen == 4 {
            ips.push(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
            min_ttl = min_ttl.min(ttl);
        }
    }
    if ips.is_empty() {
        return None;
    }
    let min_ttl = if min_ttl == u32::MAX { 0 } else { min_ttl };
    Some(DnsResponse {
        qname,
        ips,
        min_ttl: Duration::from_secs(u64::from(min_ttl)),
    })
}

fn be16(msg: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *msg.get(at)?,
        *msg.get(at.checked_add(1)?)?,
    ]))
}

fn be32(msg: &[u8], at: usize) -> Option<u32> {
    let s = msg.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// Reads a (possibly compressed) domain name. Returns the dotted name and
/// the offset in `msg` immediately after the name *as encoded at `start`*
/// (i.e. past the first pointer, not past the pointer target). Bounded: at
/// most 32 pointer jumps and 127 labels.
fn read_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<&str> = Vec::new();
    let mut pos = start;
    let mut end_after: Option<usize> = None;
    let mut jumps = 0usize;

    loop {
        let len = *msg.get(pos)? as usize;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    pos += 1;
                    break;
                }
                let label = msg.get(pos + 1..pos.checked_add(1 + len)?)?;
                if !label.iter().all(|&b| (0x21..=0x7e).contains(&b)) {
                    return None;
                }
                labels.push(std::str::from_utf8(label).ok()?);
                pos += 1 + len;
            }
            0xc0 => {
                let lo = *msg.get(pos + 1)? as usize;
                let ptr = ((len & 0x3f) << 8) | lo;
                if end_after.is_none() {
                    end_after = Some(pos + 2);
                }
                jumps += 1;
                if jumps > 32 || ptr >= msg.len() {
                    return None;
                }
                pos = ptr;
            }
            _ => return None,
        }
        if labels.len() > 127 {
            return None;
        }
    }

    Some((labels.join("."), end_after.unwrap_or(pos)))
}

/// The port-443 egress decision, once the SNI is known, that
/// `usernat::resolve_pending` delegates to. `Ok(())` = open the real
/// socket; `Err(reason)` = deny with a short reason for the log.
///
/// Allow requires **both**: the SNI hostname passes [`EgressPolicy`], and
/// -- when a hostname allowlist is in force -- `dst_ip` is a
/// currently-valid address this cache saw the resolver return for that same
/// hostname. A ClientHello with no SNI can satisfy neither and is denied.
/// With only deny-host rules (a default-allow blocklist, no allowlist) the
/// IP binding is not required, matching how the rest of the egress policy
/// treats that mode.
pub fn evaluate_sni_flow(
    policy: &EgressPolicy,
    cache: &DnsCache,
    sni_host: Option<&str>,
    dst_ip: Ipv4Addr,
    now: Instant,
) -> Result<(), &'static str> {
    let host = sni_host.ok_or("no SNI in ClientHello")?;
    let host = normalize_host(host);
    if !policy.is_hostname_allowed(&host) {
        return Err("hostname not allowed");
    }
    if policy.has_hostname_allowlist() && !cache.is_bound(&host, dst_ip, now) {
        return Err("destination ip not a resolved address for hostname");
    }
    Ok(())
}

// ---- outbound DNS query shape / capacity policy (Option C hardening) ----
//
// The resolver carve-out in `usernat::handle_udp` lets the guest talk plain
// UDP/53 to the configured resolver so it can resolve the very names an
// allowlist permits. Left unconstrained that is an unrestricted bidirectional
// data channel (arbitrary QNAME payloads out, arbitrary record types back).
// These three controls shrink it to "normal address lookups only" without
// changing what `record_response`/`evaluate_sni_flow` do: query shape+size,
// concurrent-flow count, and forwarded-response size. A slow QNAME-label /
// timing channel for legitimate A/AAAA lookups necessarily remains and is a
// documented residual.

/// Largest decoded (dotted) question name we will forward to the resolver.
/// A real hostname is well under this; anything longer is almost certainly
/// a tunnel label stuffed with payload.
pub(super) const MAX_DNS_QNAME_LEN: usize = 128;
/// Largest whole outbound DNS query datagram. 512 is the classic RFC 1035
/// UDP limit; an A/AAAA question is ~30-60 bytes, so this only rejects
/// EDNS0-inflated or payload-stuffed datagrams.
pub(super) const MAX_DNS_QUERY_LEN: usize = 512;
/// Largest resolver response forwarded back to the guest. `record_response`
/// still sees the full bytes first, so A-record binding is unaffected; this
/// only bounds the downlink. A normal A/AAAA answer is a few hundred bytes.
pub(super) const MAX_DNS_RESPONSE_LEN: usize = 512;
/// Most concurrent resolver flows (one OS socket + reader thread each) the
/// guest may hold open. Non-DNS UDP flows are not affected by this.
pub(super) const MAX_DNS_FLOWS: usize = 32;

/// Whether a new resolver flow may be created, given how many already exist.
/// Pure arithmetic so it is unit-testable without spawning real sockets.
pub(super) fn dns_flow_budget_ok(existing_dns_flows: usize) -> bool {
    existing_dns_flows < MAX_DNS_FLOWS
}

/// Validate a guest DNS *query* datagram before it is forwarded to the
/// resolver. `Ok(())` = forward it; `Err(reason)` = drop it silently (the
/// reason is a short static string for the trace log).
///
/// Enforces: single well-formed question, `QCLASS == IN`, `QTYPE` is `A` or
/// `AAAA` only, decoded name <= [`MAX_DNS_QNAME_LEN`], whole datagram <=
/// [`MAX_DNS_QUERY_LEN`]. Panic-free, allocation-free, fail-closed on any
/// malformed input (including compression-pointer loops and out-of-bounds
/// offsets, via the same bounds as [`read_name`]).
pub(super) fn inspect_query(msg: &[u8]) -> Result<(), &'static str> {
    if msg.len() < 12 {
        return Err("short header");
    }
    if msg.len() > MAX_DNS_QUERY_LEN {
        return Err("query datagram too large");
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 != 0 {
        return Err("QR set (not a query)");
    }
    if (flags >> 11) & 0x0f != 0 {
        return Err("non-zero OPCODE");
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount != 1 {
        return Err("QDCOUNT != 1");
    }

    let (qname_len, after) = read_name_len(msg, 12).ok_or("malformed question name")?;
    if qname_len > MAX_DNS_QNAME_LEN {
        return Err("question name too long");
    }
    let qtype = be16(msg, after).ok_or("truncated question")?;
    let qclass = be16(msg, after + 2).ok_or("truncated question")?;
    if qclass != CLASS_IN {
        return Err("QCLASS != IN");
    }
    if qtype != TYPE_A && qtype != TYPE_AAAA {
        return Err("QTYPE not A/AAAA");
    }
    Ok(())
}

/// Like [`read_name`] but only computes the decoded dotted length and the
/// end offset, without allocating. Same 32-pointer-jump / 127-label bounds
/// and same graphic-ASCII label-byte requirement.
fn read_name_len(msg: &[u8], start: usize) -> Option<(usize, usize)> {
    let mut dotted = 0usize;
    let mut labels = 0usize;
    let mut pos = start;
    let mut end_after: Option<usize> = None;
    let mut jumps = 0usize;

    loop {
        let len = *msg.get(pos)? as usize;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    pos += 1;
                    break;
                }
                let label = msg.get(pos + 1..pos.checked_add(1 + len)?)?;
                if !label.iter().all(|&b| (0x21..=0x7e).contains(&b)) {
                    return None;
                }
                if labels > 0 {
                    dotted += 1;
                }
                dotted += len;
                labels += 1;
                pos += 1 + len;
            }
            0xc0 => {
                let lo = *msg.get(pos + 1)? as usize;
                let ptr = ((len & 0x3f) << 8) | lo;
                if end_after.is_none() {
                    end_after = Some(pos + 2);
                }
                jumps += 1;
                if jumps > 32 || ptr >= msg.len() {
                    return None;
                }
                pos = ptr;
            }
            _ => return None,
        }
        if labels > 127 {
            return None;
        }
    }

    Some((dotted, end_after.unwrap_or(pos)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_name(out: &mut Vec<u8>, name: &str) {
        for label in name.split('.').filter(|l| !l.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
    }

    /// Builds a minimal well-formed DNS response: one A-type question for
    /// `qname`, then one A record per `(ip, ttl)` (owner name = question
    /// name, written out in full, no compression).
    fn build_response(qname: &str, answers: &[(Ipv4Addr, u32)]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&0x1234u16.to_be_bytes()); // id
        m.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
        m.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        m.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ancount
        m.extend_from_slice(&0u16.to_be_bytes()); // nscount
        m.extend_from_slice(&0u16.to_be_bytes()); // arcount
        push_name(&mut m, qname);
        m.extend_from_slice(&TYPE_A.to_be_bytes());
        m.extend_from_slice(&CLASS_IN.to_be_bytes());
        for (ip, ttl) in answers {
            push_name(&mut m, qname);
            m.extend_from_slice(&TYPE_A.to_be_bytes());
            m.extend_from_slice(&CLASS_IN.to_be_bytes());
            m.extend_from_slice(&ttl.to_be_bytes());
            m.extend_from_slice(&4u16.to_be_bytes());
            m.extend_from_slice(&ip.octets());
        }
        m
    }

    fn t0() -> Instant {
        Instant::now()
    }

    #[test]
    fn records_a_records_against_the_question_name() {
        let mut c = DnsCache::new();
        let now = t0();
        let ip = Ipv4Addr::new(20, 207, 73, 85);
        c.record_response(&build_response("api.github.com", &[(ip, 300)]), now);
        assert!(c.is_bound("api.github.com", ip, now));
        assert!(!c.is_bound("api.github.com", Ipv4Addr::new(203, 0, 113, 1), now));
    }

    #[test]
    fn multiple_a_records_all_bind() {
        let mut c = DnsCache::new();
        let now = t0();
        let a = Ipv4Addr::new(140, 82, 112, 3);
        let b = Ipv4Addr::new(140, 82, 112, 4);
        c.record_response(&build_response("api.github.com", &[(a, 60), (b, 60)]), now);
        assert!(c.is_bound("api.github.com", a, now));
        assert!(c.is_bound("api.github.com", b, now));
    }

    #[test]
    fn unrelated_hostname_does_not_match() {
        let mut c = DnsCache::new();
        let now = t0();
        let ip = Ipv4Addr::new(20, 207, 73, 85);
        c.record_response(&build_response("evil.example", &[(ip, 300)]), now);
        assert!(!c.is_bound("api.github.com", ip, now));
        assert!(c.is_bound("evil.example", ip, now));
    }

    #[test]
    fn expired_binding_does_not_match() {
        let mut c = DnsCache::new();
        let now = t0();
        let ip = Ipv4Addr::new(20, 207, 73, 85);
        c.record_response(&build_response("api.github.com", &[(ip, 5)]), now);
        assert!(c.is_bound("api.github.com", ip, now + Duration::from_secs(4)));
        assert!(!c.is_bound("api.github.com", ip, now + Duration::from_secs(6)));
    }

    #[test]
    fn ttl_is_clamped_low_and_high() {
        let mut c = DnsCache::new();
        let now = t0();
        let ip = Ipv4Addr::new(20, 207, 73, 85);

        // TTL 0 -> clamped up to TTL_MIN, so still valid immediately, gone soon.
        c.record_response(&build_response("z.example", &[(ip, 0)]), now);
        assert!(c.is_bound("z.example", ip, now));
        assert!(!c.is_bound("z.example", ip, now + Duration::from_secs(2)));

        // Huge TTL -> clamped down to TTL_MAX.
        c.record_response(&build_response("y.example", &[(ip, 7 * 24 * 3600)]), now);
        assert!(c.is_bound("y.example", ip, now + TTL_MAX - Duration::from_secs(1)));
        assert!(!c.is_bound("y.example", ip, now + TTL_MAX + Duration::from_secs(1)));
    }

    #[test]
    fn malformed_responses_create_no_binding() {
        let mut c = DnsCache::new();
        let now = t0();
        let ip = Ipv4Addr::new(20, 207, 73, 85);

        c.record_response(&[], now);
        c.record_response(&[0u8; 8], now);

        // QR=0 (a query, not a response)
        let mut q = build_response("api.github.com", &[(ip, 300)]);
        q[2] = 0x01;
        c.record_response(&q, now);

        // RCODE=3 (NXDOMAIN)
        let mut nx = build_response("api.github.com", &[(ip, 300)]);
        nx[3] = 0x83;
        c.record_response(&nx, now);

        // RDLENGTH past end of message
        let mut bad = build_response("api.github.com", &[(ip, 300)]);
        let n = bad.len();
        bad[n - 6] = 0xff;
        bad[n - 5] = 0xff;
        c.record_response(&bad, now);

        assert!(!c.is_bound("api.github.com", ip, now));
        assert!(c.hosts.is_empty());
    }

    #[test]
    fn answer_owner_name_may_be_a_compression_pointer() {
        let mut c = DnsCache::new();
        let now = t0();
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        // Hand-build: question name at offset 12, answer owner = pointer to 12.
        let mut m = Vec::new();
        m.extend_from_slice(&0x1234u16.to_be_bytes());
        m.extend_from_slice(&0x8180u16.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&0u16.to_be_bytes());
        m.extend_from_slice(&0u16.to_be_bytes());
        push_name(&mut m, "api.github.com"); // starts at offset 12
        m.extend_from_slice(&TYPE_A.to_be_bytes());
        m.extend_from_slice(&CLASS_IN.to_be_bytes());
        m.extend_from_slice(&[0xc0, 12]); // owner = pointer -> offset 12
        m.extend_from_slice(&TYPE_A.to_be_bytes());
        m.extend_from_slice(&CLASS_IN.to_be_bytes());
        m.extend_from_slice(&60u32.to_be_bytes());
        m.extend_from_slice(&4u16.to_be_bytes());
        m.extend_from_slice(&ip.octets());
        c.record_response(&m, now);
        assert!(c.is_bound("api.github.com", ip, now));
    }

    #[test]
    fn compression_pointer_loop_is_rejected_not_hung() {
        // Two pointers at offsets 12 and 14 pointing at each other.
        let mut m = vec![0u8; 12];
        m[2] = 0x81;
        m[3] = 0x80;
        m[5] = 1; // qdcount
        m[7] = 1; // ancount
        m.extend_from_slice(&[0xc0, 14]); // offset 12 -> 14
        m.extend_from_slice(&[0xc0, 12]); // offset 14 -> 12
        let mut c = DnsCache::new();
        c.record_response(&m, t0()); // must return, not spin
        assert!(c.hosts.is_empty());
    }

    #[test]
    fn hostname_recording_is_normalized() {
        let mut c = DnsCache::new();
        let now = t0();
        let ip = Ipv4Addr::new(20, 207, 73, 85);
        c.record_response(&build_response("API.GitHub.COM", &[(ip, 300)]), now);
        assert!(c.is_bound("api.github.com", ip, now));
        assert!(c.is_bound("api.github.com.", ip, now)); // trailing-dot query
    }

    #[test]
    fn private_and_special_addresses_are_not_bound() {
        let mut c = DnsCache::new();
        let now = t0();
        for ip in [
            Ipv4Addr::new(10, 0, 0, 5),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(172, 16, 9, 9),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(0, 0, 0, 0),
        ] {
            c.record_response(&build_response("rebind.example", &[(ip, 300)]), now);
            assert!(
                !c.is_bound("rebind.example", ip, now),
                "{ip} should not bind"
            );
        }
        assert!(c.hosts.is_empty());
    }

    #[test]
    fn a_newer_response_replaces_the_binding_set() {
        let mut c = DnsCache::new();
        let now = t0();
        let old = Ipv4Addr::new(20, 207, 73, 85);
        let new = Ipv4Addr::new(140, 82, 121, 6);
        c.record_response(&build_response("api.github.com", &[(old, 300)]), now);
        c.record_response(&build_response("api.github.com", &[(new, 300)]), now);
        assert!(!c.is_bound("api.github.com", old, now));
        assert!(c.is_bound("api.github.com", new, now));
    }

    #[test]
    fn per_host_address_count_is_capped() {
        let mut c = DnsCache::new();
        let now = t0();
        let answers: Vec<(Ipv4Addr, u32)> = (0..40)
            .map(|i| (Ipv4Addr::new(93, 184, 0, i as u8), 300))
            .collect();
        c.record_response(&build_response("many.example", &answers), now);
        assert_eq!(c.hosts["many.example"].len(), MAX_IPS_PER_HOST);
    }

    #[test]
    fn host_count_is_bounded() {
        let mut c = DnsCache::new();
        let now = t0();
        for i in 0..(MAX_HOSTS + 50) {
            let name = format!("h{i}.example");
            c.record_response(
                &build_response(&name, &[(Ipv4Addr::new(93, 184, 216, 34), 300)]),
                now,
            );
        }
        assert!(c.hosts.len() <= MAX_HOSTS);
    }

    // ---- evaluate_sni_flow: the port-443 decision ----

    fn allowlist(hosts: &[&str]) -> EgressPolicy {
        EgressPolicy::new(
            vec![],
            vec![],
            hosts.iter().map(|h| (*h).to_string()).collect(),
            vec![],
        )
    }

    #[test]
    fn allowed_sni_with_matching_resolved_ip_is_allowed() {
        let policy = allowlist(&["api.github.com"]);
        let mut c = DnsCache::new();
        let now = t0();
        let ip = Ipv4Addr::new(20, 207, 73, 85);
        c.record_response(&build_response("api.github.com", &[(ip, 300)]), now);
        assert_eq!(
            evaluate_sni_flow(&policy, &c, Some("api.github.com"), ip, now),
            Ok(())
        );
    }

    #[test]
    fn allowed_sni_with_unrelated_ip_is_denied() {
        let policy = allowlist(&["api.github.com"]);
        let mut c = DnsCache::new();
        let now = t0();
        c.record_response(
            &build_response("api.github.com", &[(Ipv4Addr::new(20, 207, 73, 85), 300)]),
            now,
        );
        // A different, real, never-resolved-for-this-name global address.
        assert!(evaluate_sni_flow(
            &policy,
            &c,
            Some("api.github.com"),
            Ipv4Addr::new(8, 8, 4, 4),
            now,
        )
        .is_err());
    }

    #[test]
    fn denied_sni_with_matching_ip_is_denied() {
        let policy = EgressPolicy::new(
            vec![],
            vec![],
            vec!["*.example".into()],
            vec!["evil.example".into()],
        );
        let mut c = DnsCache::new();
        let now = t0();
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        c.record_response(&build_response("evil.example", &[(ip, 300)]), now);
        assert_eq!(
            evaluate_sni_flow(&policy, &c, Some("evil.example"), ip, now),
            Err("hostname not allowed")
        );
    }

    #[test]
    fn allowed_wildcard_with_matching_ip_is_allowed() {
        let policy = allowlist(&["*.github.com"]);
        let mut c = DnsCache::new();
        let now = t0();
        let ip = Ipv4Addr::new(140, 82, 112, 6);
        c.record_response(&build_response("api.github.com", &[(ip, 300)]), now);
        assert_eq!(
            evaluate_sni_flow(&policy, &c, Some("api.github.com"), ip, now),
            Ok(())
        );
    }

    #[test]
    fn mapping_for_host_a_does_not_authorize_host_b() {
        let policy = allowlist(&["a.example", "b.example"]);
        let mut c = DnsCache::new();
        let now = t0();
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        c.record_response(&build_response("a.example", &[(ip, 300)]), now);
        assert_eq!(
            evaluate_sni_flow(&policy, &c, Some("a.example"), ip, now),
            Ok(())
        );
        assert!(evaluate_sni_flow(&policy, &c, Some("b.example"), ip, now).is_err());
    }

    #[test]
    fn expired_mapping_denies_the_flow() {
        let policy = allowlist(&["api.github.com"]);
        let mut c = DnsCache::new();
        let now = t0();
        let ip = Ipv4Addr::new(20, 207, 73, 85);
        c.record_response(&build_response("api.github.com", &[(ip, 5)]), now);
        assert_eq!(
            evaluate_sni_flow(&policy, &c, Some("api.github.com"), ip, now),
            Ok(())
        );
        assert!(evaluate_sni_flow(
            &policy,
            &c,
            Some("api.github.com"),
            ip,
            now + Duration::from_secs(30),
        )
        .is_err());
    }

    #[test]
    fn no_sni_is_denied_under_allowlist() {
        let policy = allowlist(&["api.github.com"]);
        let c = DnsCache::new();
        assert_eq!(
            evaluate_sni_flow(&policy, &c, None, Ipv4Addr::new(20, 207, 73, 85), t0()),
            Err("no SNI in ClientHello")
        );
    }

    #[test]
    fn deny_only_policy_does_not_require_ip_binding() {
        // No allowlist -> default-allow blocklist. A hostname that isn't
        // denied is allowed even with nothing in the DNS cache.
        let policy = EgressPolicy::new(vec![], vec![], vec![], vec!["evil.example".into()]);
        let c = DnsCache::new();
        assert_eq!(
            evaluate_sni_flow(
                &policy,
                &c,
                Some("api.github.com"),
                Ipv4Addr::new(20, 207, 73, 85),
                t0(),
            ),
            Ok(())
        );
        assert!(evaluate_sni_flow(
            &policy,
            &c,
            Some("evil.example"),
            Ipv4Addr::new(20, 207, 73, 85),
            t0(),
        )
        .is_err());
    }

    // ---- inspect_query: outbound DNS query shape policy ----

    /// Minimal well-formed query: header (QR=0, RD=1), one question for
    /// `qname` with the given type, class IN.
    fn build_query(qname: &str, qtype: u16) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&0x1234u16.to_be_bytes()); // id
        m.extend_from_slice(&0x0100u16.to_be_bytes()); // QR=0, OPCODE=0, RD=1
        m.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        m.extend_from_slice(&0u16.to_be_bytes()); // ancount
        m.extend_from_slice(&0u16.to_be_bytes()); // nscount
        m.extend_from_slice(&0u16.to_be_bytes()); // arcount
        push_name(&mut m, qname);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&CLASS_IN.to_be_bytes());
        m
    }

    #[test]
    fn inspect_query_accepts_normal_a_and_aaaa() {
        assert_eq!(
            inspect_query(&build_query("api.github.com", TYPE_A)),
            Ok(())
        );
        assert_eq!(
            inspect_query(&build_query("api.anthropic.com", TYPE_AAAA)),
            Ok(())
        );
    }

    #[test]
    fn inspect_query_rejects_disallowed_record_types() {
        for (name, qt) in [
            ("txt", 16u16), // TXT
            ("null", 10),   // NULL
            ("any", 255),   // ANY / *
            ("cname", 5),   // CNAME
            ("mx", 15),     // MX
            ("ns", 2),      // NS
            ("soa", 6),     // SOA
            ("srv", 33),    // SRV
        ] {
            assert!(
                inspect_query(&build_query(&format!("{name}.example"), qt)).is_err(),
                "qtype {qt} should be rejected"
            );
        }
    }

    #[test]
    fn inspect_query_rejects_responses_and_bad_headers() {
        // QR=1
        let mut r = build_query("api.github.com", TYPE_A);
        r[2] |= 0x80;
        assert!(inspect_query(&r).is_err());

        // non-zero OPCODE (opcode 1 = IQUERY, bits 11..14 of the flags word)
        let mut op = build_query("api.github.com", TYPE_A);
        op[2] |= 0x08;
        assert!(inspect_query(&op).is_err());

        // QDCOUNT != 1
        let mut q0 = build_query("api.github.com", TYPE_A);
        q0[4] = 0;
        q0[5] = 0;
        assert!(inspect_query(&q0).is_err());
        let mut q2 = build_query("api.github.com", TYPE_A);
        q2[5] = 2;
        assert!(inspect_query(&q2).is_err());

        // QCLASS != IN (CH = 3)
        let mut ch = build_query("api.github.com", TYPE_A);
        let n = ch.len();
        ch[n - 1] = 3;
        assert!(inspect_query(&ch).is_err());

        // too short to be a header
        assert!(inspect_query(&[0u8; 8]).is_err());
        assert!(inspect_query(&[]).is_err());
    }

    #[test]
    fn inspect_query_rejects_truncated_question() {
        let full = build_query("api.github.com", TYPE_A);
        // Cut off inside the QTYPE/QCLASS trailer.
        assert!(inspect_query(&full[..full.len() - 3]).is_err());
        // Cut off inside the name.
        assert!(inspect_query(&full[..14]).is_err());
    }

    #[test]
    fn inspect_query_rejects_overlong_qname() {
        // 4 labels of 40 chars -> decoded length 163 > MAX_DNS_QNAME_LEN,
        // label count (4) well under the 127 bound and datagram well under
        // MAX_DNS_QUERY_LEN, so this hits the name-length branch specifically.
        let label = "a".repeat(40);
        let name = [label.as_str(); 4].join(".");
        let q = build_query(&name, TYPE_A);
        assert!(q.len() <= MAX_DNS_QUERY_LEN);
        assert_eq!(inspect_query(&q), Err("question name too long"));
    }

    #[test]
    fn inspect_query_rejects_overlong_datagram() {
        let mut q = build_query("api.github.com", TYPE_A);
        q.extend(std::iter::repeat(0u8).take(MAX_DNS_QUERY_LEN));
        assert_eq!(inspect_query(&q), Err("query datagram too large"));
    }

    #[test]
    fn inspect_query_rejects_compression_loop_without_hanging() {
        // header + two pointers at offsets 12 and 14 aimed at each other,
        // then a QTYPE/QCLASS so the datagram is otherwise plausible.
        let mut m = vec![0u8; 12];
        m[3] = 0x00; // QR=0
        m[5] = 1; // qdcount
        m.extend_from_slice(&[0xc0, 14]); // offset 12 -> 14
        m.extend_from_slice(&[0xc0, 12]); // offset 14 -> 12
        m.extend_from_slice(&TYPE_A.to_be_bytes());
        m.extend_from_slice(&CLASS_IN.to_be_bytes());
        assert!(inspect_query(&m).is_err());
    }

    #[test]
    fn inspect_query_rejects_out_of_bounds_pointer() {
        let mut m = vec![0u8; 12];
        m[5] = 1; // qdcount
        m.extend_from_slice(&[0xc0, 0xff]); // offset 12 -> 255, past end
        m.extend_from_slice(&TYPE_A.to_be_bytes());
        m.extend_from_slice(&CLASS_IN.to_be_bytes());
        assert!(inspect_query(&m).is_err());
    }

    #[test]
    fn inspect_query_rejects_binary_label_bytes() {
        // A label full of NULs is not a normal hostname; classic tunneling.
        let mut m = vec![0u8; 12];
        m[5] = 1;
        m.push(8);
        m.extend_from_slice(&[0u8; 8]);
        m.push(0);
        m.extend_from_slice(&TYPE_A.to_be_bytes());
        m.extend_from_slice(&CLASS_IN.to_be_bytes());
        assert!(inspect_query(&m).is_err());
    }

    #[test]
    fn dns_flow_budget_matches_the_cap() {
        assert!(dns_flow_budget_ok(0));
        assert!(dns_flow_budget_ok(MAX_DNS_FLOWS - 1)); // 31 existing -> allowed
        assert!(!dns_flow_budget_ok(MAX_DNS_FLOWS)); // 32 existing -> denied
        assert!(!dns_flow_budget_ok(MAX_DNS_FLOWS + 100));
    }

    #[test]
    fn response_bounding_math_keeps_cache_input_whole() {
        // The forwarding cap is `data.get(..MAX_DNS_RESPONSE_LEN)`; model it
        // here and confirm record_response still binds from the full bytes.
        let ip = Ipv4Addr::new(20, 207, 73, 85);
        let mut full = build_response("api.github.com", &[(ip, 300)]);
        full.extend(std::iter::repeat(0u8).take(MAX_DNS_RESPONSE_LEN)); // pad past the cap

        let mut c = DnsCache::new();
        let now = t0();
        c.record_response(&full, now); // full bytes -> binding still created
        assert!(c.is_bound("api.github.com", ip, now));

        let forwarded: &[u8] = full.get(..MAX_DNS_RESPONSE_LEN).unwrap_or(&full);
        assert_eq!(forwarded.len(), MAX_DNS_RESPONSE_LEN);

        let small = build_response("x.example", &[(ip, 300)]);
        let small_forwarded: &[u8] = small.get(..MAX_DNS_RESPONSE_LEN).unwrap_or(&small);
        assert_eq!(small_forwarded.len(), small.len()); // short response unchanged
    }
}
