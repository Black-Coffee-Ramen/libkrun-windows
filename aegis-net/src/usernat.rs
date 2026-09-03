// Copyright 2026 Red Hat, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Userspace NAT virtio-net backend for Windows.
//!
//! There is no external proxy process (gvproxy/passt) available on Windows in
//! this port, and standing one up would require shipping/managing a second
//! binary. Instead this backend terminates the guest's Ethernet link
//! in-process: it answers ARP for the virtual gateway, runs a minimal DHCP
//! server so the guest can self-configure, and NATs TCP/UDP/ICMP traffic onto
//! real Windows sockets.
//!
//! `smoltcp::wire` is used for packet parsing/serialization (Ethernet, ARP,
//! IPv4, TCP, UDP, ICMPv4 header layout and checksums are fiddly enough to be
//! worth a well-tested crate for). It is deliberately used only at the wire
//! layer, not via its `iface`/`socket` layers: those model smoltcp itself as
//! a single TCP/IP endpoint, not a router terminating connections addressed
//! to arbitrary destinations (which is what NAT needs, and which a fixed set
//! of pre-`listen()`'d sockets can't express). Connection tracking and the
//! TCP state machine below are hand-rolled on top of the wire types.
//!
//! The TCP state machine assumes a reliable transport between the guest and
//! this process (a virtio queue, not a lossy network), so it does not
//! implement congestion control. It does track the guest's advertised
//! receive window and retransmit unacked data after a timeout, though:
//! the *guest's own TCP stack* can and does drop segments that arrive
//! outside its receive window regardless of how reliable the underlying
//! virtio link is, and a real destination server can push data much faster
//! than a fixed local link would suggest (a burst of real-socket reads can
//! otherwise blow well past what the guest is prepared to buffer).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::thread;
use std::time::{Duration, Instant};

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
    EthernetRepr, IpProtocol, Icmpv4DstUnreachable, Icmpv4Packet, Icmpv4Repr, Ipv4Address,
    Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
};

use utils::eventfd::EventFd;
use utils::windows::{AsRawFd, RawFd};

use devices::virtio::net::backend::{ConnectError, NetBackend, ReadError, WriteError};
use devices::virtio::net::write_virtio_net_hdr;

use crate::dnscache::{self, DnsCache};
use crate::egress::{normalize_host, EgressPolicy};
use crate::sni::{self, SniResult};

/// Locally-administered MAC (the `02` high nibble marks it as such) for the
/// virtual gateway this backend answers ARP requests for.
const GATEWAY_MAC: EthernetAddress = EthernetAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
const GATEWAY_IP: Ipv4Address = Ipv4Address::new(192, 168, 127, 1);
const GUEST_IP: Ipv4Address = Ipv4Address::new(192, 168, 127, 2);
const NETMASK: Ipv4Address = Ipv4Address::new(255, 255, 255, 0);
/// Handed out to the guest as its DNS server via DHCP option 6. Ordinary UDP
/// NAT (below) forwards whatever the guest sends it to the real 8.8.8.8, no
/// DNS-specific handling needed.
const DNS_IP: Ipv4Address = Ipv4Address::new(8, 8, 8, 8);

const MTU: usize = 1500;
/// Advertised TCP receive window. Fixed rather than dynamically computed:
/// see the module doc comment on why real flow control isn't implemented.
const TCP_WINDOW: u16 = 65535;

// `smoltcp::wire::Ipv4Address` is a type alias for `std::net::Ipv4Addr` in
// this smoltcp version, so no conversion is needed between the two.

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct TcpKey {
    guest_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct UdpKey {
    guest_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

#[derive(PartialEq, Eq, Debug)]
enum TcpFlowState {
    /// Sent SYN-ACK for the guest's SYN, waiting for the guest's ACK.
    SynReceived,
    Established,
    /// We've sent our FIN, waiting for the guest to ACK it.
    FinWait,
    /// The guest sent FIN; we've ACKed it and the real socket's write half
    /// is shut down, but we may still be draining outbound data.
    CloseWait,
}

/// A port-443 flow whose guest-facing handshake is complete but whose
/// egress decision isn't: the ClientHello's SNI hasn't fully arrived yet, so
/// there's no real socket to connect (or refuse) until it does. The guest
/// side of the handshake already happened -- see `EgressPolicy::has_hostname_rules`
/// and `NatEngine::tcp_syn` -- so this only tracks what's needed to keep
/// ACKing the guest and, once the hostname is known, to seamlessly promote
/// into a real `TcpFlow` with the buffered bytes forwarded first.
struct PendingSniFlow {
    dst_addr: Ipv4Address,
    /// Next sequence number expected from the guest (mirrors `TcpFlow`'s
    /// field of the same name).
    guest_next_seq: TcpSeqNumber,
    /// This side's ISN, sent in the SYN-ACK; nothing else has been sent yet,
    /// so both `send_una`/`send_next` a promoted `TcpFlow` would have are
    /// always `local_isn + 1` at promotion time.
    local_isn: TcpSeqNumber,
    buffered: Vec<u8>,
    since: Instant,
}

/// One NAT'd TCP connection: guest <-> this process is a real (hand-rolled)
/// TCP endpoint; this process <-> the real destination is a real OS
/// `TcpStream`, entirely decoupled from the guest-facing sequence space.
struct TcpFlow {
    state: TcpFlowState,
    real: TcpStream,
    /// Sequence number of the next byte we expect from the guest.
    guest_next_seq: TcpSeqNumber,
    /// First byte still in `send_buffer`; everything before this has been
    /// ACKed by the guest and is no longer retained.
    send_una: TcpSeqNumber,
    /// Next sequence number to put on the wire. Bytes in `send_buffer`
    /// before offset `send_next - send_una` have already been transmitted
    /// at least once and are awaiting ACK; bytes at or after that offset
    /// haven't been sent yet (held back by the guest's receive window).
    send_next: TcpSeqNumber,
    /// All bytes read from the real socket from `send_una` onward: both
    /// sent-but-unacked and not-yet-sent. Retained (not dropped at send
    /// time) so a window stall or a retransmit timeout can resend it.
    send_buffer: Vec<u8>,
    /// Most recent receive window the guest advertised to us, in bytes.
    guest_window: u32,
    /// When the oldest currently-unacked byte was last (re)transmitted.
    /// `None` when nothing is outstanding.
    last_send_time: Option<Instant>,
    /// Set when the real socket hit EOF while `send_buffer` still had
    /// unsent bytes queued: the FIN is deferred until `try_send_more` has
    /// pushed everything out, so its sequence number doesn't collide with
    /// not-yet-sent data.
    close_pending: bool,
    last_activity: Instant,
}

/// A frame ready to be delivered to the guest, or an internal wakeup with no
/// frame attached (used by real-socket reader threads to signal "there is
/// new data pending for this flow" without doing the guest-frame translation
/// themselves -- that stays on the single NAT engine thread that owns all
/// flow state, so no locking is needed around it).
enum EngineEvent {
    GuestFrame(Vec<u8>),
    TcpReadable(TcpKey, Vec<u8>),
    TcpClosed(TcpKey),
    UdpReadable(UdpKey, Vec<u8>),
}

/// Runs on its own thread; owns all NAT/DHCP/ARP state. `UserNat` (the
/// `NetBackend` impl) only ever talks to it through channels.
struct NatEngine {
    events_rx: Receiver<EngineEvent>,
    events_tx: Sender<EngineEvent>,
    to_guest_tx: Sender<Vec<u8>>,
    guest_ready: EventFd,

    guest_mac: Option<EthernetAddress>,
    tcp_flows: HashMap<TcpKey, TcpFlow>,
    /// Port-443 flows waiting on their ClientHello's SNI before an egress
    /// decision can be made; see `PendingSniFlow`. Disjoint from `tcp_flows`
    /// -- a given `TcpKey` is in at most one of the two maps at a time.
    pending_sni: HashMap<TcpKey, PendingSniFlow>,
    udp_flows: HashMap<UdpKey, UdpSocket>,
    /// UDP reply reader threads read into this via `UdpReadable` wakeups;
    /// buffer per-key so reads land on the flow that produced them.
    udp_last_activity: HashMap<UdpKey, Instant>,
    /// Destination allow/deny rules, checked before a new flow's real
    /// socket is created. See `egress::EgressPolicy`.
    egress: EgressPolicy,
    /// hostname -> recently-resolved A-record IPs, populated by observing
    /// the DNS responses this engine relays back from the configured
    /// resolver. `resolve_pending` requires a port-443 flow's destination
    /// IP to be bound here for its SNI hostname, so an allowed SNI can't
    /// authorize an arbitrary IP. See `dnscache`.
    dns_cache: DnsCache,
    /// When set, a guest TCP connection to `GATEWAY_IP` on this port is
    /// hairpinned to the host's own loopback on the same port instead of
    /// being refused -- the guest's route to a host-side proxy (e.g. for
    /// credential injection at the TLS layer) that doesn't require the
    /// guest to know the host's real address. Unrelated to `egress`: this
    /// is a fixed NAT redirect, not a policy decision.
    gateway_proxy_port: Option<u16>,
}

const IDLE_FLOW_TIMEOUT: Duration = Duration::from_secs(300);
/// How long a port-443 flow is allowed to sit waiting for its ClientHello
/// before it's denied outright -- much shorter than `IDLE_FLOW_TIMEOUT`,
/// since a real TLS client sends its ClientHello immediately after the
/// handshake completes; this mainly catches non-TLS traffic on 443 or a
/// stalled connection.
const PENDING_SNI_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound on how much of a single flow's ClientHello is buffered while
/// waiting for its SNI. Real ClientHellos are at most a few KiB; this is a
/// generous cap against a flow that trickles bytes forever without ever
/// completing one.
const MAX_SNI_BUFFER: usize = 16 * 1024;
/// How long to wait for an ACK before resending unacked data.
const RETRANSMIT_TIMEOUT: Duration = Duration::from_millis(800);
/// Poll interval used instead of the idle 30s wait whenever some flow has
/// unacked data outstanding, so retransmission timeouts are noticed promptly.
const RETRANSMIT_POLL: Duration = Duration::from_millis(200);

/// Logs a single outbound-connection decision in a fixed, greppable format
/// (`egress decision=ALLOW|DENY`) -- every call site that decides whether a
/// guest connection proceeds goes through this, so "every outbound
/// connection receives an observable ALLOW or DENY decision" holds
/// uniformly across TCP/UDP/ICMP and both the IP- and hostname-based rules.
fn log_egress_decision(proto: &str, allowed: bool, guest_port: u16, host: Option<&str>, dst_ip: Ipv4Addr, dst_port: u16) {
    let verdict = if allowed { "ALLOW" } else { "DENY" };
    match host {
        Some(host) => info!(
            "usernat: egress decision={verdict} proto={proto} guest={guest_port} host={host} dst={dst_ip}:{dst_port}"
        ),
        None => info!(
            "usernat: egress decision={verdict} proto={proto} guest={guest_port} dst={dst_ip}:{dst_port}"
        ),
    }
}

impl NatEngine {
    fn run(mut self) {
        loop {
            let has_outstanding = self.tcp_flows.values().any(|f| f.send_next != f.send_una);
            let timeout = if has_outstanding {
                RETRANSMIT_POLL
            } else {
                Duration::from_secs(30)
            };
            let event = match self.events_rx.recv_timeout(timeout) {
                Ok(event) => event,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    self.reap_idle_flows();
                    self.check_retransmits();
                    continue;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
            };

            self.dispatch_event(event);

            // Drain anything else already queued before going back to
            // sleep, so bursts of activity don't each pay the recv() cost.
            loop {
                match self.events_rx.try_recv() {
                    Ok(event) => self.dispatch_event(event),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return,
                }
            }
        }
    }

    /// Guest input drives packet parsing (smoltcp's wire types) that can
    /// panic rather than return `Err` on some malformed/edge-case inputs
    /// (see the length check in `handle_ipv4` for a concrete example this
    /// caught). A single bad packet permanently killing the NAT engine
    /// thread -- and with it all networking for the rest of the VM's
    /// lifetime -- is a much worse outcome than dropping that one packet,
    /// so event dispatch is isolated behind a panic boundary.
    fn dispatch_event(&mut self, event: EngineEvent) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match event {
            EngineEvent::GuestFrame(frame) => self.handle_guest_frame(&frame),
            EngineEvent::TcpReadable(key, data) => self.pump_tcp_from_real(key, data),
            EngineEvent::TcpClosed(key) => self.close_tcp_flow(key),
            EngineEvent::UdpReadable(key, data) => self.pump_udp_from_real(key, data),
        }));
        if let Err(e) = result {
            error!("virtio-net usernat: panic while processing event, dropped: {e:?}");
        }
    }

    fn reap_idle_flows(&mut self) {
        let now = Instant::now();
        self.tcp_flows
            .retain(|_, flow| now.duration_since(flow.last_activity) < IDLE_FLOW_TIMEOUT);
        self.udp_flows
            .retain(|key, _| match self.udp_last_activity.get(key) {
                Some(t) => now.duration_since(*t) < IDLE_FLOW_TIMEOUT,
                None => false,
            });

        let stale: Vec<TcpKey> = self
            .pending_sni
            .iter()
            .filter(|(_, pending)| now.duration_since(pending.since) >= PENDING_SNI_TIMEOUT)
            .map(|(key, _)| *key)
            .collect();
        for key in stale {
            self.deny_pending(key, None, "timed out waiting for ClientHello");
        }

        self.dns_cache.reap(now);
    }

    /// Resends unacked data for any flow whose oldest outstanding byte has
    /// gone unacknowledged for longer than `RETRANSMIT_TIMEOUT`. Simple
    /// go-back-N: rewinds `send_next` to `send_una` so `try_send_more`
    /// retransmits everything currently outstanding (bounded again by the
    /// guest's window).
    fn check_retransmits(&mut self) {
        let now = Instant::now();
        let keys: Vec<TcpKey> = self
            .tcp_flows
            .iter()
            .filter(|(_, flow)| {
                flow.send_next != flow.send_una
                    && flow
                        .last_send_time
                        .is_some_and(|t| now.duration_since(t) >= RETRANSMIT_TIMEOUT)
            })
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            if let Some(flow) = self.tcp_flows.get_mut(&key) {
                warn!(
                    "usernat: tcp {}:{} -> guest:{} retransmit timeout: send_una={} send_next={} unacked={} guest_window={} send_buffer_len={} close_pending={} state={:?}",
                    key.dst_ip,
                    key.dst_port,
                    key.guest_port,
                    flow.send_una,
                    flow.send_next,
                    flow.send_next - flow.send_una,
                    flow.guest_window,
                    flow.send_buffer.len(),
                    flow.close_pending,
                    flow.state
                );
                flow.send_next = flow.send_una;
            }
            self.try_send_more(key);
        }
    }

    fn send_to_guest(&self, frame: Vec<u8>) {
        if self.to_guest_tx.send(frame).is_ok() {
            let _ = self.guest_ready.write(1);
        }
    }

    fn handle_guest_frame(&mut self, raw: &[u8]) {
        let Ok(eth) = EthernetFrame::new_checked(raw) else {
            return;
        };
        self.guest_mac = Some(eth.src_addr());

        match eth.ethertype() {
            EthernetProtocol::Arp => self.handle_arp(eth.payload()),
            EthernetProtocol::Ipv4 => self.handle_ipv4(eth.payload()),
            _ => {}
        }
    }

    fn handle_arp(&mut self, payload: &[u8]) {
        let Ok(packet) = ArpPacket::new_checked(payload) else {
            return;
        };
        let Ok(ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr,
            source_protocol_addr,
            target_protocol_addr,
            ..
        }) = ArpRepr::parse(&packet)
        else {
            return;
        };
        if target_protocol_addr != GATEWAY_IP {
            return;
        }

        let reply = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            source_hardware_addr: GATEWAY_MAC,
            source_protocol_addr: GATEWAY_IP,
            target_hardware_addr: source_hardware_addr,
            target_protocol_addr: source_protocol_addr,
        };
        self.emit_ethernet(source_hardware_addr, EthernetProtocol::Arp, reply.buffer_len(), |buf| {
            let mut packet = ArpPacket::new_unchecked(buf);
            reply.emit(&mut packet);
        });
    }

    fn handle_ipv4(&mut self, payload: &[u8]) {
        let Ok(packet) = Ipv4Packet::new_checked(payload) else {
            return;
        };
        // `new_checked` only validates the fixed 20-byte header fits; it
        // doesn't guarantee the buffer is as long as the header's own
        // `total_len` field claims. `Repr::parse` (and later `.payload()`)
        // index up to that claimed length and panic (don't return Err) if
        // it doesn't fit, so this has to be checked explicitly, before
        // calling parse, using only the raw header field -- guest input is
        // untrusted and must not be able to crash the NAT engine thread.
        if payload.len() < packet.total_len() as usize {
            error!(
                "usernat: dropping IPv4 packet, buffer too short: buffer={} total_len={}",
                payload.len(),
                packet.total_len()
            );
            return;
        }
        let checksum_caps = ChecksumCapabilities::default();
        let Ok(repr) = Ipv4Repr::parse(&packet, &checksum_caps) else {
            return;
        };
        let ip_payload = packet.payload();

        match repr.next_header {
            IpProtocol::Udp => self.handle_udp(repr, ip_payload),
            IpProtocol::Tcp => self.handle_tcp(repr, ip_payload),
            IpProtocol::Icmp => self.handle_icmp(repr, ip_payload),
            _ => {}
        }
    }

    // ---- DHCP + generic UDP NAT ----

    fn handle_udp(&mut self, ip: Ipv4Repr, payload: &[u8]) {
        let checksum_caps = ChecksumCapabilities::default();
        let Ok(packet) = UdpPacket::new_checked(payload) else {
            return;
        };
        let Ok(udp) = UdpRepr::parse(
            &packet,
            &ip.src_addr.into(),
            &ip.dst_addr.into(),
            &checksum_caps,
        ) else {
            return;
        };

        if udp.dst_port == 67 {
            self.handle_dhcp(packet.payload());
            return;
        }

        let key = UdpKey {
            guest_port: udp.src_port,
            dst_ip: ip.dst_addr,
            dst_port: udp.dst_port,
        };

        let is_resolver_flow = key.dst_port == 53 && key.dst_ip == DNS_IP;

        // Shape policy for the resolver carve-out: every datagram (not just
        // the first) must be a single bounded A/AAAA question, so plain
        // UDP/53 can't be used as a high-bandwidth tunnel. See
        // `dnscache::inspect_query`. A slow QNAME-label/timing channel for
        // legitimate lookups necessarily remains (documented residual).
        if is_resolver_flow {
            if let Err(reason) = dnscache::inspect_query(packet.payload()) {
                log_egress_decision("udp", false, key.guest_port, None, key.dst_ip, key.dst_port);
                trace!(
                    "usernat: dns query from guest:{} rejected by shape policy: {reason}",
                    key.guest_port
                );
                return;
            }
        }

        if !self.udp_flows.contains_key(&key) {
            // UDP carries no hostname to check, so under a hostname allowlist
            // it is default-deny unless a CIDR rule covers it (QUIC on
            // UDP/443 included -- there is no usable plaintext SNI there).
            // The one carve-out is the resolver we handed the guest via
            // DHCP: it must stay reachable or the guest can't resolve the
            // very names the allowlist permits. An explicit deny rule still
            // applies to it. DNS-based exfiltration through this path
            // remains an unsolved limitation.
            let allowed = if is_resolver_flow {
                !self.egress.is_denied(key.dst_ip)
            } else {
                self.egress.is_allowed_without_hostname(key.dst_ip)
            };
            if !allowed {
                log_egress_decision("udp", false, key.guest_port, None, key.dst_ip, key.dst_port);
                return;
            }
            // Cap concurrent resolver flows: one OS socket + reader thread
            // each, so an unbounded fan-out of DNS source ports is itself a
            // channel. Non-DNS UDP flows are unaffected.
            if is_resolver_flow {
                let dns_flows = self
                    .udp_flows
                    .keys()
                    .filter(|k| k.dst_port == 53 && k.dst_ip == DNS_IP)
                    .count();
                if !dnscache::dns_flow_budget_ok(dns_flows) {
                    log_egress_decision(
                        "udp",
                        false,
                        key.guest_port,
                        None,
                        key.dst_ip,
                        key.dst_port,
                    );
                    trace!(
                        "usernat: dns flow cap ({}) reached, dropping new flow from guest:{}",
                        dnscache::MAX_DNS_FLOWS,
                        key.guest_port
                    );
                    return;
                }
            }
            let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
                error!("usernat: udp bind failed for {}:{}", key.dst_ip, key.dst_port);
                return;
            };
            if let Err(e) = sock.connect(SocketAddr::new(IpAddr::V4(key.dst_ip), key.dst_port)) {
                error!(
                    "usernat: udp connect to {}:{} failed: {e}",
                    key.dst_ip, key.dst_port
                );
                return;
            }
            log_egress_decision("udp", true, key.guest_port, None, key.dst_ip, key.dst_port);
            self.spawn_udp_reader(key, &sock);
            self.udp_flows.insert(key, sock);
        }
        self.udp_last_activity.insert(key, Instant::now());

        trace!(
            "usernat: udp guest:{} -> {}:{} ({} bytes)",
            udp.src_port,
            key.dst_ip,
            key.dst_port,
            packet.payload().len()
        );
        if let Some(sock) = self.udp_flows.get(&key) {
            if let Err(e) = sock.send(packet.payload()) {
                error!(
                    "usernat: udp send to {}:{} failed: {e}",
                    key.dst_ip, key.dst_port
                );
            }
        }
    }

    /// Reads replies off the real socket on its own thread (`recv()` blocks
    /// until data or an error) and hands the bytes straight to the engine
    /// through the channel. The engine thread must never also call
    /// `recv()`/`read()` on this same socket -- a UDP/TCP socket has one
    /// receive queue shared by every handle/clone of it, so whichever side
    /// calls first steals the data from the other. This previously caused
    /// two bugs: the engine's own follow-up `recv()` either got nothing (and
    /// blocked forever, on a plain never-set-nonblocking `UdpSocket` --
    /// hanging this single-threaded engine and silently killing ALL
    /// networking, not just DNS) or raced the reader thread for TCP bytes
    /// that had already been read (and discarded) by this thread, so real
    /// replies simply never reached the guest.
    fn spawn_udp_reader(&self, key: UdpKey, sock: &UdpSocket) {
        let Ok(reader) = sock.try_clone() else {
            return;
        };
        let tx = self.events_tx.clone();
        thread::spawn(move || {
            let mut buf = [0u8; MTU];
            loop {
                match reader.recv(&mut buf) {
                    Ok(n) => {
                        if tx
                            .send(EngineEvent::UdpReadable(key, buf[..n].to_vec()))
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => return,
                }
            }
        });
    }

    fn pump_udp_from_real(&mut self, key: UdpKey, data: Vec<u8>) {
        if !self.udp_flows.contains_key(&key) {
            return;
        }
        self.udp_last_activity.insert(key, Instant::now());

        // These bytes came off a socket connected to the configured resolver
        // (`DNS_IP:53`), so they are the resolver's own answer, not something
        // the guest can forge. Record the A records for the question name so
        // `resolve_pending` can bind an allowed SNI to an IP the guest
        // actually resolved for it.
        if key.dst_port == 53 && key.dst_ip == DNS_IP {
            self.dns_cache.record_response(&data, Instant::now());
        }

        let Some(guest_mac) = self.guest_mac else {
            return;
        };
        // Bound the resolver reply forwarded to the guest so it can't serve
        // as a high-bandwidth downlink. `record_response` above already saw
        // the full bytes, so A-record binding is unaffected -- this only
        // trims what the guest receives. A normal A/AAAA answer is well
        // under the cap, so this is a no-op for real lookups.
        let guest_data: &[u8] = if key.dst_port == 53 && key.dst_ip == DNS_IP {
            data.get(..dnscache::MAX_DNS_RESPONSE_LEN).unwrap_or(&data)
        } else {
            &data
        };
        let n = guest_data.len();
        trace!(
            "usernat: udp reply {}:{} -> guest:{} ({} bytes, {} received)",
            key.dst_ip,
            key.dst_port,
            key.guest_port,
            n,
            data.len()
        );
        let udp_repr = UdpRepr {
            src_port: key.dst_port,
            dst_port: key.guest_port,
        };
        let ip_repr = Ipv4Repr {
            src_addr: key.dst_ip,
            dst_addr: GUEST_IP,
            next_header: IpProtocol::Udp,
            payload_len: udp_repr.header_len() + n,
            hop_limit: 64,
        };
        self.emit_ip_frame(guest_mac, ip_repr, |buf| {
            let mut packet = UdpPacket::new_unchecked(buf);
            let checksum_caps = ChecksumCapabilities::default();
            udp_repr.emit(
                &mut packet,
                &ip_repr.src_addr.into(),
                &ip_repr.dst_addr.into(),
                n,
                |b| b.copy_from_slice(guest_data),
                &checksum_caps,
            );
        });
    }

    fn handle_dhcp(&mut self, payload: &[u8]) {
        let Some(request) = dhcp::parse(payload) else {
            return;
        };
        let Some(guest_mac) = self.guest_mac else {
            return;
        };
        let msg_type = match request.msg_type {
            dhcp::DHCPDISCOVER => dhcp::DHCPOFFER,
            dhcp::DHCPREQUEST => dhcp::DHCPACK,
            _ => return,
        };
        let reply = dhcp::build_reply(&request, msg_type, GUEST_IP, GATEWAY_IP, NETMASK, DNS_IP);
        info!(
            "usernat: dhcp {} guest:{} -> {}",
            if msg_type == dhcp::DHCPACK { "ACK" } else { "OFFER" },
            guest_mac,
            GUEST_IP
        );

        let udp_repr = UdpRepr {
            src_port: 67,
            dst_port: 68,
        };
        let ip_repr = Ipv4Repr {
            src_addr: GATEWAY_IP,
            dst_addr: Ipv4Address::BROADCAST,
            next_header: IpProtocol::Udp,
            payload_len: udp_repr.header_len() + reply.len(),
            hop_limit: 64,
        };
        self.emit_ip_frame(guest_mac, ip_repr, |buf| {
            let mut packet = UdpPacket::new_unchecked(buf);
            let checksum_caps = ChecksumCapabilities::default();
            udp_repr.emit(
                &mut packet,
                &ip_repr.src_addr.into(),
                &ip_repr.dst_addr.into(),
                reply.len(),
                |b| b.copy_from_slice(&reply),
                &checksum_caps,
            );
        });
    }

    // ---- ICMP echo NAT (via Windows IcmpSendEcho2Ex) ----

    fn handle_icmp(&mut self, ip: Ipv4Repr, payload: &[u8]) {
        let checksum_caps = ChecksumCapabilities::default();
        let Ok(packet) = Icmpv4Packet::new_checked(payload) else {
            return;
        };
        let Ok(Icmpv4Repr::EchoRequest { ident, seq_no, data }) =
            Icmpv4Repr::parse(&packet, &checksum_caps)
        else {
            return;
        };
        let Some(guest_mac) = self.guest_mac else {
            return;
        };

        // ICMP has no hostname either: default-deny under a hostname
        // allowlist unless a CIDR rule permits the destination.
        if !self.egress.is_allowed_without_hostname(ip.dst_addr) {
            log_egress_decision("icmp", false, 0, None, ip.dst_addr, 0);
            self.send_icmp_dst_unreachable(ip, payload, guest_mac);
            return;
        }
        log_egress_decision("icmp", true, 0, None, ip.dst_addr, 0);

        let dst = ip.dst_addr;
        let data = data.to_vec();
        let src_addr = ip.dst_addr;
        let to_guest_tx = self.to_guest_tx.clone();
        let guest_ready = self.guest_ready.clone();
        // Windows' unprivileged IcmpSendEcho2Ex blocks synchronously, so it
        // runs off the engine thread; the reply frame is handed straight to
        // the guest-facing channel rather than routed back through
        // EngineEvent, since building it needs no shared NAT state.
        thread::spawn(move || {
            let Some(reply_data) = crate::icmp_win::echo(dst, &data) else {
                return;
            };
            let reply = Icmpv4Repr::EchoReply {
                ident,
                seq_no,
                data: &reply_data,
            };
            let ip_repr = Ipv4Repr {
                src_addr,
                dst_addr: GUEST_IP,
                next_header: IpProtocol::Icmp,
                payload_len: reply.buffer_len(),
                hop_limit: 64,
            };
            let checksum_caps = ChecksumCapabilities::default();
            let eth_repr = EthernetRepr {
                src_addr: GATEWAY_MAC,
                dst_addr: guest_mac,
                ethertype: EthernetProtocol::Ipv4,
            };
            // `Ipv4Repr::buffer_len()` returns only the fixed 20-byte header
            // ("we never emit any options"), not header+payload -- the
            // payload space has to be added separately or `payload_mut()`
            // (which correctly slices up to the header's `total_len` field)
            // indexes past the end of this buffer and panics.
            let total =
                EthernetFrame::<&[u8]>::header_len() + ip_repr.buffer_len() + ip_repr.payload_len;
            let mut frame = vec![0u8; total];
            {
                let mut eth = EthernetFrame::new_unchecked(&mut frame[..]);
                eth_repr.emit(&mut eth);
            }
            {
                let mut ip_packet =
                    Ipv4Packet::new_unchecked(&mut frame[EthernetFrame::<&[u8]>::header_len()..]);
                ip_repr.emit(&mut ip_packet, &checksum_caps);
                let mut icmp_packet = Icmpv4Packet::new_unchecked(ip_packet.payload_mut());
                reply.emit(&mut icmp_packet, &checksum_caps);
            }
            if to_guest_tx.send(frame).is_ok() {
                let _ = guest_ready.write(1);
            }
        });
    }

    /// Replies to a blocked echo request with ICMP Destination Unreachable
    /// (Communication Administratively Prohibited), so a blocked `ping`
    /// fails immediately instead of waiting out its own timeout -- the ICMP
    /// equivalent of the immediate RST sent for a blocked TCP SYN.
    fn send_icmp_dst_unreachable(
        &self,
        ip: Ipv4Repr,
        orig_payload: &[u8],
        guest_mac: EthernetAddress,
    ) {
        // RFC 792 requires at least the first 8 bytes of the original
        // datagram; `handle_icmp` only gets here after successfully parsing
        // an EchoRequest, which itself needs those same 8 bytes, so this is
        // always satisfied.
        let embedded_len = orig_payload.len().min(8);
        let reply = Icmpv4Repr::DstUnreachable {
            reason: Icmpv4DstUnreachable::CommProhibited,
            header: Ipv4Repr {
                src_addr: GUEST_IP,
                dst_addr: ip.dst_addr,
                next_header: IpProtocol::Icmp,
                payload_len: embedded_len,
                hop_limit: ip.hop_limit,
            },
            data: &orig_payload[..embedded_len],
        };
        let ip_repr = Ipv4Repr {
            src_addr: GATEWAY_IP,
            dst_addr: GUEST_IP,
            next_header: IpProtocol::Icmp,
            payload_len: reply.buffer_len(),
            hop_limit: 64,
        };
        self.emit_ip_frame(guest_mac, ip_repr, |buf| {
            let mut packet = Icmpv4Packet::new_unchecked(buf);
            let checksum_caps = ChecksumCapabilities::default();
            reply.emit(&mut packet, &checksum_caps);
        });
    }

    // ---- TCP NAT ----

    fn handle_tcp(&mut self, ip: Ipv4Repr, payload: &[u8]) {
        let checksum_caps = ChecksumCapabilities::default();
        let Ok(packet) = TcpPacket::new_checked(payload) else {
            return;
        };
        let Ok(tcp) = TcpRepr::parse(
            &packet,
            &ip.src_addr.into(),
            &ip.dst_addr.into(),
            &checksum_caps,
        ) else {
            return;
        };

        let key = TcpKey {
            guest_port: tcp.src_port,
            dst_ip: ip.dst_addr,
            dst_port: tcp.dst_port,
        };

        if tcp.control == TcpControl::Syn
            && !self.tcp_flows.contains_key(&key)
            && !self.pending_sni.contains_key(&key)
        {
            info!(
                "usernat: tcp SYN guest:{} -> {}:{} seq={}",
                key.guest_port, key.dst_ip, key.dst_port, tcp.seq_number
            );
            self.tcp_syn(key, ip.dst_addr, tcp);
            return;
        }

        if self.pending_sni.contains_key(&key) {
            self.handle_pending_sni(key, tcp);
            return;
        }

        let Some(flow) = self.tcp_flows.get_mut(&key) else {
            return;
        };
        flow.last_activity = Instant::now();

        if tcp.control == TcpControl::Rst {
            info!(
                "usernat: tcp RST guest:{} <- {}:{}",
                key.guest_port, key.dst_ip, key.dst_port
            );
            self.tcp_flows.remove(&key);
            return;
        }

        if let Some(ack) = tcp.ack_number {
            self.process_tcp_ack(key, ack, tcp.window_len);
        }

        let Some(flow) = self.tcp_flows.get_mut(&key) else {
            return;
        };

        // Accept only the byte we're actually expecting; out-of-order
        // delivery shouldn't happen on this link (see module doc comment).
        if !tcp.payload.is_empty() {
            if tcp.seq_number == flow.guest_next_seq {
                trace!(
                    "usernat: tcp guest:{} -> {}:{} ({} bytes to real socket)",
                    key.guest_port,
                    key.dst_ip,
                    key.dst_port,
                    tcp.payload.len()
                );
                if let Err(e) = flow.real.write_all(tcp.payload) {
                    error!(
                        "usernat: tcp write to {}:{} failed: {e}",
                        key.dst_ip, key.dst_port
                    );
                }
                flow.guest_next_seq = flow.guest_next_seq + tcp.payload.len();
            } else {
                warn!(
                    "usernat: tcp guest:{} -> {}:{} unexpected seq={} expected={}, dropping segment",
                    key.guest_port, key.dst_ip, key.dst_port, tcp.seq_number, flow.guest_next_seq
                );
            }
        }

        if tcp.control == TcpControl::Fin {
            info!(
                "usernat: tcp FIN guest:{} <- {}:{}",
                key.guest_port, key.dst_ip, key.dst_port
            );
            flow.guest_next_seq = flow.guest_next_seq + 1;
            let _ = flow.real.shutdown(std::net::Shutdown::Write);
            flow.state = TcpFlowState::CloseWait;
        }

        if flow.state == TcpFlowState::SynReceived && flow.send_una == flow.send_next {
            flow.state = TcpFlowState::Established;
        }

        let guest_mac = self.guest_mac;
        if let Some(guest_mac) = guest_mac {
            self.tcp_send_ack(key, guest_mac);
        }
    }

    /// Applies an incoming ACK number and window update from the guest:
    /// advances `send_una` (dropping newly-acked bytes from the front of
    /// `send_buffer`), records the guest's current receive window, and
    /// pushes out any data that's now within that window.
    fn process_tcp_ack(&mut self, key: TcpKey, ack: TcpSeqNumber, window_len: u16) {
        let Some(flow) = self.tcp_flows.get_mut(&key) else {
            return;
        };
        flow.guest_window = window_len as u32;
        if ack > flow.send_una {
            // `ack` can legitimately cover one byte beyond `send_buffer`'s
            // contents: a sent FIN consumes a sequence number
            // (`send_fin` advances `send_next` for it) without ever being
            // pushed into `send_buffer`, since it isn't data. Clamping the
            // *drain* to the buffer's length is correct (there's nothing
            // there to remove for that phantom byte); clamping how far
            // `send_una` itself advances to the same bound is not -- that
            // stranded `send_una` one byte behind `send_next` forever on
            // every connection that closes with a FIN, since the guest's
            // ack for the FIN can never be considered anything but
            // "unacked" again. `send_next` (not the buffer length) is the
            // real upper bound on what `ack` can validly claim.
            let advanced = ack.min(flow.send_next) - flow.send_una;
            let drained = advanced.min(flow.send_buffer.len());
            trace!(
                "usernat: tcp {}:{} -> guest:{} ack={} send_una {} -> {} (send_next={}, drained {} of buffer_len={})",
                key.dst_ip,
                key.dst_port,
                key.guest_port,
                ack,
                flow.send_una,
                flow.send_una + advanced,
                flow.send_next,
                drained,
                flow.send_buffer.len()
            );
            flow.send_buffer.drain(..drained);
            flow.send_una = flow.send_una + advanced;
            flow.last_send_time = if flow.send_next == flow.send_una {
                None
            } else {
                Some(Instant::now())
            };
        }
        self.try_send_more(key);
    }

    /// Sends as much of `send_buffer` as the guest's advertised window
    /// currently allows, starting from whatever hasn't been transmitted yet.
    /// Emits a deferred FIN once everything queued has been sent, if one is
    /// pending (see `TcpFlow::close_pending`).
    fn try_send_more(&mut self, key: TcpKey) {
        let Some(guest_mac) = self.guest_mac else {
            return;
        };
        loop {
            let Some(flow) = self.tcp_flows.get_mut(&key) else {
                return;
            };
            let in_flight = flow.send_next - flow.send_una;
            let unsent_len = flow.send_buffer.len().saturating_sub(in_flight);
            if unsent_len == 0 {
                if flow.close_pending {
                    self.send_fin(key, guest_mac);
                }
                return;
            }
            let usable_window = (flow.guest_window as usize).saturating_sub(in_flight);
            if usable_window == 0 {
                return;
            }
            let chunk_len = unsent_len.min(usable_window).min(MTU - 60);
            let chunk = flow.send_buffer[in_flight..in_flight + chunk_len].to_vec();
            let seq = flow.send_next;
            flow.send_next = flow.send_next + chunk_len;
            flow.last_send_time = Some(Instant::now());
            self.send_tcp_data(key, guest_mac, seq, &chunk);
        }
    }

    fn tcp_syn(&mut self, key: TcpKey, dst_addr: Ipv4Address, tcp: TcpRepr) {
        // The virtual gateway address isn't a real destination -- nothing on
        // the host actually listens there -- except for one deliberate
        // exception: a connection to the configured gateway proxy port is
        // hairpinned to the host's own loopback, so the guest can reach a
        // host-side proxy (e.g. for credential injection at the TLS layer)
        // without needing to know the host's real address. Anything else
        // aimed at the gateway is refused outright rather than left to fail
        // via a real connect attempt that was never going to succeed.
        if key.dst_ip == GATEWAY_IP {
            match self.gateway_proxy_port {
                Some(port) if port == key.dst_port => {
                    let connect_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
                    if self.tcp_connect_and_establish(key, dst_addr, tcp, connect_addr) {
                        log_egress_decision("tcp", true, key.guest_port, Some("<gateway-proxy>"), key.dst_ip, key.dst_port);
                    }
                }
                _ => {
                    log_egress_decision("tcp", false, key.guest_port, Some("<gateway>"), key.dst_ip, key.dst_port);
                    self.send_tcp_rst_for_syn(key, dst_addr, tcp);
                }
            }
            return;
        }

        // A CDN-backed hostname (github.com, anthropic.com, ...) has no
        // stable IP set a CIDR rule could pin to, but it does always show up
        // in the ClientHello's SNI. When hostname rules are configured, a
        // port-443 flow's egress decision has to wait for that -- complete
        // the guest-facing handshake now (so its TLS client actually sends
        // the ClientHello), buffer what it sends until the SNI is known,
        // then decide. See `handle_pending_sni`/`resolve_pending`.
        if key.dst_port == 443 && self.egress.has_hostname_rules() {
            self.tcp_syn_pending_sni(key, dst_addr, tcp);
            return;
        }

        // Reached for every TCP flow that isn't a hostname-checked 443 flow:
        // all non-443 ports, plus 443 itself when no hostname rules exist.
        // With a hostname allowlist active this is default-deny unless a
        // CIDR rule permits the destination, so port 80 / arbitrary ports
        // can't be used to walk around `--allow-host`. With no hostname
        // allowlist it is the unchanged IP/CIDR decision.
        if !self.egress.is_allowed_without_hostname(key.dst_ip) {
            log_egress_decision("tcp", false, key.guest_port, None, key.dst_ip, key.dst_port);
            self.send_tcp_rst_for_syn(key, dst_addr, tcp);
            return;
        }

        let connect_addr = SocketAddr::new(IpAddr::V4(key.dst_ip), key.dst_port);
        if self.tcp_connect_and_establish(key, dst_addr, tcp, connect_addr) {
            log_egress_decision("tcp", true, key.guest_port, None, key.dst_ip, key.dst_port);
        }
    }

    /// Connects a real socket, spawns its reader, and completes the
    /// guest-facing handshake (SYN-ACK) -- the common tail shared by a
    /// normal allowed SYN and a gateway-proxy hairpin, which differ only in
    /// which address the real socket actually connects to. Returns whether
    /// the connection succeeded (the caller logs the ALLOW decision itself,
    /// since what to log it *as* differs between the two callers).
    fn tcp_connect_and_establish(
        &mut self,
        key: TcpKey,
        dst_addr: Ipv4Address,
        tcp: TcpRepr,
        connect_addr: SocketAddr,
    ) -> bool {
        let real = match TcpStream::connect_timeout(&connect_addr, Duration::from_secs(5)) {
            Ok(real) => real,
            Err(e) => {
                error!("usernat: tcp connect to {connect_addr} failed: {e}");
                return false;
            }
        };
        info!(
            "usernat: tcp connected to {connect_addr}, sending SYN-ACK to guest:{}",
            key.guest_port
        );
        let _ = real.set_nonblocking(true);

        self.spawn_tcp_reader(key, &real);

        let local_isn = rand_isn();
        let flow = TcpFlow {
            state: TcpFlowState::SynReceived,
            real,
            guest_next_seq: tcp.seq_number + 1,
            send_una: local_isn + 1,
            send_next: local_isn + 1,
            send_buffer: Vec::new(),
            // Corrected by the guest's first ACK; TCP_WINDOW is the largest
            // value it could possibly advertise (window scaling is off, see
            // the SYN-ACK below), so this is a safe upper bound until then.
            guest_window: TCP_WINDOW as u32,
            last_send_time: None,
            close_pending: false,
            last_activity: Instant::now(),
        };
        self.tcp_flows.insert(key, flow);

        let Some(guest_mac) = self.guest_mac else {
            return true;
        };
        let flow = self.tcp_flows.get(&key).unwrap();
        let syn_ack = TcpRepr {
            src_port: key.dst_port,
            dst_port: key.guest_port,
            control: TcpControl::Syn,
            seq_number: local_isn,
            ack_number: Some(flow.guest_next_seq),
            window_len: TCP_WINDOW,
            window_scale: None,
            max_seg_size: Some((MTU - 40) as u16),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        self.emit_tcp(key, dst_addr, guest_mac, syn_ack);
        true
    }

    /// Completes the guest-facing handshake for a port-443 flow without
    /// opening a real socket yet -- mirrors the SYN-ACK half of `tcp_syn`'s
    /// allowed path exactly, just without a `TcpFlow`/real connection to go
    /// with it (there's nothing to connect to until the SNI names it).
    fn tcp_syn_pending_sni(&mut self, key: TcpKey, dst_addr: Ipv4Address, tcp: TcpRepr) {
        let local_isn = rand_isn();
        self.pending_sni.insert(
            key,
            PendingSniFlow {
                dst_addr,
                guest_next_seq: tcp.seq_number + 1,
                local_isn,
                buffered: Vec::new(),
                since: Instant::now(),
            },
        );

        let Some(guest_mac) = self.guest_mac else {
            return;
        };
        let pending = self.pending_sni.get(&key).unwrap();
        let syn_ack = TcpRepr {
            src_port: key.dst_port,
            dst_port: key.guest_port,
            control: TcpControl::Syn,
            seq_number: local_isn,
            ack_number: Some(pending.guest_next_seq),
            window_len: TCP_WINDOW,
            window_scale: None,
            max_seg_size: Some((MTU - 40) as u16),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        self.emit_tcp(key, dst_addr, guest_mac, syn_ack);
    }

    /// Feeds one incoming segment for a flow still waiting on its SNI:
    /// buffers any payload, keeps the guest's TCP stack moving with a plain
    /// ACK while undecided, and re-attempts the ClientHello parse after
    /// every append until it resolves one way or the other.
    fn handle_pending_sni(&mut self, key: TcpKey, tcp: TcpRepr) {
        if tcp.control == TcpControl::Rst {
            info!(
                "usernat: tcp RST guest:{} <- {}:{} (before SNI resolved)",
                key.guest_port, key.dst_ip, key.dst_port
            );
            self.pending_sni.remove(&key);
            return;
        }

        let Some(pending) = self.pending_sni.get_mut(&key) else {
            return;
        };
        if !tcp.payload.is_empty() {
            if tcp.seq_number == pending.guest_next_seq {
                pending.buffered.extend_from_slice(tcp.payload);
                pending.guest_next_seq = pending.guest_next_seq + tcp.payload.len();
            } else {
                warn!(
                    "usernat: tcp guest:{} -> {}:{} unexpected seq during SNI wait, dropping segment",
                    key.guest_port, key.dst_ip, key.dst_port
                );
            }
        }

        if tcp.control == TcpControl::Fin {
            info!(
                "usernat: tcp FIN guest:{} <- {}:{} (before SNI resolved)",
                key.guest_port, key.dst_ip, key.dst_port
            );
            self.pending_sni.remove(&key);
            return;
        }

        let pending = self.pending_sni.get(&key).unwrap();
        match sni::parse_client_hello_sni(&pending.buffered) {
            SniResult::Incomplete if pending.buffered.len() >= MAX_SNI_BUFFER => {
                self.deny_pending(key, None, "sni parse budget exceeded");
            }
            SniResult::Incomplete => self.ack_pending(key),
            SniResult::NotTls => self.deny_pending(key, None, "not a TLS ClientHello"),
            SniResult::Found(host) => self.resolve_pending(key, host),
        }
    }

    /// ACKs everything buffered so far without deciding anything yet, so the
    /// guest's TCP stack keeps sending the rest of its ClientHello instead
    /// of stalling on an unacked segment.
    fn ack_pending(&mut self, key: TcpKey) {
        let Some(guest_mac) = self.guest_mac else {
            return;
        };
        let Some(pending) = self.pending_sni.get(&key) else {
            return;
        };
        let ack = TcpRepr {
            src_port: key.dst_port,
            dst_port: key.guest_port,
            control: TcpControl::None,
            seq_number: pending.local_isn + 1,
            ack_number: Some(pending.guest_next_seq),
            window_len: TCP_WINDOW,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        self.emit_tcp(key, key.dst_ip, guest_mac, ack);
    }

    /// Denies a pending flow: logs the decision, tears it down, and RSTs the
    /// guest immediately (the handshake already completed, so -- unlike a
    /// denied SYN -- this can't just skip completing it; a clean RST is the
    /// equivalent "refused" signal at this stage).
    fn deny_pending(&mut self, key: TcpKey, host: Option<&str>, reason: &str) {
        log_egress_decision("tcp", false, key.guest_port, host, key.dst_ip, key.dst_port);
        let Some(pending) = self.pending_sni.remove(&key) else {
            return;
        };
        warn!(
            "usernat: sni: denying guest:{} -> {}:{}: {reason}",
            key.guest_port, key.dst_ip, key.dst_port
        );
        let Some(guest_mac) = self.guest_mac else {
            return;
        };
        let rst = TcpRepr {
            src_port: key.dst_port,
            dst_port: key.guest_port,
            control: TcpControl::Rst,
            seq_number: pending.local_isn + 1,
            ack_number: Some(pending.guest_next_seq),
            window_len: 0,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        self.emit_tcp(key, pending.dst_addr, guest_mac, rst);
    }

    /// A complete ClientHello was parsed and its SNI (if any) is known: make
    /// the actual egress decision, and on ALLOW connect the real socket and
    /// promote this into a normal `TcpFlow`, forwarding the buffered
    /// ClientHello bytes first so the destination sees exactly what the
    /// guest sent.
    fn resolve_pending(&mut self, key: TcpKey, host: Option<String>) {
        // Allow only if the SNI hostname passes policy AND (under a hostname
        // allowlist) the guest is connecting to an IP a real resolver
        // response recently gave for that same name. The second half closes
        // `connect(attacker_ip:443)` + `SNI=allowed-host`: an allowed name
        // no longer authorizes an arbitrary destination IP. A ClientHello
        // with no SNI satisfies neither and is denied, as before. See
        // `dnscache::evaluate_sni_flow`.
        let norm = host.as_deref().map(normalize_host);
        let decision = dnscache::evaluate_sni_flow(
            &self.egress,
            &self.dns_cache,
            host.as_deref(),
            key.dst_ip,
            Instant::now(),
        );
        log_egress_decision(
            "tcp",
            decision.is_ok(),
            key.guest_port,
            norm.as_deref(),
            key.dst_ip,
            key.dst_port,
        );
        if let Err(reason) = decision {
            self.deny_pending(key, norm.as_deref(), reason);
            return;
        }

        let Some(pending) = self.pending_sni.remove(&key) else {
            return;
        };
        let real = match TcpStream::connect_timeout(
            &SocketAddr::new(IpAddr::V4(key.dst_ip), key.dst_port),
            Duration::from_secs(5),
        ) {
            Ok(real) => real,
            Err(e) => {
                error!(
                    "usernat: tcp connect to {}:{} failed after sni allow: {e}",
                    key.dst_ip, key.dst_port
                );
                return;
            }
        };
        let _ = real.set_nonblocking(true);
        self.spawn_tcp_reader(key, &real);

        let mut flow = TcpFlow {
            state: TcpFlowState::Established,
            real,
            guest_next_seq: pending.guest_next_seq,
            send_una: pending.local_isn + 1,
            send_next: pending.local_isn + 1,
            send_buffer: Vec::new(),
            guest_window: TCP_WINDOW as u32,
            last_send_time: None,
            close_pending: false,
            last_activity: Instant::now(),
        };
        if let Err(e) = flow.real.write_all(&pending.buffered) {
            error!(
                "usernat: tcp write of buffered ClientHello to {}:{} failed: {e}",
                key.dst_ip, key.dst_port
            );
        }
        self.tcp_flows.insert(key, flow);
    }

    /// Refuses a blocked SYN with an immediate RST-ACK rather than
    /// completing the handshake, so the guest sees a clean "connection
    /// refused" instead of hanging until its own connect timeout. No flow
    /// is created -- there's nothing to track for a connection that never
    /// opened.
    fn send_tcp_rst_for_syn(&self, key: TcpKey, dst_addr: Ipv4Address, syn: TcpRepr) {
        let Some(guest_mac) = self.guest_mac else {
            return;
        };
        let rst = TcpRepr {
            src_port: key.dst_port,
            dst_port: key.guest_port,
            control: TcpControl::Rst,
            seq_number: TcpSeqNumber(0),
            ack_number: Some(syn.seq_number + 1),
            window_len: 0,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        self.emit_tcp(key, dst_addr, guest_mac, rst);
    }

    fn spawn_tcp_reader(&self, key: TcpKey, real: &TcpStream) {
        let Ok(mut reader) = real.try_clone() else {
            return;
        };
        // Blocking reads on this dedicated thread; see the doc comment on
        // `spawn_udp_reader` for why the engine thread must never also read
        // from this same socket.
        let _ = reader.set_nonblocking(false);
        let tx = self.events_tx.clone();
        thread::spawn(move || {
            let mut buf = [0u8; MTU];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => {
                        let _ = tx.send(EngineEvent::TcpClosed(key));
                        return;
                    }
                    Ok(n) => {
                        if tx
                            .send(EngineEvent::TcpReadable(key, buf[..n].to_vec()))
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => {
                        let _ = tx.send(EngineEvent::TcpClosed(key));
                        return;
                    }
                }
            }
        });
    }

    fn pump_tcp_from_real(&mut self, key: TcpKey, data: Vec<u8>) {
        let Some(flow) = self.tcp_flows.get_mut(&key) else {
            return;
        };
        trace!(
            "usernat: tcp {}:{} -> guest:{} ({} bytes from real socket)",
            key.dst_ip,
            key.dst_port,
            key.guest_port,
            data.len()
        );
        flow.send_buffer.extend_from_slice(&data);
        flow.last_activity = Instant::now();

        // Only sends what the guest's current receive window allows; the
        // rest stays buffered in `send_buffer` until an ACK frees up room.
        self.try_send_more(key);
    }

    fn send_tcp_data(&mut self, key: TcpKey, guest_mac: EthernetAddress, seq: TcpSeqNumber, data: &[u8]) {
        let Some(flow) = self.tcp_flows.get(&key) else {
            return;
        };
        let tcp = TcpRepr {
            src_port: key.dst_port,
            dst_port: key.guest_port,
            control: TcpControl::None,
            seq_number: seq,
            ack_number: Some(flow.guest_next_seq),
            window_len: TCP_WINDOW,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: data,
        };
        self.emit_tcp(key, key.dst_ip, guest_mac, tcp);
    }

    fn tcp_send_ack(&mut self, key: TcpKey, guest_mac: EthernetAddress) {
        let Some(flow) = self.tcp_flows.get(&key) else {
            return;
        };
        let tcp = TcpRepr {
            src_port: key.dst_port,
            dst_port: key.guest_port,
            control: TcpControl::None,
            seq_number: flow.send_next,
            ack_number: Some(flow.guest_next_seq),
            window_len: TCP_WINDOW,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        self.emit_tcp(key, key.dst_ip, guest_mac, tcp);
    }

    /// The real socket hit EOF. If everything currently queued has already
    /// been handed to `try_send_more` at least once, send the FIN now;
    /// otherwise defer it (see `TcpFlow::close_pending`) until draining
    /// finishes so the FIN's sequence number can't collide with unsent data.
    fn close_tcp_flow(&mut self, key: TcpKey) {
        let Some(guest_mac) = self.guest_mac else {
            self.tcp_flows.remove(&key);
            return;
        };
        let Some(flow) = self.tcp_flows.get_mut(&key) else {
            return;
        };
        let in_flight = flow.send_next - flow.send_una;
        if flow.send_buffer.len() > in_flight {
            flow.close_pending = true;
            return;
        }
        self.send_fin(key, guest_mac);
    }

    fn send_fin(&mut self, key: TcpKey, guest_mac: EthernetAddress) {
        let Some(flow) = self.tcp_flows.get_mut(&key) else {
            return;
        };
        let fin = TcpRepr {
            src_port: key.dst_port,
            dst_port: key.guest_port,
            control: TcpControl::Fin,
            seq_number: flow.send_next,
            ack_number: Some(flow.guest_next_seq),
            window_len: TCP_WINDOW,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        flow.send_next = flow.send_next + 1;
        flow.close_pending = false;
        flow.state = TcpFlowState::FinWait;
        self.emit_tcp(key, key.dst_ip, guest_mac, fin);
    }

    fn emit_tcp(&self, key: TcpKey, dst_ip: Ipv4Address, guest_mac: EthernetAddress, tcp: TcpRepr) {
        // Control segments (connection open/close) stay visible by default;
        // the overwhelming majority of emitted segments are routine data/ack
        // traffic under load (hundreds of thousands per large download), so
        // those only show up with trace-level logging enabled.
        match tcp.control {
            TcpControl::None => trace!(
                "usernat: tcp emit {}:{} -> guest:{} control={:?} seq={} ack={:?} payload={}",
                dst_ip,
                key.dst_port,
                key.guest_port,
                tcp.control,
                tcp.seq_number,
                tcp.ack_number,
                tcp.payload.len()
            ),
            _ => info!(
                "usernat: tcp emit {}:{} -> guest:{} control={:?} seq={} ack={:?} payload={}",
                dst_ip,
                key.dst_port,
                key.guest_port,
                tcp.control,
                tcp.seq_number,
                tcp.ack_number,
                tcp.payload.len()
            ),
        }
        let ip_repr = Ipv4Repr {
            src_addr: dst_ip,
            dst_addr: GUEST_IP,
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        self.emit_ip_frame(guest_mac, ip_repr, |buf| {
            let mut packet = TcpPacket::new_unchecked(buf);
            let checksum_caps = ChecksumCapabilities::default();
            tcp.emit(
                &mut packet,
                &ip_repr.src_addr.into(),
                &ip_repr.dst_addr.into(),
                &checksum_caps,
            );
        });
    }

    fn emit_ip_frame(
        &self,
        guest_mac: EthernetAddress,
        ip_repr: Ipv4Repr,
        fill_payload: impl FnOnce(&mut [u8]),
    ) {
        let checksum_caps = ChecksumCapabilities::default();
        let eth_repr = EthernetRepr {
            src_addr: GATEWAY_MAC,
            dst_addr: guest_mac,
            ethertype: EthernetProtocol::Ipv4,
        };
        // `Ipv4Repr::buffer_len()` returns only the fixed 20-byte header, not
        // header+payload -- see the comment in the (near-identical) ICMP
        // reply construction above for why this matters.
        let total =
            EthernetFrame::<&[u8]>::header_len() + ip_repr.buffer_len() + ip_repr.payload_len;
        let mut frame = vec![0u8; total];
        {
            let mut eth = EthernetFrame::new_unchecked(&mut frame[..]);
            eth_repr.emit(&mut eth);
        }
        {
            let mut ip_packet =
                Ipv4Packet::new_unchecked(&mut frame[EthernetFrame::<&[u8]>::header_len()..]);
            ip_repr.emit(&mut ip_packet, &checksum_caps);
            fill_payload(ip_packet.payload_mut());
        }
        self.send_to_guest(frame);
    }

    fn emit_ethernet(
        &self,
        dst_mac: EthernetAddress,
        ethertype: EthernetProtocol,
        payload_len: usize,
        fill_payload: impl FnOnce(&mut [u8]),
    ) {
        let eth_repr = EthernetRepr {
            src_addr: GATEWAY_MAC,
            dst_addr: dst_mac,
            ethertype,
        };
        let total = EthernetFrame::<&[u8]>::header_len() + payload_len;
        let mut frame = vec![0u8; total];
        {
            let mut eth = EthernetFrame::new_unchecked(&mut frame[..]);
            eth_repr.emit(&mut eth);
            fill_payload(eth.payload_mut());
        }
        self.send_to_guest(frame);
    }
}

fn rand_isn() -> TcpSeqNumber {
    use rand::Rng;
    TcpSeqNumber(rand::rng().random::<i32>())
}

/// `NetBackend` frontend: the actual worker thread only ever touches this,
/// handing guest frames to the NAT engine and draining guest-bound frames
/// from it. All NAT/DHCP/ARP/TCP state lives on the engine thread.
pub struct UserNat {
    to_nat_tx: Sender<EngineEvent>,
    from_nat_rx: Receiver<Vec<u8>>,
    ready_evt: EventFd,
}

impl UserNat {
    pub fn new(egress: EgressPolicy, gateway_proxy_port: Option<u16>) -> Result<Self, ConnectError> {
        let ready_evt = EventFd::new(utils::eventfd::EFD_NONBLOCK).map_err(ConnectError::UserNat)?;
        let (to_nat_tx, events_rx) = channel();
        let (to_guest_tx, from_nat_rx) = channel();

        let engine = NatEngine {
            events_rx,
            events_tx: to_nat_tx.clone(),
            to_guest_tx,
            guest_ready: ready_evt.try_clone().map_err(ConnectError::UserNat)?,
            guest_mac: None,
            tcp_flows: HashMap::new(),
            pending_sni: HashMap::new(),
            udp_flows: HashMap::new(),
            udp_last_activity: HashMap::new(),
            egress,
            dns_cache: DnsCache::new(),
            gateway_proxy_port,
        };
        thread::Builder::new()
            .name("virtio-net usernat".into())
            .spawn(move || engine.run())
            .map_err(|e| ConnectError::UserNat(io::Error::other(e.to_string())))?;

        Ok(Self {
            to_nat_tx,
            from_nat_rx,
            ready_evt,
        })
    }
}

impl NetBackend for UserNat {
    fn read_frame(&mut self, buf: &mut [u8]) -> Result<usize, ReadError> {
        let hdr_len = write_virtio_net_hdr(buf);
        match self.from_nat_rx.try_recv() {
            Ok(frame) => {
                let end = hdr_len + frame.len();
                if end > buf.len() {
                    return Err(ReadError::NothingRead);
                }
                buf[hdr_len..end].copy_from_slice(&frame);
                Ok(end)
            }
            Err(_) => {
                // The channel is empty: clear the eventfd so it stops
                // reporting readable until the next frame is queued. Doing
                // this only here (rather than by peeking ahead after every
                // successful recv) avoids popping and silently discarding
                // the next real frame -- `try_recv` has no non-destructive
                // peek.
                let _ = self.ready_evt.read();
                Err(ReadError::NothingRead)
            }
        }
    }

    fn write_frame(&mut self, hdr_len: usize, buf: &mut [u8]) -> Result<(), WriteError> {
        let frame = buf[hdr_len..].to_vec();
        self.to_nat_tx
            .send(EngineEvent::GuestFrame(frame))
            .map_err(|_| WriteError::ProcessNotRunning)
    }

    fn has_unfinished_write(&self) -> bool {
        false
    }

    fn try_finish_write(&mut self, _hdr_len: usize, _buf: &[u8]) -> Result<(), WriteError> {
        Ok(())
    }

    fn raw_socket_fd(&self) -> RawFd {
        self.ready_evt.as_raw_fd()
    }
}

/// Minimal DHCP server: hands out a single fixed lease to whoever asks. No
/// real lease table since there is exactly one guest.
mod dhcp {
    use smoltcp::wire::{EthernetAddress, Ipv4Address};

    pub const DHCPDISCOVER: u8 = 1;
    pub const DHCPOFFER: u8 = 2;
    pub const DHCPREQUEST: u8 = 3;
    pub const DHCPACK: u8 = 5;

    const MAGIC_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];

    pub struct DhcpRequest {
        pub xid: [u8; 4],
        pub chaddr: EthernetAddress,
        pub msg_type: u8,
    }

    pub fn parse(payload: &[u8]) -> Option<DhcpRequest> {
        if payload.len() < 240 || payload[0] != 1 {
            return None; // not BOOTREQUEST, or too short to have options
        }
        let xid = [payload[4], payload[5], payload[6], payload[7]];
        let chaddr = EthernetAddress([
            payload[28], payload[29], payload[30], payload[31], payload[32], payload[33],
        ]);
        if payload[236..240] != MAGIC_COOKIE {
            return None;
        }

        let mut msg_type = None;
        let mut i = 240;
        while i + 1 < payload.len() {
            let opt = payload[i];
            if opt == 0xff {
                break;
            }
            if opt == 0 {
                i += 1;
                continue;
            }
            let len = payload[i + 1] as usize;
            if opt == 53 && len == 1 && i + 2 < payload.len() {
                msg_type = Some(payload[i + 2]);
            }
            i += 2 + len;
        }

        Some(DhcpRequest {
            xid,
            chaddr,
            msg_type: msg_type?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_reply(
        req: &DhcpRequest,
        msg_type: u8,
        your_ip: Ipv4Address,
        server_ip: Ipv4Address,
        netmask: Ipv4Address,
        dns_ip: Ipv4Address,
    ) -> Vec<u8> {
        let mut out = vec![0u8; 240];
        out[0] = 2; // BOOTREPLY
        out[1] = 1; // htype = Ethernet
        out[2] = 6; // hlen
        out[4..8].copy_from_slice(&req.xid);
        out[16..20].copy_from_slice(&your_ip.octets());
        out[20..24].copy_from_slice(&server_ip.octets());
        out[28..34].copy_from_slice(&req.chaddr.0);
        out[236..240].copy_from_slice(&MAGIC_COOKIE);

        let push_opt = |out: &mut Vec<u8>, code: u8, data: &[u8]| {
            out.push(code);
            out.push(data.len() as u8);
            out.extend_from_slice(data);
        };

        push_opt(&mut out, 53, &[msg_type]);
        push_opt(&mut out, 54, &server_ip.octets());
        push_opt(&mut out, 51, &604_800u32.to_be_bytes()); // lease time: 7 days
        push_opt(&mut out, 1, &netmask.octets());
        push_opt(&mut out, 3, &server_ip.octets()); // router
        push_opt(&mut out, 6, &dns_ip.octets());
        out.push(0xff);
        out
    }
}
