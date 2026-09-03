// Copyright 2026 Red Hat, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Minimal TLS ClientHello parser: extracts the SNI (`server_name`
//! extension) hostname, if present, so `usernat` can make a hostname-based
//! egress decision on a port-443 flow before ever opening a real socket to
//! the destination. See `egress.rs`'s module doc for why this exists instead
//! of relying on IP/CIDR rules alone.
//!
//! Only the fields needed to reach the extensions list are walked; anything
//! else in the ClientHello (cipher suites, compression methods, other
//! extensions) is skipped over by length, not interpreted.
//!
//! Guest input is untrusted and arrives incrementally (one TCP segment at a
//! time), so this must never panic and must distinguish "not enough bytes
//! yet" from "this will never be a valid ClientHello" -- the caller keeps
//! buffering in the first case and fails closed immediately in the second.

/// Bounds-checked, panic-free cursor over the buffer being parsed.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_be_bytes([s[0], s[1]]))
    }

    fn u24(&mut self) -> Option<u32> {
        self.take(3)
            .map(|s| u32::from_be_bytes([0, s[0], s[1], s[2]]))
    }
}

pub enum SniResult {
    /// Not enough bytes yet to tell either way; keep buffering.
    Incomplete,
    /// Definitely not a TLS ClientHello (wrong record or handshake type) --
    /// fail closed immediately rather than waiting for more data that will
    /// never make this valid.
    NotTls,
    /// A complete ClientHello was parsed. `None` means it was a real
    /// ClientHello that simply didn't include an SNI extension.
    Found(Option<String>),
}

pub fn parse_client_hello_sni(buf: &[u8]) -> SniResult {
    let mut r = Reader::new(buf);

    // TLS record header: content_type(1) version(2) length(2). 0x16 =
    // Handshake. (A real ClientHello is a single record in practice; a
    // ClientHello fragmented across multiple TLS records is vanishingly
    // rare and not handled here -- `NotTls`/`Incomplete` on split input is
    // an acceptable fail-closed outcome, not a correctness bug.)
    let Some(content_type) = r.u8() else {
        return SniResult::Incomplete;
    };
    if content_type != 0x16 {
        return SniResult::NotTls;
    }
    let Some(_version) = r.u16() else {
        return SniResult::Incomplete;
    };
    let Some(record_len) = r.u16() else {
        return SniResult::Incomplete;
    };
    let Some(record) = r.take(record_len as usize) else {
        return SniResult::Incomplete;
    };

    let mut hr = Reader::new(record);
    // Handshake header: msg_type(1) length(3). 0x01 = ClientHello.
    let Some(msg_type) = hr.u8() else {
        return SniResult::Incomplete;
    };
    if msg_type != 0x01 {
        return SniResult::NotTls;
    }
    let Some(hs_len) = hr.u24() else {
        return SniResult::Incomplete;
    };
    let Some(body) = hr.take(hs_len as usize) else {
        return SniResult::Incomplete;
    };

    SniResult::Found(extract_sni(body))
}

/// Walks a ClientHello body (everything after the handshake header) to find
/// the SNI extension. Returns `None` for anything malformed inside it too --
/// unlike the caller, there's no "wait for more data" option once the full
/// ClientHello (per its own declared length) is already in hand.
fn extract_sni(body: &[u8]) -> Option<String> {
    let mut r = Reader::new(body);
    r.skip(2)?; // legacy_version
    r.skip(32)?; // random
    let sid_len = r.u8()?;
    r.skip(sid_len as usize)?;
    let cs_len = r.u16()?;
    r.skip(cs_len as usize)?;
    let cm_len = r.u8()?;
    r.skip(cm_len as usize)?;

    // Extensions are optional in principle; a ClientHello with none simply
    // has no more bytes here.
    let Some(ext_total_len) = r.u16() else {
        return None;
    };
    let extensions = r.take(ext_total_len as usize)?;

    let mut er = Reader::new(extensions);
    loop {
        let Some(ext_type) = er.u16() else {
            return None;
        };
        let ext_len = er.u16()?;
        let ext_data = er.take(ext_len as usize)?;
        if ext_type == 0 {
            // server_name extension: server_name_list_len(2), then entries
            // of name_type(1) + name_len(2) + name.
            let mut sr = Reader::new(ext_data);
            let list_len = sr.u16()?;
            let list = sr.take(list_len as usize)?;
            let mut lr = Reader::new(list);
            loop {
                let Some(name_type) = lr.u8() else { break };
                let name_len = lr.u16()?;
                let name = lr.take(name_len as usize)?;
                if name_type == 0 {
                    return std::str::from_utf8(name).ok().map(str::to_ascii_lowercase);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a syntactically minimal but complete ClientHello (empty
    /// cipher suites/compression list) with an optional SNI extension, so
    /// tests exercise the real parser rather than hand-picked byte dumps.
    fn build_client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version (TLS 1.2)
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id_len = 0
        body.extend_from_slice(&0u16.to_be_bytes()); // cipher_suites_len = 0
        body.push(0); // compression_methods_len = 0

        let mut extensions = Vec::new();
        if let Some(host) = sni {
            let mut server_name_list = Vec::new();
            server_name_list.push(0u8); // name_type = host_name
            server_name_list.extend_from_slice(&(host.len() as u16).to_be_bytes());
            server_name_list.extend_from_slice(host.as_bytes());

            let mut sni_ext_data = Vec::new();
            sni_ext_data.extend_from_slice(&(server_name_list.len() as u16).to_be_bytes());
            sni_ext_data.extend_from_slice(&server_name_list);

            extensions.extend_from_slice(&0u16.to_be_bytes()); // ext_type = server_name
            extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&sni_ext_data);
        }
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(0x01); // ClientHello
        let len = (body.len() as u32).to_be_bytes();
        handshake.extend_from_slice(&len[1..]); // 3-byte length
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16); // Handshake
        record.extend_from_slice(&[0x03, 0x01]); // record version
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn parses_sni_from_a_complete_client_hello() {
        let hello = build_client_hello(Some("api.github.com"));
        match parse_client_hello_sni(&hello) {
            SniResult::Found(Some(name)) => assert_eq!(name, "api.github.com"),
            _ => panic!("expected Found(Some(..))"),
        }
    }

    #[test]
    fn client_hello_without_sni_extension() {
        let hello = build_client_hello(None);
        match parse_client_hello_sni(&hello) {
            SniResult::Found(None) => {}
            _ => panic!("expected Found(None)"),
        }
    }

    #[test]
    fn incomplete_input_asks_for_more() {
        let hello = build_client_hello(Some("api.anthropic.com"));
        // Truncate mid-record: still plausible, just not fully arrived yet.
        assert!(matches!(
            parse_client_hello_sni(&hello[..hello.len() - 5]),
            SniResult::Incomplete
        ));
        assert!(matches!(
            parse_client_hello_sni(&hello[..3]),
            SniResult::Incomplete
        ));
        assert!(matches!(parse_client_hello_sni(&[]), SniResult::Incomplete));
    }

    #[test]
    fn non_tls_content_is_rejected_immediately() {
        // Plain HTTP request, not a TLS record at all.
        assert!(matches!(
            parse_client_hello_sni(b"GET / HTTP/1.1\r\n"),
            SniResult::NotTls
        ));
    }

    #[test]
    fn tls_record_that_isnt_a_client_hello_is_rejected() {
        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&4u16.to_be_bytes());
        record.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]); // ServerHello (0x02), not ClientHello
        assert!(matches!(parse_client_hello_sni(&record), SniResult::NotTls));
    }

    #[test]
    fn hostname_is_lowercased() {
        let hello = build_client_hello(Some("API.GitHub.com"));
        match parse_client_hello_sni(&hello) {
            SniResult::Found(Some(name)) => assert_eq!(name, "api.github.com"),
            _ => panic!("expected Found(Some(..))"),
        }
    }
}
