use crate::client::sniff::ParseStatus;

/// Parses a TLS ClientHello record to extract the Server Name Indication (SNI) hostname.
///
/// Safe, zero-unsafe, bounds-checked implementation supporting TLS 1.0–1.3 ClientHello messages.
pub fn parse_tls_sni(data: &[u8]) -> ParseStatus {
    if data.is_empty() {
        return ParseStatus::NeedMoreData;
    }

    // TLS Record Header: ContentType(1) = 0x16 (Handshake), Version(2) = 0x03 0x00..=0x04, Length(2)
    if data[0] != 0x16 {
        return ParseStatus::NotMatched;
    }
    if data.len() < 5 {
        return ParseStatus::NeedMoreData;
    }
    if data[1] != 0x03 || data[2] > 0x04 {
        return ParseStatus::NotMatched;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if !(4..=16384 + 2048).contains(&record_len) {
        return ParseStatus::NotMatched;
    }

    let payload = &data[5..];
    if payload.len() < 4 {
        return ParseStatus::NeedMoreData;
    }

    // Handshake Header: HandshakeType(1) = 0x01 (ClientHello), Length(3)
    if payload[0] != 0x01 {
        return ParseStatus::NotMatched;
    }
    let hs_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    let needed_total = 4 + hs_len;

    if payload.len() < record_len && payload.len() < needed_total {
        return ParseStatus::NeedMoreData;
    }

    let hs = &payload[4..payload.len().min(needed_total)];
    let mut pos = 0usize;

    // ClientVersion(2) + Random(32)
    if hs.len() < pos + 34 {
        return if payload.len() < needed_total {
            ParseStatus::NeedMoreData
        } else {
            ParseStatus::NotMatched
        };
    }
    pos += 34;

    // SessionID: length(1) + bytes
    if hs.len() < pos + 1 {
        return need_or_fail(payload.len(), needed_total);
    }
    let session_id_len = hs[pos] as usize;
    pos += 1;
    if hs.len() < pos + session_id_len {
        return need_or_fail(payload.len(), needed_total);
    }
    pos += session_id_len;

    // CipherSuites: length(2) + bytes
    if hs.len() < pos + 2 {
        return need_or_fail(payload.len(), needed_total);
    }
    let cipher_suites_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    if cipher_suites_len < 2 || !cipher_suites_len.is_multiple_of(2) {
        return ParseStatus::NotMatched;
    }
    if hs.len() < pos + cipher_suites_len {
        return need_or_fail(payload.len(), needed_total);
    }
    pos += cipher_suites_len;

    // CompressionMethods: length(1) + bytes
    if hs.len() < pos + 1 {
        return need_or_fail(payload.len(), needed_total);
    }
    let comp_len = hs[pos] as usize;
    pos += 1;
    if comp_len == 0 {
        return ParseStatus::NotMatched;
    }
    if hs.len() < pos + comp_len {
        return need_or_fail(payload.len(), needed_total);
    }
    pos += comp_len;

    // Extensions: length(2) + extension entries
    if hs.len() == pos {
        return ParseStatus::NotMatched;
    }
    if hs.len() < pos + 2 {
        return need_or_fail(payload.len(), needed_total);
    }
    let ext_total_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    if hs.len() < pos + ext_total_len {
        return need_or_fail(payload.len(), needed_total);
    }
    let ext_end = pos + ext_total_len;

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return ParseStatus::NotMatched;
        }
        if ext_type == 0x0000 {
            // server_name extension
            let sni_data = &hs[pos..pos + ext_len];
            return parse_sni_extension(sni_data);
        }
        pos += ext_len;
    }

    ParseStatus::NotMatched
}

fn parse_sni_extension(ext: &[u8]) -> ParseStatus {
    if ext.len() < 2 {
        return ParseStatus::NotMatched;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    if 2 + list_len > ext.len() {
        return ParseStatus::NotMatched;
    }
    let mut pos = 2;
    let end = 2 + list_len;
    while pos + 3 <= end {
        let name_type = ext[pos];
        let name_len = u16::from_be_bytes([ext[pos + 1], ext[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > end {
            return ParseStatus::NotMatched;
        }
        if name_type == 0x00 {
            // host_name
            if let Ok(host) = std::str::from_utf8(&ext[pos..pos + name_len]) {
                return ParseStatus::Found(host.to_string());
            }
            return ParseStatus::NotMatched;
        }
        pos += name_len;
    }
    ParseStatus::NotMatched
}

fn need_or_fail(have: usize, need: usize) -> ParseStatus {
    if have < need {
        ParseStatus::NeedMoreData
    } else {
        ParseStatus::NotMatched
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Constructs a valid minimal TLS 1.2/1.3 ClientHello containing an SNI extension.
    pub fn build_test_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        // SNI extension body: list_len(2) + type(1) + name_len(2) + name
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + sni_bytes.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_bytes);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0xAA; 32]); // Random
        body.push(0x00); // SessionID len = 0
        body.extend_from_slice(&2u16.to_be_bytes()); // CipherSuites len = 2
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0x01); // Compression len = 1
        body.push(0x00); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(0x01); // ClientHello
        let bl = body.len();
        handshake.push(((bl >> 16) & 0xff) as u8);
        handshake.push(((bl >> 8) & 0xff) as u8);
        handshake.push((bl & 0xff) as u8);
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16); // Handshake
        record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn parses_complete_and_fragmented_client_hello() {
        let hello = build_test_client_hello("api.example.com");
        assert_eq!(parse_tls_sni(&hello[..10]), ParseStatus::NeedMoreData);
        assert_eq!(
            parse_tls_sni(&hello),
            ParseStatus::Found("api.example.com".into())
        );
    }

    #[test]
    fn rejects_non_tls_traffic() {
        assert_eq!(
            parse_tls_sni(b"SSH-2.0-OpenSSH_9.6\r\n"),
            ParseStatus::NotMatched
        );
    }
}
