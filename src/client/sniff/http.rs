use crate::client::sniff::ParseStatus;

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

/// Parses an HTTP/1.x request head to extract the `Host` header hostname (without port).
pub fn parse_http_host(data: &[u8]) -> ParseStatus {
    if data.is_empty() {
        return ParseStatus::NeedMoreData;
    }

    // Check whether `data` starts with or is a valid prefix of a known HTTP method.
    let mut exact_match = false;
    let mut prefix_match = false;
    for method in HTTP_METHODS {
        if data.len() >= method.len() {
            if &data[..method.len()] == *method {
                exact_match = true;
                break;
            }
        } else if method.starts_with(data) {
            prefix_match = true;
        }
    }

    if !exact_match {
        return if prefix_match {
            ParseStatus::NeedMoreData
        } else {
            ParseStatus::NotMatched
        };
    }

    // Scan lines after the request line.
    let mut lines = data.split(|&b| b == b'\n');
    let first_line = match lines.next() {
        Some(l) => l,
        None => return ParseStatus::NeedMoreData,
    };

    // Ensure first line is complete (ends with '\n' in original slice).
    if first_line.len() == data.len() {
        return ParseStatus::NeedMoreData;
    }

    for line in lines {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.is_empty() {
            // Reached end of HTTP headers without finding Host.
            return ParseStatus::NotMatched;
        }
        if let Some(colon_pos) = trimmed.iter().position(|&b| b == b':') {
            let name = &trimmed[..colon_pos];
            if name.eq_ignore_ascii_case(b"host") {
                // Make sure this line actually ended with '\n' in `data` so value isn't truncated.
                let line_end_offset =
                    (line.as_ptr() as usize) - (data.as_ptr() as usize) + line.len();
                if line_end_offset >= data.len() {
                    return ParseStatus::NeedMoreData;
                }
                let raw_val = match std::str::from_utf8(&trimmed[colon_pos + 1..]) {
                    Ok(s) => s.trim(),
                    Err(_) => return ParseStatus::NotMatched,
                };
                if raw_val.is_empty() {
                    return ParseStatus::NotMatched;
                }
                // Strip optional `:port` (ignore bracketed IPv6 since caller filters IP literals).
                let host = if raw_val.starts_with('[') {
                    raw_val
                } else {
                    raw_val.split(':').next().unwrap_or(raw_val)
                };
                return ParseStatus::Found(host.to_string());
            }
        }
    }

    ParseStatus::NeedMoreData
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_host_and_handles_fragmentation() {
        assert_eq!(parse_http_host(b"GE"), ParseStatus::NeedMoreData);
        assert_eq!(
            parse_http_host(b"GET / HTTP/1.1\r\nHost: foo.bar"),
            ParseStatus::NeedMoreData
        );
        assert_eq!(
            parse_http_host(b"GET / HTTP/1.1\r\nHost: foo.bar:8080\r\n"),
            ParseStatus::Found("foo.bar".into())
        );
        assert_eq!(
            parse_http_host(b"GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n"),
            ParseStatus::NotMatched
        );
        assert_eq!(
            parse_http_host(b"\x16\x03\x01\x00"),
            ParseStatus::NotMatched
        );
    }
}
