use hickory_proto::op::{Edns, Header, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_MESSAGE: usize = u16::MAX as usize;
const UDP_CEILING: u16 = 1232;

pub async fn read_frame(input: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let size = input.read_u16().await?;
    if size < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short DNS frame",
        ));
    }
    let mut body = vec![0; usize::from(size)];
    input.read_exact(&mut body).await?;
    Ok(body)
}

pub async fn write_frame(output: &mut (impl AsyncWrite + Unpin), body: &[u8]) -> io::Result<()> {
    output
        .write_u16(u16::try_from(body.len()).map_err(io::Error::other)?)
        .await?;
    output.write_all(body).await?;
    output.flush().await
}

fn parse(data: &[u8]) -> Option<Message> {
    let mut decoder = BinDecoder::new(data);
    let header = Header::read(&mut decoder).ok()?;
    // The decoder reserves arrays from the header counts. Reject impossible counts first.
    let rr_count = usize::from(header.answer_count())
        + usize::from(header.name_server_count())
        + usize::from(header.additional_count());
    if header.query_count() > 1
        || 5 * usize::from(header.query_count()) + 11 * rr_count > decoder.len()
    {
        return None;
    }
    let mut decoder = BinDecoder::new(data);
    let msg = Message::read(&mut decoder).ok()?;
    decoder.is_empty().then_some(msg)
}

pub enum Reject {
    Drop,
    Reply(Vec<u8>, &'static str),
}

pub struct Request {
    pub id: u16,
    query: Query,
    header: Header,
    edns: Option<Edns>,
}

fn minimal_edns(source: &Edns) -> Edns {
    let mut edns = Edns::new();
    edns.set_max_payload(UDP_CEILING)
        .set_rcode_high(source.rcode_high());
    edns.flags_mut().dnssec_ok = source.flags().dnssec_ok;
    edns
}

fn error_reply(
    header: &Header,
    query: Option<&Query>,
    edns: Option<&Edns>,
    code: ResponseCode,
) -> Vec<u8> {
    let mut msg = Message::error_msg(header.id(), header.op_code(), code);
    msg.set_recursion_desired(header.recursion_desired())
        .set_recursion_available(true)
        .set_checking_disabled(header.checking_disabled());
    if let Some(q) = query {
        msg.add_query(q.clone());
    }
    if let Some(edns) = edns {
        msg.set_edns(minimal_edns(edns));
    }
    msg.to_vec().expect("bounded error response")
}

impl Request {
    pub fn parse(data: &[u8]) -> Result<Self, Reject> {
        let header = Header::read(&mut BinDecoder::new(data)).map_err(|_| Reject::Drop)?;
        if header.message_type() == MessageType::Response {
            return Err(Reject::Drop);
        }
        if header.op_code() != OpCode::Query {
            return Err(Reject::Reply(
                error_reply(&header, None, None, ResponseCode::NotImp),
                "unsupported",
            ));
        }
        let malformed = || {
            Reject::Reply(
                error_reply(&header, None, None, ResponseCode::FormErr),
                "malformed",
            )
        };
        let msg = parse(data).ok_or_else(malformed)?;
        let q = msg.query().ok_or_else(malformed)?;
        let edns = msg.extensions().as_ref();
        if edns.is_some_and(|e| e.version() != 0) {
            return Err(Reject::Reply(
                error_reply(&header, Some(q), edns, ResponseCode::BADVERS),
                "unsupported",
            ));
        }
        if matches!(q.query_type(), RecordType::AXFR | RecordType::IXFR)
            || msg
                .additionals()
                .iter()
                .any(|r| matches!(r.record_type(), RecordType::TSIG | RecordType::SIG))
            || !msg.signature().is_empty()
        {
            return Err(Reject::Reply(
                error_reply(&header, Some(q), edns, ResponseCode::Refused),
                "unsupported",
            ));
        }
        Ok(Self {
            id: header.id(),
            query: q.clone(),
            header,
            edns: edns.cloned(),
        })
    }

    pub fn servfail(&self) -> Vec<u8> {
        error_reply(
            &self.header,
            Some(&self.query),
            self.edns.as_ref(),
            ResponseCode::ServFail,
        )
    }

    pub fn validate(&self, data: &[u8], expected_id: u16) -> Option<Message> {
        let msg = parse(data)?;
        if msg.message_type() != MessageType::Response
            || msg.op_code() != OpCode::Query
            || msg.id() != expected_id
        {
            return None;
        }
        match msg.query() {
            Some(q) if q == &self.query => Some(msg),
            None if matches!(
                msg.response_code(),
                ResponseCode::FormErr
                    | ResponseCode::ServFail
                    | ResponseCode::NotImp
                    | ResponseCode::Refused
            ) =>
            {
                Some(msg)
            }
            _ => None,
        }
    }

    pub fn deliver(
        &self,
        mut data: Vec<u8>,
        msg: &Message,
        age: u32,
        udp: bool,
    ) -> Option<(Vec<u8>, bool)> {
        let budget = usize::from(
            self.edns
                .as_ref()
                .map_or(512, |e| e.max_payload().clamp(512, UDP_CEILING)),
        );
        let oversize = udp && data.len() > budget;
        if age > 0 || oversize {
            let layout = layout(&data, msg, age > 0)?;
            for offset in layout.ttls {
                let field: &mut [u8; 4] = (&mut data[offset..offset + 4]).try_into().ok()?;
                *field = u32::from_be_bytes(*field).saturating_sub(age).to_be_bytes();
            }
            if oversize {
                // Ordinary additional records are optional; retain an intact answer if it fits.
                let opt = msg
                    .extensions()
                    .as_ref()
                    .map(BinEncodable::to_bytes)
                    .transpose()
                    .ok()?
                    .unwrap_or_default();
                if layout.additional_start + opt.len() <= budget {
                    data.truncate(layout.additional_start);
                    data[10..12].copy_from_slice(&u16::from(!opt.is_empty()).to_be_bytes());
                    data.extend_from_slice(&opt);
                } else {
                    let mut truncated = msg.truncate();
                    truncated.set_id(self.id).set_authentic_data(false);
                    *truncated.extensions_mut() = msg.extensions().as_ref().map(minimal_edns);
                    return Some((truncated.to_vec().ok()?, true));
                }
            }
        }
        data[..2].copy_from_slice(&self.id.to_be_bytes());
        Some((data, false))
    }
}

struct Layout {
    ttls: Vec<usize>,
    additional_start: usize,
}

// Locate TTLs in the original encoding. Re-encoding opaque RDATA could invalidate compression
// pointers; only the four TTL octets of ordinary RRs may change for a cached DoH response.
fn layout(data: &[u8], msg: &Message, collect_ttls: bool) -> Option<Layout> {
    let mut decoder = BinDecoder::new(data);
    let header = Header::read(&mut decoder).ok()?;
    if msg.query().is_some() {
        Query::read(&mut decoder).ok()?;
    }
    let mut ttls = Vec::new();
    let mut additional_start = decoder.index();
    for (section, count) in [
        header.answer_count(),
        header.name_server_count(),
        header.additional_count(),
    ]
    .into_iter()
    .enumerate()
    {
        if section == 2 {
            additional_start = decoder.index();
        }
        for _ in 0..count {
            Name::read(&mut decoder).ok()?;
            let kind = RecordType::read(&mut decoder).ok()?;
            decoder.read_slice(2).ok()?;
            if collect_ttls && kind != RecordType::OPT {
                ttls.push(decoder.index());
            }
            decoder.read_slice(4).ok()?;
            let len = decoder.read_u16().ok()?.unverified();
            decoder.read_slice(usize::from(len)).ok()?;
        }
    }
    Some(Layout {
        ttls,
        additional_start,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{
        RData, Record,
        rdata::{A, TXT},
    };

    fn query() -> Message {
        let mut msg = Message::new();
        msg.set_id(0x1234)
            .set_recursion_desired(true)
            .set_checking_disabled(true)
            .add_query(Query::query(
                Name::from_ascii("dns.test.").unwrap(),
                RecordType::A,
            ));
        let mut edns = Edns::new();
        edns.set_max_payload(1232).flags_mut().dnssec_ok = true;
        msg.set_edns(edns);
        msg
    }

    #[test]
    fn invalid_query_and_operation_codes() {
        assert!(matches!(Request::parse(&[]), Err(Reject::Drop)));
        let mut reply = query();
        reply.set_message_type(MessageType::Response);
        assert!(matches!(
            Request::parse(&reply.to_vec().unwrap()),
            Err(Reject::Drop)
        ));
        let mut malformed = query().to_vec().unwrap();
        malformed[8..10].copy_from_slice(&u16::MAX.to_be_bytes());
        let mut unsupported = query();
        unsupported.set_op_code(OpCode::Update);
        let mut bad_edns = query();
        bad_edns.extensions_mut().as_mut().unwrap().set_version(1);
        let mut transfer = query();
        transfer.queries_mut()[0].set_query_type(RecordType::AXFR);
        for (input, code) in [
            (malformed, ResponseCode::FormErr),
            (unsupported.to_vec().unwrap(), ResponseCode::NotImp),
            (bad_edns.to_vec().unwrap(), ResponseCode::BADVERS),
            (transfer.to_vec().unwrap(), ResponseCode::Refused),
        ] {
            let Err(Reject::Reply(bytes, _)) = Request::parse(&input) else {
                panic!("expected DNS rejection")
            };
            let reply = Message::from_vec(&bytes).unwrap();
            assert_eq!(u16::from(reply.response_code()), u16::from(code));
            assert_eq!(reply.id(), 0x1234);
        }
    }

    #[test]
    fn optional_additional_can_be_removed_with_edns_and_ttl_adjustment() {
        let mut msg = query();
        let request = Request::parse(&msg.to_vec().unwrap()).ok().unwrap();
        let name = msg.query().unwrap().name().clone();
        msg.set_message_type(MessageType::Response);
        msg.add_answer(Record::from_rdata(
            name.clone(),
            10,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        msg.add_additional(Record::from_rdata(
            name,
            60,
            RData::TXT(TXT::new(vec!["p".repeat(200); 8])),
        ));
        let data = msg.to_vec().unwrap();
        let parsed = request.validate(&data, request.id).unwrap();
        let (data, truncated) = request.deliver(data, &parsed, 12, true).unwrap();
        assert!(!truncated && data.len() <= 1232);
        let msg = Message::from_vec(&data).unwrap();
        assert_eq!(msg.answers()[0].ttl(), 0);
        assert!(msg.additionals().is_empty());
        assert!(msg.extensions().as_ref().unwrap().flags().dnssec_ok);
        assert!(msg.checking_disabled() && msg.recursion_desired());
    }
}
