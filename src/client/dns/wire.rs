use domain::base::iana::{Opcode, OptRcode};
use domain::base::opt::{Cookie, Opt, OptRecord};
use domain::base::{Header, HeaderCounts, Message, MessageBuilder, Name, Question, Rtype, ToName};
use domain::rdata::AllRecordData;
use std::io;
use std::ops::Range;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_MESSAGE: usize = u16::MAX as usize;
const UDP_CEILING: u16 = 1232;

pub async fn read_frame(input: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0; 2];
    let n = input.read(&mut header).await?;
    if n == 0 {
        return Ok(None); // Clean EOF between frames.
    }
    input.read_exact(&mut header[n..]).await?;
    let size = u16::from_be_bytes(header);
    if size < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short DNS frame",
        ));
    }
    let mut body = vec![0; usize::from(size)];
    input.read_exact(&mut body).await?;
    Ok(Some(body))
}

pub async fn write_frame(output: &mut (impl AsyncWrite + Unpin), body: &[u8]) -> io::Result<()> {
    output
        .write_u16(u16::try_from(body.len()).map_err(io::Error::other)?)
        .await?;
    output.write_all(body).await?;
    output.flush().await
}

type OwnedQuestion = Question<Name<Vec<u8>>>;

#[derive(Debug)]
struct Edns {
    udp_size: u16,
    version: u8,
    dnssec_ok: bool,
    cookie: Option<Cookie>,
    wire: Range<usize>,
}

pub struct Packet {
    header: Header,
    question: Option<OwnedQuestion>,
    pub rcode: OptRcode,
    edns: Option<Edns>,
    signed: bool,
    authority_has_ns: bool,
    additional_start: usize,
    ttl_offsets: Vec<usize>,
}

impl Packet {
    /// The domain decoder iterates over compressed names with a 255-pointer limit.
    /// Validate owners, questions and typed RDATA with the same bounded decoder;
    /// use wire offsets for edits so opaque RDATA and compression remain intact.
    fn parse(data: &[u8], collect_ttls: bool) -> Option<Self> {
        if data.len() > MAX_MESSAGE {
            return None;
        }
        let message = Message::from_slice(data).ok()?;
        let header = message.header();
        if message.header_counts().qdcount() > 1 {
            return None;
        }
        let mut questions = message.question();
        let question = questions
            .next()
            .transpose()
            .ok()?
            .map(|q| Question::new(q.qname().to_name(), q.qtype(), q.qclass()));
        let mut packet = Self {
            header,
            question,
            rcode: OptRcode::from_rcode(header.rcode()),
            edns: None,
            signed: false,
            authority_has_ns: false,
            additional_start: 0,
            ttl_offsets: Vec::new(),
        };
        let mut section = questions.answer().ok()?;
        for index in 0..3 {
            if index == 2 {
                packet.additional_start = section.pos();
            }
            while let Some(item) = section.next() {
                let rr = item.ok()?;
                let end = section.pos();
                let ttl_offset = end - usize::from(rr.rdlen()) - 6;
                let kind = rr.rtype();
                if kind == Rtype::OPT {
                    // RFC 6891 requires a root owner and a single OPT in Additional.
                    if index != 2 || packet.edns.is_some() || !rr.owner().is_root() {
                        return None;
                    }
                    let opt = OptRecord::from_record(rr.into_record::<Opt<_>>().ok()??);
                    packet.rcode = opt.rcode(header);
                    // When relocating OPT, always emit its root literally, even if the input
                    // compressed it. Everything after the owner can be copied unchanged.
                    packet.edns = Some(Edns {
                        udp_size: opt.udp_payload_size(),
                        version: opt.version(),
                        dnssec_ok: opt.dnssec_ok(),
                        cookie: opt.opt().first::<Cookie>(),
                        wire: ttl_offset - 4..end,
                    });
                } else {
                    rr.into_any_record::<AllRecordData<_, _>>().ok()?;
                    if collect_ttls {
                        packet.ttl_offsets.push(ttl_offset);
                    }
                    packet.signed |= index == 2 && matches!(kind, Rtype::TSIG | Rtype::SIG);
                    packet.authority_has_ns |= index == 1 && kind == Rtype::NS;
                }
            }
            if index < 2 {
                section = section.next_section().ok()??;
            }
        }
        (section.pos() == data.len()).then_some(packet)
    }
}

pub(super) fn audit_question(query: &[u8]) -> Option<(String, String)> {
    let question = Message::from_slice(query).ok()?.sole_question().ok()?;
    Some((
        question.qname().fmt_with_dot().to_string(),
        question.qtype().to_string(),
    ))
}

/// Inspect only the final client response. Its answer section may have been truncated.
pub(super) fn audit_response(
    data: &[u8],
    fields: &mut crate::audit::DnsQueryFields,
    include_ips: bool,
) {
    use domain::rdata::{A, Aaaa};
    use std::net::IpAddr;
    let Ok(message) = Message::from_slice(data) else {
        return;
    };
    fields.rcode = Some(message.opt_rcode().to_string());
    fields.answer_count = Some(message.header_counts().ancount());
    fields.truncated = Some(message.header().tc());
    if !include_ips {
        return;
    }
    let mut ips = Vec::new();
    let mut omitted = false;
    if let Ok(answers) = message.answer() {
        for rr in answers.flatten() {
            let ip = match rr.rtype() {
                Rtype::A => rr
                    .into_record::<A>()
                    .ok()
                    .flatten()
                    .map(|r| IpAddr::V4(r.data().addr())),
                Rtype::AAAA => rr
                    .into_record::<Aaaa>()
                    .ok()
                    .flatten()
                    .map(|r| IpAddr::V6(r.data().addr())),
                _ => None,
            };
            if let Some(ip) = ip {
                if ips.len() == 8 {
                    omitted = true;
                    break;
                }
                ips.push(ip);
            }
        }
    }
    fields.answer_ips = Some(ips);
    fields.answer_ips_omitted = Some(omitted);
}

pub enum Reject {
    Drop,
    Reply(Vec<u8>, &'static str),
}

pub struct Request {
    pub id: u16,
    query: OwnedQuestion,
    header: Header,
    edns: Option<Edns>,
}

fn small_reply(
    header: Header,
    query: Option<&OwnedQuestion>,
    code: OptRcode,
    edns: Option<&Edns>,
    cookie: Option<&Cookie>,
) -> Vec<u8> {
    let mut builder = MessageBuilder::from_target(Vec::new()).expect("empty DNS message");
    *builder.header_mut() = header;
    builder.header_mut().set_rcode(code.rcode());
    let mut questions = builder.question();
    if let Some(q) = query {
        questions.push(q).expect("one bounded question");
    }
    let mut additional = questions.additional();
    if let Some(edns) = edns {
        additional
            .opt(|opt| {
                opt.set_udp_payload_size(UDP_CEILING);
                opt.set_dnssec_ok(edns.dnssec_ok);
                opt.set_rcode(code);
                if let Some(cookie) = cookie {
                    opt.push(cookie)?;
                }
                Ok(())
            })
            .expect("one bounded OPT record");
    }
    additional.finish()
}

fn error_reply(
    query_header: Header,
    query: Option<&OwnedQuestion>,
    edns: Option<&Edns>,
    code: OptRcode,
) -> Vec<u8> {
    let mut header = Header::new();
    header.set_id(query_header.id());
    header.set_opcode(query_header.opcode());
    header.set_qr(true);
    header.set_rd(query_header.rd());
    header.set_ra(true);
    header.set_cd(query_header.cd());
    small_reply(header, query, code, edns, None)
}

impl Request {
    fn query_message(data: &[u8]) -> Result<&Message<[u8]>, Reject> {
        let message = Message::from_slice(data).map_err(|_| Reject::Drop)?;
        let header = message.header();
        if header.qr() {
            return Err(Reject::Drop);
        }
        if header.opcode() != Opcode::QUERY {
            return Err(Reject::Reply(
                error_reply(header, None, None, OptRcode::NOTIMP),
                "unsupported",
            ));
        }
        Ok(message)
    }

    fn malformed(header: Header) -> Reject {
        Reject::Reply(
            error_reply(header, None, None, OptRcode::FORMERR),
            "malformed",
        )
    }

    pub fn overloaded(data: &[u8]) -> Reject {
        let message = match Self::query_message(data) {
            Ok(message) => message,
            Err(reject) => return reject,
        };
        let header = message.header();
        // Reading just the question keeps the listener responsive when every slot is in use.
        let Ok(q) = message.sole_question() else {
            return Self::malformed(header);
        };
        let question = Question::new(q.qname().to_name(), q.qtype(), q.qclass());
        Reject::Reply(
            error_reply(header, Some(&question), None, OptRcode::SERVFAIL),
            "overload",
        )
    }

    pub fn parse(data: &[u8]) -> Result<Self, Reject> {
        let header = Self::query_message(data)?.header();
        let malformed = || Self::malformed(header);
        let msg = Packet::parse(data, false).ok_or_else(malformed)?;
        let q = msg.question.ok_or_else(malformed)?;
        let edns = msg.edns.as_ref();
        if edns.is_some_and(|e| e.version != 0) {
            return Err(Reject::Reply(
                error_reply(header, Some(&q), edns, OptRcode::BADVERS),
                "unsupported",
            ));
        }
        if matches!(q.qtype(), Rtype::AXFR | Rtype::IXFR) || msg.signed {
            return Err(Reject::Reply(
                error_reply(header, Some(&q), edns, OptRcode::REFUSED),
                "unsupported",
            ));
        }
        Ok(Self {
            id: header.id(),
            query: q,
            header,
            edns: msg.edns,
        })
    }

    pub fn servfail(&self) -> Vec<u8> {
        error_reply(
            self.header,
            Some(&self.query),
            self.edns.as_ref(),
            OptRcode::SERVFAIL,
        )
    }

    pub fn validate(&self, data: &[u8], expected_id: u16, age: u32) -> Option<Packet> {
        let msg = Packet::parse(data, age > 0)?;
        if !msg.header.qr()
            || msg.header.opcode() != Opcode::QUERY
            || msg.header.id() != expected_id
            || msg.signed
        {
            return None;
        }
        match &msg.question {
            Some(q) if q == &self.query => Some(msg),
            None if matches!(
                msg.rcode,
                OptRcode::FORMERR | OptRcode::SERVFAIL | OptRcode::NOTIMP | OptRcode::REFUSED
            ) =>
            {
                Some(msg)
            }
            _ => None,
        }
    }

    pub fn deliver(&self, mut data: Vec<u8>, msg: &Packet, age: u32, udp: bool) -> (Vec<u8>, bool) {
        for &offset in &msg.ttl_offsets {
            let field: &mut [u8; 4] = (&mut data[offset..offset + 4])
                .try_into()
                .expect("validated TTL");
            *field = u32::from_be_bytes(*field).saturating_sub(age).to_be_bytes();
        }
        let budget = usize::from(
            self.edns
                .as_ref()
                .map_or(512, |e| e.udp_size.clamp(512, UDP_CEILING)),
        );
        if udp && data.len() > budget {
            let opt_len = msg.edns.as_ref().map_or(0, |opt| 1 + opt.wire.len());
            // Delegations can carry mandatory in-domain glue even alongside a CNAME answer.
            // Keep that Additional section intact or let the client fetch it over TCP.
            if !msg.authority_has_ns && msg.additional_start + opt_len <= budget {
                if let Some(opt) = &msg.edns {
                    data.copy_within(opt.wire.clone(), msg.additional_start + 1);
                    data[msg.additional_start] = 0;
                }
                data.truncate(msg.additional_start + opt_len);
                HeaderCounts::for_message_slice_mut(&mut data)
                    .set_arcount(u16::from(msg.edns.is_some()));
            } else {
                let mut header = msg.header;
                header.set_id(self.id);
                header.set_tc(true);
                header.set_ad(false);
                let client_cookie = self.edns.as_ref().and_then(|e| e.cookie.as_ref());
                let cookie = msg
                    .edns
                    .as_ref()
                    .and_then(|e| e.cookie.as_ref())
                    .filter(|c| {
                        c.server().is_some()
                            && client_cookie.is_some_and(|q| q.client() == c.client())
                    });
                let bytes = small_reply(
                    header,
                    Some(&self.query),
                    msg.rcode,
                    msg.edns.as_ref(),
                    cookie,
                );
                return (bytes, true);
            }
        }
        Header::for_message_slice_mut(&mut data).set_id(self.id);
        (data, false)
    }
}

#[cfg(test)]
mod tests {
    use super::{Reject, Request};
    use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{
        Name, RData, Record, RecordType,
        rdata::{A, TXT},
    };

    fn query() -> Message {
        let mut msg = Message::query();
        msg.metadata.id = 0x1234;
        msg.metadata.recursion_desired = true;
        msg.metadata.checking_disabled = true;
        msg.add_query(Query::query(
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
        reply.metadata.message_type = MessageType::Response;
        assert!(matches!(
            Request::parse(&reply.to_vec().unwrap()),
            Err(Reject::Drop)
        ));
        let mut malformed = query().to_vec().unwrap();
        malformed[8..10].copy_from_slice(&u16::MAX.to_be_bytes());
        let mut unsupported = query();
        unsupported.metadata.op_code = OpCode::Update;
        let mut bad_edns = query();
        bad_edns.edns.as_mut().unwrap().set_version(1);
        let mut transfer = query();
        transfer.queries[0].set_query_type(RecordType::AXFR);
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
            assert_eq!(u16::from(reply.metadata.response_code), u16::from(code));
            assert_eq!(reply.metadata.id, 0x1234);
        }
    }

    #[test]
    fn longest_legal_name_round_trips_in_compressed_records() {
        use hickory_proto::rr::rdata::CNAME;
        let fqdn = format!(
            "{}.{}.{}.{}.",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        let name = Name::from_ascii(fqdn).unwrap();
        let mut msg = query();
        msg.queries[0].set_name(name.clone());
        let request = Request::parse(&msg.to_vec().unwrap()).ok().unwrap();
        msg.metadata.message_type = MessageType::Response;
        let alias = Name::from_ascii("alias.test.").unwrap();
        msg.add_answer(Record::from_rdata(
            name,
            90,
            RData::CNAME(CNAME(alias.clone())),
        ));
        msg.add_answer(Record::from_rdata(
            alias,
            90,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        let bytes = msg.to_vec().unwrap();
        let packet = request.validate(&bytes, request.id, 0).unwrap();
        assert_eq!(
            request.deliver(bytes.clone(), &packet, 0, true),
            (bytes, false)
        );
    }

    #[test]
    fn referral_glue_requires_tcp_and_keeps_matching_cookie() {
        use hickory_proto::rr::rdata::{
            NS,
            opt::{EdnsCode, EdnsOption},
        };
        let mut query = query();
        let client_cookie = vec![42; 8];
        query
            .edns
            .as_mut()
            .unwrap()
            .set_max_payload(512)
            .options_mut()
            .insert(EdnsOption::Unknown(10, client_cookie.clone()));
        let request = Request::parse(&query.to_vec().unwrap()).ok().unwrap();
        let mut referral = query;
        referral.metadata.message_type = MessageType::Response;
        let zone = Name::from_ascii("child.test.").unwrap();
        let ns = Name::from_ascii("ns.child.test.").unwrap();
        referral.add_authority(Record::from_rdata(zone, 60, RData::NS(NS(ns.clone()))));
        for i in 1..40 {
            referral.add_additional(Record::from_rdata(
                ns.clone(),
                60,
                RData::A(A::new(192, 0, 2, i)),
            ));
        }
        for matches in [true, false] {
            let mut cookie = client_cookie.clone();
            if !matches {
                cookie[0] ^= 1;
            }
            cookie.extend([7; 16]);
            let options = referral.edns.as_mut().unwrap().options_mut();
            options.remove(EdnsCode::Cookie);
            options.insert(EdnsOption::Unknown(10, cookie.clone()));
            let full = referral.to_vec().unwrap();
            assert!(full.len() > 512);
            let packet = request.validate(&full, request.id, 0).unwrap();
            let (short, truncated) = request.deliver(full.clone(), &packet, 0, true);
            assert!(truncated && short.len() <= 512);
            let reply = Message::from_vec(&short).unwrap();
            assert!(reply.metadata.truncation);
            assert_eq!(reply.queries, referral.queries);
            let returned = reply.edns.as_ref().unwrap().options().get(EdnsCode::Cookie);
            assert_eq!(
                returned.cloned(),
                matches.then_some(EdnsOption::Unknown(10, cookie))
            );
            let (tcp, truncated) = request.deliver(full.clone(), &packet, 0, false);
            assert!(!truncated);
            assert_eq!(tcp, full);
        }
    }

    #[test]
    fn optional_additional_can_be_removed_with_edns_and_ttl_adjustment() {
        let mut msg = query();
        let request = Request::parse(&msg.to_vec().unwrap()).ok().unwrap();
        let name = msg.queries.first().unwrap().name.clone();
        msg.metadata.message_type = MessageType::Response;
        msg.add_answer(Record::from_rdata(
            name.clone(),
            10,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        msg.add_additional(Record::from_rdata(
            name,
            60,
            RData::TXT(TXT::try_new(std::iter::repeat_n(vec![b'p'; 200], 8)).unwrap()),
        ));
        let data = msg.to_vec().unwrap();
        let parsed = request.validate(&data, request.id, 12).unwrap();
        let (data, truncated) = request.deliver(data, &parsed, 12, true);
        assert!(!truncated && data.len() <= 1232);
        let msg = Message::from_vec(&data).unwrap();
        assert_eq!(msg.answers[0].ttl, 0);
        assert!(msg.additionals.is_empty());
        assert!(msg.edns.as_ref().unwrap().flags().dnssec_ok);
        assert!(msg.metadata.checking_disabled && msg.metadata.recursion_desired);
    }
}
