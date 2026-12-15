//! TCP connection lifetime and payload selection through the decode session.
//!
//! The segments are built here so each test controls the sequence numbers,
//! ports and flags that decide whether a SYN opens a new connection and which
//! decoder a payload reaches.

use packetfin_core::capture::{CaptureReader, Frame, Timestamp};
use packetfin_core::decode::DecodeOptions;
use packetfin_core::tree::Node;
use packetfin_core::{DecodeSession, Packet, PassMode, RenumberMap, Value, apply_annotations};
use packetfin_testkit::{fixtures, golden};

const CLIENT: [u8; 4] = [192, 0, 2, 1];
const SERVER: [u8; 4] = [192, 0, 2, 2];
const CLIENT_PORT: u16 = 40000;
const DNS_PORT: u16 = 53;

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const PSH_ACK: u8 = 0x18;
const SYN_ACK: u8 = 0x12;

/// One TCP segment between the client and the server.
struct Segment {
    from_client: bool,
    server_port: u16,
    sequence: u32,
    acknowledgement: u32,
    flags: u8,
    payload: Vec<u8>,
    micros: u32,
}

impl Segment {
    fn client(sequence: u32, acknowledgement: u32, flags: u8, payload: &[u8]) -> Self {
        Self {
            from_client: true,
            server_port: DNS_PORT,
            sequence,
            acknowledgement,
            flags,
            payload: payload.to_vec(),
            micros: 0,
        }
    }

    fn server(sequence: u32, acknowledgement: u32, flags: u8, payload: &[u8]) -> Self {
        Self {
            from_client: false,
            ..Self::client(sequence, acknowledgement, flags, payload)
        }
    }

    fn on_port(mut self, port: u16) -> Self {
        self.server_port = port;
        self
    }

    fn at(mut self, micros: u32) -> Self {
        self.micros = micros;
        self
    }

    /// Ethernet, IPv4 and TCP headers around the payload. Checksums stay
    /// zero: the decoder does not validate them by default.
    fn bytes(&self) -> Vec<u8> {
        let (source, destination, source_port, destination_port) = if self.from_client {
            (CLIENT, SERVER, CLIENT_PORT, self.server_port)
        } else {
            (SERVER, CLIENT, self.server_port, CLIENT_PORT)
        };
        let total = 40 + self.payload.len();
        let mut bytes = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
        bytes.extend_from_slice(&[0x45, 0]);
        bytes.extend_from_slice(&u16::try_from(total).unwrap_or(u16::MAX).to_be_bytes());
        bytes.extend_from_slice(&[0, 1, 0, 0, 64, 6, 0, 0]);
        bytes.extend_from_slice(&source);
        bytes.extend_from_slice(&destination);
        bytes.extend_from_slice(&source_port.to_be_bytes());
        bytes.extend_from_slice(&destination_port.to_be_bytes());
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.acknowledgement.to_be_bytes());
        bytes.extend_from_slice(&[0x50, self.flags, 0xff, 0xff, 0, 0, 0, 0]);
        bytes.extend_from_slice(&self.payload);
        bytes
    }
}

fn frames(segments: &[Segment]) -> Vec<Frame> {
    (1_u64..)
        .zip(segments)
        .map(|(number, segment)| {
            let captured = segment.bytes();
            Frame {
                number,
                timestamp: Some(Timestamp {
                    seconds: 1_700_000_000,
                    nanos: segment.micros.saturating_mul(1000),
                }),
                timestamp_precision: 6,
                original_len: u32::try_from(captured.len()).unwrap_or(u32::MAX),
                captured,
                link_type: 1,
                interface_id: 0,
                global_interface: 0,
                timestamp_units: Some(0),
                source_offset: 0,
                interface_name: None,
                section_number: None,
                comments: Vec::new(),
                options: Default::default(),
            }
        })
        .collect()
}

/// A DNS message for `example.com` A, with the two-octet TCP length prefix
/// of RFC 1035 section 4.2.2.
fn dns_over_tcp(id: u16, response: bool) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(if response {
        &[0x81, 0x80]
    } else {
        &[0x01, 0x00]
    });
    message.extend_from_slice(&[0, 1, 0, u8::from(response), 0, 0, 0, 0]);
    message.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    if response {
        message.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9]);
    }
    let mut framed = u16::try_from(message.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes()
        .to_vec();
    framed.extend_from_slice(&message);
    framed
}

fn numbers(packet: &Packet, abbrev: &str) -> Vec<u64> {
    packet
        .tree
        .field_values(abbrev)
        .into_iter()
        .filter_map(|value| match value {
            Value::Uint32(number) => Some(u64::from(*number)),
            Value::Uint64(number) => Some(*number),
            _ => None,
        })
        .collect()
}

fn one_pass(frames: &[Frame]) -> Vec<Packet> {
    decode(frames, DecodeOptions::default())
}

fn decode(frames: &[Frame], options: DecodeOptions) -> Vec<Packet> {
    let mut session = DecodeSession::new(options);
    frames.iter().map(|frame| session.decode(frame)).collect()
}

fn desegmenting(enabled: bool) -> DecodeOptions {
    let mut options = DecodeOptions::default();
    options.preferences.tcp_desegment_tcp_streams = enabled;
    options
}

fn has_protocol(node: &Node, name: &str) -> bool {
    node.protocol.filter_name == name || node.children.iter().any(|child| has_protocol(child, name))
}

/// Frame numbers whose tree holds a `name` protocol node.
fn frames_with(packets: &[Packet], name: &str) -> Vec<u64> {
    (1..)
        .zip(packets)
        .filter(|(_, packet)| has_protocol(&packet.tree.frame, name))
        .map(|(number, _)| number)
        .collect()
}

fn two_pass(frames: &[Frame]) -> Vec<Packet> {
    let budget = packetfin_core::DEFAULT_STATE_BUDGET;
    let mut recording = DecodeSession::with_pass(DecodeOptions::default(), budget, PassMode::First);
    for frame in frames {
        let _ = recording.decode_at(frame, frame.number);
    }
    recording.finish_pass();
    let annotations = recording.into_annotations();
    let renumber = RenumberMap::new(frames.iter().map(|frame| frame.number));
    let mut output = DecodeSession::with_pass(DecodeOptions::default(), budget, PassMode::Second);
    frames
        .iter()
        .map(|frame| {
            let mut packet = output.decode_at(frame, frame.number);
            apply_annotations(&mut packet, &annotations, frame.number, &renumber);
            packet
        })
        .collect()
}

/// A query on one connection, then a SYN on the same endpoints that either
/// repeats the first ISN or starts a new one, then a response with the
/// query's identifier.
fn query_then_syn(second_isn: u32) -> Vec<Frame> {
    let query = dns_over_tcp(0x1234, false);
    let response = dns_over_tcp(0x1234, true);
    let server_isn = if second_isn == 999 { 4999 } else { 8999 };
    frames(&[
        Segment::client(999, 0, SYN, &[]),
        Segment::server(4999, 1000, SYN_ACK, &[]).at(1),
        Segment::client(1000, 5000, ACK, &[]).at(2),
        Segment::client(1000, 5000, PSH_ACK, &query).at(3),
        Segment::client(second_isn, 0, SYN, &[]).at(10),
        Segment::server(server_isn, second_isn + 1, SYN_ACK, &[]).at(11),
        Segment::client(second_isn + 1, server_isn + 1, ACK, &[]).at(12),
        Segment::server(server_isn + 1, second_isn + 1, PSH_ACK, &response).at(13),
    ])
}

/// The query (frame 4) and the response (frame 8) of [`query_then_syn`].
fn query_and_response(packets: &[Packet]) -> Result<(&Packet, &Packet), String> {
    match (packets.get(3), packets.get(7)) {
        (Some(query), Some(response)) => Ok((query, response)),
        _ => Err(format!("expected eight packets, decoded {}", packets.len())),
    }
}

#[test]
fn a_new_connection_on_the_same_endpoints_answers_no_earlier_query() -> Result<(), String> {
    let packets = one_pass(&query_then_syn(7999));
    let (query, response) = query_and_response(&packets)?;
    assert_eq!(numbers(query, "tcp.stream"), [0]);
    assert_eq!(numbers(response, "tcp.stream"), [1]);
    assert_eq!(
        response.tree.field_values("dns.id").len(),
        1,
        "response decodes as DNS"
    );
    assert!(numbers(response, "dns.response_to").is_empty());
    assert!(response.tree.field_values("dns.time").is_empty());
    Ok(())
}

#[test]
fn a_new_connection_links_neither_direction_in_two_passes() -> Result<(), String> {
    let packets = two_pass(&query_then_syn(7999));
    let (query, response) = query_and_response(&packets)?;
    assert!(numbers(query, "dns.response_in").is_empty());
    assert!(numbers(response, "dns.response_to").is_empty());
    Ok(())
}

#[test]
fn a_retransmitted_syn_keeps_the_connection_and_its_query() -> Result<(), String> {
    let packets = two_pass(&query_then_syn(999));
    let (query, response) = query_and_response(&packets)?;
    assert_eq!(numbers(response, "tcp.stream"), [0]);
    assert_eq!(numbers(query, "dns.response_in"), [8]);
    assert_eq!(numbers(response, "dns.response_to"), [4]);
    Ok(())
}

#[test]
fn an_empty_segment_reaches_no_payload_decoder() {
    let packets = decode(
        &frames(&[
            Segment::client(999, 0, SYN, &[]).on_port(443),
            Segment::server(4999, 1000, SYN_ACK, &[]).on_port(443),
            Segment::client(1000, 5000, ACK, &[]).on_port(443),
        ]),
        desegmenting(false),
    );
    assert_eq!(frames_with(&packets, "tcp"), [1, 2, 3]);
    assert!(frames_with(&packets, "tls").is_empty());
}

/// The TLS 1.2 fixture conversation (ClientHello to application data, eight
/// segments) moved to `port`, after a handshake on that port. With `split`,
/// the ClientHello arrives in two segments cut inside its record.
fn tls_conversation(port: u16, split: Option<usize>) -> Result<Vec<Frame>, String> {
    let fixture = fixtures::all()
        .iter()
        .find(|fixture| fixture.name == "tls12-gcm")
        .ok_or("fixture tls12-gcm is not registered")?;
    let path = golden::fixtures_dir().join(fixture.file_name());
    let bytes = std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut reader = CaptureReader::new(std::io::Cursor::new(bytes))
        .map_err(|error| format!("CaptureReader::new failed: {error}"))?;
    let mut segments = vec![
        Segment::client(999, 0, SYN, &[]).on_port(port),
        Segment::server(4999, 1000, SYN_ACK, &[]).on_port(port),
        Segment::client(1000, 5000, ACK, &[]).on_port(port),
    ];
    while let Some(frame) = reader
        .next_frame()
        .map_err(|error| format!("next_frame failed: {error}"))?
    {
        // Ethernet (14), IPv4 without options (20), TCP without options (20).
        let header = frame.captured.get(14 + 20..14 + 40).ok_or("short frame")?;
        let word = |offset: usize| -> Result<u32, String> {
            let bytes = header.get(offset..offset + 4).ok_or("short TCP header")?;
            Ok(u32::from_be_bytes(
                bytes.try_into().map_err(|_| "short TCP header")?,
            ))
        };
        let from_client = header.get(..2) == Some(&CLIENT_PORT.to_be_bytes()[..]);
        let (sequence, acknowledgement) = (word(4)?, word(8)?);
        let payload = frame.captured.get(14 + 40..).unwrap_or_default();
        let segment = |sequence: u32, payload: &[u8]| {
            let segment = if from_client {
                Segment::client(sequence, acknowledgement, PSH_ACK, payload)
            } else {
                Segment::server(sequence, acknowledgement, PSH_ACK, payload)
            };
            segment.on_port(port)
        };
        match split {
            Some(cut) if segments.len() == 3 => {
                let (head, tail) = payload.split_at(cut.min(payload.len()));
                let after = sequence.wrapping_add(u32::try_from(head.len()).unwrap_or(0));
                segments.push(segment(sequence, head));
                segments.push(segment(after, tail));
            }
            _ => segments.push(segment(sequence, payload)),
        }
    }
    Ok(frames(&segments))
}

#[test]
fn tls_is_selected_on_registered_and_other_ports_in_both_modes() -> Result<(), String> {
    for port in [443, 4443, 12345] {
        let frames = tls_conversation(port, None)?;
        for desegment in [true, false] {
            let packets = decode(&frames, desegmenting(desegment));
            assert_eq!(
                frames_with(&packets, "tls"),
                [4, 5, 6, 7, 8, 9, 10, 11],
                "port {port}, desegmentation {desegment}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_split_tls_record_reassembles_on_other_ports_as_on_a_registered_one() -> Result<(), String> {
    let handshake_frames = |port: u16| -> Result<(Vec<u64>, Vec<u64>), String> {
        let packets = decode(&tls_conversation(port, Some(50))?, desegmenting(true));
        let handshakes = (1..)
            .zip(&packets)
            .filter(|(_, packet)| !packet.tree.field_values("tls.handshake.type").is_empty())
            .map(|(number, _)| number)
            .collect();
        Ok((handshakes, frames_with(&packets, "tls")))
    };
    let registered = handshake_frames(443)?;
    assert_eq!(
        registered.0.first(),
        Some(&5),
        "the ClientHello completes in its second segment"
    );
    for port in [4443, 12345] {
        assert_eq!(handshake_frames(port)?, registered, "port {port}");
    }
    Ok(())
}

/// A TLS application-data record of the given record-layer version.
fn tls_record(version: u16) -> Vec<u8> {
    let mut record = vec![23];
    record.extend_from_slice(&version.to_be_bytes());
    record.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
    record
}

/// A TLS 1.2 connection on 443, then a new SYN on the same endpoints and a
/// TLS 1.0 record on the new connection.
fn tls_then_syn() -> Vec<Frame> {
    let first = tls_record(0x0303);
    let second = tls_record(0x0301);
    let length = u32::try_from(first.len()).unwrap_or(u32::MAX);
    frames(&[
        Segment::client(1000, 0, SYN, &[]).on_port(443),
        Segment::server(5000, 1001, SYN_ACK, &[]).on_port(443),
        Segment::client(1001, 5001, PSH_ACK, &first).on_port(443),
        Segment::server(5001, 1001 + length, PSH_ACK, &first).on_port(443),
        Segment::client(8000, 0, SYN, &[]).on_port(443),
        Segment::server(9000, 8001, SYN_ACK, &[]).on_port(443),
        Segment::client(8001, 9001, PSH_ACK, &second).on_port(443),
    ])
}

#[test]
fn a_new_connection_starts_its_own_tls_stream_and_version() {
    for (mode, packets) in [
        ("one pass", one_pass(&tls_then_syn())),
        ("two passes", two_pass(&tls_then_syn())),
    ] {
        let labels: Vec<(Option<&str>, Vec<u64>)> = packets
            .iter()
            .map(|packet| {
                (
                    packet.columns.protocol.as_deref(),
                    numbers(packet, "tls.stream"),
                )
            })
            .filter(|(_, streams)| !streams.is_empty())
            .collect();
        assert_eq!(
            labels,
            vec![
                (Some("TLSv1.2"), vec![0]),
                (Some("TLSv1.2"), vec![0]),
                (Some("TLSv1"), vec![1]),
            ],
            "{mode}"
        );
    }
}

#[test]
fn a_one_pass_restart_writes_no_two_pass_labels() {
    // TLS version labels go from a recording pass to the output pass. A
    // one-pass run has no output pass to feed, so retiring a connection
    // must not grow the annotation store.
    let mut session = DecodeSession::new(DecodeOptions::default());
    for frame in &tls_then_syn() {
        let _ = session.decode(frame);
    }
    assert!(session.into_annotations().is_empty());
}
