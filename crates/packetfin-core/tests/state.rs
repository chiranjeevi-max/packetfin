//! Cross-packet state through the public decode session: which packets open a
//! conversation, and what the state budget evicts.

use std::fs;

use packetfin_core::capture::{CaptureReader, Frame};
use packetfin_core::decode::DecodeOptions;
use packetfin_core::{DecodeSession, Value};
use packetfin_testkit::fixtures;
use packetfin_testkit::golden;

fn frames(name: &str) -> Result<Vec<Frame>, String> {
    let fixture = fixtures::all()
        .iter()
        .find(|fixture| fixture.name == name)
        .ok_or_else(|| format!("fixture {name} is not registered"))?;
    let path = golden::fixtures_dir().join(fixture.file_name());
    let bytes =
        fs::read(&path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let mut reader = CaptureReader::new(std::io::Cursor::new(bytes))
        .map_err(|error| format!("CaptureReader::new failed: {error}"))?;
    let mut frames = Vec::new();
    while let Some(frame) = reader
        .next_frame()
        .map_err(|error| format!("next_frame failed: {error}"))?
    {
        frames.push(frame);
    }
    Ok(frames)
}

fn u32_values(packet: &packetfin_core::Packet, abbrev: &str) -> Vec<u32> {
    packet
        .tree
        .field_values(abbrev)
        .into_iter()
        .filter_map(|value| match value {
            Value::Uint32(number) => Some(*number),
            _ => None,
        })
        .collect()
}

fn assert_no_stream_fields(packet: &packetfin_core::Packet) {
    assert!(u32_values(packet, "tcp.stream").is_empty());
    assert!(u32_values(packet, "tcp.stream.pnum").is_empty());
    assert!(u32_values(packet, "udp.stream").is_empty());
    assert!(u32_values(packet, "udp.stream.pnum").is_empty());
}

#[test]
fn quoted_transports_consume_stream_numbers() -> Result<(), String> {
    let quoted_tcp = frames("icmp-error-tcp")?
        .into_iter()
        .next()
        .ok_or_else(|| "icmp-error-tcp is empty".to_string())?;
    let real_tcp = frames("tcp-streams")?
        .into_iter()
        .next()
        .ok_or_else(|| "tcp-streams is empty".to_string())?;
    let mut session = DecodeSession::new(DecodeOptions::default());
    let packet = session.decode(&quoted_tcp);
    assert_eq!(u32_values(&packet, "tcp.stream"), vec![0]);
    assert_eq!(u32_values(&packet, "tcp.stream.pnum"), vec![1]);
    assert!(session.budget_used() > 0, "the quote must retain a stream");
    let packet = session.decode(&real_tcp);
    assert_eq!(u32_values(&packet, "tcp.stream"), vec![1]);
    assert_eq!(u32_values(&packet, "tcp.stream.pnum"), vec![1]);

    let quoted_udp = frames("icmp-error-udp")?
        .into_iter()
        .next()
        .ok_or_else(|| "icmp-error-udp is empty".to_string())?;
    let real_udp = frames("udp-streams")?
        .into_iter()
        .next()
        .ok_or_else(|| "udp-streams is empty".to_string())?;
    let mut session = DecodeSession::new(DecodeOptions::default());
    let packet = session.decode(&quoted_udp);
    assert_eq!(u32_values(&packet, "udp.stream"), vec![0]);
    assert!(
        u32_values(&packet, "udp.stream.pnum").is_empty(),
        "a quoted UDP header is not a stream packet"
    );
    let packet = session.decode(&real_udp);
    assert_eq!(u32_values(&packet, "udp.stream"), vec![1]);
    assert_eq!(u32_values(&packet, "udp.stream.pnum"), vec![1]);
    Ok(())
}

#[test]
fn fragmented_transports_do_not_create_conversations() -> Result<(), String> {
    let frames = frames("ipv4-fragmented")?;
    let mut session = DecodeSession::new(DecodeOptions::default());
    for frame in frames.iter().take(3) {
        let packet = session.decode(frame);
        assert_no_stream_fields(&packet);
    }
    assert!(
        session.budget_used() > 0,
        "the incomplete tail fragment is retained"
    );
    // The fixture ends with an unfragmented datagram, which is ordinary
    // traffic and does get a conversation.
    let frame = frames
        .get(3)
        .ok_or_else(|| "fragment fixture lost its fourth frame".to_string())?;
    let packet = session.decode(frame);
    assert_eq!(u32_values(&packet, "udp.stream"), vec![0]);
    Ok(())
}

#[test]
fn a_zero_budget_starts_a_stream_for_every_packet() -> Result<(), String> {
    let frames = frames("tcp-streams")?;
    let mut session = DecodeSession::with_budget(DecodeOptions::default(), 0);
    let mut tcp_packets = 0_u32;
    let mut udp_packets = 0_u32;
    for frame in &frames {
        let packet = session.decode(frame);
        if let Some(stream) = u32_values(&packet, "tcp.stream").first() {
            assert_eq!(*stream, tcp_packets);
            assert_eq!(u32_values(&packet, "tcp.stream.pnum"), vec![1]);
            tcp_packets = tcp_packets.saturating_add(1);
        }
        if let Some(stream) = u32_values(&packet, "udp.stream").first() {
            assert_eq!(*stream, udp_packets);
            assert_eq!(u32_values(&packet, "udp.stream.pnum"), vec![1]);
            udp_packets = udp_packets.saturating_add(1);
        }
        assert!(packet.tree.frame.experts.is_empty());
        assert_eq!(session.budget_used(), 0);
    }
    Ok(())
}

/// Bytes the session retains after decoding `frames` with room to spare.
fn retained_by<'a>(frames: impl IntoIterator<Item = &'a Frame>) -> usize {
    let mut session = DecodeSession::new(DecodeOptions::default());
    for frame in frames {
        session.decode(frame);
    }
    session.budget_used()
}

/// The note on a frame that evicted older state to make room.
const EVICTED: &str = "state budget exhausted; older state evicted";

#[test]
fn a_growing_tcp_stream_evicts_older_state_of_another_table() -> Result<(), String> {
    let fragment = frames("ipv4-fragments")?;
    let fragment = fragment.first().ok_or("ipv4-fragments has no frames")?;
    let tcp = frames("follow-tcp")?;
    let tcp = tcp.get(..2).ok_or("follow-tcp has fewer than two frames")?;
    let before = retained_by([fragment].into_iter().chain(tcp.first()));
    let after = retained_by([fragment].into_iter().chain(tcp));
    let grown = retained_by(tcp);
    assert!(before < after, "the second segment grows the conversation");
    assert!(grown < before, "the grown conversation fits alone");

    // Room for the fragment and the new conversation, not for its growth.
    let budget = before + (after - before) / 2;
    let mut session = DecodeSession::with_budget(DecodeOptions::default(), budget);
    session.decode(fragment);
    // The growth evicts the fragment, which the second frame notes; the
    // conversation itself is never lost.
    for (frame, expected) in tcp.iter().zip([&[][..], &[EVICTED]]) {
        let packet = session.decode(frame);
        let experts: Vec<&str> = packet
            .tree
            .frame
            .experts
            .iter()
            .map(|expert| expert.message.as_str())
            .collect();
        assert_eq!(experts, expected, "frame {}", frame.number);
        assert_eq!(u32_values(&packet, "tcp.stream"), vec![0]);
    }
    assert_eq!(session.budget_used(), grown, "only the older fragment went");
    Ok(())
}
