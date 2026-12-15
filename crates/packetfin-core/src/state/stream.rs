//! Cross-packet state for the TCP application protocols.
//!
//! DNS over TCP and HTTP/1.x match responses to earlier requests. DNS state is
//! keyed by conversation and transaction id, HTTP state by conversation with
//! one "tail" exchange, because a response is associated with the most recent
//! request (RFC 9112 pipelining is not modeled). TLS remembers the session
//! version per conversation.
//! All tables live in the session store, so a drop caused by the global budget
//! surfaces as the session's warning expert.
//!
//! The same module owns bounded per-direction TCP stream reassembly. A
//! [`StreamBuffer`] keeps one contiguous byte window from the current PDU
//! onwards; segments are inserted in arrival order, the first copy of a byte
//! wins, and gaps stay gaps. Once the fixed header of the protocol is covered
//! the PDU length is known and the buffer repeatedly emits complete PDUs, so
//! several messages in one segment decode independently. The upper layer is
//! recognised by its transport port and framed by the rules each protocol
//! uses to delimit its messages: DNS prepends a two-byte length (RFC 1035
//! section 4.2.2), TLS records carry a five-byte header (RFC 8446 section
//! 5.1), BGP messages a nineteen-byte header whose length is at offset 16
//! (RFC 4271 section 4.1), and HTTP delimits a message by its header block
//! plus a content-length or chunked body (RFC 9112 sections 6.2 and 7.1).
//! A response without a delimiter runs to the direction's FIN, which completes
//! it (or a standalone message when the FIN segment carries the whole
//! response). Printable bytes that cannot begin a message after a completed
//! one are framed as continuation file data.
//!
//! TLS and DNS accept a first segment shorter than their fixed header and
//! reassemble once the header arrives; BGP needs the sixteen-octet marker in
//! the first segment, so a split at ten leaves the flow undecoded. Each
//! direction has its own limit: a non-HTTP PDU never exceeds [`MAX_PDU_BYTES`]
//! (1 MiB), while an HTTP/1.x message may reach the 64 MiB export-object cap
//! plus framing headroom ([`MAX_HTTP_MESSAGE_BYTES`]). A PDU never records
//! more than its protocol's contributing-segment cap, and retained segment
//! bytes stay within twice its PDU cap; exceeding a limit refuses the PDU
//! rather than aborting. The whole window is charged to the global state
//! ledger, which remains the real ceiling and evicts with an expert.

mod http1;

use std::mem::size_of;

use self::http1::{FramedMessage, Http1Framer, start_line};
use super::HttpMessageFrame;
use super::SessionState;
use super::annotations::AnnotationStore;
use super::budget::StateValue;
use super::conversation::ConversationKey;
use crate::capture::Timestamp;
use crate::http_exchange::{ConnectionExchange, HttpExchangeEvent, PendingRequest, Side};
use crate::http_syntax::{BodyPlan, RequestMethod, header_section_end};
use crate::tree::Bytes;

/// DNS's `dns.retransmission_timer` default in nanoseconds.
const RETRANSMISSION_WINDOW_NANOS: i128 = 5_000_000_000;

/// Most transactions retained per conversation.
///
/// A DNS stream that queries more names than this keeps the newest entries;
/// an evicted pending query makes its response look unsolicited.
const MAX_DNS_TRANSACTIONS: usize = 256;

/// One DNS over TCP transaction.
///
/// `response_frame` is zero while the response is outstanding.
#[derive(Clone, Debug)]
struct DnsTransaction {
    id: u16,
    request_frame: u64,
    request_file: u64,
    /// Capture frame numbers of the original request and retransmissions.
    request_files: Vec<u32>,
    response_frame: u64,
    request_time: Option<Timestamp>,
    multiple_responses: bool,
}

/// The DNS transactions of one conversation.
#[derive(Debug, Default)]
pub(crate) struct DnsConversation {
    transactions: Vec<DnsTransaction>,
}

impl DnsConversation {
    fn retained_bytes(&self) -> usize {
        self.transactions
            .capacity()
            .saturating_mul(size_of::<DnsTransaction>())
    }
}

impl StateValue for DnsConversation {
    fn state_bytes(&self) -> usize {
        self.retained_bytes().saturating_add(
            self.transactions
                .iter()
                .map(|transaction| transaction.request_files.capacity())
                .sum::<usize>()
                .saturating_mul(size_of::<u32>()),
        )
    }
}

/// Copy at most eight request file numbers into a fixed array.
fn files_array(files: &[u32]) -> [u32; 8] {
    let mut array = [0_u32; 8];
    for (slot, file) in array.iter_mut().zip(files.iter().take(8)) {
        *slot = *file;
    }
    array
}

/// What a DNS query did to the conversation state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DnsRequestOutcome {
    /// The query opened a new transaction.
    New,
    /// The query repeats the outstanding transaction inside the retransmission
    /// window; the original request frame and time are kept.
    Retransmission { original_frame: u64 },
}

/// What a DNS response matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DnsResponseOutcome {
    /// The response answers a request; the elapsed time is absent when the
    /// capture has no timestamp for either frame.
    Matched {
        request_frame: u64,
        request_file: u64,
        request_files: [u32; 8],
        request_file_count: u8,
        elapsed_nanos: Option<i64>,
    },
    /// A second response to a transaction that accepts only one.
    Retransmission { response_frame: u64 },
    /// No transaction with this id was seen in the conversation.
    Unsolicited,
}

/// HTTP state for one conversation.
///
/// The decoder pairs a response with the conversation's outstanding
/// request, whichever peer sent it, as the expected output does. The stream
/// framer and the follow tap frame a response by the oldest request its peer
/// sent that is still unanswered (RFC 9112 section 9.2).
#[derive(Debug, Default)]
pub(crate) struct HttpConversation {
    pending: PendingRequest<HttpRequestInfo>,
    /// A successful CONNECT established a tunnel (RFC 9110 section 9.3.6).
    tunnel: bool,
}

impl StateValue for HttpConversation {
    fn state_bytes(&self) -> usize {
        self.pending.metadata().map_or(0, |request| {
            request.uri.as_ref().map_or(0, String::capacity)
                + request.full_uri.as_ref().map_or(0, String::capacity)
        })
    }
}

/// Largest TLS handshake message retained across segments.
const MAX_TLS_HANDSHAKE: usize = 1024 * 1024;

/// Most frames remembered for the two-pass TLS version label per conversation.
const MAX_TLS_FRAMES: usize = 4096;

/// Direction-keyed identity for a TLS handshake fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct TlsHandshakeKey {
    conversation: ConversationKey,
    /// Canonical direction of the sender.
    direction: usize,
}

/// An incomplete TLS handshake message carried across segments.
#[derive(Clone, Debug)]
pub(crate) struct TlsHandshake {
    /// Bytes of the message received so far.
    pub(crate) bytes: Vec<u8>,
    /// Handshake message name for the record label.
    pub(crate) name: &'static str,
    /// TCP sequence at the start of the segment that produced the fragment.
    pub(crate) sequence: Option<u32>,
    /// Capture frame where the handshake message started.
    pub(crate) first_file: u64,
}

impl StateValue for TlsHandshake {
    fn state_bytes(&self) -> usize {
        self.bytes.capacity()
    }
}

/// TLS session version remembered for a conversation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TlsConversation {
    /// Negotiated or record version, set once per session.
    pub(crate) version: Option<u16>,
    /// Last version seen in the conversation; the two-pass label.
    pub(crate) final_version: Option<u16>,
    /// Capture frames that carried TLS for this conversation.
    pub(crate) frames: Vec<u32>,
    /// Independent `tls.stream` index for this conversation.
    pub(crate) stream: Option<u32>,
}

impl StateValue for TlsConversation {
    fn state_bytes(&self) -> usize {
        self.frames.capacity().saturating_mul(size_of::<u32>())
    }
}

impl TlsConversation {
    /// Label every frame of the conversation with its final version, the
    /// label a recording pass hands to the output pass.
    pub(crate) fn label_frames(&self, annotations: &mut AnnotationStore) {
        let Some(version) = self.final_version.or(self.version) else {
            return;
        };
        if version == 0 {
            return;
        }
        for frame in &self.frames {
            annotations.set_tls_version(u64::from(*frame), version);
        }
    }
}

/// A frame's displayed and capture numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FrameNumbers {
    /// Number the output pass prints.
    pub display: u64,
    /// One-based capture frame number.
    pub file: u64,
}

/// Identity of the decrypted byte stream of one TLS conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct TlsPlaintextKey {
    conversation: ConversationKey,
}

/// One frame's run of retained undecided plaintext.
#[derive(Clone, Copy, Debug)]
struct PlaintextPart {
    /// Frame that supplied the bytes up to [`Self::end`].
    frame: u64,
    /// Exclusive end offset within the direction's retained buffer.
    end: usize,
}

/// Decrypted application-data streams awaiting or forming an HTTP message.
///
/// Record boundaries are invisible to HTTP/1.x (RFC 9112 section 3), so the
/// plaintext of every record is appended here and framed exactly like a
/// cleartext TCP stream. Sequence numbers are the plaintext offsets: records
/// are decrypted once, in wire order, so the stream is always contiguous.
#[derive(Debug, Default)]
pub(crate) struct TlsPlaintext {
    streams: ConversationStreams,
    next_sequence: [u32; 2],
    /// The direction's plaintext has been recognised as HTTP/1.x.
    http: [bool; 2],
    /// Plaintext retained until the direction's protocol is identified.
    ///
    /// A decrypted stream with no ALPN selection has no protocol until the
    /// HTTP/2 connection preface (RFC 9113 section 3.5) or an HTTP/1.x start
    /// line (RFC 9112 section 3) appears. Until then its bytes wait here,
    /// bounded by [`MAX_UNDECIDED_PLAINTEXT_BYTES`], so a server's
    /// application data arriving before the client preface does not select
    /// HTTP/1.x by guess.
    undecided: [Vec<u8>; 2],
    /// Frame that supplied each run of retained bytes, oldest first.
    ///
    /// A protocol decision may arrive in a later frame than the bytes it
    /// frames, so every retained run keeps its own arrival frame instead of
    /// taking the frame that supplied the evidence. Adjacent runs from one
    /// frame share a part, and the parts cover the direction's retained
    /// buffer exactly.
    parts: [Vec<PlaintextPart>; 2],
}

impl StateValue for TlsPlaintext {
    fn state_bytes(&self) -> usize {
        let retained = self
            .undecided
            .iter()
            .try_fold(0_usize, |total, buffer| {
                total.checked_add(buffer.capacity())
            })
            .zip(self.parts.iter().try_fold(0_usize, |total, parts| {
                total.checked_add(parts.capacity().checked_mul(size_of::<PlaintextPart>())?)
            }))
            .map(|(undecided, parts)| undecided.saturating_add(parts))
            .unwrap_or(usize::MAX);
        self.streams.heap_bytes().saturating_add(retained)
    }
}

impl TlsPlaintext {
    /// Insert one direction's plaintext at its next offset.
    fn insert_direction(
        &mut self,
        direction: usize,
        frame: u64,
        bytes: &[u8],
        fin: bool,
        report: &mut ReassemblyReport,
    ) {
        let sequence = self
            .next_sequence
            .get(direction)
            .copied()
            .unwrap_or_default();
        let inserted = self.streams.insert(
            direction,
            sequence,
            bytes,
            FrameNumbers {
                display: frame,
                file: frame,
            },
            fin,
        );
        report.actions.extend(inserted.actions);
        report.error |= inserted.error;
        if report.error_frame.is_none() {
            report.error_frame = inserted.error_frame;
        }
        if report.oversized.is_none() {
            report.oversized = inserted.oversized;
        }
        report.limit_reached |= inserted.limit_reached;
        if report.malformed.is_none() {
            report.malformed = inserted.malformed;
        }
        if let Some(slot) = self.next_sequence.get_mut(direction) {
            *slot = sequence.wrapping_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        }
    }

    /// Whether retaining `bytes` from `frame` would pass a retention cap.
    ///
    /// The byte cap bounds the window and the part cap bounds the
    /// attribution list. A contribution that continues the newest run shares
    /// its part, so only a new frame can reach the part cap.
    fn undecided_over_cap(&self, direction: usize, frame: u64, bytes: &[u8]) -> bool {
        let retained = self
            .undecided
            .get(direction)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let over_bytes = retained
            .len()
            .checked_add(bytes.len())
            .is_none_or(|end| end > MAX_UNDECIDED_PLAINTEXT_BYTES);
        let parts = self
            .parts
            .get(direction)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let needs_part = !bytes.is_empty() && parts.last().is_none_or(|part| part.frame != frame);
        over_bytes || (needs_part && parts.len() >= MAX_UNDECIDED_PARTS)
    }

    /// Append one direction's plaintext while its protocol is unknown.
    ///
    /// Adjacent contributions from the same frame extend one part, so a
    /// stream split at record boundaries keeps a small attribution list.
    fn retain_undecided(&mut self, direction: usize, frame: u64, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let (Some(retained), Some(parts)) = (
            self.undecided.get_mut(direction),
            self.parts.get_mut(direction),
        ) else {
            return;
        };
        let Some(end) = retained.len().checked_add(bytes.len()) else {
            return;
        };
        retained.extend_from_slice(bytes);
        match parts.last_mut() {
            Some(last) if last.frame == frame => last.end = end,
            _ => parts.push(PlaintextPart { frame, end }),
        }
    }

    /// Emit a direction's retained plaintext once its protocol is selected.
    ///
    /// Every run keeps the frame that supplied it, and a later record that
    /// only completes the evidence must not take that attribution. The FIN
    /// belongs only to the record that ends the stream, so no retained run
    /// carries it.
    fn flush_retained(&mut self, direction: usize, report: &mut ReassemblyReport) {
        let retained = self
            .undecided
            .get_mut(direction)
            .map(std::mem::take)
            .unwrap_or_default();
        let parts = self
            .parts
            .get_mut(direction)
            .map(std::mem::take)
            .unwrap_or_default();
        let mut start = 0_usize;
        for part in parts {
            let end = part.end.min(retained.len());
            if end <= start {
                continue;
            }
            let Some(range) = retained.get(start..end) else {
                continue;
            };
            self.insert_direction(direction, part.frame, range, false, report);
            start = end;
        }
    }

    /// Select a direction's protocol and emit its retained plaintext first.
    fn decide(
        &mut self,
        direction: usize,
        ulp: Ulp,
        frame: u64,
        bytes: &[u8],
        fin: bool,
        report: &mut ReassemblyReport,
    ) {
        self.streams.direction_mut(direction).set_ulp(ulp);
        self.flush_retained(direction, report);
        self.insert_direction(direction, frame, bytes, fin, report);
    }

    /// Drop continuation data from a connection that has carried no HTTP/1.x.
    ///
    /// The ALPN and end-of-stream fallbacks pick the HTTP/1.x framer, not the
    /// protocol: bytes that begin no message are continuation data only once
    /// either direction has carried a start line (RFC 9112 section 3). Until
    /// then they stay application data, as on cleartext TCP.
    fn withhold_unproven_continuations(&self, report: &mut ReassemblyReport) {
        if self.http.contains(&true) || emits_http_message(&report.actions) {
            return;
        }
        report
            .actions
            .retain(|action| !action.is_http_continuation());
    }
}

/// The protocol the leading undecided bytes identify, if any.
///
/// RFC 9113 section 3.5 identifies HTTP/2 by its connection preface, and
/// RFC 9112 section 3 identifies an HTTP/1.x message by its start line.
fn plaintext_evidence(retained: &[u8], bytes: &[u8]) -> Option<Ulp> {
    let mut probe = [0_u8; PLAINTEXT_EVIDENCE_BYTES];
    let mut length = 0_usize;
    for source in [retained, bytes] {
        let room = PLAINTEXT_EVIDENCE_BYTES.saturating_sub(length);
        let take = source.len().min(room);
        if let (Some(target), Some(source)) = (
            probe.get_mut(length..length.saturating_add(take)),
            source.get(..take),
        ) {
            target.copy_from_slice(source);
        }
        length = length.saturating_add(take);
        if length >= PLAINTEXT_EVIDENCE_BYTES {
            break;
        }
    }
    let probe = probe.get(..length).unwrap_or_default();
    if crate::decode::http2::looks_like_http2_prefix(probe) {
        return Some(Ulp::Http2);
    }
    if crate::decode::looks_like_http_stream_prefix(probe) {
        return Some(Ulp::Http);
    }
    if crate::decode::http2::looks_like_frame_header(probe) {
        return Some(Ulp::Http2);
    }
    None
}

/// Whether the framer emitted an HTTP/1.x message that opens with a start
/// line (RFC 9112 section 3).
///
/// A start line split across records is whole only in the emitted message:
/// the current record holds its tail, and the bytes that held its head are
/// consumed once the message completes.
fn emits_http_message(actions: &[PduAction]) -> bool {
    actions.iter().any(|action| {
        let (ulp, data) = match action {
            PduAction::Standalone { ulp, data, .. } => (*ulp, data.as_slice()),
            PduAction::Reassembled { pdu, .. } => (pdu.ulp, pdu.data.as_slice()),
            _ => return false,
        };
        ulp == Ulp::Http && crate::decode::looks_like_http_stream_prefix(data)
    })
}

/// The request a response matched, as the decoder needs it.
#[derive(Clone, Debug, Default)]
pub(crate) struct HttpRequestInfo {
    /// Display frame number of the request.
    pub frame: u64,
    /// Capture frame number of the request.
    pub file: u64,
    /// Capture time of the request.
    pub time: Option<Timestamp>,
    /// Request URI.
    pub uri: Option<String>,
    /// Absolute URI composed from the request and its Host header.
    pub full_uri: Option<String>,
}

/// The elapsed time between two capture timestamps in nanoseconds.
pub(crate) fn elapsed_nanos(request: Timestamp, response: Timestamp) -> i64 {
    let seconds = i128::from(response.seconds).saturating_sub(i128::from(request.seconds));
    let nanos = i128::from(response.nanos).saturating_sub(i128::from(request.nanos));
    i64::try_from(seconds.saturating_mul(1_000_000_000).saturating_add(nanos)).unwrap_or(i64::MAX)
}

impl SessionState {
    /// The TLS version already established for a conversation, if any.
    /// The TLS conversation's stream index.
    ///
    /// TLS conversations are numbered independently of `tcp.stream`: the
    /// first TLS conversation is `tls.stream` 0 even when it is TCP stream 1.
    pub(crate) fn tls_stream(&mut self, key: ConversationKey, quoted: bool) -> Option<u32> {
        if quoted {
            return None;
        }
        let mut conversation = self
            .tls
            .take_with(&mut self.budget, &key)
            .unwrap_or_default();
        let stream = *conversation.stream.get_or_insert_with(|| {
            let stream = self.next_tls_stream;
            self.next_tls_stream = self.next_tls_stream.saturating_add(1);
            stream
        });
        self.tls.put_with(&mut self.budget, key, conversation);
        Some(stream)
    }

    pub(crate) fn tls_version(&mut self, key: ConversationKey) -> Option<u16> {
        if self.budget.suspended() {
            return None;
        }
        let conversation = self.tls.take_with(&mut self.budget, &key)?;
        let version = conversation.version;
        self.tls.put_with(&mut self.budget, key, conversation);
        version
    }

    /// Take an incomplete TLS handshake message for a conversation.
    pub(crate) fn take_tls_handshake(
        &mut self,
        conversation: ConversationKey,
        direction: usize,
        sequence: Option<u32>,
    ) -> Option<(Vec<u8>, &'static str, u64)> {
        if self.budget.suspended() {
            return None;
        }
        let key = TlsHandshakeKey {
            conversation,
            direction,
        };
        let handshake = self.tls_handshake.take_with(&mut self.budget, &key)?;
        // A retransmitted or restarted segment reuses an earlier sequence;
        // its handshake bytes are not a continuation of the stored fragment.
        if let (Some(current), Some(stored)) = (sequence, handshake.sequence)
            && current <= stored
        {
            return None;
        }
        Some((handshake.bytes, handshake.name, handshake.first_file))
    }

    /// Retain an incomplete TLS handshake message for the next segment.
    pub(crate) fn put_tls_handshake(
        &mut self,
        conversation: ConversationKey,
        direction: usize,
        sequence: Option<u32>,
        bytes: Vec<u8>,
        name: &'static str,
        first_file: u64,
    ) {
        if self.budget.suspended() || bytes.len() > MAX_TLS_HANDSHAKE {
            return;
        }
        let key = TlsHandshakeKey {
            conversation,
            direction,
        };
        self.tls_handshake.put_with(
            &mut self.budget,
            key,
            TlsHandshake {
                bytes,
                name,
                sequence,
                first_file,
            },
        );
    }

    /// Drop the TLS state one TCP connection built: its record flow and
    /// session keys, partial handshake messages, undecided plaintext and its
    /// `tls.stream` and version record.
    ///
    /// The record's frames take their final version label now, as they would
    /// at the end of a recording pass, so the next connection on the same
    /// ports gets a stream number and version of its own. The session cache
    /// that resumption draws on is not per connection and stays.
    pub(super) fn forget_tls_connection(&mut self, conversation: ConversationKey) {
        if let Some(record) = self
            .tls
            .take_for_conversation(&mut self.budget, &conversation)
        {
            record.label_frames(&mut self.annotations);
        }
        self.tls_flows
            .take_for_conversation(&mut self.budget, &conversation);
        for direction in 0..=1 {
            let key = TlsHandshakeKey {
                conversation,
                direction,
            };
            self.tls_handshake
                .take_for_conversation(&mut self.budget, &key);
        }
        self.tls_plaintext
            .take_for_conversation(&mut self.budget, &TlsPlaintextKey { conversation });
    }

    /// Append decrypted application bytes and frame the complete HTTP PDUs.
    ///
    /// The returned actions carry a synthetic sequence equal to the plaintext
    /// offset; callers decode only the complete PDUs and ignore the TCP
    /// segment metadata those actions also describe.
    pub(crate) fn insert_tls_plaintext(
        &mut self,
        conversation: ConversationKey,
        direction: usize,
        frame: u64,
        bytes: &[u8],
        fin: bool,
        alpn: PlaintextAlpn,
    ) -> (ReassemblyReport, bool) {
        if self.budget.suspended() || (bytes.is_empty() && !fin) {
            return (ReassemblyReport::default(), false);
        }
        let key = TlsPlaintextKey { conversation };
        let mut plaintext = self
            .tls_plaintext
            .take_with(&mut self.budget, &key)
            .unwrap_or_default();
        let direction = direction.min(1);
        let mut report = ReassemblyReport::default();
        if plaintext.streams.direction(direction).ulp().is_none() {
            // An ALPN `h2` selection fixes HTTP/2 for both directions: the
            // client opens with the connection preface, but the server's
            // first record is a SETTINGS frame with no marker of its own.
            // Without a decrypted selection (RFC 7301 section 3.2), only the
            // connection preface (RFC 9113 section 3.5), an already HTTP/2
            // peer, or an HTTP/1.x start line (RFC 9112 section 3) identifies
            // the protocol; anything else stays undecided rather than guess.
            let peer = direction ^ 1;
            let peer_http2 = plaintext.streams.direction(peer).ulp() == Some(Ulp::Http2);
            let retained = plaintext
                .undecided
                .get(direction)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let selected = match alpn {
                PlaintextAlpn::Http2 => Some(Ulp::Http2),
                PlaintextAlpn::Other => Some(Ulp::Http),
                PlaintextAlpn::Unknown if peer_http2 => Some(Ulp::Http2),
                PlaintextAlpn::Unknown => plaintext_evidence(retained, bytes),
            };
            let over_cap = plaintext.undecided_over_cap(direction, frame, bytes);
            let selected = match selected {
                Some(selected) => Some(selected),
                // A stream that ends now has no later record to identify it,
                // and one past either retention cap cannot wait longer, so the
                // retained bytes are emitted as HTTP/1.x. This is the
                // documented fallback; the buffer never grows past its caps.
                // The check runs before the current bytes are retained, so the
                // fallback replays them after the bytes already kept.
                None if fin || over_cap => Some(Ulp::Http),
                None => None,
            };
            let Some(selected) = selected else {
                plaintext.retain_undecided(direction, frame, bytes);
                self.tls_plaintext
                    .put_with(&mut self.budget, key, plaintext);
                return (ReassemblyReport::default(), false);
            };
            if selected == Ulp::Http2 {
                // HTTP/2 is connection-wide (RFC 9113 section 3.4): the peer
                // direction frames HTTP/2 from its own bytes. Its retained
                // bytes stay put and are emitted on the peer's next record,
                // decoded with the peer's own state.
                plaintext.streams.direction_mut(peer).set_ulp(Ulp::Http2);
            }
            plaintext.decide(direction, selected, frame, bytes, fin, &mut report);
        } else {
            plaintext.flush_retained(direction, &mut report);
            plaintext.insert_direction(direction, frame, bytes, fin, &mut report);
        }
        let buffered = plaintext.streams.direction(direction).buffered_prefix();
        let prefix = if buffered.is_empty() { bytes } else { buffered };
        let http = plaintext.http.get(direction).copied().unwrap_or(false)
            || crate::decode::looks_like_http_stream_prefix(prefix)
            || emits_http_message(&report.actions);
        if let Some(slot) = plaintext.http.get_mut(direction) {
            *slot = http;
        }
        plaintext.withhold_unproven_continuations(&mut report);
        self.tls_plaintext
            .put_with(&mut self.budget, key, plaintext);
        (report, http)
    }

    /// Forget the application state that rejected 0-RTT data built.
    ///
    /// RFC 8446 section 4.2.10: a server that returns no "early_data"
    /// extension skips the client's early records, and its ALPN selection may
    /// differ from the one they assumed. The application stream starts again
    /// with the 1-RTT records, so the plaintext framing, the HTTP/2 connection
    /// state and an HTTP/1.x request still waiting for its answer are
    /// dropped. A CONNECT tunnel the connection carries beneath TLS stays.
    pub(crate) fn discard_early_application(&mut self, conversation: ConversationKey) {
        let _ = self
            .tls_plaintext
            .take_with(&mut self.budget, &TlsPlaintextKey { conversation });
        for direction in 0..2 {
            let key = crate::state::Http2Key {
                conversation,
                direction,
            };
            let _ = self.http2.take_with(&mut self.budget, &key);
        }
        let _ = self
            .http2_streams
            .take_with(&mut self.budget, &conversation);
        if let Some(mut http) = self.http.take_with(&mut self.budget, &conversation)
            && http.tunnel
        {
            http.pending = PendingRequest::default();
            self.http.put_with(&mut self.budget, conversation, http);
        }
    }

    /// Complete a close-delimited PDU at TCP FIN or TLS close_notify.
    pub(crate) fn finish_tls_plaintext(
        &mut self,
        conversation: ConversationKey,
        direction: usize,
        frame: u64,
    ) -> ReassemblyReport {
        if self.budget.suspended() {
            return ReassemblyReport::default();
        }
        let key = TlsPlaintextKey { conversation };
        let Some(mut plaintext) = self.tls_plaintext.take_with(&mut self.budget, &key) else {
            return ReassemblyReport::default();
        };
        let direction = direction.min(1);
        let mut report = ReassemblyReport::default();
        // A stream that ends here has no later record to identify it, so
        // retained undecided bytes are emitted as HTTP/1.x and the pending
        // close-delimited message completes at the FIN; `set_ulp` keeps a
        // protocol the direction already selected.
        plaintext.decide(direction, Ulp::Http, frame, &[], true, &mut report);
        plaintext.withhold_unproven_continuations(&mut report);
        self.tls_plaintext
            .put_with(&mut self.budget, key, plaintext);
        report
    }

    /// Remember the first version established for a TLS conversation.
    pub(crate) fn set_tls_version(&mut self, key: ConversationKey, version: u16) {
        if self.budget.suspended() {
            return;
        }
        let mut conversation = self
            .tls
            .take_with(&mut self.budget, &key)
            .unwrap_or_default();
        // A version learned from a record before ServerHello is a guess: a
        // TLS 1.3 ServerHello may upgrade it. A later lower version never
        // downgrades the established one.
        if conversation.version.is_none_or(|current| version > current) {
            conversation.version = Some(version);
        }
        conversation.final_version = Some(version);
        self.tls.put_with(&mut self.budget, key, conversation);
    }

    /// Remember that a capture frame carried this TLS conversation.
    pub(crate) fn note_tls_frame(&mut self, key: ConversationKey, file: u64) {
        if self.budget.suspended() {
            return;
        }
        let mut conversation = self
            .tls
            .take_with(&mut self.budget, &key)
            .unwrap_or_default();
        if let Ok(file) = u32::try_from(file)
            && conversation.frames.last() != Some(&file)
            && conversation.frames.len() < MAX_TLS_FRAMES
        {
            conversation.frames.push(file);
        }
        self.tls.put_with(&mut self.budget, key, conversation);
    }

    /// Record a DNS query and report whether it repeats the pending one.
    pub(crate) fn dns_tcp_request(
        &mut self,
        key: ConversationKey,
        id: u16,
        frame: u64,
        file: u64,
        time: Option<Timestamp>,
        multiple_responses: bool,
    ) -> DnsRequestOutcome {
        if self.budget.suspended() {
            return DnsRequestOutcome::New;
        }
        let mut conversation = self
            .dns_tcp
            .take_with(&mut self.budget, &key)
            .unwrap_or_default();
        let outcome = match conversation
            .transactions
            .iter_mut()
            .rev()
            .find(|transaction| transaction.id == id)
        {
            Some(latest)
                if latest.response_frame == 0 && within_window(latest.request_time, time) =>
            {
                if let Ok(file) = u32::try_from(file)
                    && latest.request_files.len() < 8
                    && latest.request_files.last() != Some(&file)
                {
                    latest.request_files.push(file);
                }
                DnsRequestOutcome::Retransmission {
                    original_frame: latest.request_frame,
                }
            }
            _ => {
                push_transaction(
                    &mut conversation.transactions,
                    DnsTransaction {
                        id,
                        request_frame: frame,
                        request_file: file,
                        request_files: vec![u32::try_from(file).unwrap_or(u32::MAX)],
                        response_frame: 0,
                        request_time: time,
                        multiple_responses,
                    },
                );
                DnsRequestOutcome::New
            }
        };
        self.dns_tcp.put_with(&mut self.budget, key, conversation);
        outcome
    }

    /// Match a DNS response against the conversation's transactions.
    pub(crate) fn dns_tcp_response(
        &mut self,
        key: ConversationKey,
        id: u16,
        frame: u64,
        time: Option<Timestamp>,
    ) -> DnsResponseOutcome {
        if self.budget.suspended() {
            return DnsResponseOutcome::Unsolicited;
        }
        let mut conversation = self
            .dns_tcp
            .take_with(&mut self.budget, &key)
            .unwrap_or_default();
        let outcome = match conversation
            .transactions
            .iter_mut()
            .rev()
            .find(|transaction| transaction.id == id)
        {
            None => DnsResponseOutcome::Unsolicited,
            Some(transaction) if transaction.response_frame == 0 => {
                transaction.response_frame = frame;
                let elapsed = match (transaction.request_time, time) {
                    (Some(request), Some(response)) => Some(elapsed_nanos(request, response)),
                    _ => None,
                };
                DnsResponseOutcome::Matched {
                    request_frame: transaction.request_frame,
                    request_file: transaction.request_file,
                    request_files: files_array(&transaction.request_files),
                    request_file_count: u8::try_from(transaction.request_files.len())
                        .unwrap_or(u8::MAX),
                    elapsed_nanos: elapsed,
                }
            }
            Some(transaction) if transaction.multiple_responses => {
                let elapsed = match (transaction.request_time, time) {
                    (Some(request), Some(response)) => Some(elapsed_nanos(request, response)),
                    _ => None,
                };
                DnsResponseOutcome::Matched {
                    request_frame: transaction.request_frame,
                    request_file: transaction.request_file,
                    request_files: files_array(&transaction.request_files),
                    request_file_count: u8::try_from(transaction.request_files.len())
                        .unwrap_or(u8::MAX),
                    elapsed_nanos: elapsed,
                }
            }
            Some(transaction) => DnsResponseOutcome::Retransmission {
                response_frame: transaction.response_frame,
            },
        };
        self.dns_tcp.put_with(&mut self.budget, key, conversation);
        outcome
    }

    /// Apply one complete HTTP/1.x message to the conversation.
    ///
    /// A request becomes the outstanding one, described by what `request`
    /// builds; a response returns the request it answers, when that request
    /// was captured.
    pub(crate) fn http_exchange(
        &mut self,
        key: ConversationKey,
        event: HttpExchangeEvent,
        request: impl FnOnce() -> HttpRequestInfo,
    ) -> Option<HttpRequestInfo> {
        if self.budget.suspended() {
            return None;
        }
        let mut conversation = self
            .http
            .take_with(&mut self.budget, &key)
            .unwrap_or_default();
        let answered = conversation.pending.apply(event, request);
        conversation.tunnel |= event.opens_tunnel();
        if conversation.tunnel || conversation.pending.is_outstanding() {
            self.http.put_with(&mut self.budget, key, conversation);
        }
        answered
    }

    /// The method of the request the conversation's next response answers.
    pub(crate) fn http_pending_answer(&mut self, key: ConversationKey) -> RequestMethod {
        self.http
            .get_with(&mut self.budget, &key)
            .map_or(RequestMethod::Other, |conversation| {
                conversation.pending.answer()
            })
    }

    /// Whether a 2xx answer to CONNECT made the conversation a tunnel.
    pub(crate) fn http_tunnel(&mut self, key: ConversationKey) -> bool {
        self.http
            .get_with(&mut self.budget, &key)
            .is_some_and(|conversation| conversation.tunnel)
    }
}

fn within_window(request: Option<Timestamp>, current: Option<Timestamp>) -> bool {
    match (request, current) {
        (Some(request), Some(current)) => {
            i128::from(elapsed_nanos(request, current)) < RETRANSMISSION_WINDOW_NANOS
        }
        _ => true,
    }
}

fn push_transaction(transactions: &mut Vec<DnsTransaction>, transaction: DnsTransaction) {
    if transactions.len() >= MAX_DNS_TRANSACTIONS {
        transactions.remove(0);
    }
    transactions.push(transaction);
}

// ---- Stream reassembly ----

/// Upper-layer protocol whose bytes the TCP stream reassembles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ulp {
    /// DNS over TCP: a two-byte length prefix and one message.
    Dns,
    /// TLS record layer: one record at a time.
    Tls,
    /// BGP: one message at a time.
    Bgp,
    /// HTTP/1.x: a header block and an optional declared body.
    Http,
    /// HTTP/2: the connection preface and one frame at a time.
    Http2,
}

/// What the TLS layer knows about the application protocol before plaintext.
///
/// ALPN is authoritative when the server's selection was decrypted
/// (RFC 7301 section 3.2). A TLS 1.3 key log may carry only application
/// traffic secrets, which cannot decrypt EncryptedExtensions; in that case
/// the client preface or the peer direction identifies HTTP/2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PlaintextAlpn {
    /// No selection was decrypted; infer it from the preface or the peer.
    ///
    /// Until one of them identifies the protocol, the direction's plaintext
    /// is retained instead of guessed.
    Unknown,
    /// The server selected HTTP/2.
    Http2,
    /// The server selected another protocol.
    Other,
}

impl Ulp {
    /// How many bytes the first segment must carry before reassembly starts.
    ///
    /// BGP refuses a first segment shorter than its sixteen-octet marker (a
    /// split at ten leaves only TCP), while DNS and TLS request the rest after
    /// any non-empty first segment.
    fn first_segment_minimum(self) -> usize {
        match self {
            Self::Bgp => 16,
            Self::Dns | Self::Tls | Self::Http | Self::Http2 => 1,
        }
    }

    /// Whether a PDU that fits one segment exposes `tcp.pdu.size`.
    ///
    /// DNS, BGP and HTTP/2 report a PDU length for every message; HTTP/1.x
    /// and TLS never do.
    fn standalone_pdu_size(self) -> bool {
        matches!(self, Self::Dns | Self::Bgp | Self::Http2)
    }

    /// Whether a reassembled PDU exposes `tcp.pdu.size`.
    ///
    /// The same rule as for a single-segment PDU: HTTP/1.x reports no length
    /// even for a reassembled message, although the buffer length is known.
    fn reassembled_pdu_size(self) -> bool {
        matches!(self, Self::Dns | Self::Bgp | Self::Http2)
    }

    /// The most PDUs this upper layer emits from one segment/frame.
    ///
    /// HTTP/2 frames are small and numerous, and each is a tree node, so its
    /// per-insert bound is lower than the generic one.
    fn insert_pdu_limit(self) -> usize {
        match self {
            Self::Http2 => MAX_HTTP2_PDUS_PER_INSERT,
            Self::Dns | Self::Tls | Self::Http | Self::Bgp => MAX_PDUS_PER_INSERT,
        }
    }

    /// The largest message this upper layer reassembles in one direction.
    fn pdu_limit(self) -> usize {
        match self {
            Self::Http => MAX_HTTP_MESSAGE_BYTES,
            Self::Http2 => MAX_HTTP2_FRAME_BYTES,
            Self::Dns | Self::Tls | Self::Bgp => MAX_PDU_BYTES,
        }
    }

    /// Where the oversized-PDU expert says the limit is.
    fn pdu_limit_label(self) -> &'static str {
        match self {
            Self::Http => "64 MiB HTTP",
            Self::Http2 => "16 MiB HTTP/2 frame",
            Self::Dns | Self::Tls | Self::Bgp => "1 MiB",
        }
    }

    /// The buffered window bound for this direction.
    ///
    /// A segment can carry the end of a capped message and the start of the
    /// next, so HTTP allows one trailing segment past the message cap. The
    /// allowance is at least one legacy 65,535-byte TCP payload, because a
    /// later small segment can follow data admitted by an earlier larger one
    /// through a hole; it grows with the observed segment for IPv6 jumbograms
    /// and large TSO frames.
    /// Other protocols keep their existing 1 MiB window bound unchanged.
    fn window_limit(self, trailing: usize) -> usize {
        match self {
            Self::Http => MAX_HTTP_MESSAGE_BYTES
                .saturating_add(trailing.max(65_535))
                .saturating_add(1),
            Self::Http2 => MAX_HTTP2_FRAME_BYTES
                .saturating_add(trailing.max(65_535))
                .saturating_add(1),
            Self::Dns | Self::Tls | Self::Bgp => MAX_PDU_BYTES,
        }
    }

    /// The most payload bytes all contributions to one PDU retain.
    ///
    /// A retransmission is listed even when it supplied no new byte, so a
    /// hostile stream can offer many full-size segments without growing the
    /// window. The cap refuses the PDU instead of letting that metadata grow
    /// without bound.
    fn contribution_limit(self) -> usize {
        self.pdu_limit().saturating_mul(2)
    }

    /// The most contributing segments one PDU records.
    ///
    /// A 64 MiB HTTP body normally spans about 44,000 segments at a 1,460-byte
    /// MSS, so HTTP gets a higher metadata cap than DNS/TLS/BGP while still
    /// bounding a one-byte-segment flood.
    fn segment_limit(self) -> usize {
        match self {
            Self::Http | Self::Http2 => 65_536,
            Self::Dns | Self::Tls | Self::Bgp => MAX_PDU_SEGMENTS,
        }
    }
}

/// The largest single non-HTTP PDU a direction reassembles (1 MiB).
pub(crate) const MAX_PDU_BYTES: usize = 1024 * 1024;

/// The largest HTTP/1.x message a direction reassembles.
///
/// Packetfin's export-object cap is 64 MiB. The message adds the header block
/// and, for a chunked body, chunk framing, so the reassembly window allows one
/// extra MiB above [`crate::export::MAX_EXPORT_OBJECT_BYTES`]. This limit
/// applies to plain and decrypted-TLS HTTP; every other upper layer keeps
/// [`MAX_PDU_BYTES`].
pub(crate) const MAX_HTTP_MESSAGE_BYTES: usize =
    crate::export::MAX_EXPORT_OBJECT_BYTES as usize + MAX_PDU_BYTES;

/// The largest HTTP/2 frame a direction reassembles.
///
/// RFC 9113 section 4.1 encodes the payload length in 24 bits, so a frame is
/// at most 16,777,215 payload octets plus its nine-octet header. The absolute
/// field width is the memory bound; SETTINGS_MAX_FRAME_SIZE is the protocol
/// limit the decoder checks.
pub(crate) const MAX_HTTP2_FRAME_BYTES: usize = crate::decode::http2::MAX_FRAME_BYTES;

/// The most plaintext one direction retains before its protocol is known.
///
/// Identification needs only the leading octets: the HTTP/2 connection
/// preface (RFC 9113 section 3.5) or an HTTP/1.x start line (RFC 9112
/// section 3). The cap keeps a decrypted flow that presents neither from
/// growing the state ledger without bound; passing it falls back to HTTP/1.x.
const MAX_UNDECIDED_PLAINTEXT_BYTES: usize = 64 * 1024;

/// The most retained plaintext runs one direction keeps while undecided.
///
/// Each run records the frame that supplied it, so a flood of one-byte
/// records would otherwise grow the attribution list without bound. Adjacent
/// contributions from one frame coalesce, so a message split at record
/// boundaries costs a handful of runs; passing the cap falls back to HTTP/1.x
/// exactly like the byte cap.
const MAX_UNDECIDED_PARTS: usize = 64;

/// The leading octets examined for protocol evidence.
///
/// The connection preface is 24 octets and an HTTP/2 frame header is nine, so
/// HTTP/2 is decided from 64 bytes. A complete HTTP/1.x request line can be
/// much longer (a long URI after an extension method), and the token grammar
/// needs the whole line, so the probe covers a bounded 8 KiB. A start line
/// longer than this stays undecided until the stream ends or the retained
/// bound falls back, rather than scanning without limit.
const PLAINTEXT_EVIDENCE_BYTES: usize = 8 * 1024;

/// The most contributing segments one non-HTTP PDU records.
///
/// Every contribution costs metadata beyond its bytes, so the cap keeps a
/// flood of one-byte segments from growing the bookkeeping without bound.
/// Exceeding this limit fails the PDU. HTTP raises the cap enough for a 64 MiB
/// body over a normal TCP MSS; see [`Ulp::segment_limit`].
const MAX_PDU_SEGMENTS: usize = 4096;

/// The most PDUs one segment/frame emits.
///
/// A 1 MiB window of tiny messages would otherwise create an unbounded action
/// list and Info string.
const MAX_PDUS_PER_INSERT: usize = 4096;

/// The most HTTP/2 frames one segment/frame emits.
///
/// Each frame becomes a protocol node with several fields, so the generic PDU
/// bound still lets a hostile segment of one-byte DATA frames retain tens of
/// megabytes of tree metadata for one packet. The bound is one and a half
/// times the body-view cap, so a body that just exceeds that cap still
/// completes in one segment while a flood stops with the existing sequence
/// expert; 384 frames is far beyond any real per-segment flight.
const MAX_HTTP2_PDUS_PER_INSERT: usize = 384;

/// DNS's TCP length prefix.
const DNS_LENGTH_BYTES: usize = 2;

/// A TLS record's fixed header.
const TLS_HEADER_BYTES: usize = 5;

/// The all-ones BGP marker length.
const BGP_MARKER_BYTES: usize = 16;

/// A BGP message header: marker, length and type.
const BGP_HEADER_BYTES: usize = 19;

/// An HTTP/2 frame header: length, type, flags and stream identifier.
const HTTP2_HEADER_BYTES: usize = 9;

/// One segment's contribution to a reassembled PDU.
#[derive(Clone, Debug)]
pub(crate) struct PduSegment {
    /// Display frame number of the contributing segment.
    pub(crate) frame: u64,
    /// Capture frame number of the contributing segment.
    pub(crate) file: u64,
    /// Byte offset of the contribution within the PDU.
    pub(crate) offset: usize,
    /// Number of bytes the segment covers within the PDU.
    pub(crate) length: usize,
    /// The segment's own bytes for that range.
    pub(crate) data: Bytes,
    /// This segment overlapped bytes another segment supplied first.
    pub(crate) overlap: bool,
    /// The overlapping bytes differed.
    pub(crate) conflict: bool,
    /// This segment carried bytes past the declared PDU end.
    pub(crate) toolong: bool,
    /// This segment claimed the PDU's last byte after another one did.
    pub(crate) multipletails: bool,
}

/// A completed upper-layer PDU.
#[derive(Clone, Debug)]
pub(crate) struct ReassembledPdu {
    /// The PDU bytes, in order; a conflicting overlap takes the newer byte.
    pub(crate) data: Bytes,
    /// Contributing segments, ordered by their PDU offset.
    pub(crate) segments: Vec<PduSegment>,
    /// The upper protocol that framed the PDU.
    pub(crate) ulp: Ulp,
    /// Grouped attribution when the first segment lacked framing.
    pub(crate) grouped: Option<GroupedAttribution>,
}

/// Reassembly view when the first segment lacked the framing header.
#[derive(Clone, Debug)]
pub(crate) struct GroupedAttribution {
    /// The contiguous window reported as reassembled data.
    pub(crate) data: Bytes,
    /// Contributions clipped to that window.
    pub(crate) segments: Vec<PduSegment>,
}

/// One `tcp.segment_data` occurrence and its offset in the segment payload.
#[derive(Clone, Debug)]
pub(crate) struct SegmentDataPiece {
    /// Byte offset within the segment payload where this piece starts.
    pub(crate) offset: usize,
    /// The bytes belonging to this PDU.
    pub(crate) bytes: Vec<u8>,
    /// The bytes repeat an already consumed segment.
    pub(crate) retransmitted: bool,
}

/// What one segment did to one upper-layer PDU.
#[derive(Clone, Debug)]
pub(crate) enum PduAction {
    /// A complete PDU that lies inside this segment.
    Standalone {
        /// The upper protocol that framed the PDU.
        ulp: Ulp,
        /// The PDU bytes.
        data: Bytes,
        /// Offset of the PDU within the segment payload.
        offset: usize,
        /// `tcp.pdu.size` when the protocol exposes it for a direct decode.
        pdu_size: Option<u32>,
        /// The framer's reading of a complete HTTP/1.x message.
        http_message: Option<HttpMessageFrame>,
        /// The segment carries FIN.
        fin: bool,
    },
    /// A PDU completed from earlier segments and this one.
    Reassembled {
        /// The PDU and its contributing segments.
        pdu: ReassembledPdu,
        /// This segment's bytes that belong to the PDU.
        segment_data: SegmentDataPiece,
        /// `tcp.pdu.size` when the protocol exposes it.
        pdu_size: Option<u32>,
        /// The framer's reading of a complete HTTP/1.x message.
        http_message: Option<HttpMessageFrame>,
        /// The segment carries FIN.
        fin: bool,
    },
    /// A delimited HTTP message whose bytes exceeded the decoder's limits.
    HttpSkipped {
        /// What the skipped message did to its exchange.
        event: HttpExchangeEvent,
    },
    /// This segment repeats stream bytes already consumed; it only carries
    /// `tcp.segment_data` and never decodes again.
    SegmentData {
        /// The repeated bytes.
        segment_data: SegmentDataPiece,
    },
    /// This segment's bytes belong to a PDU that is not complete yet.
    Partial {
        /// The upper protocol that framed the PDU.
        ulp: Ulp,
        /// This segment's bytes that belong to the PDU.
        segment_data: SegmentDataPiece,
        /// Offset of the PDU within the segment payload.
        offset: usize,
        /// The PDU began in this segment rather than an earlier one.
        started_here: bool,
        /// The first line of the buffered PDU, bounded to a kilobyte.
        pdu_start: Vec<u8>,
    },
}

impl PduAction {
    /// The upper protocol the action belongs to: its PDU's, or HTTP for a
    /// skipped message.
    pub(crate) fn ulp(&self) -> Option<Ulp> {
        match self {
            Self::Standalone { ulp, .. } | Self::Partial { ulp, .. } => Some(*ulp),
            Self::Reassembled { pdu, .. } => Some(pdu.ulp),
            Self::HttpSkipped { .. } => Some(Ulp::Http),
            Self::SegmentData { .. } => None,
        }
    }

    /// Whether the action delivers HTTP/1.x bytes that begin no message.
    fn is_http_continuation(&self) -> bool {
        match self {
            Self::Standalone {
                ulp, http_message, ..
            } => *ulp == Ulp::Http && http_message.is_none(),
            Self::Reassembled {
                pdu, http_message, ..
            } => pdu.ulp == Ulp::Http && http_message.is_none(),
            Self::HttpSkipped { .. } | Self::SegmentData { .. } | Self::Partial { .. } => false,
        }
    }
}

/// Everything one segment did to the reassembly state.
#[derive(Clone, Debug, Default)]
pub(crate) struct ReassemblyReport {
    /// PDU actions in wire order.
    pub(crate) actions: Vec<PduAction>,
    /// Reassembly failed for a PDU on this segment.
    pub(crate) error: bool,
    /// The segment that caused a reassembly failure, when known.
    pub(crate) error_frame: Option<u64>,
    /// A PDU exceeded this reassembly limit and was dropped.
    pub(crate) oversized: Option<&'static str>,
    /// The per-frame PDU limit was reached and the remainder dropped.
    pub(crate) limit_reached: bool,
    /// The fixed header was invalid for the protocol.
    pub(crate) malformed: Option<&'static str>,
}

impl ReassemblyReport {
    /// Report the event of a message the decoder will not see, if it counts.
    fn skipped(&mut self, event: Option<HttpExchangeEvent>) {
        if let Some(event) = event {
            self.actions.push(PduAction::HttpSkipped { event });
        }
    }
}

/// Skip a whole message in one step: it begins and ends at once.
fn skip_whole(
    event: Option<HttpExchangeEvent>,
    side: &mut Side<'_>,
    report: &mut ReassemblyReport,
) {
    report.skipped(side.skip(event));
    report.skipped(side.skip_ended());
}

/// One contribution to the buffered byte window.
#[derive(Clone, Debug)]
struct Contribution {
    frame: u64,
    file: u64,
    /// Offset within the buffered window.
    offset: usize,
    length: usize,
    data: Vec<u8>,
    overlap: bool,
    conflict: bool,
}

/// How a PDU's declared length was resolved.
enum FrameLength {
    /// The fixed header is not fully covered yet.
    NeedMore,
    /// The PDU ends at this many bytes from the window start.
    Complete(usize),
    /// The PDU ends at this many bytes and is the last message the direction
    /// carries, because its framing is unusable or a tunnel follows it: emit
    /// this message, then stop the direction so no later byte is framed as
    /// another message.
    Final(usize),
    /// The declared length is invalid for the protocol.
    Invalid(&'static str),
    /// Skip a PDU that exceeds a decoding limit. A tunnel, not a message,
    /// follows a `last` one, so the direction stops after it.
    Oversized {
        length: usize,
        reason: &'static str,
        last: bool,
    },
    /// The message cannot be delimited within the limit; report and stop the
    /// direction rather than skipping into the middle of its body.
    FatalOversized(&'static str),
}

/// Per-insert facts shared by the PDU loop.
#[derive(Clone, Copy)]
struct InsertState<'a> {
    /// The upper protocol framing the direction.
    ulp: Ulp,
    /// Sequence number of `payload`.
    sequence: u32,
    /// The segment's frame number.
    frame: u64,
    /// The segment's bytes that are not below the window start.
    payload: &'a [u8],
    /// Contiguous covered bytes before this insert filled its segment.
    contiguous_before: usize,
    /// The segment carries FIN.
    fin: bool,
    /// Byte offset of the FIN stream end within the pending PDU.
    fin_end: Option<usize>,
}

/// One direction's reassembly buffer.
///
/// `start` is the sequence number of `data[0]`; every byte before `frontier`
/// has already been consumed as a complete PDU.
#[derive(Debug, Default)]
pub(crate) struct StreamBuffer {
    /// The upper protocol recognised for this direction.
    ulp: Option<Ulp>,
    /// Sequence number of the first buffered byte.
    start: Option<u32>,
    /// Sequence number where the next not-yet-seen PDU starts.
    frontier: Option<u32>,
    /// Buffered bytes from the original window start.
    data: Vec<u8>,
    /// Bytes already consumed from the front of `data` and `covered`.
    head: usize,
    /// Which buffered bytes have been supplied, in arrival order.
    covered: Vec<bool>,
    /// Length of the covered prefix at the front of `covered`.
    ///
    /// Maintained incrementally so a one-byte-segment flood stays linear
    /// instead of rescanning the whole window on every insert.
    contiguous: usize,
    /// The HTTP/1.x scans of the message at the window start. Their offsets
    /// are relative to the window, so compaction keeps them.
    http1: Http1Framer,
    /// Contributions from segments that supplied at least one new byte.
    contributions: Vec<Contribution>,
    /// Novel payload bytes retained outside the vectors above.
    heap: usize,
    /// A short first segment permanently disabled this direction.
    refused: bool,
    /// At least one PDU started in this direction.
    started_any: bool,
    /// Frame that supplied conflicting overlapping bytes to the pending PDU.
    conflict_frame: Option<u64>,
    /// The oversized PDU ends here, possibly in a later segment.
    skip_end: Option<u32>,
    /// The pending PDU's first segment lacked its framing header.
    short_start: bool,
    /// The HTTP/2 connection preface has been consumed in this direction.
    http2_preface_done: bool,
}

impl StreamBuffer {
    /// Recognise one segment's upper protocol.
    ///
    /// A direction keeps the protocol of its first payload segment; later
    /// segments of the same flow cannot change it.
    pub(crate) fn set_ulp(&mut self, ulp: Ulp) {
        if self.ulp.is_none() {
            self.ulp = Some(ulp);
        }
    }

    /// The upper protocol recognised for this direction, if any.
    pub(crate) fn ulp(&self) -> Option<Ulp> {
        self.ulp
    }

    /// Bytes retained for the pending PDU, for budget accounting.
    ///
    /// `Vec<bool>` is bit-packed, so its capacity counts elements (bits), not
    /// bytes. Contribution data is charged by allocation capacity because a
    /// compacted contribution keeps more bytes than its length.
    pub(crate) fn heap_bytes(&self) -> usize {
        self.heap
            .saturating_add(self.data.capacity())
            .saturating_add(self.covered.capacity().div_ceil(8))
            .saturating_add(self.contributions.capacity() * size_of::<Contribution>())
    }

    /// Payload bytes buffered in this direction.
    #[cfg(test)]
    pub(crate) fn payload_bytes(&self) -> usize {
        self.data.len().saturating_sub(self.head)
    }

    /// The current contiguous window.
    fn window_data(&self) -> &[u8] {
        self.data.get(self.head..).unwrap_or_default()
    }

    /// Coverage bits for the current window.
    fn window_covered(&self) -> &[bool] {
        self.covered.get(self.head..).unwrap_or_default()
    }

    /// Move the consumed prefix out of the vectors once it is large enough.
    ///
    /// Consumption is a head pointer so a frame that emits thousands of
    /// small PDUs stays linear; compaction happens once per insertion.
    fn compact_if_needed(&mut self) {
        const COMPACT_BYTES: usize = 64 * 1024;
        if self.head >= COMPACT_BYTES {
            self.compact();
        }
    }

    fn compact(&mut self) {
        if self.head == 0 {
            return;
        }
        let head = self.head.min(self.data.len());
        self.data.drain(..head);
        self.covered.drain(..head.min(self.covered.len()));
        self.contiguous = self.contiguous.saturating_sub(head);
        for contribution in &mut self.contributions {
            if contribution.offset >= head {
                contribution.offset = contribution.offset.saturating_sub(head);
            } else {
                let dropped = head.saturating_sub(contribution.offset);
                contribution.offset = 0;
                contribution.length = contribution.length.saturating_sub(dropped);
                if contribution.length == 0 {
                    contribution.data.clear();
                } else {
                    let drop = dropped.min(contribution.data.len());
                    contribution.data.drain(..drop);
                }
            }
        }
        self.contributions
            .retain(|contribution| contribution.length > 0);
        self.heap = self
            .contributions
            .iter()
            .map(|contribution| contribution.data.capacity())
            .sum();
        self.head = 0;
    }

    /// The contiguous bytes retained from the pending PDU's start.
    fn buffered_prefix(&self) -> &[u8] {
        self.data.get(..self.covered_prefix()).unwrap_or_default()
    }

    /// Whether this direction has recognised an upper protocol.
    pub(crate) fn has_ulp(&self) -> bool {
        self.ulp.is_some()
    }

    /// Whether a PDU is pending.
    #[cfg(test)]
    pub(crate) fn has_pending(&self) -> bool {
        self.start.is_some()
    }

    /// Release the reassembly vectors when they no longer hold bytes.
    ///
    /// The state ledger charges capacity, so a completed large message must
    /// not leave a 64 MiB `data` buffer and its coverage/contribution vectors
    /// charged to an idle conversation. Small buffers are kept for reuse.
    fn release_large_buffers(&mut self) {
        const KEEP_CAPACITY: usize = 64 * 1024;
        if self.data.capacity() > KEEP_CAPACITY {
            self.data = Vec::new();
        } else {
            self.data.clear();
        }
        if self.covered.capacity() > KEEP_CAPACITY {
            self.covered = Vec::new();
        } else {
            self.covered.clear();
        }
        if self.contributions.capacity() > KEEP_CAPACITY / size_of::<Contribution>() {
            self.contributions = Vec::new();
        } else {
            self.contributions.clear();
        }
        self.heap = 0;
        self.head = 0;
        self.contiguous = 0;
        self.http1 = Http1Framer::default();
    }

    /// Drop the pending bytes and release large allocations.
    ///
    /// Large allocations are released rather than kept for the next PDU: the
    /// state ledger counts `Vec` capacity, and a retained 65 MiB `data` plus
    /// `covered` pair would otherwise keep the conversation over its cap.
    /// The exchange keeps the message those bytes began, for a pending skip
    /// to complete; `clear` drops it.
    fn reset(&mut self) {
        self.frontier = self.start.or(self.frontier);
        self.start = None;
        self.release_large_buffers();
        self.refused = false;
        self.conflict_frame = None;
        self.skip_end = None;
        self.short_start = false;
    }

    /// Drop the pending message along with its bytes.
    fn clear(&mut self, side: &mut Side<'_>) {
        self.reset();
        side.abandon();
    }

    /// Drop the pending message and frame nothing more in this direction.
    fn refuse(&mut self, side: &mut Side<'_>) {
        self.clear(side);
        self.refused = true;
    }

    /// Insert one segment payload without FIN, numbering both frames `frame`.
    #[cfg(test)]
    pub(crate) fn insert(&mut self, sequence: u32, payload: &[u8], frame: u64) -> ReassemblyReport {
        self.insert_with_fin(sequence, payload, frame, false)
    }

    /// Insert one segment payload, numbering both frames `frame`.
    ///
    /// A lone direction never hears its peer, so a fresh exchange frames it
    /// as the connection would.
    #[cfg(test)]
    pub(crate) fn insert_with_fin(
        &mut self,
        sequence: u32,
        payload: &[u8],
        frame: u64,
        fin: bool,
    ) -> ReassemblyReport {
        let mut exchange = ConnectionExchange::default();
        self.insert_with_file_and_fin(sequence, payload, frame, frame, fin, &mut exchange.side(0))
    }

    /// Insert one segment payload and report every PDU it touched.
    ///
    /// `sequence` starts the payload; `frame` is the displayed frame number
    /// and `file` the capture's own, which keys two-pass annotations. Bytes
    /// already supplied by an earlier segment are kept; only new bytes extend
    /// the window. A segment that begins after a hole still buffers, and the
    /// PDU completes when the hole is filled. `side` is this direction's side
    /// of the connection's HTTP/1.x exchange.
    fn insert_with_file_and_fin(
        &mut self,
        mut sequence: u32,
        payload: &[u8],
        frame: u64,
        file: u64,
        fin: bool,
        side: &mut Side<'_>,
    ) -> ReassemblyReport {
        let mut report = ReassemblyReport::default();
        let Some(ulp) = self.ulp else {
            return report;
        };
        if self.refused {
            return report;
        }
        // An insertion starts a fresh frame of work; reclaim any consumed
        // prefix once so the rest of this insert sees `data[0]` as the window.
        self.compact();

        // Drop bytes that belong to an oversized PDU whose body is not kept.
        let mut payload = payload;
        if let Some(end) = self.skip_end {
            let difference = sequence.wrapping_sub(end) as i32;
            if difference < 0 {
                let before = usize::try_from(-i64::from(difference)).unwrap_or(usize::MAX);
                if before > payload.len() {
                    return report;
                }
                payload = payload.get(before..).unwrap_or_default();
                sequence = end;
            }
            self.skip_end = None;
            self.frontier = Some(end);
            report.skipped(side.skip_ended());
        }
        if payload.is_empty() {
            if fin {
                self.finish_on_close(ulp, sequence, frame, file, side, &mut report);
            }
            return report;
        }

        // A segment below the completed frontier is one retransmitted piece;
        // it never reopens a PDU, even when it extends past the frontier with
        // new bytes.
        if let Some(frontier) = self.frontier
            && (sequence.wrapping_sub(frontier) as i32) < 0
        {
            report.actions.push(PduAction::SegmentData {
                segment_data: SegmentDataPiece {
                    offset: 0,
                    bytes: payload.to_vec(),
                    retransmitted: true,
                },
            });
            return report;
        }

        if self.start.is_none() {
            if payload.len() < ulp.first_segment_minimum() {
                // A short first segment only disables a direction that never
                // decoded a PDU; trailing bytes after a complete PDU may
                // still grow into the next message.
                if !self.started_any {
                    self.refused = true;
                }
                return report;
            }
            self.started_any = true;
            self.start = Some(sequence);
            self.short_start = !header_present(ulp, payload);
        }
        let start = self.start.unwrap_or(sequence);
        let difference = sequence.wrapping_sub(start) as i32;
        let mut payload_from = 0_usize;
        let offset = if difference >= 0 {
            usize::try_from(difference).unwrap_or(usize::MAX)
        } else {
            let before = usize::try_from(-i64::from(difference)).unwrap_or(usize::MAX);
            if before >= payload.len() {
                report.actions.push(PduAction::SegmentData {
                    segment_data: SegmentDataPiece {
                        offset: 0,
                        bytes: payload.to_vec(),
                        retransmitted: true,
                    },
                });
                return report;
            }
            payload_from = before;
            0
        };
        let dropped_prefix = payload.get(..payload_from).unwrap_or_default().to_vec();
        let payload = payload.get(payload_from..).unwrap_or_default();
        let sequence = sequence.wrapping_add(u32::try_from(payload_from).unwrap_or(u32::MAX));
        let end = offset.saturating_add(payload.len());
        let window_limit = ulp.window_limit(payload.len());
        if end > window_limit {
            // Keep the declared end and skip its body; a later message on the
            // same connection still decodes.
            report.oversized = Some(ulp.pdu_limit_label());
            report.error_frame = Some(frame);
            self.skip_pdu(sequence, end, None, side, &mut report);
            return report;
        }
        self.ensure(end, window_limit);
        let mut novel = false;
        let mut segment_overlap = false;
        let mut segment_conflict = false;
        let display = payload.to_vec();
        let contiguous_before = self.covered_prefix();
        for (index, byte) in payload.iter().copied().enumerate() {
            let position = offset.saturating_add(index);
            let Some(covered) = self.covered.get_mut(position) else {
                continue;
            };
            if *covered {
                segment_overlap = true;
                let previous = self.data.get(position).copied().unwrap_or_default();
                if previous != byte {
                    // First-arrived bytes win the reassembled data; the
                    // conflicting segment keeps its own bytes in the segment
                    // record and reports `tcp.segment.error`.
                    segment_conflict = true;
                    self.conflict_frame.get_or_insert(frame);
                }
            } else {
                novel = true;
                if let Some(slot) = self.data.get_mut(position) {
                    *slot = byte;
                }
                *covered = true;
            }
        }
        // Extend the cached prefix only over bytes this insert supplied. The
        // scan is amortised linear: each byte joins the prefix once.
        let mut contiguous = self.contiguous;
        while self.covered.get(contiguous).copied().unwrap_or(false) {
            contiguous = contiguous.saturating_add(1);
        }
        self.contiguous = contiguous;
        if novel || segment_overlap {
            // A retransmitted segment is listed in `tcp.segments` even
            // when every byte it repeats was already supplied; the segment
            // marks `tcp.segment.overlap` (and `tcp.segment.error` when the
            // bytes conflict). It contributes no new bytes to the PDU data.
            let contribution_bytes = self.heap.saturating_add(display.capacity());
            if contribution_bytes > ulp.contribution_limit()
                || self.contributions.len() >= ulp.segment_limit()
            {
                report.error = true;
                report.error_frame = Some(frame);
                self.refuse(side);
                return report;
            }
            self.contributions.push(Contribution {
                frame,
                file,
                offset,
                length: payload.len(),
                data: display,
                overlap: segment_overlap,
                conflict: segment_conflict,
            });
            self.heap = contribution_bytes;
        }

        let fin_end = if fin {
            let relative = sequence.wrapping_sub(start) as i32;
            (relative >= 0).then(|| {
                usize::try_from(relative)
                    .unwrap_or(usize::MAX)
                    .saturating_add(payload.len())
            })
        } else {
            None
        };
        self.emit_pdus(
            InsertState {
                ulp,
                sequence,
                frame,
                payload,
                contiguous_before,
                fin,
                fin_end,
            },
            side,
            &mut report,
        );
        prepend_dropped_prefix(&mut report.actions, &dropped_prefix);
        report
    }

    /// Finish an HTTP response whose body ends when the connection closes.
    ///
    /// A TCP FIN ends the stream, and the bytes that follow a response header
    /// without a usable length delimiter decode as the body: a close-delimited
    /// response (RFC 9112 section 6.3 case 8) and a response whose
    /// Content-Length is unusable (case 5) both end here. The empty FIN frame
    /// is named in the reassembly list, and the FIN sequence bounds the
    /// completed body.
    fn finish_on_close(
        &mut self,
        ulp: Ulp,
        segment_sequence: u32,
        frame: u64,
        file: u64,
        side: &mut Side<'_>,
        report: &mut ReassemblyReport,
    ) {
        if ulp != Ulp::Http {
            return;
        }
        let Some(start) = self.start else {
            return;
        };
        let relative = segment_sequence.wrapping_sub(start) as i32;
        if relative < 0 {
            return;
        }
        let fin_end = usize::try_from(relative).unwrap_or(usize::MAX);
        if self.covered_prefix() < fin_end {
            return;
        }
        let (framer, window) = self.http1();
        let window = window.get(..fin_end).unwrap_or(window);
        let covered = window.len();
        let Some((length, message)) = framer.frame_at_close(window, side) else {
            return;
        };
        if let FrameLength::Oversized { reason, .. } = length {
            report.oversized = Some(reason);
            report.error_frame = Some(frame);
            skip_whole(message.event, side, report);
            self.clear(side);
            return;
        }
        let data = self.extract_prefix(covered);
        let mut segments = self.segment_list(covered, &data);
        segments.push(PduSegment {
            frame,
            file,
            offset: covered,
            length: 0,
            data: Bytes::default(),
            overlap: false,
            conflict: false,
            toolong: false,
            multipletails: false,
        });
        report.actions.push(PduAction::Reassembled {
            pdu: ReassembledPdu {
                data,
                segments,
                ulp: Ulp::Http,
                grouped: None,
            },
            segment_data: SegmentDataPiece {
                offset: 0,
                bytes: Vec::new(),
                retransmitted: false,
            },
            pdu_size: None,
            http_message: Some(message.complete(side)),
            fin: true,
        });
        if let Some(conflict_frame) = self.conflict_frame.take() {
            report.error = true;
            report.error_frame = Some(conflict_frame);
        }
        self.consume(covered);
    }

    /// Emit every complete PDU starting at the window's front.
    fn emit_pdus(
        &mut self,
        mut state: InsertState<'_>,
        side: &mut Side<'_>,
        report: &mut ReassemblyReport,
    ) {
        let InsertState {
            ulp,
            sequence: segment_sequence,
            frame,
            payload,
            ..
        } = state;
        let mut emitted = 0_usize;
        let mut grouping_used = false;
        loop {
            if self.start.is_none() {
                return;
            }
            if emitted >= ulp.insert_pdu_limit() {
                report.error = true;
                report.error_frame = Some(frame);
                report.limit_reached = true;
                self.refuse(side);
                return;
            }
            let (extent, http_message) = self.frame_length(ulp, state.fin_end, side);
            let (length, last) = match extent {
                FrameLength::NeedMore => {
                    self.add_partial(state, None, http_message, report);
                    return;
                }
                FrameLength::Invalid(message) => {
                    report.malformed = Some(message);
                    self.refuse(side);
                    return;
                }
                FrameLength::Oversized {
                    length,
                    reason,
                    last,
                } => {
                    report.oversized = Some(reason);
                    report.error_frame = Some(frame);
                    let event = http_message.and_then(|message| message.event);
                    if last {
                        skip_whole(event, side, report);
                        self.refuse(side);
                        return;
                    }
                    if length > 0 && self.covered_prefix() >= length {
                        skip_whole(event, side, report);
                        self.consume(length);
                        state.contiguous_before = state.contiguous_before.saturating_sub(length);
                        if let Some(end) = state.fin_end.as_mut() {
                            *end = end.saturating_sub(length);
                        }
                        continue;
                    }
                    self.skip_pdu(segment_sequence, length, event, side, report);
                    return;
                }
                FrameLength::FatalOversized(label) => {
                    report.oversized = Some(label);
                    report.error_frame = Some(frame);
                    self.refuse(side);
                    return;
                }
                FrameLength::Complete(length) => (length, false),
                FrameLength::Final(length) => (length, true),
            };
            if length == 0 || self.covered_prefix() < length {
                self.add_partial(state, Some(length), http_message, report);
                return;
            }
            let grouped = self.short_start && !grouping_used && self.covered_prefix() > length;
            let data = self.extract_prefix(length);
            let segments = self.segment_list(length, &data);
            let pdu_start = self.start.unwrap_or(segment_sequence);
            let piece = if grouped {
                SegmentDataPiece {
                    offset: 0,
                    bytes: payload.to_vec(),
                    retransmitted: false,
                }
            } else {
                self.bounded_piece(segment_sequence, payload, Some(length), pdu_start, true)
                    .unwrap_or(SegmentDataPiece {
                        offset: 0,
                        bytes: Vec::new(),
                        retransmitted: false,
                    })
            };
            let standalone = segments.len() == 1
                && segments.first().is_some_and(|segment| {
                    segment.frame == frame && segment.offset == 0 && segment.length == length
                });
            let pdu_size =
                |exposed: bool| exposed.then(|| u32::try_from(length).unwrap_or(u32::MAX));
            let http_message = http_message.map(|message| message.complete(side));
            if standalone {
                let difference = pdu_start.wrapping_sub(segment_sequence) as i32;
                let offset = usize::try_from(difference).unwrap_or(0);
                if let Some(bytes) = self.standalone_bytes(length, segment_sequence, payload) {
                    report.actions.push(PduAction::Standalone {
                        ulp,
                        data: Bytes::from(bytes),
                        offset,
                        pdu_size: pdu_size(ulp.standalone_pdu_size()),
                        http_message,
                        fin: state.fin,
                    });
                }
            } else {
                if grouped {
                    grouping_used = true;
                }
                let attribution = if grouped {
                    let attributed = self.covered_prefix();
                    let grouped_data = Bytes::from(
                        self.window_data()
                            .get(..attributed)
                            .unwrap_or_default()
                            .to_vec(),
                    );
                    let grouped_segments = self.segment_list(attributed, &grouped_data);
                    Some(GroupedAttribution {
                        data: grouped_data,
                        segments: grouped_segments,
                    })
                } else {
                    None
                };
                report.actions.push(PduAction::Reassembled {
                    pdu: ReassembledPdu {
                        data,
                        segments,
                        ulp,
                        grouped: attribution,
                    },
                    segment_data: piece,
                    pdu_size: pdu_size(ulp.reassembled_pdu_size()),
                    http_message,
                    fin: state.fin,
                });
            }
            if let Some(conflict_frame) = self.conflict_frame.take() {
                report.error = true;
                report.error_frame = Some(conflict_frame);
            }
            emitted = emitted.saturating_add(1);
            self.consume(length);
            state.contiguous_before = state.contiguous_before.saturating_sub(length);
            if let Some(end) = state.fin_end.as_mut() {
                *end = end.saturating_sub(length);
            }
            if last {
                // Unusable framing (RFC 9112 sections 6.3 and 7.1) or a
                // CONNECT tunnel leaves no further message on this direction.
                // The emitted PDU is kept; the bytes after it are dropped
                // along with the direction.
                self.refuse(side);
                return;
            }
            if let Some(next) = self.start {
                let difference = next.wrapping_sub(segment_sequence) as i32;
                if difference >= 0 {
                    let start = usize::try_from(difference).unwrap_or(usize::MAX);
                    if let Some(chunk) = payload.get(start..) {
                        self.short_start = !header_present(ulp, chunk);
                    }
                }
            }
            let head_after_consume = self.head;
            self.compact_if_needed();
            if self.head == 0 && head_after_consume > 0 {
                state.contiguous_before = state
                    .contiguous_before
                    .saturating_sub(head_after_consume.saturating_sub(length));
            }
        }
    }

    /// Skip a message whose end lies beyond the window until that end
    /// arrives; the exchange decides when its event counts.
    fn skip_pdu(
        &mut self,
        sequence: u32,
        length: usize,
        event: Option<HttpExchangeEvent>,
        side: &mut Side<'_>,
        report: &mut ReassemblyReport,
    ) {
        let start = self.start.unwrap_or(sequence);
        // Sequence numbers compare only within half their space (RFC 1982
        // section 3.2), so a longer message cannot be followed to its end: it
        // settles now, and nothing after it in this direction is framed.
        let Some(length) = u32::try_from(length)
            .ok()
            .filter(|length| *length < 1 << 31)
        else {
            skip_whole(event, side, report);
            self.refuse(side);
            return;
        };
        report.skipped(side.skip(event));
        self.reset();
        self.skip_end = Some(start.wrapping_add(length));
    }

    /// The HTTP/1.x framer, with the covered window it frames.
    fn http1(&mut self) -> (&mut Http1Framer, &[u8]) {
        let covered = self.covered_prefix();
        let window = self.data.get(self.head..).unwrap_or_default();
        (&mut self.http1, window.get(..covered).unwrap_or_default())
    }

    /// Add the partial-PDU action for this segment, if it contributed bytes.
    fn add_partial(
        &mut self,
        state: InsertState<'_>,
        length: Option<usize>,
        http_message: Option<FramedMessage>,
        report: &mut ReassemblyReport,
    ) {
        let InsertState {
            ulp,
            sequence: segment_sequence,
            payload,
            ..
        } = state;
        let Some(start) = self.start else {
            return;
        };
        let (offset, started_here) = self.pdu_placement(segment_sequence);
        let Some(piece) =
            self.bounded_piece(segment_sequence, payload, length, start, !started_here)
        else {
            return;
        };
        let segment_offset =
            usize::try_from(segment_sequence.wrapping_sub(start) as i32).unwrap_or(usize::MAX);
        if ulp == Ulp::Http2 {
            // The expected output buffers a split HTTP/2 frame without
            // `tcp.segment_data`; the frame decodes once, on the completing
            // segment.
            return;
        }
        // A continuation segment of an HTTP message shows its start line,
        // unless the message is a close-delimited response: that is
        // reassembled silently until FIN.
        let declares_body_end = http_message.is_some_and(|message| {
            matches!(message.framing.body, BodyPlan::Fixed(_) | BodyPlan::Chunked)
        });
        let pdu_start =
            if !started_here && segment_offset == state.contiguous_before && declares_body_end {
                let (_, window) = self.http1();
                start_line(window)
            } else {
                Vec::new()
            };
        report.actions.push(PduAction::Partial {
            ulp,
            segment_data: piece,
            offset,
            started_here,
            pdu_start,
        });
    }

    /// Where the pending PDU starts within this segment payload.
    fn pdu_placement(&self, segment_sequence: u32) -> (usize, bool) {
        let Some(start) = self.start else {
            return (0, false);
        };
        let difference = start.wrapping_sub(segment_sequence) as i32;
        if difference >= 0 {
            (usize::try_from(difference).unwrap_or(0), true)
        } else {
            (0, false)
        }
    }

    /// The bytes of this segment that form a standalone PDU.
    fn standalone_bytes(
        &self,
        length: usize,
        segment_sequence: u32,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        let start = self.start?;
        let difference = start.wrapping_sub(segment_sequence) as i32;
        if difference < 0 {
            return None;
        }
        let payload_start = usize::try_from(difference).ok()?;
        payload
            .get(payload_start..payload_start.checked_add(length)?)
            .map(<[u8]>::to_vec)
    }

    /// This segment's bytes that belong to the PDU at the window front.
    fn bounded_piece(
        &self,
        segment_sequence: u32,
        payload: &[u8],
        length: Option<usize>,
        pdu_start: u32,
        include_prefix: bool,
    ) -> Option<SegmentDataPiece> {
        let bounded = length.unwrap_or(usize::MAX);
        let difference = segment_sequence.wrapping_sub(pdu_start) as i32;
        let (offset, available) = if difference >= 0 {
            let offset = usize::try_from(difference).unwrap_or(usize::MAX);
            (0_usize, bounded.saturating_sub(offset).min(payload.len()))
        } else if include_prefix {
            // A segment that starts before a PDU it continues also reports
            // its leading bytes as segment data.
            (0_usize, bounded.min(payload.len()))
        } else {
            let before = usize::try_from(-i64::from(difference)).unwrap_or(usize::MAX);
            (before, bounded.min(payload.len().saturating_sub(before)))
        };
        let bytes = payload
            .get(offset..offset.saturating_add(available))
            .unwrap_or_default();
        (!bytes.is_empty()).then(|| SegmentDataPiece {
            offset,
            bytes: bytes.to_vec(),
            retransmitted: false,
        })
    }

    /// The PDU at the window's front: its declared length once its fixed
    /// header is covered, with the framing of an HTTP/1.x message.
    fn frame_length(
        &mut self,
        ulp: Ulp,
        fin_end: Option<usize>,
        side: &mut Side<'_>,
    ) -> (FrameLength, Option<FramedMessage>) {
        let covered = self.covered_prefix();
        let length = match ulp {
            Ulp::Dns if covered < DNS_LENGTH_BYTES => FrameLength::NeedMore,
            Ulp::Dns => read_u16(self.window_data(), 0).map_or(FrameLength::NeedMore, |length| {
                FrameLength::Complete(2 + usize::from(length))
            }),
            Ulp::Tls if covered < TLS_HEADER_BYTES => FrameLength::NeedMore,
            Ulp::Tls => read_u16(self.window_data(), 3).map_or(FrameLength::NeedMore, |length| {
                FrameLength::Complete(5 + usize::from(length))
            }),
            Ulp::Bgp => self.bgp_length(covered),
            Ulp::Http => {
                let (framer, window) = self.http1();
                return framer.frame(window, fin_end, side);
            }
            Ulp::Http2 => self.http2_length(covered),
        };
        (length, None)
    }

    /// BGP: the 16-octet marker, then the message length (RFC 4271 section
    /// 4.1).
    fn bgp_length(&self, covered: usize) -> FrameLength {
        if covered < BGP_HEADER_BYTES {
            return FrameLength::NeedMore;
        }
        if !self
            .window_data()
            .get(..BGP_MARKER_BYTES)
            .is_some_and(|marker| marker.iter().all(|byte| *byte == 0xff))
        {
            return FrameLength::Invalid("BGP marker is invalid");
        }
        let Some(length) = read_u16(self.window_data(), 16).map(usize::from) else {
            return FrameLength::NeedMore;
        };
        if length < BGP_HEADER_BYTES {
            return FrameLength::Invalid("BGP message length is invalid");
        }
        // An over-long message keeps its header, length and invalid-length
        // expert; the body still has to arrive before the PDU completes, like
        // any other length.
        FrameLength::Complete(length)
    }

    /// HTTP/2: the connection preface, then one frame per PDU.
    ///
    /// RFC 9113 section 3.4 opens the connection with a fixed 24-octet
    /// preface, which the expected output reports as its own node. After it,
    /// frame is its nine-octet header plus the payload length that header
    /// declares. A stream that starts mid-connection (no preface) frames its
    /// first bytes as a frame.
    fn http2_length(&mut self, covered: usize) -> FrameLength {
        if !self.http2_preface_done {
            let prefix = self
                .window_data()
                .get(..covered.min(crate::decode::http2::PREFACE_BYTES))
                .unwrap_or_default();
            if crate::decode::http2::preface_prefix(prefix) {
                if covered < crate::decode::http2::PREFACE_BYTES {
                    return FrameLength::NeedMore;
                }
                self.http2_preface_done = true;
                return FrameLength::Complete(crate::decode::http2::PREFACE_BYTES);
            }
            self.http2_preface_done = true;
        }
        if covered < HTTP2_HEADER_BYTES {
            return FrameLength::NeedMore;
        }
        let Some(length) = read_u24(self.window_data(), 0).map(usize::try_from) else {
            return FrameLength::NeedMore;
        };
        let Ok(length) = length else {
            return FrameLength::Invalid("HTTP/2 frame length is invalid");
        };
        FrameLength::Complete(HTTP2_HEADER_BYTES.saturating_add(length))
    }

    /// The number of contiguous covered bytes from the window start.
    fn covered_prefix(&self) -> usize {
        self.contiguous
            .saturating_sub(self.head)
            .min(self.window_covered().len())
    }

    /// The contributing segments clipped to one PDU.
    fn segment_list(&self, length: usize, data: &Bytes) -> Vec<PduSegment> {
        let consumed = self.head;
        let last = length.saturating_sub(1);
        let mut segments: Vec<PduSegment> = self
            .contributions
            .iter()
            .filter_map(|contribution| {
                if contribution.offset.saturating_add(contribution.length) <= consumed {
                    return None;
                }
                let skip = consumed.saturating_sub(contribution.offset);
                let effective = contribution
                    .offset
                    .saturating_add(skip)
                    .saturating_sub(consumed);
                if effective >= length || skip >= contribution.length {
                    return None;
                }
                let clipped = contribution
                    .length
                    .saturating_sub(skip)
                    .min(length.saturating_sub(effective));
                let segment_data = if contribution.conflict {
                    Bytes::from(
                        contribution
                            .data
                            .get(skip..skip.saturating_add(clipped))
                            .unwrap_or_default()
                            .to_vec(),
                    )
                } else {
                    data.subslice(effective, clipped)
                };
                let covers_last =
                    effective <= last && effective.saturating_add(contribution.length) > last;
                let another_tail = covers_last
                    && self.contributions.iter().any(|other| {
                        !std::ptr::eq(other, contribution)
                            && other.offset < consumed.saturating_add(last)
                            && other.offset.saturating_add(other.length)
                                > consumed.saturating_add(last)
                    });
                Some(PduSegment {
                    frame: contribution.frame,
                    file: contribution.file,
                    offset: effective,
                    length: clipped,
                    data: segment_data,
                    overlap: contribution.overlap,
                    conflict: contribution.conflict,
                    toolong: false,
                    multipletails: another_tail,
                })
            })
            .collect();
        segments.sort_by_key(|segment| segment.offset);
        segments
    }

    /// Advance the window past a completed PDU.
    ///
    /// Consumption moves a head pointer; `compact_if_needed` reclaims the
    /// prefix later, so emitting many PDUs from one window stays linear.
    fn consume(&mut self, length: usize) {
        self.head = self.head.saturating_add(length);
        self.http1 = Http1Framer::default();
        self.start = self
            .start
            .map(|start| start.wrapping_add(u32::try_from(length).unwrap_or(u32::MAX)));
        self.frontier = self.start;
        if self.head >= self.data.len() {
            self.start = None;
            // The window is empty: release a completed message's large
            // buffers so an idle conversation is not charged for capacity it
            // no longer holds.
            self.release_large_buffers();
        }
    }

    /// Take the window's contiguous prefix for a completed PDU.
    ///
    /// When the prefix is the whole window the vector moves into the shared
    /// [`Bytes`] instead of being copied, so the largest reassembled object
    /// has one allocation rather than two.
    fn extract_prefix(&mut self, length: usize) -> Bytes {
        let available = self.data.len().saturating_sub(self.head);
        if self.head == 0 && length == available {
            Bytes::new(std::mem::take(&mut self.data))
        } else {
            Bytes::from(
                self.window_data()
                    .get(..length)
                    .unwrap_or_default()
                    .to_vec(),
            )
        }
    }

    /// Grow the window to hold `length` bytes from its start.
    ///
    /// Growth is geometric but clamped to the direction's window bound, so a
    /// 64 MiB HTTP body never reserves twice its limit in `data` (the state
    /// ledger charges capacity, not length). `reserve_exact` to the clamped
    /// target keeps the charge equal to the bytes the direction can use.
    fn ensure(&mut self, length: usize, window_limit: usize) {
        let needed = self.head.saturating_add(length);
        if self.data.len() >= needed {
            return;
        }
        let limit = window_limit.max(needed);
        if self.data.capacity() < needed {
            let target = needed
                .max(self.data.capacity().saturating_mul(2))
                .min(limit);
            self.data
                .reserve_exact(target.saturating_sub(self.data.len()));
        }
        if self.covered.capacity() < needed {
            let target = needed
                .max(self.covered.capacity().saturating_mul(2))
                .min(limit);
            self.covered
                .reserve_exact(target.saturating_sub(self.covered.len()));
        }
        self.data.resize(needed, 0);
        self.covered.resize(needed, false);
    }
}

/// Prepend bytes a segment carried before the pending PDU start.
///
/// The whole segment is reported in `tcp.segment_data` when a segment
/// starts before the PDU it helps complete.
fn prepend_dropped_prefix(actions: &mut [PduAction], prefix: &[u8]) {
    if prefix.is_empty() {
        return;
    }
    for action in actions {
        match action {
            PduAction::Reassembled { segment_data, .. }
            | PduAction::Partial { segment_data, .. } => {
                let mut bytes = prefix.to_vec();
                bytes.extend_from_slice(&segment_data.bytes);
                segment_data.bytes = bytes;
                segment_data.offset = 0;
                return;
            }
            PduAction::SegmentData { .. }
            | PduAction::Standalone { .. }
            | PduAction::HttpSkipped { .. } => {}
        }
    }
}

/// Whether a PDU's first segment carries the frame the protocol reads.
fn header_present(ulp: Ulp, chunk: &[u8]) -> bool {
    match ulp {
        Ulp::Dns => chunk.len() >= DNS_LENGTH_BYTES,
        Ulp::Tls => chunk.len() >= TLS_HEADER_BYTES,
        Ulp::Bgp => chunk.len() >= BGP_HEADER_BYTES,
        Ulp::Http => header_section_end(chunk).is_some(),
        Ulp::Http2 => chunk.len() >= HTTP2_HEADER_BYTES,
    }
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([*bytes.first()?, *bytes.get(1)?]))
}

fn read_u24(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(3)?)?;
    Some(
        u32::from(*bytes.first()?) << 16
            | u32::from(*bytes.get(1)?) << 8
            | u32::from(*bytes.get(2)?),
    )
}

/// Both directions of one conversation, each with its own reassembly limit.
#[derive(Debug, Default)]
pub(crate) struct ConversationStreams {
    directions: [StreamBuffer; 2],
    /// The HTTP/1.x exchange both directions frame against.
    exchange: ConnectionExchange,
}

impl ConversationStreams {
    pub(crate) fn direction(&self, direction: usize) -> &StreamBuffer {
        // The canonical direction is always zero or one.
        self.directions
            .get(direction.min(1))
            .unwrap_or_else(|| unreachable!("two directions are always present"))
    }

    pub(crate) fn direction_mut(&mut self, direction: usize) -> &mut StreamBuffer {
        // The canonical direction is always zero or one.
        self.directions
            .get_mut(direction.min(1))
            .unwrap_or_else(|| unreachable!("two directions are always present"))
    }

    /// Bytes retained by both directions, including allocation capacity.
    pub(crate) fn heap_bytes(&self) -> usize {
        self.directions
            .iter()
            .map(StreamBuffer::heap_bytes)
            .sum::<usize>()
            .saturating_add(self.exchange.heap_bytes())
    }

    /// Payload bytes waiting in both direction buffers.
    ///
    /// Directions are bounded independently, so this is a diagnostic sum;
    /// the state ledger charges capacity through [`Self::heap_bytes`].
    #[cfg(test)]
    pub(crate) fn payload_bytes(&self) -> usize {
        self.directions
            .iter()
            .map(StreamBuffer::payload_bytes)
            .sum()
    }

    /// Insert one direction's bytes, framed against the shared exchange.
    pub(crate) fn insert(
        &mut self,
        direction: usize,
        sequence: u32,
        bytes: &[u8],
        frame: FrameNumbers,
        fin: bool,
    ) -> ReassemblyReport {
        let direction = direction.min(1);
        let tunnel = self.exchange.tunnel();
        let Self {
            directions,
            exchange,
        } = self;
        let [first, second] = directions;
        let (current, peer) = if direction == 0 {
            (first, second)
        } else {
            (second, first)
        };
        let report = current.insert_with_file_and_fin(
            sequence,
            bytes,
            frame.display,
            frame.file,
            fin,
            &mut exchange.side(direction),
        );
        // The tunnel carries opaque bytes both ways (RFC 9110 section 9.3.6),
        // so the direction that sent CONNECT stops framing messages as well.
        if !tunnel && exchange.tunnel() {
            peer.refuse(&mut exchange.side(direction ^ 1));
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_syntax::{HttpFraming, MAX_HEADER_BYTES};
    use crate::state::DEFAULT_STATE_BUDGET;

    #[test]
    fn rejected_early_data_drops_its_request_but_keeps_the_tunnel() {
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 8080);
        // A plain request on its own connection is forgotten entirely.
        let _ = session.http_exchange(key, request(RequestMethod::Head), || info(1));
        session.discard_early_application(key);
        assert_eq!(session.http_pending_answer(key), RequestMethod::Other);

        // Beneath TLS inside a CONNECT tunnel, the 0-RTT request goes but the
        // tunnel the plaintext exchange opened stays.
        let _ = session.http_exchange(key, request(RequestMethod::Connect), || info(2));
        let unused = || unreachable!("a response builds no request");
        let _ = session.http_exchange(key, response(200, RequestMethod::Connect), unused);
        let _ = session.http_exchange(key, request(RequestMethod::Head), || info(4));
        session.discard_early_application(key);
        assert_eq!(session.http_pending_answer(key), RequestMethod::Other);
        assert!(session.http_tunnel(key));
    }

    fn request(answer: RequestMethod) -> HttpExchangeEvent {
        HttpExchangeEvent::Request(answer)
    }

    fn response(status: u32, answer: RequestMethod) -> HttpExchangeEvent {
        HttpExchangeEvent::Response { status, answer }
    }

    fn info(frame: u64) -> HttpRequestInfo {
        HttpRequestInfo {
            frame,
            file: frame,
            time: None,
            uri: Some(format!("/{frame}")),
            full_uri: None,
        }
    }

    #[test]
    fn a_conversation_pairs_each_final_answer_with_its_request() {
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 80);
        let unused = || unreachable!("a response builds no request");
        assert!(
            session
                .http_exchange(key, response(200, RequestMethod::Other), unused)
                .is_none()
        );
        assert_eq!(
            session.http.len(),
            0,
            "an unanswered response keeps no state"
        );

        assert!(
            session
                .http_exchange(key, request(RequestMethod::Head), || info(3))
                .is_none()
        );
        assert_eq!(session.http_pending_answer(key), RequestMethod::Head);
        let early = session.http_exchange(key, response(103, RequestMethod::Head), unused);
        assert_eq!(early.and_then(|request| request.uri), Some("/3".into()));
        let last = session.http_exchange(key, response(200, RequestMethod::Head), unused);
        assert_eq!(last.map(|request| request.frame), Some(3));
        assert_eq!(session.http_pending_answer(key), RequestMethod::Other);
        assert_eq!(session.http.len(), 0, "a consumed request leaves nothing");
    }

    #[test]
    fn a_tunnel_outlives_its_request_and_a_suspended_budget_records_nothing() {
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 3128);
        // A 2xx CONNECT answer opens the tunnel even when its request was
        // not captured (RFC 9110 section 9.3.6).
        let unused = || unreachable!("a response builds no request");
        assert!(
            session
                .http_exchange(key, response(200, RequestMethod::Connect), unused)
                .is_none()
        );
        assert!(session.http_tunnel(key));

        // A quoted header decodes with the state suspended.
        let mut quoted = SessionState::new(DEFAULT_STATE_BUDGET);
        let _ = quoted.set_suspended(true);
        let unused = || unreachable!("a suspended state builds no request");
        assert!(
            quoted
                .http_exchange(key, request(RequestMethod::Head), unused)
                .is_none()
        );
        let _ = quoted.set_suspended(false);
        assert_eq!(quoted.http_pending_answer(key), RequestMethod::Other);
    }

    #[test]
    fn a_suspended_close_leaves_a_plaintext_message_pending() {
        // A close_notify quoted in an ICMP error decodes with the state
        // suspended; only the connection's own close ends a message bounded
        // by it (RFC 9112 section 6.3).
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);
        let message = b"HTTP/1.1 200 OK\r\n\r\nclose-body";
        let (open, _) =
            session.insert_tls_plaintext(key, 1, 1, message, false, PlaintextAlpn::Other);
        assert!(
            matches!(open.actions.as_slice(), [PduAction::Partial { .. }]),
            "{:?}",
            open.actions
        );
        let _ = session.set_suspended(true);
        let quoted = session.finish_tls_plaintext(key, 1, 2);
        assert!(quoted.actions.is_empty(), "{:?}", quoted.actions);
        let _ = session.set_suspended(false);
        let closed = session.finish_tls_plaintext(key, 1, 3);
        let completed: Vec<&[u8]> = closed
            .actions
            .iter()
            .filter_map(|action| match action {
                PduAction::Standalone { data, .. } => Some(data.as_ref()),
                PduAction::Reassembled { pdu, .. } => Some(pdu.data.as_ref()),
                _ => None,
            })
            .collect();
        assert_eq!(completed, [message.as_slice()]);
    }

    #[test]
    fn tls_version_round_trips_through_the_store() {
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);
        assert_eq!(session.tls_version(key), None);
        session.set_tls_version(key, 0x0304);
        assert_eq!(session.tls_version(key), Some(0x0304));
        session.set_tls_version(key, 0x0303);
        assert_eq!(session.tls_version(key), Some(0x0304));
    }

    #[test]
    fn tls_plaintext_frames_one_message_across_record_chunks() {
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);
        let request = b"GET /split HTTP/1.1\r\nHost: tls.test\r\n\r\n";
        let mut completed = Vec::new();
        for (frame, chunk) in [
            request.get(..5).unwrap_or_default(),
            request.get(5..20).unwrap_or_default(),
            request.get(20..).unwrap_or_default(),
        ]
        .into_iter()
        .enumerate()
        {
            let (report, _) = session.insert_tls_plaintext(
                key,
                0,
                u64::try_from(frame).unwrap_or(0),
                chunk,
                false,
                PlaintextAlpn::Other,
            );
            for action in report.actions {
                if let PduAction::Reassembled { pdu, .. } = action {
                    completed.push(pdu.data);
                }
            }
        }
        assert_eq!(completed, vec![request.to_vec()]);
    }

    /// Read a conversation's plaintext framing state, emptying the store.
    fn plaintext_state(session: &mut SessionState, key: ConversationKey) -> TlsPlaintext {
        session
            .tls_plaintext
            .take_with(&mut session.budget, &TlsPlaintextKey { conversation: key })
            .unwrap_or_default()
    }

    fn restore_plaintext(session: &mut SessionState, key: ConversationKey, state: TlsPlaintext) {
        session.tls_plaintext.put_with(
            &mut session.budget,
            TlsPlaintextKey { conversation: key },
            state,
        );
    }

    /// An HTTP/2 SETTINGS frame carrying one setting (RFC 9113 section 6.5).
    fn settings_frame() -> Vec<u8> {
        vec![0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100]
    }

    #[test]
    fn tls_plaintext_defers_server_bytes_until_the_client_preface() {
        // A server's first record can arrive before the client preface
        // (RFC 9113 sections 3.4 and 3.5), and a key log without the ALPN
        // selection cannot identify it. Guessing HTTP/1.x would misframe the
        // bytes, so the direction waits. The preface then fixes HTTP/2 for
        // both directions, but the server bytes are emitted on the server's
        // own next record, decoded with the server direction and its frame.
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);
        let settings = settings_frame();
        let (first_half, second_half) = settings.split_at(5);
        let (deferred, deferred_http) =
            session.insert_tls_plaintext(key, 0, 1, first_half, false, PlaintextAlpn::Unknown);
        assert!(
            deferred.actions.is_empty(),
            "undecided bytes emit nothing: {:?}",
            deferred.actions
        );
        assert!(!deferred_http);
        let preface: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let (evidence, evidence_http) =
            session.insert_tls_plaintext(key, 1, 2, preface, false, PlaintextAlpn::Unknown);
        assert!(!evidence_http);
        assert_eq!(
            evidence.actions.len(),
            1,
            "the client direction emits only its preface: {:?}",
            evidence.actions
        );
        assert!(matches!(
            evidence.actions.first(),
            Some(PduAction::Standalone { ulp: Ulp::Http2, data, .. })
                if data.as_ref() == preface
        ));
        let state = plaintext_state(&mut session, key);
        assert_eq!(state.streams.direction(0).ulp(), Some(Ulp::Http2));
        assert_eq!(state.streams.direction(1).ulp(), Some(Ulp::Http2));
        restore_plaintext(&mut session, key, state);
        let (completed, _) =
            session.insert_tls_plaintext(key, 0, 3, second_half, false, PlaintextAlpn::Unknown);
        let Some(PduAction::Reassembled { pdu, .. }) = completed.actions.first() else {
            unreachable!(
                "the SETTINGS frame completes on the server record: {:?}",
                completed.actions
            );
        };
        assert_eq!(pdu.data.as_ref(), settings.as_slice());
        assert_eq!(
            pdu.segments
                .iter()
                .map(|segment| segment.frame)
                .collect::<Vec<_>>(),
            [1, 3],
            "retained bytes keep their arrival frame"
        );
    }

    #[test]
    fn tls_plaintext_identifies_a_server_settings_frame() {
        // RFC 9113 section 6.5: a SETTINGS frame header identifies HTTP/2 on
        // its own, so a server-first record need not wait for the client
        // preface that the key log could not decrypt.
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);
        let settings = settings_frame();
        let (report, http) =
            session.insert_tls_plaintext(key, 0, 1, &settings, false, PlaintextAlpn::Unknown);
        assert!(!http);
        assert_eq!(report.actions.len(), 1, "{:?}", report.actions);
        assert!(
            matches!(
                report.actions.first(),
                Some(PduAction::Standalone { ulp: Ulp::Http2, data, .. })
                    if data.as_ref() == settings.as_slice()
            ),
            "{:?}",
            report.actions
        );
        let state = plaintext_state(&mut session, key);
        assert_eq!(state.streams.direction(0).ulp(), Some(Ulp::Http2));
        assert!(
            state.undecided.first().is_none_or(Vec::is_empty),
            "the frame header selects the protocol without retention"
        );
    }

    #[test]
    fn tls_plaintext_selects_http_from_a_request_start_line() {
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);
        let request: &[u8] = b"GET /probe HTTP/1.1\r\nHost: tls.test\r\n\r\n";
        let (report, http) =
            session.insert_tls_plaintext(key, 0, 1, request, false, PlaintextAlpn::Unknown);
        assert!(http);
        assert!(
            matches!(
                report.actions.first(),
                Some(PduAction::Standalone { ulp: Ulp::Http, data, .. })
                    if data.as_ref() == request
            ),
            "{:?}",
            report.actions
        );
        assert_eq!(
            plaintext_state(&mut session, key)
                .streams
                .direction(0)
                .ulp(),
            Some(Ulp::Http)
        );
    }

    #[test]
    fn a_long_extension_method_request_still_identifies_http() {
        // The token grammar needs the complete start line; a long URI pushes
        // the version past the first 64 bytes, which must not keep the
        // direction undecided.
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);
        let mut request = b"PROPFIND /".to_vec();
        request.extend_from_slice(&[b'a'; 200]);
        request.extend_from_slice(b" HTTP/1.1\r\n\r\n");
        let (report, http) =
            session.insert_tls_plaintext(key, 0, 1, &request, false, PlaintextAlpn::Unknown);
        assert!(http);
        assert!(
            matches!(
                report.actions.first(),
                Some(PduAction::Standalone { ulp: Ulp::Http, .. })
            ),
            "{:?}",
            report.actions
        );
    }

    #[test]
    fn tls_plaintext_retains_undecided_bytes_within_the_bound() {
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);
        let chunk = vec![0_u8; MAX_UNDECIDED_PLAINTEXT_BYTES / 2 + 1];
        let (first, http) =
            session.insert_tls_plaintext(key, 0, 1, &chunk, false, PlaintextAlpn::Unknown);
        assert!(!http);
        assert!(first.actions.is_empty());
        let state = plaintext_state(&mut session, key);
        assert_eq!(state.streams.direction(0).ulp(), None);
        assert_eq!(
            state.undecided.first().map(Vec::len),
            Some(chunk.len()),
            "undecided bytes are retained, not emitted"
        );
        restore_plaintext(&mut session, key, state);
        let (_, http) =
            session.insert_tls_plaintext(key, 0, 2, &chunk, false, PlaintextAlpn::Unknown);
        assert!(!http);
        let state = plaintext_state(&mut session, key);
        assert_eq!(
            state.streams.direction(0).ulp(),
            Some(Ulp::Http),
            "past the bound the documented fallback selects HTTP/1.x"
        );
        assert!(state.undecided.first().is_none_or(Vec::is_empty));
    }

    #[test]
    fn tls_plaintext_attributes_each_undecided_run_to_its_frame() {
        // The first two records carry too little to identify the protocol, so
        // each run keeps its own arrival frame. The third record completes
        // the start line, and every run is replayed under its own frame
        // before the current bytes, so the completed PDU names all three.
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);
        for (frame, chunk) in [(1_u64, &b"G"[..]), (2, &b"E"[..])] {
            let (report, http) =
                session.insert_tls_plaintext(key, 0, frame, chunk, false, PlaintextAlpn::Unknown);
            assert!(report.actions.is_empty(), "{:?}", report.actions);
            assert!(!http);
        }
        let rest: &[u8] = b"T / HTTP/1.1\r\n\r\n";
        let (report, http) =
            session.insert_tls_plaintext(key, 0, 3, rest, false, PlaintextAlpn::Unknown);
        assert!(http);
        let Some(PduAction::Reassembled { pdu, .. }) = report.actions.last() else {
            unreachable!(
                "the request completes on the third record: {:?}",
                report.actions
            );
        };
        let request: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
        assert_eq!(pdu.data.as_ref(), request);
        assert_eq!(
            pdu.segments
                .iter()
                .map(|segment| (segment.frame, segment.length))
                .collect::<Vec<_>>(),
            [(1, 1), (2, 1), (3, 16)],
            "each run keeps its own frame and length"
        );
        let state = plaintext_state(&mut session, key);
        assert!(state.parts.iter().all(Vec::is_empty));
        assert!(state.undecided.iter().all(Vec::is_empty));
    }

    #[test]
    fn tls_plaintext_recognises_a_start_line_split_across_records() {
        // `GET` alone names no protocol, and the record that completes the
        // request begins with the tail ` / HTTP/1.1`. The completed message
        // is the evidence, with or without an ALPN selection.
        for alpn in [PlaintextAlpn::Unknown, PlaintextAlpn::Other] {
            let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
            let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);
            let (_, http) = session.insert_tls_plaintext(key, 0, 1, b"GET", false, alpn);
            assert!(!http, "{alpn:?}: a method alone is not a start line");
            let (report, http) =
                session.insert_tls_plaintext(key, 0, 2, b" / HTTP/1.1\r\n\r\n", false, alpn);
            assert!(
                matches!(report.actions.last(), Some(PduAction::Reassembled { .. })),
                "{alpn:?}: {:?}",
                report.actions
            );
            assert!(http, "{alpn:?}: the completed request is HTTP");
        }
    }

    #[test]
    fn plaintext_beginning_no_message_is_http_only_after_one() {
        // An ALPN protocol other than `h2`, or the end of the stream, picks
        // the HTTP/1.x framer without evidence. Bytes that begin no message
        // are continuation data only once the connection has carried a start
        // line (RFC 9112 section 3), as on cleartext TCP.
        fn continuations(report: &ReassemblyReport) -> Vec<&[u8]> {
            report
                .actions
                .iter()
                .filter_map(|action| match action {
                    PduAction::Standalone {
                        ulp: Ulp::Http,
                        data,
                        http_message: None,
                        ..
                    } => Some(data.as_ref()),
                    PduAction::Reassembled {
                        pdu,
                        http_message: None,
                        ..
                    } if pdu.ulp == Ulp::Http => Some(pdu.data.as_ref()),
                    _ => None,
                })
                .collect()
        }
        let greeting = b"220 mail.example ESMTP\r\n";
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);

        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (report, http) =
            session.insert_tls_plaintext(key, 1, 1, greeting, false, PlaintextAlpn::Other);
        assert!(!http);
        assert!(continuations(&report).is_empty(), "{:?}", report.actions);

        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (report, _) =
            session.insert_tls_plaintext(key, 1, 1, greeting, false, PlaintextAlpn::Unknown);
        assert!(report.actions.is_empty(), "{:?}", report.actions);
        let closed = session.finish_tls_plaintext(key, 1, 2);
        assert!(continuations(&closed).is_empty(), "{:?}", closed.actions);

        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let request = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
        let (_, http) =
            session.insert_tls_plaintext(key, 0, 1, request, false, PlaintextAlpn::Other);
        assert!(http);
        let (report, _) =
            session.insert_tls_plaintext(key, 1, 2, greeting, false, PlaintextAlpn::Other);
        assert_eq!(continuations(&report), [greeting.as_slice()]);
    }

    #[test]
    fn adjacent_undecided_runs_from_one_frame_share_a_part() {
        // Two records of one frame form one run: the part's end advances
        // instead of a second part being pushed.
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);
        for _ in 0..2 {
            let (report, http) =
                session.insert_tls_plaintext(key, 0, 1, b"G", false, PlaintextAlpn::Unknown);
            assert!(report.actions.is_empty(), "{:?}", report.actions);
            assert!(!http);
        }
        let state = plaintext_state(&mut session, key);
        let parts = state.parts.first().map(Vec::as_slice).unwrap_or_default();
        assert_eq!(parts.len(), 1, "adjacent runs from one frame coalesce");
        assert_eq!(
            parts.first().map(|part| (part.frame, part.end)),
            Some((1, 2))
        );
    }

    #[test]
    fn tls_plaintext_part_cap_falls_back_before_retaining() {
        // One-byte records from distinct frames never identify a protocol and
        // never coalesce, so the next run passes the part cap. The fallback
        // replays every retained run and then the current bytes as HTTP/1.x,
        // and the attribution list is emptied.
        let mut session = SessionState::new(DEFAULT_STATE_BUDGET);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);
        let frames = u64::try_from(MAX_UNDECIDED_PARTS).unwrap_or(0);
        for frame in 1..=frames {
            let (report, http) =
                session.insert_tls_plaintext(key, 0, frame, b"A", false, PlaintextAlpn::Unknown);
            assert!(
                report.actions.is_empty(),
                "frame {frame}: {:?}",
                report.actions
            );
            assert!(!http);
        }
        let state = plaintext_state(&mut session, key);
        assert_eq!(state.parts.first().map(Vec::len), Some(MAX_UNDECIDED_PARTS));
        assert_eq!(
            state.undecided.first().map(Vec::len),
            Some(MAX_UNDECIDED_PARTS)
        );
        restore_plaintext(&mut session, key, state);
        let (report, _) = session.insert_tls_plaintext(
            key,
            0,
            frames.saturating_add(1),
            b"A",
            false,
            PlaintextAlpn::Unknown,
        );
        let emitted = report
            .actions
            .iter()
            .filter_map(|action| match action {
                PduAction::Partial { segment_data, .. } => Some(segment_data.bytes.len()),
                _ => None,
            })
            .sum::<usize>();
        assert_eq!(
            emitted,
            MAX_UNDECIDED_PARTS.saturating_add(1),
            "every retained byte and the new byte reach the buffer"
        );
        let state = plaintext_state(&mut session, key);
        assert_eq!(state.streams.direction(0).ulp(), Some(Ulp::Http));
        assert!(
            state.parts.first().is_some_and(Vec::is_empty),
            "the fallback clears the attribution list"
        );
        assert!(state.undecided.first().is_some_and(Vec::is_empty));
    }

    fn dns_pdu(message_len: u16) -> Vec<u8> {
        let mut pdu = message_len.to_be_bytes().to_vec();
        pdu.resize(2 + usize::from(message_len), 0x41);
        pdu
    }

    fn actions(report: &ReassemblyReport) -> Vec<&PduAction> {
        report.actions.iter().collect()
    }

    #[test]
    fn a_single_segment_pdu_reports_only_its_size() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Dns);
        let pdu = dns_pdu(6);
        let report = buffer.insert(100, &pdu, 1);
        assert!(matches!(
            report.actions.first(),
            Some(PduAction::Standalone { .. })
        ));
        if let Some(PduAction::Standalone { pdu_size, data, .. }) = report.actions.first() {
            assert_eq!(*pdu_size, Some(8));
            assert_eq!(data, &pdu);
        }
        assert!(!buffer.has_pending());
    }

    #[test]
    fn a_split_pdu_reassembles_with_first_arrived_bytes() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Dns);
        let pdu = dns_pdu(6);
        let first_five = pdu.get(..5).unwrap_or_default();
        let first = buffer.insert(100, first_five, 1);
        assert!(matches!(
            first.actions.first(),
            Some(PduAction::Partial { segment_data, .. }) if segment_data.bytes == first_five
        ));
        let junk = pdu.get(5..).unwrap_or_default();
        let completed = buffer.insert(105, junk, 2);
        assert_eq!(completed.actions.len(), 1, "{:?}", completed.actions);
        let Some(PduAction::Reassembled {
            pdu: reassembled, ..
        }) = completed.actions.first()
        else {
            return;
        };
        assert_eq!(reassembled.data, pdu, "the first copy of each byte wins");
        assert_eq!(reassembled.segments.len(), 2);
        assert_eq!(
            reassembled.segments.first().map(|segment| segment.frame),
            Some(1)
        );
        assert_eq!(
            reassembled.segments.get(1).map(|segment| segment.frame),
            Some(2)
        );
        assert!(!buffer.has_pending());
    }

    #[test]
    fn a_conflicting_overlap_keeps_the_first_byte_and_names_the_frame() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Dns);
        let pdu = dns_pdu(6);
        let first = buffer.insert(100, pdu.get(..5).unwrap_or_default(), 1);
        assert!(matches!(
            first.actions.first(),
            Some(PduAction::Partial { .. })
        ));
        let mut junk = pdu.get(4..).unwrap_or_default().to_vec();
        if let Some(byte) = junk.first_mut() {
            *byte = 0xff;
        }
        let completed = buffer.insert(104, &junk, 2);
        let Some(PduAction::Reassembled {
            pdu: reassembled, ..
        }) = completed.actions.first()
        else {
            return;
        };
        assert_eq!(reassembled.data, pdu);
        assert_eq!(completed.error_frame, Some(2));
        let listed = reassembled
            .segments
            .iter()
            .find(|segment| segment.frame == 2);
        assert_eq!(
            listed.and_then(|segment| segment.data.first().copied()),
            Some(0xff)
        );
        assert!(listed.is_some_and(|segment| segment.conflict));
        assert!(!buffer.has_pending());
    }

    #[test]
    fn a_gap_keeps_the_pdu_incomplete_and_marks_partial_bytes() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Dns);
        let pdu = dns_pdu(10);
        buffer.insert(100, pdu.get(..4).unwrap_or_default(), 1);
        let tail_bytes = pdu.get(6..).unwrap_or_default();
        let tail = buffer.insert(106, tail_bytes, 2);
        assert!(matches!(
            tail.actions.first(),
            Some(PduAction::Partial { segment_data, .. }) if segment_data.bytes == tail_bytes
        ));
        let fill = buffer.insert(104, pdu.get(4..6).unwrap_or_default(), 3);
        let Some(PduAction::Reassembled {
            pdu: reassembled, ..
        }) = fill.actions.first()
        else {
            return;
        };
        assert_eq!(reassembled.data, pdu);
        assert_eq!(reassembled.segments.len(), 3);
    }

    #[test]
    fn several_pdus_in_one_segment_all_decode() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Dns);
        let mut payload = dns_pdu(4);
        payload.extend_from_slice(&dns_pdu(5));
        let report = buffer.insert(100, &payload, 1);
        let actions = actions(&report);
        assert_eq!(actions.len(), 2);
        assert!(matches!(
            actions.first(),
            Some(PduAction::Standalone { .. })
        ));
        assert!(matches!(actions.get(1), Some(PduAction::Standalone { .. })));
        assert!(!buffer.has_pending());
    }

    #[test]
    fn a_completed_pdu_leaves_the_next_pdu_for_the_same_segment() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Dns);
        let first = dns_pdu(4);
        let first_part = buffer.insert(100, first.get(..3).unwrap_or_default(), 1);
        assert!(matches!(
            first_part.actions.first(),
            Some(PduAction::Partial { .. })
        ));
        let mut payload = first.get(3..).unwrap_or_default().to_vec();
        payload.extend_from_slice(&first);
        let report = buffer.insert(103, &payload, 2);
        let actions = actions(&report);
        assert_eq!(actions.len(), 2);
        assert!(matches!(
            actions.first(),
            Some(PduAction::Reassembled { .. })
        ));
        assert!(matches!(actions.get(1), Some(PduAction::Standalone { .. })));
    }

    #[test]
    fn retransmitted_bytes_before_the_frontier_only_carry_segment_data() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Dns);
        let pdu = dns_pdu(4);
        let first = buffer.insert(100, &pdu, 1);
        assert!(matches!(
            first.actions.first(),
            Some(PduAction::Standalone { .. })
        ));
        let repeat = buffer.insert(100, &pdu, 2);
        assert!(matches!(
            repeat.actions.first(),
            Some(PduAction::SegmentData { segment_data }) if segment_data.bytes == pdu
        ));
        assert!(repeat.actions.iter().all(|action| !matches!(
            action,
            PduAction::Standalone { .. } | PduAction::Reassembled { .. }
        )));
    }

    #[test]
    fn a_one_byte_segment_flood_stays_bounded() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        for sequence in 0..70_000_u32 {
            let _ = buffer.insert(sequence, &[0x41], u64::from(sequence));
        }
        // HTTP refuses at its segment-count cap long before the millionth
        // one-byte segment; the direction holds no retained bytes after it.
        assert!(
            buffer.heap_bytes() <= MAX_HTTP_MESSAGE_BYTES,
            "buffered {} bytes for a 64 MiB HTTP limit",
            buffer.heap_bytes()
        );
        assert!(!buffer.has_pending());
        assert!(buffer.refused);
    }

    #[test]
    fn an_overlap_flood_stays_bounded() {
        // Every retransmission is a segment in the reassembly list, so
        // the contribution table grows until the segment cap refuses the
        // PDU. The retained bytes stay bounded by the PDU limit either way.
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        for frame in 0..100_000_u64 {
            let _ = buffer.insert(100, b"AAAAAAAAAA", frame);
        }
        assert!(buffer.heap_bytes() <= MAX_PDU_BYTES);
        assert!(!buffer.has_pending());
        assert!(buffer.refused);
        assert_eq!(buffer.contributions.len(), 0);
    }

    #[test]
    fn a_large_overlap_flood_stays_bounded() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        // One MiB per repeated contribution reaches the byte cap long before
        // the 65,536-segment cap, so this exercises the contribution-byte
        // bound rather than only the metadata count. The header keeps the PDU
        // pending so the repeated bytes stay contributions.
        let mut payload = b"HTTP/1.1 200 OK\r\nContent-Length: 62914560\r\n\r\n".to_vec();
        payload.resize(MAX_PDU_BYTES, b'A');
        let mut last = ReassemblyReport::default();
        for frame in 0..(Ulp::Http.contribution_limit() / payload.len() + 2) {
            last = buffer.insert(100, &payload, u64::try_from(frame).unwrap_or(u64::MAX));
            if buffer.refused {
                break;
            }
        }
        assert!(
            last.error,
            "the contribution-byte cap did not report an error"
        );
        assert!(
            buffer.heap_bytes()
                <= Ulp::Http
                    .contribution_limit()
                    .saturating_add(Ulp::Http.pdu_limit()),
            "retained {} bytes",
            buffer.heap_bytes()
        );
        assert!(!buffer.has_pending());
        assert!(buffer.refused);
    }

    #[test]
    fn a_long_split_pdu_reports_a_reassembly_error_instead_of_unbounded_metadata() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        for sequence in 0..(Ulp::Http.segment_limit() as u32 + 100) {
            let _ = buffer.insert(sequence, &[0x41], u64::from(sequence));
        }
        assert!(!buffer.has_pending());
        assert!(buffer.refused);
    }

    #[test]
    fn the_first_segment_must_carry_the_protocol_minimum() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Bgp);
        let outcome = buffer.insert(100, &[0xff; 10], 1);
        assert!(outcome.actions.is_empty());
        let later = buffer.insert(110, &[0xff; 10], 2);
        assert!(later.actions.is_empty());
        assert!(!buffer.has_pending());
    }

    #[test]
    fn a_short_first_segment_still_reassembles_dns() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Dns);
        let pdu = dns_pdu(6);
        let first = buffer.insert(100, pdu.get(..1).unwrap_or_default(), 1);
        assert!(matches!(
            first.actions.first(),
            Some(PduAction::Partial { .. })
        ));
        let completed = buffer.insert(101, pdu.get(1..).unwrap_or_default(), 2);
        assert!(matches!(
            completed.actions.first(),
            Some(PduAction::Reassembled { .. })
        ));
    }

    #[test]
    fn a_short_segment_after_a_complete_pdu_does_not_refuse_the_direction() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Bgp);
        let mut payload = vec![0xff; 16];
        payload.extend_from_slice(&19_u16.to_be_bytes());
        payload.push(4);
        let first = buffer.insert(100, &payload, 1);
        assert!(matches!(
            first.actions.first(),
            Some(PduAction::Standalone { .. })
        ));
        let short = buffer.insert(
            100_u32.saturating_add(u32::try_from(payload.len()).unwrap_or(0)),
            &[0xff; 10],
            2,
        );
        assert!(short.actions.is_empty());
        assert!(!buffer.refused);
    }

    #[test]
    fn a_close_delimited_response_completes_at_fin() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let header = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
        let mut first = header.to_vec();
        first.extend_from_slice(b"close-");
        let report = buffer.insert(1000, &first, 1);
        assert!(matches!(
            report.actions.first(),
            Some(PduAction::Partial { .. })
        ));
        assert!(buffer.has_pending());
        let sequence = 1000_u32.saturating_add(u32::try_from(first.len()).unwrap_or(0));
        let report = buffer.insert_with_fin(sequence, b"body", 2, true);
        assert!(matches!(
            report.actions.first(),
            Some(PduAction::Reassembled { .. })
        ));
        let Some(PduAction::Reassembled { pdu, .. }) = report.actions.first() else {
            return;
        };
        assert!(pdu.data.ends_with(b"close-body"));
        assert_eq!(
            pdu.segments
                .iter()
                .map(|segment| segment.frame)
                .collect::<Vec<_>>(),
            [1, 2]
        );
        assert!(!buffer.has_pending());
    }

    #[test]
    fn an_unusable_content_length_waits_for_fin_and_keeps_the_body() {
        // RFC 9112 section 6.3 case 5 makes the framing invalid, and case 8
        // bounds a response without a declared length by the connection
        // close. A body that arrives in a later segment must belong to the
        // message, not disappear.
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let header = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 5\r\n\r\n";
        let report = buffer.insert(1000, header, 1);
        assert!(
            matches!(report.actions.first(), Some(PduAction::Partial { .. })),
            "the message must stay pending: {:?}",
            report.actions
        );
        assert!(buffer.has_pending());
        let sequence = 1000_u32.saturating_add(u32::try_from(header.len()).unwrap_or(0));
        let report = buffer.insert(sequence, b"hello!", 2);
        assert!(
            !report.actions.iter().any(|action| matches!(
                action,
                PduAction::Standalone { .. } | PduAction::Reassembled { .. }
            )),
            "the message must still be pending: {:?}",
            report.actions
        );
        let fin = sequence.saturating_add(6);
        let report = buffer.insert_with_fin(fin, b"", 3, true);
        assert!(
            matches!(report.actions.first(), Some(PduAction::Reassembled { .. })),
            "{:?}",
            report.actions
        );
        let Some(PduAction::Reassembled { pdu, .. }) = report.actions.first() else {
            unreachable!("the reassembled action was asserted to be present");
        };
        let mut expected = header.to_vec();
        expected.extend_from_slice(b"hello!");
        assert_eq!(pdu.data, expected);
        assert_eq!(
            pdu.segments
                .iter()
                .map(|segment| segment.frame)
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert!(!buffer.has_pending());
    }

    #[test]
    fn a_request_with_an_unusable_content_length_keeps_its_remainder() {
        // A request is never close-delimited (RFC 9112 section 6.3 note), so
        // its captured remainder ends the message even without a FIN.
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let message = b"POST /x HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 5\r\n\r\nhello!";
        let report = buffer.insert(1000, message, 1);
        assert!(
            matches!(report.actions.first(), Some(PduAction::Standalone { .. })),
            "{:?}",
            report.actions
        );
        let Some(PduAction::Standalone { data, .. }) = report.actions.first() else {
            unreachable!("the standalone action was asserted to be present");
        };
        assert_eq!(data.as_ref(), message);
        assert!(!buffer.has_pending());
    }

    #[test]
    fn a_request_with_an_unusable_content_length_refuses_later_messages() {
        // RFC 9112 section 6.3 case 6: an invalid Content-Length makes the
        // message framing unusable, so the connection carries no further
        // message. The request itself is still emitted in full, and the
        // request-like bytes of a later segment are not framed as another.
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let message: &[u8] =
            b"POST /x HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 5\r\n\r\nhello!";
        let report = buffer.insert(1000, message, 1);
        assert!(
            matches!(
                report.actions.first(),
                Some(PduAction::Standalone { data, .. }) if data.as_ref() == message
            ),
            "{:?}",
            report.actions
        );
        assert!(buffer.refused);
        let sequence = 1000_u32.saturating_add(u32::try_from(message.len()).unwrap_or(0));
        let second: &[u8] = b"GET /next HTTP/1.1\r\nHost: split.test\r\n\r\n";
        let report = buffer.insert(sequence, second, 2);
        assert!(
            report.actions.is_empty(),
            "the unusable direction frames no further message: {:?}",
            report.actions
        );
        assert!(buffer.refused);
        assert!(!buffer.has_pending());
    }

    #[test]
    fn an_empty_fin_is_named_in_the_reassembly_list() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let message = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nclose-body";
        let report = buffer.insert(1000, message, 1);
        assert!(matches!(
            report.actions.first(),
            Some(PduAction::Partial { .. })
        ));
        let sequence = 1000_u32.saturating_add(u32::try_from(message.len()).unwrap_or(0));
        let report = buffer.insert_with_fin(sequence, b"", 2, true);
        assert!(matches!(
            report.actions.first(),
            Some(PduAction::Reassembled { .. })
        ));
        let Some(PduAction::Reassembled { pdu, .. }) = report.actions.first() else {
            return;
        };
        assert_eq!(pdu.segments.len(), 2);
        assert_eq!(pdu.segments.get(1).map(|segment| segment.length), Some(0));
        assert_eq!(pdu.segments.get(1).map(|segment| segment.frame), Some(2));
    }

    #[test]
    fn a_close_delimited_message_in_the_fin_segment_is_standalone() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let message = b"HTTP/1.1 200 OK\r\n\r\nclose-body";
        let report = buffer.insert_with_fin(1000, message, 1, true);
        assert!(matches!(
            report.actions.first(),
            Some(PduAction::Standalone { .. })
        ));
        let Some(PduAction::Standalone { data, .. }) = report.actions.first() else {
            return;
        };
        assert!(data.ends_with(b"close-body"));
    }

    #[test]
    fn a_complete_http_request_leaves_the_next_partial_piece() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let payload = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nGE";
        let report = buffer.insert(100, payload, 1);
        assert_eq!(report.actions.len(), 2, "{:?}", report.actions);
        assert!(matches!(
            report.actions.first(),
            Some(PduAction::Standalone { .. })
        ));
        assert!(matches!(
            report.actions.get(1),
            Some(PduAction::Partial { .. })
        ));
        if let Some(PduAction::Partial { segment_data, .. }) = report.actions.get(1) {
            assert_eq!(segment_data.bytes, b"GE");
        }
    }

    #[test]
    fn an_unparseable_line_after_a_message_is_a_continuation() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let message = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc1.1 200 OK\r\nContent-Len";
        let report = buffer.insert(1000, message, 1);
        let data: Vec<&[u8]> = report
            .actions
            .iter()
            .filter_map(|action| match action {
                PduAction::Standalone { data, .. } => Some(data.as_slice()),
                _ => None,
            })
            .collect();
        assert_eq!(data.len(), 2);
        assert_eq!(data.first().map(|data| data.len()), Some(41));
        assert_eq!(
            data.get(1).copied(),
            Some(b"1.1 200 OK\r\nContent-Len".as_slice())
        );
    }

    #[test]
    fn a_leading_crlf_before_a_request_is_not_a_continuation() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let payload = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx\r\nGET /next HTTP/1.1\r\nHost: h\r\n\r\n";
        let report = buffer.insert(100, payload, 1);
        let requests: Vec<&[u8]> = report
            .actions
            .iter()
            .filter_map(|action| match action {
                PduAction::Standalone { data, .. }
                    if data.ends_with(b"GET /next HTTP/1.1\r\nHost: h\r\n\r\n") =>
                {
                    Some(data.as_slice())
                }
                _ => None,
            })
            .collect();
        // The leading CRLF belongs to the second PDU's bytes, but it must be
        // classified as a message rather than as continuation file data.
        assert_eq!(requests.len(), 1, "{} actions", report.actions.len());
    }

    #[test]
    fn a_close_delimited_response_does_not_complete_without_fin() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let message = b"HTTP/1.1 200 OK\r\n\r\nclose-body";
        let report = buffer.insert(1000, message, 1);
        assert!(matches!(
            report.actions.first(),
            Some(PduAction::Partial { .. })
        ));
        assert!(buffer.has_pending());
    }

    #[test]
    fn a_window_of_tiny_pdus_is_capped() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Dns);
        let payload = vec![0_u8; 20_000];
        let report = buffer.insert(100, &payload, 1);
        assert!(report.limit_reached);
        assert!(report.actions.len() <= MAX_PDUS_PER_INSERT);
        assert!(buffer.refused);
    }

    #[test]
    fn a_window_of_tiny_http2_frames_is_capped() {
        // Each frame is one protocol node, so the HTTP/2 per-insert bound is
        // much lower than the generic PDU bound; a hostile segment must stop
        // before its tree metadata outgrows the published ceiling.
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http2);
        let mut payload = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        for _ in 0..400 {
            payload.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0, 0, 1, b'A']);
        }
        let report = buffer.insert(100, &payload, 1);
        assert!(report.limit_reached);
        assert!(report.actions.len() <= MAX_HTTP2_PDUS_PER_INSERT);
        assert!(buffer.refused);
    }

    #[test]
    fn a_chunked_http_body_waits_for_the_last_chunk() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let message =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHello\r\n0\r\n\r\n";
        let split = message.len() - 5;
        let first = buffer.insert(100, message.get(..split).unwrap_or_default(), 1);
        assert!(matches!(
            first.actions.first(),
            Some(PduAction::Partial { .. })
        ));
        let completed = buffer.insert(
            100 + u32::try_from(split).unwrap_or(0),
            message.get(split..).unwrap_or_default(),
            2,
        );
        let Some(PduAction::Reassembled { pdu, .. }) = completed.actions.first() else {
            return;
        };
        assert_eq!(pdu.data, message);
    }

    #[test]
    fn a_header_block_split_across_segments_frames_the_message_once() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let message =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
        // Split inside the Content-Length field name, so neither the framing
        // field nor the header terminator arrives whole.
        let cut = 50_usize;
        assert_eq!(
            message.get(cut..cut.saturating_add(8)),
            Some(b"-Length:".as_slice())
        );
        let first = buffer.insert(100, message.get(..cut).unwrap_or_default(), 1);
        assert!(matches!(
            first.actions.first(),
            Some(PduAction::Partial { .. })
        ));
        assert!(buffer.has_pending());
        let completed = buffer.insert(
            100_u32.saturating_add(u32::try_from(cut).unwrap_or(u32::MAX)),
            message.get(cut..).unwrap_or_default(),
            2,
        );
        let Some(PduAction::Reassembled { pdu, .. }) = completed.actions.first() else {
            return;
        };
        assert_eq!(pdu.ulp, Ulp::Http);
        assert_eq!(pdu.data, message);
        assert!(!buffer.has_pending());
    }

    #[test]
    fn a_multi_mib_chunked_body_reassembles_across_many_segments() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let body = vec![b'A'; 2 * 1024 * 1024];
        let mut message = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for chunk in body.chunks(8192) {
            message.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            message.extend_from_slice(chunk);
            message.extend_from_slice(b"\r\n");
        }
        message.extend_from_slice(b"0\r\n\r\n");
        let expected = message.len();
        let mut sequence = 100_u32;
        let mut report = ReassemblyReport::default();
        for chunk in message.chunks(1460) {
            report = buffer.insert(sequence, chunk, 1);
            sequence = sequence.wrapping_add(u32::try_from(chunk.len()).unwrap_or(u32::MAX));
        }
        let Some(PduAction::Reassembled { pdu, .. }) = report.actions.first() else {
            return;
        };
        assert_eq!(pdu.data.len(), expected);
        assert_eq!(pdu.data, message);
    }

    #[test]
    fn a_chunked_message_beyond_the_cap_is_oversized() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let mut message = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        message.extend_from_slice(b"4600000\r\n");
        let outcome = buffer.insert(100, &message, 1);
        assert_eq!(outcome.oversized, Some("64 MiB HTTP"));
        assert!(!buffer.has_pending());
        assert!(buffer.refused);
    }

    #[test]
    fn a_header_over_the_shared_cap_is_oversized() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let mut message = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
        message.resize(
            message
                .len()
                .saturating_add(MAX_HEADER_BYTES)
                .saturating_add(1),
            b'A',
        );
        message.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let outcome = buffer.insert(100, &message, 1);
        assert_eq!(outcome.oversized, Some("1 MiB header"));
        assert!(!buffer.has_pending());
        assert!(!buffer.refused);
    }

    #[test]
    fn a_pdu_over_the_limit_is_not_reassembled() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let declared = MAX_HTTP_MESSAGE_BYTES.saturating_add(1);
        let mut pdu = format!("POST / HTTP/1.1\r\nContent-Length: {declared}\r\n\r\n").into_bytes();
        pdu.resize(64, 0x41);
        let outcome = buffer.insert(100, &pdu, 1);
        assert_eq!(outcome.oversized, Some("64 MiB HTTP"));
        assert!(!buffer.has_pending());
    }

    #[test]
    fn a_non_http_pdu_over_one_mib_is_refused() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Dns);
        let mut pdu = 4_u16.to_be_bytes().to_vec();
        pdu.resize(MAX_PDU_BYTES.saturating_add(1), 0x41);
        let outcome = buffer.insert(100, &pdu, 1);
        assert_eq!(outcome.oversized, Some("1 MiB"));
        assert!(!buffer.has_pending());
        assert_eq!(outcome.actions.len(), 0);
    }

    #[test]
    fn http_messages_at_the_object_cap_reassemble() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let body_bytes = crate::export::MAX_EXPORT_OBJECT_BYTES as usize;
        let mut message = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {body_bytes}\r\n\r\n"
        )
        .into_bytes();
        message.resize(message.len().saturating_add(body_bytes), b'A');
        assert!(message.len() <= MAX_HTTP_MESSAGE_BYTES);
        let expected = message.len();
        let mut sequence = 100_u32;
        let mut report = ReassemblyReport::default();
        for chunk in message.chunks(MAX_PDU_BYTES) {
            report = buffer.insert(sequence, chunk, 1);
            sequence = sequence.wrapping_add(u32::try_from(chunk.len()).unwrap_or(u32::MAX));
        }
        let actions = report.actions.len();
        assert_eq!(actions, 1, "a 64 MiB body did not reassemble");
        let Some(PduAction::Reassembled { pdu, .. }) = report.actions.first() else {
            return;
        };
        assert_eq!(pdu.ulp, Ulp::Http);
        assert_eq!(pdu.data.len(), expected);
        // A completed message must not leave its large buffers charged; only
        // the small reuse-sized allocations may remain.
        assert!(
            buffer.heap_bytes() <= 64 * 1024,
            "retained {} bytes after completion",
            buffer.heap_bytes()
        );
    }

    #[test]
    fn directions_are_limited_independently() {
        let mut streams = ConversationStreams::default();
        streams.direction_mut(0).set_ulp(Ulp::Http);
        streams.direction_mut(1).set_ulp(Ulp::Dns);
        let body_bytes = 4 * 1024 * 1024;
        let mut message =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {body_bytes}\r\n\r\n").into_bytes();
        message.resize(message.len().saturating_add(body_bytes), b'A');
        let first = message.len().saturating_sub(body_bytes / 2);
        let http =
            streams
                .direction_mut(0)
                .insert(100, message.get(..first).unwrap_or_default(), 1);
        assert!(matches!(
            http.actions.first(),
            Some(PduAction::Partial { .. })
        ));
        let pdu = dns_pdu(65_000);
        let dns = streams
            .direction_mut(1)
            .insert(200, pdu.get(..2).unwrap_or_default(), 2);
        assert!(matches!(
            dns.actions.first(),
            Some(PduAction::Partial { .. })
        ));
        // Both directions together exceed the old shared 1 MiB cap, but each
        // is inside its own bound, so neither is trimmed or refused.
        assert!(streams.payload_bytes() > MAX_PDU_BYTES);
        assert!(streams.direction(0).has_pending());
        assert!(streams.direction(1).has_pending());
    }

    /// Two HTTP directions that observe each other's messages, as the TCP
    /// state drives them.
    struct Connection {
        streams: ConversationStreams,
        next_sequence: [u32; 2],
        frame: u64,
    }

    impl Connection {
        fn new() -> Self {
            let mut streams = ConversationStreams::default();
            streams.direction_mut(0).set_ulp(Ulp::Http);
            streams.direction_mut(1).set_ulp(Ulp::Http);
            Self {
                streams,
                next_sequence: [1, 1],
                frame: 0,
            }
        }

        /// Deliver one in-order segment and report what it framed.
        fn send(&mut self, direction: usize, payload: &[u8]) -> ReassemblyReport {
            let slot = self
                .next_sequence
                .get_mut(direction)
                .unwrap_or_else(|| unreachable!("a direction is zero or one"));
            let sequence = *slot;
            *slot = sequence.wrapping_add(u32::try_from(payload.len()).unwrap_or(u32::MAX));
            self.deliver(direction, sequence, payload)
        }

        /// Deliver one segment at `sequence`, in the next frame.
        fn deliver(&mut self, direction: usize, sequence: u32, payload: &[u8]) -> ReassemblyReport {
            self.frame = self.frame.saturating_add(1);
            self.streams.insert(
                direction,
                sequence,
                payload,
                FrameNumbers {
                    display: self.frame,
                    file: self.frame,
                },
                false,
            )
        }
    }

    const CONNECT: &[u8] = b"CONNECT example.com:443 HTTP/1.1\r\nHost: h\r\n\r\n";
    const LATER_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    const LATER_REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
    const HEAD_START: &[u8] = b"HEAD / HTTP/1.1\r\nHost:";
    const HEAD_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n";
    const GET_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";

    #[test]
    fn a_status_below_100_keeps_the_head_start() {
        let mut connection = Connection::new();
        connection.send(0, HEAD_START);
        let _ = connection.send(1, b"HTTP/1.1 099 Odd\r\n\r\n");
        let response = connection.send(1, HEAD_RESPONSE);
        assert!(
            matches!(
                response.actions.as_slice(),
                [PduAction::Standalone {
                    http_message: Some(HttpMessageFrame {
                        framing: HttpFraming {
                            body: BodyPlan::Empty,
                            ..
                        },
                        ..
                    }),
                    ..
                }]
            ),
            "{:?}",
            response.actions
        );
    }

    #[test]
    fn a_final_response_uses_the_head_start_once() {
        let mut connection = Connection::new();
        connection.send(0, HEAD_START);
        let early = connection.send(1, b"HTTP/1.1 103 Early Hints\r\n\r\n");
        assert_eq!(
            exchange_events(&early),
            [Some(HttpExchangeEvent::Response {
                status: 103,
                answer: RequestMethod::Head,
            })]
        );
        let response = connection.send(1, HEAD_RESPONSE);
        assert!(matches!(
            response.actions.as_slice(),
            [PduAction::Standalone {
                http_message: Some(HttpMessageFrame {
                    framing: HttpFraming {
                        body: BodyPlan::Empty,
                        ..
                    },
                    ..
                }),
                ..
            }]
        ));

        let _ = connection.deliver(0, 1, HEAD_START);
        let request = connection.send(0, b" h\r\n\r\n");
        assert!(matches!(
            request.actions.as_slice(),
            [PduAction::Reassembled {
                http_message: Some(HttpMessageFrame { exchange: None, .. }),
                ..
            }]
        ));
        assert!(matches!(
            connection.send(1, GET_RESPONSE).actions.as_slice(),
            [PduAction::Standalone { data, .. }] if data.as_slice() == GET_RESPONSE
        ));
    }

    #[test]
    fn a_retransmitted_request_segment_keeps_the_head_start() {
        let mut connection = Connection::new();
        connection.send(0, &[LATER_REQUEST, HEAD_START].concat());
        connection.send(1, GET_RESPONSE);
        // A copy of the GET lies below the completed frontier, so it only
        // repeats consumed bytes; it says nothing new about the HEAD.
        let repeat = connection.deliver(0, 1, LATER_REQUEST);
        assert!(matches!(
            repeat.actions.as_slice(),
            [PduAction::SegmentData { .. }]
        ));
        assert!(matches!(
            connection.send(1, HEAD_RESPONSE).actions.as_slice(),
            [PduAction::Standalone {
                http_message: Some(HttpMessageFrame {
                    framing: HttpFraming {
                        body: BodyPlan::Empty,
                        ..
                    },
                    ..
                }),
                ..
            }]
        ));
    }

    #[test]
    fn a_head_start_skipped_past_the_window_frames_nothing() {
        // A segment beyond the window skips the HEAD's message with no event
        // to complete it later, so its start line frames no answer.
        let mut connection = Connection::new();
        connection.send(0, HEAD_START);
        let far = 1_u32.wrapping_add(u32::try_from(Ulp::Http.window_limit(0)).unwrap_or(u32::MAX));
        let skipped = connection.deliver(0, far, b"x");
        assert_eq!(skipped.oversized, Some("64 MiB HTTP"));
        assert_eq!(
            exchange_events(&connection.send(1, GET_RESPONSE)),
            [Some(HttpExchangeEvent::Response {
                status: 200,
                answer: RequestMethod::Other,
            })]
        );
        // The skip ends after the far segment; the next request counts.
        let request = connection.deliver(0, far.wrapping_add(1), LATER_REQUEST);
        assert_eq!(
            exchange_events(&request),
            [Some(HttpExchangeEvent::Request(RequestMethod::Other))]
        );
    }

    #[test]
    fn a_complete_get_takes_precedence_over_the_head_start() {
        let mut connection = Connection::new();
        connection.send(0, &[LATER_REQUEST, HEAD_START].concat());
        let report = connection.send(1, &[GET_RESPONSE, HEAD_RESPONSE].concat());
        assert!(matches!(
            report.actions.as_slice(),
            [
                PduAction::Standalone { data: get, .. },
                PduAction::Standalone {
                    http_message: Some(HttpMessageFrame {
                        framing: HttpFraming { body: BodyPlan::Empty, .. },
                        ..
                    }),
                    ..
                },
            ] if get.as_slice() == GET_RESPONSE
        ));
        assert!(matches!(
            connection.send(1, GET_RESPONSE).actions.as_slice(),
            [PduAction::Standalone { data, .. }] if data.as_slice() == GET_RESPONSE
        ));
    }

    /// The exchange event each emitted HTTP/1.x message carries.
    fn exchange_events(report: &ReassemblyReport) -> Vec<Option<HttpExchangeEvent>> {
        report
            .actions
            .iter()
            .filter_map(|action| match action {
                PduAction::Standalone { http_message, .. }
                | PduAction::Reassembled { http_message, .. } => {
                    http_message.map(|message| message.exchange)
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn each_complete_message_carries_its_exchange_event() {
        let mut connection = Connection::new();
        let request = connection.send(0, CONNECT);
        assert_eq!(
            exchange_events(&request),
            [Some(HttpExchangeEvent::Request(RequestMethod::Connect))]
        );
        let early = connection.send(1, b"HTTP/1.1 100 Continue\r\n\r\n");
        assert_eq!(
            exchange_events(&early),
            [Some(HttpExchangeEvent::Response {
                status: 100,
                answer: RequestMethod::Connect,
            })]
        );
        let answer = connection.send(1, b"HTTP/1.1 200 Connection established\r\n\r\n");
        assert_eq!(
            exchange_events(&answer),
            [Some(HttpExchangeEvent::Response {
                status: 200,
                answer: RequestMethod::Connect,
            })]
        );
    }

    #[test]
    fn a_connect_tunnel_frames_no_later_message_in_either_direction() {
        // RFC 9112 section 6.3 case 2: after a 2xx answer to CONNECT the
        // connection is a tunnel, so later bytes that look like messages are
        // tunnel data in both directions.
        let mut connection = Connection::new();
        assert!(emits_http_message(&connection.send(0, CONNECT).actions));
        let answer = connection.send(1, b"HTTP/1.1 200 Connection established\r\n\r\n");
        assert!(emits_http_message(&answer.actions));
        let response = connection.send(1, LATER_RESPONSE);
        assert!(response.actions.is_empty(), "{:?}", response.actions);
        let request = connection.send(0, LATER_REQUEST);
        assert!(request.actions.is_empty(), "{:?}", request.actions);
    }

    #[test]
    fn a_refused_connect_keeps_framing_messages() {
        // Only a 2xx answer opens a tunnel. After a 407 the client may send
        // another request on the same connection, and its answer is framed.
        let mut connection = Connection::new();
        connection.send(0, CONNECT);
        let refusal = connection.send(
            1,
            b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(emits_http_message(&refusal.actions));
        assert!(emits_http_message(
            &connection.send(0, LATER_REQUEST).actions
        ));
        assert!(emits_http_message(
            &connection.send(1, LATER_RESPONSE).actions
        ));
    }

    #[test]
    fn a_retransmitted_connect_does_not_reopen_a_completed_exchange() {
        let mut connection = Connection::new();
        connection.send(0, CONNECT);
        connection.send(
            1,
            b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
        );
        connection.send(0, LATER_REQUEST);
        let retransmission = connection.deliver(0, 1, CONNECT);
        assert!(matches!(
            retransmission.actions.as_slice(),
            [PduAction::SegmentData { .. }]
        ));
        assert!(emits_http_message(
            &connection.send(1, LATER_RESPONSE).actions
        ));
        assert!(emits_http_message(
            &connection.send(0, LATER_REQUEST).actions
        ));
    }

    #[test]
    fn an_oversized_connect_answer_still_opens_the_tunnel() {
        // The answer's header section is over the decoder cap, so it is not
        // decoded, but the tunnel still begins after it.
        let mut connection = Connection::new();
        connection.send(0, CONNECT);
        let mut answer = b"HTTP/1.1 200 Connection established\r\nX-Pad: ".to_vec();
        answer.resize(answer.len().saturating_add(MAX_HEADER_BYTES), b'a');
        answer.extend_from_slice(b"\r\n\r\n");
        let oversized = connection.send(1, &answer);
        assert_eq!(oversized.oversized, Some("1 MiB header"));
        let response = connection.send(1, LATER_RESPONSE);
        assert!(response.actions.is_empty(), "{:?}", response.actions);
        let request = connection.send(0, LATER_REQUEST);
        assert!(request.actions.is_empty(), "{:?}", request.actions);
    }

    #[test]
    fn a_body_past_half_the_sequence_space_ends_the_direction() {
        // Sequence numbers compare only within half their space (RFC 1982
        // section 3.2), so a body that long cannot be followed past its end;
        // its answer still settles the request it answers.
        let mut connection = Connection::new();
        connection.send(0, LATER_REQUEST);
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 4000000000\r\n\r\n".to_vec();
        response.extend_from_slice(&[b'b'; 100]);
        let report = connection.send(1, &response);
        assert_eq!(report.oversized, Some("64 MiB HTTP"));
        assert!(
            matches!(
                report.actions.as_slice(),
                [PduAction::HttpSkipped {
                    event: HttpExchangeEvent::Response {
                        status: 200,
                        answer: RequestMethod::Other,
                    },
                }]
            ),
            "{:?}",
            report.actions
        );
        connection.send(0, b"HEAD / HTTP/1.1\r\nHost: h\r\n\r\n");
        let later = connection.send(1, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n");
        assert!(later.actions.is_empty(), "{:?}", later.actions);
    }

    #[test]
    fn the_state_budget_charges_queued_requests() {
        let mut streams = ConversationStreams::default();
        let before = streams.heap_bytes();
        let _ = streams
            .exchange
            .side(0)
            .complete(HttpExchangeEvent::Request(RequestMethod::Head));
        assert!(streams.heap_bytes() > before);
    }

    #[test]
    fn a_skipped_request_behind_a_head_leaves_the_head_answered_first() {
        // Responses answer requests in order (RFC 9112 section 9.3.2): a POST
        // pipelined behind a HEAD and skipped for its header does not take
        // the HEAD's place, so the next response has no body (RFC 9110
        // section 9.3.2) and the one after it answers the POST.
        let mut connection = Connection::new();
        connection.send(0, b"HEAD / HTTP/1.1\r\nHost: h\r\n\r\n");
        let mut post = b"POST /up HTTP/1.1\r\nHost: h\r\nX-Big: ".to_vec();
        post.extend(std::iter::repeat_n(b'a', MAX_HEADER_BYTES));
        post.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let skipped = connection.send(0, &post);
        assert!(
            matches!(
                skipped.actions.as_slice(),
                [PduAction::HttpSkipped {
                    event: HttpExchangeEvent::Request(RequestMethod::Other),
                }]
            ),
            "{:?}",
            skipped.actions
        );
        for answer in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".as_slice(),
            b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n",
        ] {
            let report = connection.send(1, answer);
            assert!(
                matches!(
                    report.actions.as_slice(),
                    [PduAction::Standalone {
                        http_message: Some(_),
                        ..
                    }]
                ),
                "{:?}",
                report.actions
            );
        }
    }

    #[test]
    fn a_request_too_long_to_follow_still_awaits_its_answer() {
        // Nothing after the request ends it, so it settles as it is skipped;
        // its answer is still a response to HEAD (RFC 9110 section 9.3.2).
        let mut connection = Connection::new();
        let mut request =
            b"HEAD / HTTP/1.1\r\nHost: h\r\nContent-Length: 4000000000\r\n\r\n".to_vec();
        request.extend_from_slice(&[b'b'; 100]);
        let report = connection.send(0, &request);
        assert!(
            matches!(
                report.actions.as_slice(),
                [PduAction::HttpSkipped {
                    event: HttpExchangeEvent::Request(RequestMethod::Head),
                }]
            ),
            "{:?}",
            report.actions
        );
        let answer = connection.send(1, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n");
        assert!(
            matches!(
                answer.actions.as_slice(),
                [PduAction::Standalone {
                    http_message: Some(_),
                    ..
                }]
            ),
            "{:?}",
            answer.actions
        );
    }

    #[test]
    fn a_declared_body_over_the_cap_skips_to_its_declared_end() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let declared = MAX_HTTP_MESSAGE_BYTES.saturating_add(4096);
        let header = format!("HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\n\r\n");
        let outcome = buffer.insert(100, header.as_bytes(), 1);
        assert_eq!(outcome.oversized, Some("64 MiB HTTP"));
        assert!(matches!(
            outcome.actions.as_slice(),
            [PduAction::HttpSkipped {
                event: HttpExchangeEvent::Response {
                    status: 200,
                    answer: RequestMethod::Other,
                },
            }]
        ));
        assert!(!buffer.has_pending());
        assert!(!buffer.refused);
        let next = 100_u32
            .wrapping_add(u32::try_from(header.len().saturating_add(declared)).unwrap_or(u32::MAX));
        let small = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let outcome = buffer.insert(next, small, 2);
        assert!(matches!(
            outcome.actions.as_slice(),
            [PduAction::Standalone { data, .. }] if data.as_slice() == small
        ));
    }

    #[test]
    fn an_oversized_request_leaves_head_pending_until_the_skip_ends() {
        let mut connection = Connection::new();
        let declared = MAX_HTTP_MESSAGE_BYTES.saturating_add(4096);
        let requests = format!(
            "HEAD / HTTP/1.1\r\nHost: h\r\n\r\nPOST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: {declared}\r\n\r\n"
        );
        let report = connection.send(0, requests.as_bytes());
        assert_eq!(report.oversized, Some("64 MiB HTTP"));
        assert!(matches!(
            report.actions.as_slice(),
            [PduAction::Standalone { .. }]
        ));

        let response = connection.send(1, b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n");
        assert!(matches!(
            response.actions.as_slice(),
            [PduAction::Standalone {
                http_message: Some(HttpMessageFrame {
                    framing: HttpFraming {
                        body: BodyPlan::Empty,
                        ..
                    },
                    ..
                }),
                ..
            }]
        ));

        let last = u32::try_from(requests.len().saturating_add(declared)).unwrap_or(u32::MAX);
        let report = connection.deliver(0, last, b"x");
        assert!(matches!(
            report.actions.as_slice(),
            [PduAction::HttpSkipped {
                event: HttpExchangeEvent::Request(RequestMethod::Other)
            }]
        ));
    }

    /// Deliver `first` and then `second` in order on one HTTP direction.
    fn insert_twice(first: &[u8], second: &[u8]) -> [ReassemblyReport; 2] {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let next = 100_u32.wrapping_add(u32::try_from(first.len()).unwrap_or(u32::MAX));
        let first = buffer.insert(100, first, 1);
        let second = buffer.insert(next, second, 2);
        assert!(!buffer.has_pending(), "{:?}", second.actions);
        [first, second]
    }

    /// The bytes of the message an insert completed after earlier
    /// segments.
    fn reassembled(report: &ReassemblyReport) -> &[u8] {
        match report.actions.as_slice() {
            [PduAction::Reassembled { pdu, .. }] => pdu.data.as_ref(),
            actions => unreachable!("one reassembled message: {actions:?}"),
        }
    }

    /// Prefix `message` with a complete one, so the next insert begins by
    /// compacting the window it starts.
    fn after_a_message(message: &[u8]) -> Vec<u8> {
        [GET_RESPONSE, message].concat()
    }

    #[test]
    fn a_chunk_scan_resumes_after_the_window_compacts() {
        let message =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        // Cut inside the second chunk's data, so the scan holds a pending
        // chunk when the window moves.
        let (head, tail) = message.split_at(message.len() - 11);
        assert_eq!(tail, b"orld\r\n0\r\n\r\n");
        let [_, completed] = insert_twice(&after_a_message(head), tail);
        assert_eq!(reassembled(&completed), message);
    }

    #[test]
    fn a_header_end_split_after_a_completed_message_is_found() {
        let message = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        // The empty line's CR LF CR arrives behind the message the window
        // compacts away; its final LF arrives next.
        let (head, tail) = message.split_at(message.len() - 3);
        assert_eq!(tail, b"\nok");
        let [_, completed] = insert_twice(&after_a_message(head), tail);
        assert_eq!(reassembled(&completed), message);
    }

    #[test]
    fn a_continuation_segment_shows_the_start_line_after_compaction() {
        let message = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabcdef";
        let (head, tail) = message.split_at(message.len() - 4);
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let first = after_a_message(head);
        let next = 100_u32.wrapping_add(u32::try_from(first.len()).unwrap_or(u32::MAX));
        buffer.insert(100, &first, 1);
        let (middle, last) = tail.split_at(2);
        let partial = buffer.insert(next, middle, 2);
        match partial.actions.as_slice() {
            [
                PduAction::Partial {
                    started_here: false,
                    pdu_start,
                    ..
                },
            ] => assert_eq!(pdu_start, b"HTTP/1.1 200 OK\r\n"),
            actions => unreachable!("one continuation segment: {actions:?}"),
        }
        let completed = buffer.insert(next.wrapping_add(2), last, 3);
        assert_eq!(reassembled(&completed), message);
    }

    #[test]
    fn an_oversized_header_keeps_the_direction_alive() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let mut message = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
        message.resize(
            message
                .len()
                .saturating_add(MAX_HEADER_BYTES)
                .saturating_add(1),
            b'A',
        );
        message.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let small = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        message.extend_from_slice(small);
        let outcome = buffer.insert(100, &message, 1);
        assert_eq!(outcome.oversized, Some("1 MiB header"));
        assert!(!buffer.refused);
        let Some(PduAction::Standalone { data, .. }) = outcome
            .actions
            .iter()
            .find(|action| matches!(action, PduAction::Standalone { .. }))
        else {
            return;
        };
        assert_eq!(data, small);
    }

    #[test]
    fn a_skipped_response_answers_its_request_before_a_pipelined_one() {
        // Responses answer requests in order (RFC 9112 section 9.3.2): the
        // skipped one answers the GET, so the HEAD sent while its body is in
        // flight frames the next.
        let mut connection = Connection::new();
        connection.send(0, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n");
        let mut response = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        response.resize(response.len().saturating_add(MAX_HEADER_BYTES), b'a');
        response.extend_from_slice(b"\r\nContent-Length: 40000\r\n\r\n0123456789");
        let report = connection.send(1, &response);
        assert_eq!(report.oversized, Some("1 MiB header"));
        connection.send(0, b"HEAD / HTTP/1.1\r\nHost: h\r\n\r\n");

        let mut rest = vec![b'b'; 40_000 - 10];
        rest.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n");
        let report = connection.send(1, &rest);
        assert!(
            report.actions.iter().any(|action| matches!(
                action,
                PduAction::Standalone {
                    http_message: Some(HttpMessageFrame {
                        framing: HttpFraming {
                            body: BodyPlan::Empty,
                            ..
                        },
                        ..
                    }),
                    ..
                }
            )),
            "{:?}",
            report.actions
        );
    }

    #[test]
    fn a_skipped_final_response_releases_head_before_the_next_pdu() {
        let mut connection = Connection::new();
        connection.send(0, b"HEAD / HTTP/1.1\r\nHost: h\r\n\r\n");
        let mut response = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        response.resize(response.len().saturating_add(MAX_HEADER_BYTES), b'a');
        response.extend_from_slice(b"\r\nContent-Length: 9\r\n\r\n");
        response.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");

        let report = connection.send(1, &response);
        assert_eq!(report.oversized, Some("1 MiB header"));
        assert!(matches!(
            report.actions.as_slice(),
            [
                PduAction::HttpSkipped {
                    event: HttpExchangeEvent::Response {
                        status: 200,
                        answer: RequestMethod::Head,
                    },
                },
                PduAction::Standalone {
                    data,
                    http_message: Some(HttpMessageFrame {
                        framing: HttpFraming { body: BodyPlan::Fixed(5), .. },
                        ..
                    }),
                    ..
                },
            ] if data.ends_with(b"hello")
        ));
    }

    #[test]
    fn a_far_segment_does_not_drop_a_pending_message() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        // A 60 KB tail admitted near the message cap, then a tiny header
        // segment. The admitted window must not be re-judged against the
        // later segment's smaller trailing allowance.
        let far = vec![b'A'; 60_000];
        let far_sequence = 100_u32.wrapping_add(
            u32::try_from(MAX_HTTP_MESSAGE_BYTES.saturating_sub(1)).unwrap_or(u32::MAX),
        );
        let outcome = buffer.insert(far_sequence, &far, 1);
        assert!(!outcome.oversized.is_some(), "{:?}", outcome.oversized);
        assert!(!buffer.refused);
        let header = b"HTTP/1.1 200 OK\r\nContent-Length: 62914560\r\n\r\n";
        let outcome = buffer.insert(100, header, 2);
        assert!(!outcome.oversized.is_some(), "{:?}", outcome.oversized);
        assert!(!buffer.refused);
        assert!(buffer.has_pending());
        let later = far_sequence.wrapping_add(61_000);
        let outcome = buffer.insert(later, b"GET /later HTTP/1.1\r\n\r\n", 3);
        assert!(!outcome.oversized.is_some(), "{:?}", outcome.oversized);
        assert!(!buffer.refused);
    }

    #[test]
    fn a_long_chunk_size_line_is_scanned_incrementally() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let mut message = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        message.extend(std::iter::repeat_n(b'0', 200_000));
        message.extend_from_slice(b"5\r\nhello\r\n0\r\n\r\n");
        let expected = message.len();
        let mut sequence = 100_u32;
        let mut report = ReassemblyReport::default();
        for chunk in message.chunks(1460) {
            report = buffer.insert(sequence, chunk, 1);
            sequence = sequence.wrapping_add(u32::try_from(chunk.len()).unwrap_or(u32::MAX));
        }
        let Some(PduAction::Reassembled { pdu, .. }) = report.actions.first() else {
            return;
        };
        assert_eq!(pdu.data.len(), expected);
        assert_eq!(pdu.data, message);
    }

    #[test]
    fn an_unusable_chunk_body_refuses_later_messages() {
        // An invalid chunk-size line loses the body's end, so the message
        // ends at the covered prefix and no later message boundary can be
        // found on the direction (RFC 9112 section 7.1).
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let message: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n";
        let report = buffer.insert(1000, message, 1);
        assert!(
            matches!(
                report.actions.first(),
                Some(PduAction::Standalone { data, .. }) if data.as_ref() == message
            ),
            "{:?}",
            report.actions
        );
        assert!(buffer.refused);
        assert!(!buffer.has_pending());
        let sequence = 1000_u32.saturating_add(u32::try_from(message.len()).unwrap_or(0));
        let second: &[u8] = b"GET /body HTTP/1.1\r\n\r\n";
        let report = buffer.insert(sequence, second, 2);
        assert!(
            report.actions.is_empty(),
            "the unusable direction frames no further message: {:?}",
            report.actions
        );
        assert!(buffer.refused);
        assert!(!buffer.has_pending());
    }

    #[test]
    fn an_oversized_chunked_header_skips_the_whole_message() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let mut message = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Big: ".to_vec();
        message.resize(
            message
                .len()
                .saturating_add(MAX_HEADER_BYTES)
                .saturating_add(1),
            b'A',
        );
        message.extend_from_slice(b"\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
        let small = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
        message.extend_from_slice(small);
        let mut sequence = 100_u32;
        let mut report = ReassemblyReport::default();
        for chunk in message.chunks(1460) {
            report = buffer.insert(sequence, chunk, 1);
            sequence = sequence.wrapping_add(u32::try_from(chunk.len()).unwrap_or(u32::MAX));
        }
        assert_eq!(report.oversized, Some("1 MiB header"));
        let responses: Vec<&[u8]> = report
            .actions
            .iter()
            .filter_map(|action| match action {
                PduAction::Reassembled { pdu, .. } => Some(pdu.data.as_slice()),
                PduAction::Standalone { data, .. } => Some(data.as_slice()),
                _ => None,
            })
            .collect();
        assert_eq!(responses.len(), 1, "{:?}", report.actions.len());
        assert_eq!(responses.first().copied(), Some(small.as_slice()));
    }

    #[test]
    fn an_empty_fin_that_ends_a_body_keeps_its_file_number() {
        // A two-pass recording pass renumbers frames for its read filter,
        // while annotations stay keyed by the capture's own numbers.
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let mut exchange = ConnectionExchange::default();
        let response = b"HTTP/1.1 200 OK\r\n\r\nhello";
        buffer.insert_with_file_and_fin(100, response, 1, 11, false, &mut exchange.side(1));
        let fin = 100_u32.wrapping_add(u32::try_from(response.len()).unwrap_or(u32::MAX));
        let report = buffer.insert_with_file_and_fin(fin, &[], 2, 12, true, &mut exchange.side(1));
        match report.actions.as_slice() {
            [PduAction::Reassembled { pdu, .. }] => assert_eq!(
                pdu.segments
                    .iter()
                    .map(|segment| (segment.frame, segment.file))
                    .collect::<Vec<_>>(),
                [(1, 11), (2, 12)]
            ),
            actions => unreachable!("one reassembled message: {actions:?}"),
        }
    }

    #[test]
    fn an_oversized_close_delimited_header_is_not_exported_at_fin() {
        let mut buffer = StreamBuffer::default();
        buffer.set_ulp(Ulp::Http);
        let mut message = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
        message.resize(
            message
                .len()
                .saturating_add(MAX_HEADER_BYTES)
                .saturating_add(1),
            b'A',
        );
        message.extend_from_slice(b"\r\n\r\nbody");
        let first = buffer.insert(100, &message, 1);
        assert!(!first.oversized.is_some(), "{:?}", first.oversized);
        let sequence = 100_u32.wrapping_add(u32::try_from(message.len()).unwrap_or(u32::MAX));
        let fin = buffer.insert_with_fin(sequence, &[], 2, true);
        assert_eq!(fin.oversized, Some("1 MiB header"));
        assert!(matches!(
            fin.actions.as_slice(),
            [PduAction::HttpSkipped {
                event: HttpExchangeEvent::Response {
                    status: 200,
                    answer: RequestMethod::Other,
                },
            }]
        ));
        assert!(!buffer.has_pending());
    }

    #[test]
    fn the_state_ledger_evicts_an_over_budget_reassembly() {
        let mut session = SessionState::new(4096);
        let (key, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 80);
        let chunk = vec![b'A'; 8192];
        let _ = session.insert_tls_plaintext(key, 0, 1, &chunk, false, PlaintextAlpn::Other);
        assert!(session.take_dropped(), "the state ledger accepted 8 KiB");
    }
}
