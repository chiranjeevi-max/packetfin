//! HTTP/1.x message framing for one direction's stream window.
//!
//! The framer delimits the message that starts the window: its header
//! section ends at the first empty line, with lines ended by CRLF or a bare
//! LF (RFC 9112 sections 2.1 and 2.2), and its body
//! by the length rules of section 6.3, with a chunked body read by section
//! 7.1. Each call first scans what arrived since the last one and caches
//! what it found, relative to the window start, so a message arriving one
//! byte per segment is still read once.

use super::{FrameLength, Ulp};
use crate::http_exchange::{HttpExchangeEvent, MessageStart, Side};
use crate::http_syntax::{
    BodyPlan, ChunkScanner, ChunkStep, Framing, HttpFraming, MAX_HEADER_BYTES, RequestMethod,
    continuation, header_section_end, parse_start_line, probe_start,
};
use crate::state::HttpMessageFrame;

/// What the scans found in the message at the window's front.
#[derive(Debug, Default)]
pub(super) struct Http1Framer {
    /// Whether the message's first line is complete, so `start` is known.
    first_line: bool,
    /// The exchange facts of that line, when it is a start line.
    start: Option<MessageStart>,
    /// Prefix examined for the first line's LF with no match.
    newline_scan: usize,
    /// Whether the message is a continuation, decided once the first line
    /// after one leading CRLF is complete.
    continuation: Option<bool>,
    /// Prefix examined for that line's LF with no match.
    continuation_scan: usize,
    /// The header section, once its empty line arrived.
    header: Option<Header>,
    /// Prefix examined for the header section's end with no match.
    header_scan: usize,
    /// Cursor of the chunked-body scan.
    chunk_parse: Option<ChunkScanner>,
    /// The chunked body's framing was already found unusable.
    ///
    /// The scanner cannot continue past an unusable size line or a boundary
    /// that is not CRLF, and the message ends when the covered prefix or the
    /// stream does. Remembering that keeps a stream being finished from
    /// rescanning the body from its first chunk on every insert.
    chunk_invalid: bool,
    /// New chunked scanners built for the message (tests only).
    #[cfg(test)]
    chunk_scans: usize,
    /// Continuation verdicts computed for the message (tests only).
    #[cfg(test)]
    continuation_probes: usize,
}

/// A complete header section.
#[derive(Clone, Copy, Debug)]
struct Header {
    /// Length of the section, its empty line included.
    end: usize,
    /// Its body-length facts.
    framing: Framing,
}

/// Where a message ends, as its framing says (RFC 9112 section 6.3).
#[derive(Clone, Copy, Debug)]
enum MessageEnd {
    /// At this offset in the window.
    At(usize),
    /// Further into a chunked body that has not fully arrived.
    Pending,
    /// At the stream's close: a response without a usable length (cases 5
    /// and 8).
    Close,
    /// After the header section: a 2xx answer to CONNECT turns the rest
    /// into tunnel bytes (case 2, RFC 9110 section 9.3.6).
    Tunnel,
    /// Past the reassembly limit.
    TooLarge,
    /// Unknowable: the chunked body broke its grammar (section 7.1).
    BrokenChunks,
    /// Unknowable: a request with an unusable length is never
    /// close-delimited (case 6).
    Unframed,
}

/// A message whose header section is buffered, as the framer reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FramedMessage {
    pub(super) framing: HttpFraming,
    /// What the message would do to its exchange: none when its first line
    /// is not a start line.
    pub(super) event: Option<HttpExchangeEvent>,
}

impl FramedMessage {
    /// Apply the complete message to `side`, keeping the event that still
    /// counts: a request its peer already answered does not.
    pub(super) fn complete(self, side: &mut Side<'_>) -> HttpMessageFrame {
        HttpMessageFrame {
            framing: self.framing,
            exchange: self.event.and_then(|event| side.complete(event)),
        }
    }
}

/// What the framer found at the front of a window.
enum Delimited {
    /// Bytes that cannot begin a message.
    Continuation,
    /// A message whose header section has not ended.
    Unterminated,
    /// A message whose header section ends at `header_end`.
    Message {
        end: MessageEnd,
        header_end: usize,
        message: FramedMessage,
    },
}

/// Where the stream's end stands against the covered window, as the segment
/// being inserted shows it: only a segment that carries FIN places the end.
#[derive(Clone, Copy, Debug)]
enum StreamEnd {
    /// The segment carries FIN, and the covered prefix reaches it at this
    /// offset.
    Reached(usize),
    /// The segment carries FIN, but bytes before it are still missing. The
    /// segment that later fills them carries no FIN, so the end then reads
    /// as [`Self::Open`].
    Unreached,
    /// The segment carries no FIN, and the window can still grow.
    Open,
    /// The segment carries no FIN, and the window already holds the
    /// reassembly limit.
    Full,
}

impl StreamEnd {
    fn of(covered: usize, fin_end: Option<usize>, limit: usize) -> Self {
        match fin_end {
            Some(end) if covered >= end => Self::Reached(end),
            Some(_) => Self::Unreached,
            None if covered >= limit => Self::Full,
            None => Self::Open,
        }
    }
}

impl Http1Framer {
    /// Delimit the message `side` sends at the front of `window`, the covered
    /// bytes from its first byte: where it ends, and its framing and exchange
    /// event once its header section is buffered. `fin_end` is the stream's
    /// end within the window, once FIN arrived.
    pub(super) fn frame(
        &mut self,
        window: &[u8],
        fin_end: Option<usize>,
        side: &mut Side<'_>,
    ) -> (FrameLength, Option<FramedMessage>) {
        let covered = window.len();
        match self.delimit(window, side) {
            // Bytes that cannot begin a message are a "file data"
            // continuation. A complete first line is enough; the continuation
            // consumes the rest of the available bytes.
            Delimited::Continuation => (FrameLength::Continuation(covered), None),
            Delimited::Unterminated => (unterminated(covered), None),
            Delimited::Message {
                end,
                header_end,
                message,
            } => {
                let stream = StreamEnd::of(covered, fin_end, Ulp::Http.pdu_limit());
                (length(end, header_end, stream, covered), Some(message))
            }
        }
    }

    /// The message at the front of `window`, which ends at the stream's FIN,
    /// that a FIN arriving without data ends: one whose framing ends it at the
    /// close, which only a response's can (RFC 9112 section 6.3 cases 5 and
    /// 8). Any other message keeps waiting for bytes, as in the expected
    /// output.
    pub(super) fn frame_at_close(
        &mut self,
        window: &[u8],
        side: &mut Side<'_>,
    ) -> Option<(FrameLength, FramedMessage)> {
        let covered = window.len();
        match self.delimit(window, side) {
            Delimited::Message {
                end: end @ MessageEnd::Close,
                header_end,
                message,
            } => {
                let stream = StreamEnd::Reached(covered);
                Some((length(end, header_end, stream, covered), message))
            }
            _ => None,
        }
    }

    /// What the scans find at the front of `window`.
    fn delimit(&mut self, window: &[u8], side: &mut Side<'_>) -> Delimited {
        self.scan(window, side);
        if self.continuation == Some(true) {
            return Delimited::Continuation;
        }
        // A window cut at the stream's FIN can end inside a header section
        // found before the cut.
        let Some(header) = self.header.filter(|header| header.end <= window.len()) else {
            return Delimited::Unterminated;
        };
        let answer = side.answer();
        let plan = header.framing.body_plan(answer);
        Delimited::Message {
            end: self.message_end(window, header, plan, Ulp::Http.pdu_limit()),
            header_end: header.end,
            message: FramedMessage {
                framing: HttpFraming {
                    header_len: header.end,
                    body: plan,
                },
                event: self.start.map(|start| start.event(answer)),
            },
        }
    }

    /// Advance the scans over `window`.
    ///
    /// A hostile stream of one-byte segments with no newline must not make
    /// every insert rescan the whole window; each byte is examined once per
    /// message. A HEAD start line is reported to `side` as soon as it is
    /// found, because it already frames an answer.
    fn scan(&mut self, window: &[u8], side: &mut Side<'_>) {
        let end = window.len();
        if !self.first_line && self.newline_scan < end {
            match find_newline(window, self.newline_scan) {
                Some(newline) => {
                    self.first_line = true;
                    self.start = window.get(..newline).and_then(|line| {
                        let line = line.strip_suffix(b"\r").unwrap_or(line);
                        parse_start_line(line).as_ref().map(MessageStart::of)
                    });
                    if self.start == Some(MessageStart::Request(RequestMethod::Head)) {
                        side.start_head();
                    }
                }
                None => self.newline_scan = end,
            }
        }
        // The verdict depends only on the bytes up to that line's LF, which
        // never change for this message, so the line is parsed once.
        if self.continuation.is_none() {
            let start = self.continuation_scan.max(probe_start(window));
            if start < end {
                match find_newline(window, start) {
                    Some(newline) => {
                        #[cfg(test)]
                        {
                            self.continuation_probes = self.continuation_probes.saturating_add(1);
                        }
                        self.continuation = Some(continuation(window, Some(newline)).is_some());
                    }
                    None => self.continuation_scan = end,
                }
            }
        }
        if self.header.is_none() && self.header_scan < end {
            // The empty line ends at most two octets past the LF before it,
            // so rescan the last two in case an insert split them.
            let start = self.header_scan.saturating_sub(2);
            match window.get(start..).and_then(header_section_end) {
                Some(length) => {
                    let end = start.saturating_add(length);
                    self.header = window.get(..end).map(|block| Header {
                        end,
                        framing: Framing::of_block(block),
                    });
                }
                None => self.header_scan = end,
            }
        }
    }

    /// Where the framing of the message in `window` says it ends.
    fn message_end(
        &mut self,
        window: &[u8],
        header: Header,
        plan: BodyPlan,
        limit: usize,
    ) -> MessageEnd {
        match plan {
            BodyPlan::Empty => MessageEnd::At(header.end),
            BodyPlan::Fixed(length) => MessageEnd::At(header.end.saturating_add(length)),
            BodyPlan::Chunked => self.chunked_body_end(window, header.end, limit),
            BodyPlan::Tunnel => MessageEnd::Tunnel,
            BodyPlan::InvalidLength if !header.framing.response => MessageEnd::Unframed,
            BodyPlan::CloseDelimited | BodyPlan::InvalidLength => MessageEnd::Close,
        }
    }

    /// Parse and cache one chunked body incrementally.
    ///
    /// The cursor and the pending chunk size survive between inserts, so each
    /// chunk line is parsed once. Only the covered `window` is trusted; a gap
    /// leaves the cursor at the incomplete construct.
    fn chunked_body_end(&mut self, window: &[u8], header_end: usize, limit: usize) -> MessageEnd {
        if self.chunk_invalid {
            // The body already failed its grammar; its end still depends on the
            // covered prefix or the stream end, and rescanning the chunks could
            // not produce a different answer.
            return MessageEnd::BrokenChunks;
        }
        let mut scanner = match self.chunk_parse {
            Some(scanner) => scanner,
            None => {
                #[cfg(test)]
                {
                    self.chunk_scans = self.chunk_scans.saturating_add(1);
                }
                ChunkScanner::new(header_end)
            }
        };
        loop {
            match scanner.step(window, window.len()) {
                ChunkStep::Data { boundary_ok, .. } => {
                    if !boundary_ok {
                        // RFC 9112 section 7.1 requires CRLF; a message that
                        // breaks the chunk framing cannot be delimited, so the
                        // available prefix completes it.
                        self.chunk_parse = None;
                        self.chunk_invalid = true;
                        return MessageEnd::BrokenChunks;
                    }
                }
                ChunkStep::Last | ChunkStep::Trailer { .. } => {}
                ChunkStep::TrailerEnd { end, .. } => {
                    self.chunk_parse = None;
                    return if end > limit {
                        MessageEnd::TooLarge
                    } else {
                        MessageEnd::At(end)
                    };
                }
                ChunkStep::Incomplete {
                    pending, restart, ..
                } => {
                    // A declared chunk that cannot fit the reassembly limit is
                    // refused before its bytes are buffered.
                    let over = pending.is_some_and(|pending| {
                        pending.data.saturating_add(pending.size).saturating_add(2) > limit
                    }) || restart > limit;
                    if over {
                        self.chunk_parse = None;
                        return MessageEnd::TooLarge;
                    }
                    self.chunk_parse = Some(scanner);
                    return MessageEnd::Pending;
                }
                ChunkStep::Invalid { .. } => {
                    self.chunk_parse = None;
                    self.chunk_invalid = true;
                    return MessageEnd::BrokenChunks;
                }
            }
        }
    }
}

/// A message's first line, bounded to a kilobyte.
///
/// A continuation segment shows the start line even though it arrived in an
/// earlier segment; the window supplies it.
pub(super) fn start_line(window: &[u8]) -> Vec<u8> {
    const MAX_START_LINE: usize = 1024;
    let prefix = window.get(..MAX_START_LINE).unwrap_or(window);
    let end = find_newline(prefix, 0).map_or(prefix.len(), |newline| newline.saturating_add(1));
    prefix.get(..end).unwrap_or_default().to_vec()
}

/// How the reassembler takes a message whose header section ends at
/// `header_end`, where its framing puts the end and where the stream's end
/// stands. `covered` is the window's length.
fn length(end: MessageEnd, header_end: usize, stream: StreamEnd, covered: usize) -> FrameLength {
    if header_end > MAX_HEADER_BYTES {
        // The decoder will not accept this header, but its framing still says
        // where the message ends. Skip the whole message; never hand partial
        // framing to the decoder.
        let skip = |length, last| FrameLength::Oversized {
            length,
            reason: "1 MiB header",
            last,
        };
        return match (end, stream) {
            (MessageEnd::At(end), _) => skip(end, false),
            // Nothing after a 2xx answer to CONNECT is a message.
            (MessageEnd::Tunnel, _) => skip(header_end, true),
            (MessageEnd::Close | MessageEnd::Pending, StreamEnd::Reached(end)) => skip(end, false),
            (MessageEnd::Close | MessageEnd::Pending, StreamEnd::Unreached | StreamEnd::Open) => {
                FrameLength::NeedMore
            }
            // An end that cannot be found cannot be skipped to.
            (MessageEnd::Close | MessageEnd::Pending, StreamEnd::Full)
            | (MessageEnd::TooLarge | MessageEnd::BrokenChunks | MessageEnd::Unframed, _) => {
                FrameLength::FatalOversized("1 MiB header")
            }
        };
    }
    let label = Ulp::Http.pdu_limit_label();
    match (end, stream) {
        // Only a declared length can pass the limit. Skip to its end so a
        // later message on the same connection still decodes.
        (MessageEnd::At(end), _) if end > Ulp::Http.pdu_limit() => FrameLength::Oversized {
            length: end,
            reason: label,
            last: false,
        },
        (MessageEnd::At(end), _) => FrameLength::Complete(end),
        // The answer keeps the bytes already buffered, and neither direction
        // frames a message again.
        (MessageEnd::Tunnel, _) => FrameLength::Final(covered),
        (
            MessageEnd::Close | MessageEnd::Pending | MessageEnd::BrokenChunks,
            StreamEnd::Reached(end),
        ) => FrameLength::Complete(end),
        // Reassembled silently until FIN, even at the limit: waiting keeps a
        // split capture and a one-segment capture identical, and the window
        // bound skips a body that outgrows it.
        (MessageEnd::Close, _) => FrameLength::NeedMore,
        (MessageEnd::Pending, StreamEnd::Unreached | StreamEnd::Open) => FrameLength::NeedMore,
        (MessageEnd::Pending, StreamEnd::Full) | (MessageEnd::TooLarge, _) => {
            FrameLength::FatalOversized(label)
        }
        // A broken chunked body waits for the bytes before a FIN it has seen.
        (MessageEnd::BrokenChunks, StreamEnd::Unreached) => FrameLength::NeedMore,
        // Otherwise the covered prefix is the message, and the direction
        // stops: no later message boundary can be found.
        (MessageEnd::BrokenChunks, StreamEnd::Open | StreamEnd::Full)
        | (MessageEnd::Unframed, _) => FrameLength::Final(covered),
    }
}

/// How the reassembler takes a message whose header section has not ended in
/// the `covered` window.
///
/// The shared header cap counts the start line as well as the field lines,
/// like the decoder, so waiting past it could never produce a header the
/// decoder accepts; the window waits up to the reassembly limit, and a header
/// that has not ended by then cannot be resynchronised.
fn unterminated(covered: usize) -> FrameLength {
    const _: () = assert!(
        MAX_HEADER_BYTES < super::MAX_HTTP_MESSAGE_BYTES,
        "a window at the limit holds more than the header cap"
    );
    if covered >= Ulp::Http.pdu_limit() {
        FrameLength::FatalOversized("1 MiB header")
    } else {
        FrameLength::NeedMore
    }
}

/// The index of the first LF in `window` at or after `start`.
fn find_newline(window: &[u8], start: usize) -> Option<usize> {
    window
        .get(start..)?
        .iter()
        .position(|byte| *byte == b'\n')
        .map(|index| start.saturating_add(index))
}

#[cfg(test)]
mod tests {
    use super::{FrameLength, FramedMessage, Http1Framer, MessageEnd, start_line};
    use crate::http_exchange::{ConnectionExchange, HttpExchangeEvent};
    use crate::http_syntax::{
        BodyPlan, HttpFraming, MAX_HEADER_BYTES, RequestMethod, header_section_end,
    };
    use crate::state::stream::MAX_PDU_BYTES;

    const CLIENT: usize = 0;
    const SERVER: usize = 1;

    /// A connection whose client sent one request with the method `answer`.
    fn answering(answer: RequestMethod) -> ConnectionExchange {
        let mut exchange = ConnectionExchange::default();
        exchange
            .side(CLIENT)
            .complete(HttpExchangeEvent::Request(answer));
        exchange
    }

    #[test]
    fn a_message_is_framed_without_a_prior_scan() {
        let message = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let header_len = message.len() - 2;
        // The empty line's last LF is still missing.
        let (head, _) = message.split_at(header_len - 1);
        let mut exchange = answering(RequestMethod::Other);
        let (length, framed) = Http1Framer::default().frame(head, None, &mut exchange.side(SERVER));
        assert!(matches!(length, FrameLength::NeedMore));
        assert_eq!(framed, None);
        for answer in [RequestMethod::Other, RequestMethod::Head] {
            let mut exchange = answering(answer);
            let mut framer = Http1Framer::default();
            let (length, framed) = framer.frame(message, None, &mut exchange.side(SERVER));
            let (end, body) = match answer {
                RequestMethod::Head => (header_len, BodyPlan::Empty),
                _ => (message.len(), BodyPlan::Fixed(2)),
            };
            assert!(matches!(length, FrameLength::Complete(at) if at == end));
            assert_eq!(
                framed,
                Some(FramedMessage {
                    framing: HttpFraming { header_len, body },
                    event: Some(HttpExchangeEvent::Response {
                        status: 200,
                        answer
                    }),
                })
            );
        }
    }

    #[test]
    fn a_continuation_carries_no_framing() {
        // Bytes whose first line is no start line are file data, even when an
        // empty line later in them would end a header section.
        let data = b"junk line\r\n\r\nmore";
        let mut exchange = answering(RequestMethod::Other);
        let mut framer = Http1Framer::default();
        let (length, framed) = framer.frame(data, None, &mut exchange.side(SERVER));
        assert!(matches!(length, FrameLength::Continuation(end) if end == data.len()));
        assert_eq!(framed, None);
    }

    #[test]
    fn the_start_line_is_read_from_the_window_alone() {
        assert_eq!(
            start_line(b"HTTP/1.1 200 OK\r\nA: b\r\n"),
            b"HTTP/1.1 200 OK\r\n"
        );
        assert_eq!(start_line(b"GET / HTTP/1.1"), b"GET / HTTP/1.1");
        let mut long = b"GET /".to_vec();
        long.resize(4096, b'a');
        long.extend_from_slice(b" HTTP/1.1\r\n");
        assert_eq!(start_line(&long), long.get(..1024).unwrap_or_default());
        long.truncate(1023);
        long.push(b'\n');
        assert_eq!(start_line(&long).len(), 1024);
    }

    #[test]
    fn a_bare_lf_empty_line_split_across_scans_ends_the_header() {
        // The empty line may be a bare LF (RFC 9112 section 2.2). Scanning
        // one more octet at a time splits it, and the LF before it, at every
        // position.
        let message = b"HEAD /mixed HTTP/1.1\r\nHost: h\n\r\nX-After: y\r\n\r\n";
        let header_len = 32;
        let mut exchange = ConnectionExchange::default();
        let mut framer = Http1Framer::default();
        for end in 1..=message.len() {
            let window = message.get(..end).unwrap_or_default();
            let (_, framed) = framer.frame(window, None, &mut exchange.side(CLIENT));
            let framed = framed.map(|frame| frame.framing);
            let expected = (end >= header_len).then_some(HttpFraming {
                header_len,
                body: BodyPlan::Empty,
            });
            assert_eq!(framed, expected, "after {end} octets");
        }
        assert!(matches!(
            framer.frame(message, None, &mut exchange.side(CLIENT)).0,
            FrameLength::Complete(32)
        ));
    }

    #[test]
    fn a_head_start_line_frames_its_answer_before_the_header_completes() {
        let mut exchange = ConnectionExchange::default();
        let mut framer = Http1Framer::default();
        let head = b"HEAD / HTTP/1.1\r\nHo";
        let (_, framed) = framer.frame(head, None, &mut exchange.side(CLIENT));
        assert_eq!(framed, None);
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
    }

    #[test]
    fn a_tunnel_answer_over_the_header_cap_is_skipped_as_the_last_message() {
        // Nothing after a 2xx answer to CONNECT is a message (RFC 9110
        // section 9.3.6), so its oversized header is skipped and ends the
        // direction.
        let mut answer = b"HTTP/1.1 200 Connection established\r\nX-Pad: ".to_vec();
        answer.resize(answer.len().saturating_add(MAX_HEADER_BYTES), b'a');
        answer.extend_from_slice(b"\r\n\r\n");
        let mut exchange = answering(RequestMethod::Connect);
        let mut framer = Http1Framer::default();
        assert!(matches!(
            framer.frame(&answer, None, &mut exchange.side(SERVER)).0,
            FrameLength::Oversized {
                length,
                reason: "1 MiB header",
                last: true,
            } if length == answer.len()
        ));
    }

    #[test]
    fn a_long_first_line_is_judged_once() {
        // Whether the window is a continuation depends only on its first
        // line, so a hostile line arriving one octet per segment must not be
        // parsed again on every insert.
        let mut message = b"GET /".to_vec();
        message.resize(4096, b'a');
        message.extend_from_slice(b" HTTP/1.1\r\nHost: h\r\n\r\n");
        let mut exchange = ConnectionExchange::default();
        let mut framer = Http1Framer::default();
        for end in 1..=message.len() {
            let window = message.get(..end).unwrap_or_default();
            let _ = framer.frame(window, None, &mut exchange.side(CLIENT));
        }
        assert!(matches!(
            framer.frame(&message, None, &mut exchange.side(CLIENT)).0,
            FrameLength::Complete(end) if end == message.len()
        ));
        assert_eq!(
            framer.continuation_probes, 1,
            "the first line was judged again"
        );
    }

    /// `head`, its header padded past the cap when `oversized`, the empty
    /// line and `body`; with the header's length.
    fn message(head: &[u8], body: &[u8], oversized: bool) -> (Vec<u8>, usize) {
        let mut message = head.to_vec();
        if oversized {
            message.extend_from_slice(b"X-Pad: ");
            message.resize(message.len().saturating_add(MAX_HEADER_BYTES), b'a');
            message.extend_from_slice(b"\r\n");
        }
        message.extend_from_slice(b"\r\n");
        let header_len = message.len();
        message.extend_from_slice(body);
        (message, header_len)
    }

    /// How the framer hands on `message` before and after the stream's FIN
    /// at its end.
    fn outcomes(message: &[u8], answer: RequestMethod) -> [String; 2] {
        let mut exchange = answering(answer);
        let mut framer = Http1Framer::default();
        [None, Some(message.len())].map(|fin_end| {
            match framer.frame(message, fin_end, &mut exchange.side(SERVER)).0 {
                FrameLength::NeedMore => "need more".to_string(),
                FrameLength::Complete(end) => format!("complete at {end}"),
                FrameLength::Final(end) => format!("final at {end}"),
                FrameLength::Continuation(end) => format!("continuation to {end}"),
                FrameLength::Invalid(reason) => format!("invalid: {reason}"),
                FrameLength::Oversized {
                    length,
                    reason,
                    last,
                } => {
                    format!(
                        "skip {length}: {reason}{}",
                        if last { ", last" } else { "" }
                    )
                }
                FrameLength::FatalOversized(reason) => format!("fatal: {reason}"),
            }
        })
    }

    #[test]
    fn a_header_over_the_cap_skips_only_to_an_end_it_can_find() {
        // The decoder never sees a header over the cap, so its message is
        // skipped to the end its framing gives, and a message whose end
        // cannot be found stops the direction. Under the cap the decoder
        // gets the covered bytes instead.
        let need = || "need more".to_string();
        let other = RequestMethod::Other;
        let close = b"HTTP/1.1 200 OK\r\n";
        let (small, _) = message(close, b"tail", false);
        assert_eq!(
            outcomes(&small, other),
            [need(), format!("complete at {}", small.len())]
        );
        let (big, _) = message(close, b"tail", true);
        let skip = format!("skip {}: 1 MiB header", big.len());
        assert_eq!(outcomes(&big, other), [need(), skip]);

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n";
        let (small, _) = message(chunked, b"5\r\nhelloXX", false);
        let end = small.len();
        let expected = [format!("final at {end}"), format!("complete at {end}")];
        assert_eq!(outcomes(&small, other), expected);
        let unframed = b"POST / HTTP/1.1\r\nContent-Length: x\r\n";
        let (small, _) = message(unframed, b"tail", false);
        let end = small.len();
        assert_eq!(
            outcomes(&small, other),
            [format!("final at {end}"), format!("final at {end}")]
        );
        let fatal = || "fatal: 1 MiB header".to_string();
        for (head, body) in [(&chunked[..], &b"5\r\nhelloXX"[..]), (unframed, b"tail")] {
            let (big, _) = message(head, body, true);
            assert_eq!(outcomes(&big, other), [fatal(), fatal()]);
        }

        let (small, _) = message(close, b"tunnel", false);
        let [open, _] = outcomes(&small, RequestMethod::Connect);
        assert_eq!(open, format!("final at {}", small.len()));
        let (big, header_len) = message(close, b"tunnel", true);
        let [open, _] = outcomes(&big, RequestMethod::Connect);
        assert_eq!(open, format!("skip {header_len}: 1 MiB header, last"));

        let fixed = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n";
        let (small, header_len) = message(fixed, b"okXX", false);
        let [open, _] = outcomes(&small, other);
        assert_eq!(open, format!("complete at {}", header_len + 2));
        let (big, header_len) = message(fixed, b"okXX", true);
        let [open, _] = outcomes(&big, other);
        assert_eq!(open, format!("skip {}: 1 MiB header", header_len + 2));
    }

    #[test]
    fn a_fin_without_data_ends_only_a_close_delimited_response() {
        // RFC 9112 section 6.3 cases 5 and 8 end a response at the close;
        // a message that declared another end keeps waiting.
        let at_close = |message: &[u8], answer| {
            let mut exchange = answering(answer);
            let mut framer = Http1Framer::default();
            framer
                .frame_at_close(message, &mut exchange.side(SERVER))
                .map(|(length, _)| match length {
                    FrameLength::Complete(end) => format!("complete at {end}"),
                    FrameLength::Oversized { length, reason, .. } => {
                        format!("skip {length}: {reason}")
                    }
                    _ => "other".to_string(),
                })
        };
        let other = RequestMethod::Other;
        let close = b"HTTP/1.1 200 OK\r\n\r\nhello";
        assert_eq!(at_close(close, other), Some("complete at 24".to_string()));
        let unusable = b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\nhi";
        assert_eq!(
            at_close(unusable, other),
            Some("complete at 40".to_string())
        );
        let (big, _) = message(b"HTTP/1.1 200 OK\r\n", b"tail", true);
        let skip = format!("skip {}: 1 MiB header", big.len());
        assert_eq!(at_close(&big, other), Some(skip));
        for waiting in [
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhel",
            b"HTTP/1.1 200 OK\r\nContent-Le",
            b"POST / HTTP/1.1\r\nContent-Length: x\r\n\r\nhi",
            b"HTTP/1.1 abc OK\r\n\r\nhello",
        ] {
            assert_eq!(at_close(waiting, other), None, "{waiting:?}");
        }
    }

    #[test]
    fn an_unusable_chunk_body_is_not_scanned_again() {
        // Once the chunk grammar fails, the message can only end at the
        // covered prefix or at the stream close; rescanning the body from its
        // first chunk on every later insert would be quadratic on a hostile
        // stream.
        let mut message = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        message.extend_from_slice(b"1\r\naXX");
        let header_end = header_section_end(&message).unwrap_or_default();
        let mut framer = Http1Framer::default();
        assert!(matches!(
            framer.chunked_body_end(&message, header_end, MAX_PDU_BYTES),
            MessageEnd::BrokenChunks
        ));
        assert_eq!(framer.chunk_scans, 1, "the body must be scanned once");
        // A later call for the same message reuses the failed result.
        assert!(matches!(
            framer.chunked_body_end(&message, header_end, MAX_PDU_BYTES),
            MessageEnd::BrokenChunks
        ));
        assert_eq!(framer.chunk_scans, 1, "the body was scanned again");
    }
}
