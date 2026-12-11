//! HTTP/1.x message framing for one direction's stream window.
//!
//! The framer delimits the message that starts the window: its header
//! section ends at the first empty line, with lines ended by CRLF or a bare
//! LF (RFC 9112 sections 2.1 and 2.2), and its body
//! by the length rules of section 6.3, with a chunked body read by section
//! 7.1. Every scan caches what it found, relative to the window start, so a
//! message arriving one byte per segment is still read once.

use super::{FrameLength, Ulp};
use crate::http_exchange::{MessageStart, Side};
use crate::http_syntax::{
    BodyPlan, ChunkScanner, ChunkStep, Framing, HttpFraming, MAX_HEADER_BYTES, RequestMethod,
    continuation, header_section_end, parse_start_line, probe_start,
};
use crate::state::HttpMessageFrame;

/// What the scans found in the message at the window's front.
#[derive(Debug, Default)]
pub(super) struct Http1Framer {
    /// Index of the message's first LF, once found.
    first_newline: Option<usize>,
    /// The exchange facts of the line before it, when that is a start line.
    start: Option<MessageStart>,
    /// Prefix examined for `first_newline` with no match.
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
#[derive(Debug)]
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

impl Http1Framer {
    /// Advance the scans over `window`, the covered bytes from the message's
    /// first byte.
    ///
    /// A hostile stream of one-byte segments with no newline must not make
    /// every insert rescan the whole window; each byte is examined once per
    /// message. A HEAD start line is reported to `side` as soon as it is
    /// found, because it already frames an answer.
    pub(super) fn scan(&mut self, window: &[u8], side: &mut Side<'_>) {
        let end = window.len();
        if self.first_newline.is_none() && self.newline_scan < end {
            match find_newline(window, self.newline_scan) {
                Some(newline) => {
                    self.first_newline = Some(newline);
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

    /// The exchange facts of the message's start line.
    pub(super) fn start(&self) -> Option<MessageStart> {
        self.start
    }

    /// The message's framing and exchange event, once its header section is
    /// buffered. `answer` frames a response.
    pub(super) fn message(&self, answer: RequestMethod) -> Option<HttpMessageFrame> {
        let header = self.header?;
        Some(HttpMessageFrame {
            framing: HttpFraming {
                header_len: header.end,
                body: header.framing.body_plan(answer),
            },
            exchange: self.start.map(|start| start.event(answer)),
        })
    }

    /// Whether the message's header section says where its body ends.
    ///
    /// A close-delimited response is reassembled silently until FIN; its
    /// continuation segments show no start line.
    pub(super) fn declares_body_end(&self, answer: RequestMethod) -> bool {
        self.header.is_some_and(|header| {
            matches!(
                header.framing.body_plan(answer),
                BodyPlan::Fixed(_) | BodyPlan::Chunked
            )
        })
    }

    /// The message's first line, bounded to a kilobyte.
    ///
    /// A continuation segment shows the start line even though it arrived in
    /// an earlier segment; the window supplies it.
    pub(super) fn start_line(&self, window: &[u8]) -> Vec<u8> {
        const MAX_START_LINE: usize = 1024;
        let end = self
            .first_newline
            .map_or(window.len(), |index| index.saturating_add(1))
            .min(MAX_START_LINE)
            .min(window.len());
        window.get(..end).unwrap_or_default().to_vec()
    }

    /// Where the message in `window` ends: the header section plus its
    /// content-length or chunked body. `fin_end` is the stream's end within
    /// the window, once FIN arrived.
    pub(super) fn length(
        &mut self,
        window: &[u8],
        fin_end: Option<usize>,
        answer: RequestMethod,
    ) -> FrameLength {
        let covered = window.len();
        let limit = Ulp::Http.pdu_limit();
        if self.continuation == Some(true) {
            // Bytes that cannot begin a message are a "file data"
            // continuation. A complete first line is enough; the continuation
            // consumes the rest of the available bytes.
            return FrameLength::Continuation(covered);
        }
        let Some(header) = self.header.filter(|header| header.end <= covered) else {
            // The shared header cap counts the start line as well as the
            // field lines, like the decoder. Waiting past it could never
            // produce a header the decoder accepts.
            if covered >= limit {
                // A header that never terminates cannot be resynchronised.
                return if covered > MAX_HEADER_BYTES {
                    FrameLength::FatalOversized("1 MiB header")
                } else {
                    FrameLength::FatalOversized(Ulp::Http.pdu_limit_label())
                };
            }
            return FrameLength::NeedMore;
        };
        let header_end = header.end;
        let end = self.message_end(window, header, answer, limit);
        // The stream's end, once the covered prefix reaches it; a gap before
        // it frames nothing.
        let closed = fin_end.filter(|end| covered >= *end);
        if header_end > MAX_HEADER_BYTES {
            // The decoder will not accept this header, but its framing still
            // says where the message ends. Skip the whole message; never hand
            // partial framing to the decoder.
            let skip = |length, last| FrameLength::Oversized {
                length,
                reason: "1 MiB header",
                last,
            };
            return match end {
                MessageEnd::At(end) => skip(end, false),
                // Nothing after a 2xx answer to CONNECT is a message.
                MessageEnd::Tunnel => skip(header_end, true),
                MessageEnd::Close | MessageEnd::Pending => match closed {
                    Some(end) => skip(end, false),
                    None if fin_end.is_none() && covered >= limit => {
                        FrameLength::FatalOversized("1 MiB header")
                    }
                    None => FrameLength::NeedMore,
                },
                // An end that cannot be found cannot be skipped to.
                MessageEnd::TooLarge | MessageEnd::BrokenChunks | MessageEnd::Unframed => {
                    FrameLength::FatalOversized("1 MiB header")
                }
            };
        }
        match end {
            // Only a declared length can pass the limit. Skip to its end so a
            // later message on the same connection still decodes.
            MessageEnd::At(end) if end > limit => FrameLength::Oversized {
                length: end,
                reason: Ulp::Http.pdu_limit_label(),
                last: false,
            },
            MessageEnd::At(end) => FrameLength::Complete(end),
            // The answer keeps the bytes already buffered, and neither
            // direction frames a message again.
            MessageEnd::Tunnel => FrameLength::Final(covered),
            // Reassembled silently until FIN: waiting keeps a split capture
            // and a one-segment capture identical.
            MessageEnd::Close => closed.map_or(FrameLength::NeedMore, FrameLength::Complete),
            MessageEnd::Pending => match closed {
                Some(end) => FrameLength::Complete(end),
                None if fin_end.is_none() && covered >= limit => {
                    FrameLength::FatalOversized(Ulp::Http.pdu_limit_label())
                }
                None => FrameLength::NeedMore,
            },
            MessageEnd::TooLarge => FrameLength::FatalOversized(Ulp::Http.pdu_limit_label()),
            // A broken chunked body ends at the stream's end once that is
            // known, so a split capture frames it like a one-segment one.
            MessageEnd::BrokenChunks if fin_end.is_some() => {
                closed.map_or(FrameLength::NeedMore, FrameLength::Complete)
            }
            // Otherwise the covered prefix is the message, and the direction
            // stops: no later message boundary can be found.
            MessageEnd::BrokenChunks | MessageEnd::Unframed => FrameLength::Final(covered),
        }
    }

    /// Where the framing of the message in `window` says it ends.
    fn message_end(
        &mut self,
        window: &[u8],
        header: Header,
        answer: RequestMethod,
        limit: usize,
    ) -> MessageEnd {
        match header.framing.body_plan(answer) {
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
    use super::{FrameLength, Http1Framer, MessageEnd};
    use crate::http_exchange::{ConnectionExchange, HttpExchangeEvent, MessageStart};
    use crate::http_syntax::{
        BodyPlan, HttpFraming, MAX_HEADER_BYTES, RequestMethod, header_section_end,
    };
    use crate::state::HttpMessageFrame;
    use crate::state::stream::MAX_PDU_BYTES;

    const CLIENT: usize = 0;
    const SERVER: usize = 1;

    #[test]
    fn a_message_is_framed_once_its_header_section_is_scanned() {
        let message = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let header_len = message.len() - 2;
        let mut exchange = ConnectionExchange::default();
        let mut framer = Http1Framer::default();
        // The empty line's last LF is still missing.
        let (head, _) = message.split_at(header_len - 1);
        framer.scan(head, &mut exchange.side(SERVER));
        assert_eq!(framer.start(), Some(MessageStart::Response(200)));
        assert_eq!(framer.message(RequestMethod::Other), None);
        assert!(matches!(
            framer.length(head, None, RequestMethod::Other),
            FrameLength::NeedMore
        ));
        framer.scan(message, &mut exchange.side(SERVER));
        assert_eq!(
            framer.message(RequestMethod::Head),
            Some(HttpMessageFrame {
                framing: HttpFraming {
                    header_len,
                    body: BodyPlan::Empty,
                },
                exchange: Some(HttpExchangeEvent::Response {
                    status: 200,
                    answer: RequestMethod::Head,
                }),
            })
        );
        assert!(matches!(
            framer.length(message, None, RequestMethod::Other),
            FrameLength::Complete(end) if end == message.len()
        ));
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
            framer.scan(window, &mut exchange.side(CLIENT));
            let framed = framer
                .message(RequestMethod::Other)
                .map(|frame| frame.framing);
            let expected = (end >= header_len).then_some(HttpFraming {
                header_len,
                body: BodyPlan::Empty,
            });
            assert_eq!(framed, expected, "after {end} octets");
        }
        assert!(matches!(
            framer.length(message, None, RequestMethod::Other),
            FrameLength::Complete(32)
        ));
    }

    #[test]
    fn a_head_start_line_frames_its_answer_before_the_header_completes() {
        let mut exchange = ConnectionExchange::default();
        let mut framer = Http1Framer::default();
        framer.scan(b"HEAD / HTTP/1.1\r\nHo", &mut exchange.side(CLIENT));
        assert_eq!(framer.message(RequestMethod::Other), None);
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
        let mut exchange = ConnectionExchange::default();
        let mut framer = Http1Framer::default();
        framer.scan(&answer, &mut exchange.side(SERVER));
        assert!(matches!(
            framer.length(&answer, None, RequestMethod::Connect),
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
            framer.scan(window, &mut exchange.side(CLIENT));
            let _ = framer.length(window, None, RequestMethod::Other);
        }
        assert!(matches!(
            framer.length(&message, None, RequestMethod::Other),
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
        let mut exchange = ConnectionExchange::default();
        let mut framer = Http1Framer::default();
        framer.scan(message, &mut exchange.side(SERVER));
        [None, Some(message.len())].map(|fin_end| match framer.length(message, fin_end, answer) {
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
