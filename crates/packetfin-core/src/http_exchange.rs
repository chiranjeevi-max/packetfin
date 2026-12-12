//! HTTP/1.x request and response pairing.
//!
//! An exchange is a request and the responses that answer it on one
//! connection: any informational (1xx) responses, then the final response
//! that completes it (RFC 9110 section 15.2). The stream framer, the decoder
//! and the follow tap pair each response with the request it answers. That
//! request's method frames the response: HEAD and CONNECT change where its
//! body ends (RFC 9112 section 6.3). [`ConnectionExchange`] is the framer's
//! view: it answers pipelined requests in the order they were sent, and also
//! covers a HEAD answered before its own header section completes.

use std::collections::VecDeque;

use crate::http_syntax::{RequestMethod, StartLine};

/// Most unanswered requests one direction keeps whose method changes how
/// their answers are framed: HEAD and CONNECT (RFC 9112 section 6.3).
///
/// Every other request is only counted. A HEAD or CONNECT past this many is
/// counted too, and its answer is framed like an answer to a request never
/// seen, by its own header fields alone.
pub(crate) const MAX_FRAMING_REQUESTS: usize = 64;

/// Whether a response completes its exchange.
///
/// An informational (1xx) response does not (RFC 9110 section 15.2), and
/// neither does a status below 100, which RFC 9110 section 15 gives no
/// class: the request stays outstanding, as in the expected output.
fn is_final(status: u32) -> bool {
    status >= 200
}

/// What a message's start line says about its exchange (RFC 9112 section 3).
///
/// A start line is read before the method of the request a response answers
/// is known; [`MessageStart::event`] adds it once the message completes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MessageStart {
    /// A request with this method.
    Request(RequestMethod),
    /// A response with this status code.
    Response(u32),
}

impl MessageStart {
    pub(crate) fn of(line: &StartLine<'_>) -> Self {
        match line {
            StartLine::Request { method, .. } => Self::Request(RequestMethod::of(method)),
            StartLine::Response { code, .. } => Self::Response(*code),
        }
    }

    /// The event this message completes. `answer` is the method of the
    /// request a response answers; a request ignores it.
    pub(crate) fn event(self, answer: RequestMethod) -> HttpExchangeEvent {
        match self {
            Self::Request(request) => HttpExchangeEvent::Request(request),
            Self::Response(status) => HttpExchangeEvent::Response { status, answer },
        }
    }
}

/// What one complete message did to its exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HttpExchangeEvent {
    /// A request with this method.
    Request(RequestMethod),
    /// A response, framed as the answer to a request with the method
    /// `answer`.
    Response { status: u32, answer: RequestMethod },
}

impl HttpExchangeEvent {
    /// A successful CONNECT made the connection a tunnel (RFC 9110 section
    /// 9.3.6).
    pub(crate) fn opens_tunnel(self) -> bool {
        matches!(self, Self::Response { status, answer } if answer.opens_tunnel(status))
    }
}

/// The one outstanding request the decoder links a conversation's next
/// response to: a later request replaces it.
///
/// The caller supplies the metadata that links a response to its request.
#[derive(Clone, Debug)]
pub(crate) struct PendingRequest<T> {
    pending: Option<(RequestMethod, T)>,
}

impl<T> Default for PendingRequest<T> {
    fn default() -> Self {
        Self { pending: None }
    }
}

impl<T> PendingRequest<T> {
    pub(crate) fn answer(&self) -> RequestMethod {
        self.pending
            .as_ref()
            .map_or(RequestMethod::Other, |(answer, _)| *answer)
    }

    /// Whether a request still waits for its final response.
    pub(crate) fn is_outstanding(&self) -> bool {
        self.pending.is_some()
    }

    pub(crate) fn metadata(&self) -> Option<&T> {
        self.pending.as_ref().map(|(_, metadata)| metadata)
    }

    fn respond(&mut self, status: u32) -> Option<T>
    where
        T: Clone,
    {
        // A response that is not final leaves the request outstanding (RFC
        // 9112 section 9.2). The first final response consumes it.
        if is_final(status) {
            self.pending.take().map(|(_, metadata)| metadata)
        } else {
            self.metadata().cloned()
        }
    }

    /// Apply one complete message to this slot.
    ///
    /// A request becomes the outstanding one with the metadata `request`
    /// builds; a response returns the metadata of the request it answers.
    pub(crate) fn apply(
        &mut self,
        event: HttpExchangeEvent,
        request: impl FnOnce() -> T,
    ) -> Option<T>
    where
        T: Clone,
    {
        match event {
            HttpExchangeEvent::Request(answer) => {
                self.pending = Some((answer, request()));
                None
            }
            HttpExchangeEvent::Response { status, .. } => self.respond(status),
        }
    }
}

/// The HTTP/1.x exchange of one connection, as its stream framer sees it.
///
/// A response one direction sends answers the oldest request its peer sent
/// that no final response has answered yet (RFC 9112 sections 9.2 and
/// 9.3.2), and that request's method frames the response. A HEAD can be
/// answered before its own header section has arrived, so a HEAD start line
/// already frames an answer that arrives first; the request it opens is then
/// no longer outstanding when it completes.
#[derive(Clone, Debug, Default)]
pub(crate) struct ConnectionExchange {
    /// What each direction sent, indexed by that direction.
    senders: [Sender; 2],
    /// A 2xx answer to CONNECT made the connection a tunnel (RFC 9110
    /// section 9.3.6).
    tunnel: bool,
}

/// One direction's requests.
#[derive(Clone, Debug, Default)]
struct Sender {
    /// How many complete requests it has sent for its peer to answer in
    /// order (RFC 9112 section 9.2).
    sent: u64,
    /// How many of them a final response has answered.
    answered: u64,
    /// The unanswered HEAD and CONNECT requests, oldest first, each with its
    /// position among the requests sent.
    framing: VecDeque<(u64, RequestMethod)>,
    /// The HEAD start line at its front, if that message is incomplete.
    head: HeadStart,
    /// The method of the request at its front whose body is being skipped.
    skipped: Option<RequestMethod>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum HeadStart {
    #[default]
    None,
    /// No final response has answered it yet.
    Waiting,
    /// A final response already answered it.
    Answered,
}

impl ConnectionExchange {
    /// The exchange as seen from `direction`.
    pub(crate) fn side(&mut self, direction: usize) -> Side<'_> {
        Side {
            exchange: self,
            direction: direction.min(1),
        }
    }

    pub(crate) fn tunnel(&self) -> bool {
        self.tunnel
    }

    /// Heap the request queues hold, for the state budget.
    pub(crate) fn heap_bytes(&self) -> usize {
        self.senders
            .iter()
            .map(|sender| sender.framing.capacity())
            .sum::<usize>()
            .saturating_mul(size_of::<(u64, RequestMethod)>())
    }

    fn sender(&self, direction: usize) -> &Sender {
        let [first, second] = &self.senders;
        if direction == 0 { first } else { second }
    }

    fn sender_mut(&mut self, direction: usize) -> &mut Sender {
        let [first, second] = &mut self.senders;
        if direction == 0 { first } else { second }
    }
}

/// One direction of a [`ConnectionExchange`]: the messages it sends and the
/// responses it frames.
pub(crate) struct Side<'a> {
    exchange: &'a mut ConnectionExchange,
    direction: usize,
}

impl Side<'_> {
    /// The method of the request that this side's next response answers.
    pub(crate) fn answer(&self) -> RequestMethod {
        let peer = self.exchange.sender(self.direction ^ 1);
        if peer.answered < peer.sent {
            return match peer.framing.front() {
                Some(&(position, answer)) if position == peer.answered => answer,
                _ => RequestMethod::Other,
            };
        }
        if peer.head == HeadStart::Waiting {
            RequestMethod::Head
        } else {
            RequestMethod::Other
        }
    }

    /// This side's front message opens with a HEAD start line. The framer
    /// reports each start line once, before any answer it frames.
    pub(crate) fn start_head(&mut self) {
        self.exchange.sender_mut(self.direction).head = HeadStart::Waiting;
    }

    /// Apply a complete message this side sent, returning the event that
    /// still counts: a request its peer already answered does not.
    pub(crate) fn complete(&mut self, event: HttpExchangeEvent) -> Option<HttpExchangeEvent> {
        match event {
            HttpExchangeEvent::Request(answer) => {
                let sender = self.exchange.sender_mut(self.direction);
                if std::mem::take(&mut sender.head) == HeadStart::Answered {
                    return None;
                }
                if answer != RequestMethod::Other && sender.framing.len() < MAX_FRAMING_REQUESTS {
                    sender.framing.push_back((sender.sent, answer));
                }
                sender.sent = sender.sent.saturating_add(1);
            }
            HttpExchangeEvent::Response { status, answer } => {
                // A response that is not final leaves its request outstanding
                // (RFC 9112 section 9.2); the first final one consumes it.
                let peer = self.exchange.sender_mut(self.direction ^ 1);
                if is_final(status) {
                    if peer.answered < peer.sent {
                        let answered = peer.answered;
                        let _ = peer
                            .framing
                            .pop_front_if(|(position, _)| *position == answered);
                        peer.answered = answered.saturating_add(1);
                    } else if answer == RequestMethod::Head && peer.head == HeadStart::Waiting {
                        peer.head = HeadStart::Answered;
                    }
                }
                self.exchange.tunnel |= answer.opens_tunnel(status);
            }
        }
        Some(event)
    }

    /// This side skips its front message without framing its body. `event`
    /// is what the message does to its exchange, if its start line was read;
    /// the event returned is the one that counts now.
    ///
    /// Responses answer requests in order (RFC 9112 section 9.3.2), so a
    /// skipped response settles its request at once, before one pipelined
    /// behind it arrives. A request is outstanding only once its end arrives,
    /// at [`Self::skip_ended`], so one sent before it still frames its answer
    /// until then.
    pub(crate) fn skip(&mut self, event: Option<HttpExchangeEvent>) -> Option<HttpExchangeEvent> {
        match event {
            Some(HttpExchangeEvent::Request(answer)) => {
                self.exchange.sender_mut(self.direction).skipped = Some(answer);
                None
            }
            Some(response) => self.complete(response),
            None => {
                self.abandon();
                None
            }
        }
    }

    /// The message this side skipped has ended, returning the event that
    /// counts now: a skipped request becomes outstanding.
    pub(crate) fn skip_ended(&mut self) -> Option<HttpExchangeEvent> {
        let answer = self.exchange.sender_mut(self.direction).skipped.take()?;
        self.complete(HttpExchangeEvent::Request(answer))
    }

    /// This side dropped its front message without completing it.
    pub(crate) fn abandon(&mut self) {
        let sender = self.exchange.sender_mut(self.direction);
        sender.head = HeadStart::None;
        sender.skipped = None;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ConnectionExchange, HttpExchangeEvent, MAX_FRAMING_REQUESTS, MessageStart, PendingRequest,
    };
    use crate::http_syntax::{RequestMethod, parse_start_line};

    const CLIENT: usize = 0;
    const SERVER: usize = 1;

    fn request(answer: RequestMethod) -> HttpExchangeEvent {
        HttpExchangeEvent::Request(answer)
    }

    fn response(status: u32, answer: RequestMethod) -> HttpExchangeEvent {
        HttpExchangeEvent::Response { status, answer }
    }

    fn start(line: &[u8]) -> Option<MessageStart> {
        parse_start_line(line).as_ref().map(MessageStart::of)
    }

    #[test]
    fn a_start_line_keeps_only_the_facts_that_frame_an_answer() {
        assert_eq!(
            start(b"HEAD / HTTP/1.1"),
            Some(MessageStart::Request(RequestMethod::Head))
        );
        assert_eq!(
            start(b"CONNECT h:443 HTTP/1.1"),
            Some(MessageStart::Request(RequestMethod::Connect))
        );
        assert_eq!(
            start(b"head / HTTP/1.1"),
            Some(MessageStart::Request(RequestMethod::Other))
        );
        assert_eq!(
            start(b"HTTP/1.1 204 No Content"),
            Some(MessageStart::Response(204))
        );
    }

    #[test]
    fn only_a_successful_connect_answer_opens_the_tunnel() {
        let tunnel = |status, answer| MessageStart::Response(status).event(answer).opens_tunnel();
        assert!(tunnel(200, RequestMethod::Connect));
        assert!(tunnel(204, RequestMethod::Connect));
        assert!(!tunnel(199, RequestMethod::Connect));
        assert!(!tunnel(300, RequestMethod::Connect));
        assert!(!tunnel(200, RequestMethod::Other));
        assert!(!tunnel(200, RequestMethod::Head));
        assert_eq!(
            MessageStart::Request(RequestMethod::Connect).event(RequestMethod::Connect),
            HttpExchangeEvent::Request(RequestMethod::Connect)
        );
    }

    #[test]
    fn informational_answers_leave_the_request_outstanding() {
        let mut slot = PendingRequest::default();
        assert_eq!(slot.apply(response(200, RequestMethod::Other), || 0), None);
        assert!(!slot.is_outstanding());
        assert_eq!(slot.apply(request(RequestMethod::Head), || 7), None);
        assert!(slot.is_outstanding());
        assert_eq!(slot.answer(), RequestMethod::Head);
        assert_eq!(
            slot.apply(response(103, RequestMethod::Head), || 0),
            Some(7)
        );
        assert!(slot.is_outstanding());
        assert_eq!(slot.answer(), RequestMethod::Head);
        assert_eq!(
            slot.apply(response(200, RequestMethod::Head), || 0),
            Some(7)
        );
        assert!(!slot.is_outstanding());
        assert_eq!(slot.answer(), RequestMethod::Other);
        assert_eq!(slot.apply(response(200, RequestMethod::Other), || 0), None);
    }

    #[test]
    fn a_status_below_100_leaves_the_request_outstanding() {
        // RFC 9110 section 15 defines no class below 100; such a response
        // completes nothing, like an informational one.
        let mut slot = PendingRequest::default();
        let _ = slot.apply(request(RequestMethod::Head), || 7);
        for status in [0, 99] {
            assert_eq!(
                slot.apply(response(status, RequestMethod::Head), || 0),
                Some(7)
            );
            assert!(slot.is_outstanding(), "{status}");
        }
        assert_eq!(
            slot.apply(response(200, RequestMethod::Head), || 0),
            Some(7)
        );
        assert!(!slot.is_outstanding());

        let mut exchange = ConnectionExchange::default();
        exchange.side(CLIENT).start_head();
        let _ = exchange
            .side(SERVER)
            .complete(response(99, RequestMethod::Head));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
    }

    #[test]
    fn a_response_is_framed_by_the_request_its_peer_sent() {
        let mut exchange = ConnectionExchange::default();
        let head = request(RequestMethod::Head);
        assert_eq!(exchange.side(CLIENT).complete(head), Some(head));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
        assert_eq!(exchange.side(CLIENT).answer(), RequestMethod::Other);
        let _ = exchange
            .side(SERVER)
            .complete(response(200, RequestMethod::Head));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Other);
    }

    #[test]
    fn pipelined_requests_are_answered_in_order() {
        // RFC 9112 section 9.3.2: responses arrive in the order their
        // requests were sent, so each frames by the oldest unanswered one.
        let mut exchange = ConnectionExchange::default();
        let _ = exchange.side(CLIENT).complete(request(RequestMethod::Head));
        let _ = exchange
            .side(CLIENT)
            .complete(request(RequestMethod::Other));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
        let _ = exchange
            .side(SERVER)
            .complete(response(100, RequestMethod::Head));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
        let _ = exchange
            .side(SERVER)
            .complete(response(200, RequestMethod::Head));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Other);
        let _ = exchange
            .side(SERVER)
            .complete(response(413, RequestMethod::Other));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Other);
    }

    #[test]
    fn a_request_sent_during_an_answer_waits_for_the_next_one() {
        // The GET's answer began before the HEAD arrived; it still answers
        // the GET, and the HEAD frames the response after it.
        let mut exchange = ConnectionExchange::default();
        let _ = exchange
            .side(CLIENT)
            .complete(request(RequestMethod::Other));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Other);
        let _ = exchange.side(CLIENT).complete(request(RequestMethod::Head));
        let _ = exchange
            .side(SERVER)
            .complete(response(200, RequestMethod::Other));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
    }

    #[test]
    fn the_framing_requests_are_bounded() {
        let mut exchange = ConnectionExchange::default();
        for _ in 0..=MAX_FRAMING_REQUESTS {
            let _ = exchange.side(CLIENT).complete(request(RequestMethod::Head));
        }
        let entry = size_of::<(u64, RequestMethod)>();
        assert!(exchange.heap_bytes() <= MAX_FRAMING_REQUESTS * entry * 2);
        let _ = exchange
            .side(SERVER)
            .complete(response(200, RequestMethod::Head));
        // A slot is free again, but the HEAD after the one past the bound
        // keeps its own position: the answers stay in line.
        let _ = exchange.side(CLIENT).complete(request(RequestMethod::Head));
        for _ in 1..MAX_FRAMING_REQUESTS {
            assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
            let _ = exchange
                .side(SERVER)
                .complete(response(200, RequestMethod::Head));
        }
        // The HEAD past the bound was not kept, so its answer frames by its
        // own header fields; the next answer is still the later HEAD's.
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Other);
        let _ = exchange
            .side(SERVER)
            .complete(response(200, RequestMethod::Other));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
    }

    #[test]
    fn other_requests_are_counted_without_storage() {
        // However deep a pipeline of requests whose method frames nothing,
        // a HEAD behind it keeps its place and nothing is stored for them.
        let mut exchange = ConnectionExchange::default();
        let depth = MAX_FRAMING_REQUESTS * 4;
        for _ in 0..depth {
            let _ = exchange
                .side(CLIENT)
                .complete(request(RequestMethod::Other));
        }
        assert_eq!(exchange.heap_bytes(), 0);
        exchange.side(CLIENT).start_head();
        for _ in 0..depth {
            assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Other);
            let _ = exchange
                .side(SERVER)
                .complete(response(200, RequestMethod::Other));
        }
        // The HEAD's header section is still arriving; its answer is next.
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
        let _ = exchange.side(CLIENT).complete(request(RequestMethod::Head));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
    }

    #[test]
    fn a_head_start_frames_one_final_answer_and_drops_its_request() {
        let mut exchange = ConnectionExchange::default();
        exchange.side(CLIENT).start_head();
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
        let _ = exchange
            .side(SERVER)
            .complete(response(103, RequestMethod::Head));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
        let _ = exchange
            .side(SERVER)
            .complete(response(200, RequestMethod::Head));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Other);
        let head = request(RequestMethod::Head);
        assert_eq!(exchange.side(CLIENT).complete(head), None);
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Other);
        assert_eq!(exchange.side(CLIENT).complete(head), Some(head));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
    }

    #[test]
    fn a_complete_request_is_answered_before_a_head_start() {
        let mut exchange = ConnectionExchange::default();
        let _ = exchange
            .side(CLIENT)
            .complete(request(RequestMethod::Other));
        exchange.side(CLIENT).start_head();
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Other);
        let _ = exchange
            .side(SERVER)
            .complete(response(200, RequestMethod::Other));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
    }

    #[test]
    fn an_answer_framed_before_the_head_started_leaves_it_waiting() {
        // A response skipped across segments completes after the peer began
        // a HEAD; it was framed without that HEAD and cannot answer it.
        let mut exchange = ConnectionExchange::default();
        exchange.side(CLIENT).start_head();
        let _ = exchange
            .side(SERVER)
            .complete(response(200, RequestMethod::Other));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
    }

    #[test]
    fn an_abandoned_head_start_frames_nothing() {
        let mut exchange = ConnectionExchange::default();
        exchange.side(CLIENT).start_head();
        let _ = exchange
            .side(SERVER)
            .complete(response(200, RequestMethod::Head));
        exchange.side(CLIENT).abandon();
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Other);
        let head = request(RequestMethod::Head);
        assert_eq!(exchange.side(CLIENT).complete(head), Some(head));
    }

    #[test]
    fn a_skipped_response_answers_its_request_as_it_begins() {
        let mut exchange = ConnectionExchange::default();
        let _ = exchange
            .side(CLIENT)
            .complete(request(RequestMethod::Other));
        let skipped = response(200, RequestMethod::Other);
        assert_eq!(exchange.side(SERVER).skip(Some(skipped)), Some(skipped));
        let _ = exchange.side(CLIENT).complete(request(RequestMethod::Head));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
        assert_eq!(exchange.side(SERVER).skip_ended(), None);
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
    }

    #[test]
    fn a_skipped_request_is_outstanding_once_it_ends() {
        let mut exchange = ConnectionExchange::default();
        let _ = exchange.side(CLIENT).complete(request(RequestMethod::Head));
        let post = request(RequestMethod::Other);
        assert_eq!(exchange.side(CLIENT).skip(Some(post)), None);
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Head);
        let _ = exchange
            .side(SERVER)
            .complete(response(200, RequestMethod::Head));
        assert_eq!(exchange.side(CLIENT).skip_ended(), Some(post));
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Other);
        assert_eq!(exchange.side(CLIENT).skip_ended(), None);
    }

    #[test]
    fn an_abandoned_skip_drops_its_request() {
        let mut exchange = ConnectionExchange::default();
        let _ = exchange
            .side(CLIENT)
            .skip(Some(request(RequestMethod::Head)));
        exchange.side(CLIENT).abandon();
        assert_eq!(exchange.side(CLIENT).skip_ended(), None);
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Other);
    }

    #[test]
    fn a_skip_without_a_start_line_abandons_the_head_start() {
        let mut exchange = ConnectionExchange::default();
        exchange.side(CLIENT).start_head();
        assert_eq!(exchange.side(CLIENT).skip(None), None);
        assert_eq!(exchange.side(SERVER).answer(), RequestMethod::Other);
    }

    #[test]
    fn a_successful_connect_answer_makes_the_connection_a_tunnel() {
        let mut exchange = ConnectionExchange::default();
        let _ = exchange
            .side(CLIENT)
            .complete(request(RequestMethod::Connect));
        let _ = exchange
            .side(SERVER)
            .complete(response(100, RequestMethod::Connect));
        assert!(!exchange.tunnel());
        let _ = exchange
            .side(SERVER)
            .complete(response(200, RequestMethod::Connect));
        assert!(exchange.tunnel());
    }
}
