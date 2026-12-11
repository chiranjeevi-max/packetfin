//! HTTP/1.x request and response pairing.
//!
//! The stream framer, the decoder and the follow tap pair each response with
//! the request it answers. That request's method frames the response: HEAD
//! and CONNECT change where its body ends (RFC 9112 section 6.3).

use crate::http_syntax::{Answer, StartLine};

/// What a message's start line says about its exchange (RFC 9112 section 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MessageStart {
    /// A request, by the method facts that frame its answer.
    Request(Answer),
    /// A response with this status code.
    Response(u32),
}

impl MessageStart {
    pub(crate) fn of(line: &StartLine<'_>) -> Self {
        match line {
            StartLine::Request { method, .. } => Self::Request(Answer::for_method(method)),
            StartLine::Response { code, .. } => Self::Response(*code),
        }
    }

    /// The event this message completes. `answer` holds the method facts of
    /// the request a response answers; a request ignores it.
    pub(crate) fn event(self, answer: Answer) -> HttpExchangeEvent {
        match self {
            Self::Request(request) => HttpExchangeEvent::Request(request),
            Self::Response(status) => HttpExchangeEvent::Response {
                status,
                opens_tunnel: answer.opens_tunnel(status),
            },
        }
    }
}

/// What one complete message did to its exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HttpExchangeEvent {
    Request(Answer),
    Response { status: u32, opens_tunnel: bool },
}

impl HttpExchangeEvent {
    /// A successful CONNECT made the connection a tunnel (RFC 9110 section
    /// 9.3.6).
    pub(crate) fn opens_tunnel(self) -> bool {
        matches!(
            self,
            Self::Response {
                opens_tunnel: true,
                ..
            }
        )
    }
}

pub(crate) fn is_informational(status: u32) -> bool {
    (100..200).contains(&status)
}

/// The request one response direction answers next.
///
/// The caller supplies any metadata needed to link the request and owns
/// the transport's byte state.
#[derive(Clone, Debug)]
pub(crate) struct PendingRequest<T> {
    pending: Option<(Answer, T)>,
}

impl<T> Default for PendingRequest<T> {
    fn default() -> Self {
        Self { pending: None }
    }
}

impl<T> PendingRequest<T> {
    pub(crate) fn record(&mut self, answer: Answer, metadata: T) {
        self.pending = Some((answer, metadata));
    }

    pub(crate) fn answer(&self) -> Answer {
        self.pending
            .as_ref()
            .map_or(Answer::Other, |(answer, _)| *answer)
    }

    pub(crate) fn metadata(&self) -> Option<&T> {
        self.pending.as_ref().map(|(_, metadata)| metadata)
    }

    pub(crate) fn respond(&mut self, status: u32) -> Option<T>
    where
        T: Clone,
    {
        // An informational response leaves the request outstanding (RFC 9112
        // section 9.2). The first final response consumes it.
        if is_informational(status) {
            self.metadata().cloned()
        } else {
            self.pending.take().map(|(_, metadata)| metadata)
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
                self.record(answer, request());
                None
            }
            HttpExchangeEvent::Response { status, .. } => self.respond(status),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{HttpExchangeEvent, MessageStart, PendingRequest};
    use crate::http_syntax::{Answer, parse_start_line};

    fn start(line: &[u8]) -> Option<MessageStart> {
        parse_start_line(line).as_ref().map(MessageStart::of)
    }

    #[test]
    fn a_start_line_keeps_only_the_facts_that_frame_an_answer() {
        assert_eq!(
            start(b"HEAD / HTTP/1.1"),
            Some(MessageStart::Request(Answer::Head))
        );
        assert_eq!(
            start(b"CONNECT h:443 HTTP/1.1"),
            Some(MessageStart::Request(Answer::Connect))
        );
        assert_eq!(
            start(b"head / HTTP/1.1"),
            Some(MessageStart::Request(Answer::Other))
        );
        assert_eq!(
            start(b"HTTP/1.1 204 No Content"),
            Some(MessageStart::Response(204))
        );
    }

    #[test]
    fn only_a_successful_connect_answer_opens_the_tunnel() {
        let tunnel = |status, answer| MessageStart::Response(status).event(answer).opens_tunnel();
        assert!(tunnel(200, Answer::Connect));
        assert!(tunnel(204, Answer::Connect));
        assert!(!tunnel(199, Answer::Connect));
        assert!(!tunnel(300, Answer::Connect));
        assert!(!tunnel(200, Answer::Other));
        assert!(!tunnel(200, Answer::Head));
        assert_eq!(
            MessageStart::Request(Answer::Connect).event(Answer::Connect),
            HttpExchangeEvent::Request(Answer::Connect)
        );
    }

    #[test]
    fn informational_answers_leave_the_request_outstanding() {
        let response = |status| MessageStart::Response(status).event(Answer::Other);
        let mut slot = PendingRequest::default();
        assert_eq!(slot.apply(response(200), || 0), None);
        assert_eq!(
            slot.apply(HttpExchangeEvent::Request(Answer::Head), || 7),
            None
        );
        assert_eq!(slot.answer(), Answer::Head);
        assert_eq!(slot.apply(response(103), || 0), Some(7));
        assert_eq!(slot.answer(), Answer::Head);
        assert_eq!(slot.apply(response(200), || 0), Some(7));
        assert_eq!(slot.answer(), Answer::Other);
        assert_eq!(slot.apply(response(200), || 0), None);
    }
}
