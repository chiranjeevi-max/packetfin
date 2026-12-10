//! Request context shared by HTTP/1.x framing, decoding and stream follow.

/// The request method facts that affect response framing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Answer {
    #[default]
    Other,
    Head,
    Connect,
}

impl Answer {
    pub(crate) fn for_method(method: &str) -> Self {
        // HTTP method tokens are case-sensitive (RFC 9110 section 9.1).
        match method {
            "HEAD" => Self::Head,
            "CONNECT" => Self::Connect,
            _ => Self::Other,
        }
    }

    pub(crate) fn opens_tunnel(self, status: u32) -> bool {
        self == Self::Connect && (200..300).contains(&status)
    }
}

/// The request currently tracked for one response direction.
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

pub(crate) struct Response<T> {
    pub(crate) request: Option<T>,
    pub(crate) opens_tunnel: bool,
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

    pub(crate) fn respond(&mut self, status: u32) -> Response<T>
    where
        T: Clone,
    {
        // An informational response leaves the request outstanding (RFC 9112
        // section 9.2). The first final response consumes it.
        let opens_tunnel = self.answer().opens_tunnel(status);
        let request = if (100..200).contains(&status) {
            self.metadata().cloned()
        } else {
            self.pending.take().map(|(_, metadata)| metadata)
        };
        Response {
            request,
            opens_tunnel,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Answer;

    #[test]
    fn only_uppercase_head_and_connect_change_response_framing() {
        assert_eq!(Answer::for_method("HEAD"), Answer::Head);
        assert_eq!(Answer::for_method("CONNECT"), Answer::Connect);
        for method in ["head", "connect", "GET"] {
            assert_eq!(Answer::for_method(method), Answer::Other);
        }
    }
}
