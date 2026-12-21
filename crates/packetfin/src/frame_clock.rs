//! The frames that relative and delta times are measured from.
//!
//! Every packet output shares one rule; each keeps its own precision and
//! wording.

use packetfin_core::Timestamp;

/// A timestamped frame and the frames its times are measured from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FrameTimes {
    /// The frame's own capture time.
    pub(crate) at: Timestamp,
    /// The first timestamped frame in the file.
    pub(crate) first: Timestamp,
    /// The previous decoded frame, absent after a frame without a timestamp.
    pub(crate) previous_captured: Option<Timestamp>,
    /// The previous displayed frame; set only for a displayed frame.
    pub(crate) previous_displayed: Option<Timestamp>,
}

/// Tracks the reference frames of one output.
///
/// Relative time counts from the first timestamped frame in the file, even
/// when a read filter skips it. Delta time counts from the real previous
/// frame the output pass decoded, displayed or hidden; a frame the read
/// filter skipped is not one of them. A `-M` session reset restarts frame
/// numbers, not the timeline, so it leaves both chains alone. A frame
/// without a timestamp breaks the chains it is part of, so the next frame
/// has no delta rather than one spanning the gap: a hidden one breaks only
/// the captured chain.
#[derive(Debug, Default)]
pub(crate) struct FrameClock {
    first: Option<Timestamp>,
    previous_captured: Option<Timestamp>,
    previous_displayed: Option<Timestamp>,
}

impl FrameClock {
    /// Note a frame the read filter skipped: it can only be the first frame.
    pub(crate) fn skip(&mut self, timestamp: Option<Timestamp>) {
        if let Some(timestamp) = timestamp {
            self.first.get_or_insert(timestamp);
        }
    }

    /// Advance past a decoded frame and return its reference frames.
    pub(crate) fn advance(
        &mut self,
        timestamp: Option<Timestamp>,
        displayed: bool,
    ) -> Option<FrameTimes> {
        let Some(at) = timestamp else {
            self.previous_captured = None;
            if displayed {
                self.previous_displayed = None;
            }
            return None;
        };
        Some(FrameTimes {
            at,
            first: *self.first.get_or_insert(at),
            previous_captured: self.previous_captured.replace(at),
            previous_displayed: if displayed {
                self.previous_displayed.replace(at)
            } else {
                None
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{FrameClock, FrameTimes};
    use packetfin_core::Timestamp;

    fn at(seconds: i64) -> Option<Timestamp> {
        Some(Timestamp { seconds, nanos: 0 })
    }

    #[test]
    fn skipped_frames_set_only_the_relative_base() {
        let mut clock = FrameClock::default();
        clock.skip(at(10));
        clock.skip(at(11));
        assert_eq!(
            clock.advance(at(12), true),
            Some(FrameTimes {
                at: Timestamp {
                    seconds: 12,
                    nanos: 0
                },
                first: Timestamp {
                    seconds: 10,
                    nanos: 0
                },
                previous_captured: None,
                previous_displayed: None,
            })
        );
    }

    #[test]
    fn hidden_frames_advance_only_the_captured_chain() {
        let mut clock = FrameClock::default();
        let _ = clock.advance(at(1), true);
        let hidden = clock.advance(at(2), false);
        assert_eq!(hidden.and_then(|times| times.previous_displayed), None);
        let shown = clock.advance(at(4), true);
        assert_eq!(shown.and_then(|times| times.previous_captured), at(2));
        assert_eq!(shown.and_then(|times| times.previous_displayed), at(1));
    }

    #[test]
    fn frames_the_read_filter_skipped_are_no_delta_base() {
        let mut clock = FrameClock::default();
        let _ = clock.advance(at(1), true);
        clock.skip(at(2));
        let next = clock.advance(at(4), true);
        assert_eq!(next.and_then(|times| times.previous_captured), at(1));
        assert_eq!(next.and_then(|times| times.previous_displayed), at(1));
    }

    #[test]
    fn a_hidden_frame_without_a_timestamp_breaks_only_the_captured_chain() {
        let mut clock = FrameClock::default();
        let _ = clock.advance(at(1), true);
        assert_eq!(clock.advance(None, false), None);
        let next = clock.advance(at(3), true);
        assert_eq!(next.and_then(|times| times.previous_captured), None);
        assert_eq!(next.and_then(|times| times.previous_displayed), at(1));
    }

    #[test]
    fn a_displayed_frame_without_a_timestamp_breaks_both_chains() {
        let mut clock = FrameClock::default();
        let _ = clock.advance(at(1), true);
        assert_eq!(clock.advance(None, true), None);
        let next = clock.advance(at(3), true);
        assert_eq!(next.map(|times| times.first), at(1));
        assert_eq!(next.and_then(|times| times.previous_captured), None);
        assert_eq!(next.and_then(|times| times.previous_displayed), None);
    }
}
