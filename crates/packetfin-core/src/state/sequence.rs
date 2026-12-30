//! NetFlow v9 and IPFIX flow-sequence expectations.
//!
//! An accepted template starts tracking its exporter stream. A stream whose
//! last IPFIX record count was unknown stays tracked so the next countable
//! message can establish a new expectation without a template refresh.

use super::budget::StateValue;
use super::template::ExporterAddress;

/// Key for one exporter's sequence stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SequenceKey {
    /// Exporter address.
    pub exporter: ExporterAddress,
    /// Exporter source port.
    pub port: u16,
    /// Transport protocol number (17 for UDP).
    pub transport: u8,
    /// Observation domain ID, or the v9 source ID.
    pub domain: u32,
}

/// Sequence analysis for an established exporter stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SequenceState {
    /// Expected sequence number of the next datagram, when known.
    pub expected: Option<u32>,
    /// Frame that established `expected`.
    pub previous_frame: u64,
}

impl StateValue for SequenceState {
    fn state_bytes(&self) -> usize {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::SessionState;

    fn key(domain: u32) -> SequenceKey {
        SequenceKey {
            exporter: ExporterAddress::V4([192, 0, 2, 1]),
            port: 2055,
            transport: 17,
            domain,
        }
    }

    #[test]
    fn expectations_are_per_domain_and_stream() {
        let mut state = SessionState::new(1 << 20);
        state.store_sequence(
            key(7),
            SequenceState {
                expected: Some(1),
                previous_frame: 1,
            },
        );
        assert_eq!(
            state.lookup_sequence(&key(7)),
            Some(SequenceState {
                expected: Some(1),
                previous_frame: 1
            })
        );
        assert_eq!(state.lookup_sequence(&key(8)), None);
        let mut other = key(7);
        other.port = 40001;
        assert_eq!(state.lookup_sequence(&other), None);
    }

    #[test]
    fn an_update_replaces_the_expectation() {
        let mut state = SessionState::new(1 << 20);
        state.store_sequence(
            key(7),
            SequenceState {
                expected: Some(1),
                previous_frame: 1,
            },
        );
        state.store_sequence(
            key(7),
            SequenceState {
                expected: Some(2),
                previous_frame: 2,
            },
        );
        assert_eq!(
            state.lookup_sequence(&key(7)),
            Some(SequenceState {
                expected: Some(2),
                previous_frame: 2
            })
        );
    }
}
