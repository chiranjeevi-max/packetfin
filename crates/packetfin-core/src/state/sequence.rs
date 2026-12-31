//! NetFlow v9 and IPFIX flow-sequence expectations.
//!
//! An accepted template starts tracking its exporter stream. A stream whose
//! last IPFIX record count was unknown stays tracked so the next countable
//! message can establish a new expectation without a template refresh.

use std::net::{IpAddr, Ipv4Addr};

use super::SessionState;
use super::budget::StateValue;

/// Key for one exporter's sequence stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SequenceKey<A = IpAddr> {
    /// NetFlow v9 or IPFIX.
    pub version: u8,
    /// Exporter address, if the network layer is available.
    pub exporter: Option<A>,
    /// IPFIX transport sessions include the collecting endpoint (RFC 7011 §2).
    pub collector: Option<(A, u16)>,
    /// Exporter source port.
    pub port: u16,
    /// Transport protocol number (17 for UDP).
    pub transport: u8,
    /// Observation domain ID, or the v9 source ID.
    pub domain: u32,
}

impl SequenceKey {
    // Each retained key occurs in both the hash table and its eviction
    // index. Keep IPv4 streams from reserving two IPv6 addresses each.
    fn ipv4(self) -> Option<SequenceKey<Ipv4Addr>> {
        let IpAddr::V4(exporter) = self.exporter? else {
            return None;
        };
        let collector = match self.collector {
            Some((IpAddr::V4(addr), port)) => Some((addr, port)),
            Some((IpAddr::V6(_), _)) => return None,
            None => None,
        };
        Some(SequenceKey {
            exporter: Some(exporter),
            collector,
            version: self.version,
            port: self.port,
            transport: self.transport,
            domain: self.domain,
        })
    }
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

#[derive(Debug)]
pub(super) struct Ipv4Sequence(SequenceState);

impl StateValue for Ipv4Sequence {
    fn state_bytes(&self) -> usize {
        self.0.state_bytes()
    }
}

impl SessionState {
    pub(crate) fn lookup_sequence(&mut self, key: &SequenceKey) -> Option<&mut SequenceState> {
        match key.ipv4() {
            Some(key) => self
                .ipv4_sequences
                .get_mut_with(&mut self.budget, &key)
                .map(|entry| &mut entry.0),
            None => self.sequences.get_mut_with(&mut self.budget, key),
        }
    }

    pub(crate) fn store_sequence(&mut self, key: SequenceKey, state: SequenceState) {
        match key.ipv4() {
            Some(key) => self.put(key, Ipv4Sequence(state)),
            None => self.put(key, state),
        };
    }
}

#[cfg(test)]
// Budget tests insert these keys directly into the full-width table.
pub(super) fn sequence_key(domain: u32) -> SequenceKey {
    SequenceKey {
        version: 9,
        exporter: Some(std::net::Ipv6Addr::LOCALHOST.into()),
        collector: None,
        port: 2055,
        transport: 17,
        domain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::budget::StateStore;

    #[test]
    fn ipv4_and_ipv6_sequences_share_the_eviction_budget() {
        let v6 = sequence_key(7);
        let v4 = SequenceKey {
            exporter: Some([192, 0, 2, 1].into()),
            ..v6
        };
        let value = SequenceState {
            expected: Some(1),
            previous_frame: 1,
        };
        let mut state = SessionState::new(1 << 20);
        state.store_sequence(v6, value);
        let wide_charge = state.used();
        state.store_sequence(v4, value);
        assert!(state.used() > wide_charge && state.used() < 2 * wide_charge);
        assert_eq!(state.lookup_sequence(&v6).copied(), Some(value));
        assert_eq!(state.lookup_sequence(&v4).copied(), Some(value));

        let mut state = SessionState::new(wide_charge);
        state.store_sequence(v6, value);
        state.store_sequence(v4, value);
        assert!(state.take_evicted());
        assert_eq!(state.lookup_sequence(&v6), None);
        assert_eq!(state.lookup_sequence(&v4).copied(), Some(value));
        state.store_sequence(v6, value);
        assert_eq!(state.lookup_sequence(&v4), None);
        assert_eq!(state.used(), wide_charge);
    }

    #[test]
    fn expectations_are_per_domain_and_stream() {
        let mut state = SessionState::new(1 << 20);
        state.store_sequence(
            sequence_key(7),
            SequenceState {
                expected: Some(1),
                previous_frame: 1,
            },
        );
        assert_eq!(
            state.lookup_sequence(&sequence_key(7)).copied(),
            Some(SequenceState {
                expected: Some(1),
                previous_frame: 1
            })
        );
        assert_eq!(state.lookup_sequence(&sequence_key(8)), None);
        let mut other = sequence_key(7);
        other.port = 40001;
        assert_eq!(state.lookup_sequence(&other), None);
    }

    #[test]
    fn an_update_preserves_charge_and_refreshes_recency() -> Result<(), &'static str> {
        let first = SequenceState {
            expected: Some(1),
            previous_frame: 1,
        };
        let next = SequenceState {
            expected: None,
            previous_frame: 2,
        };
        let mut state = SessionState::new(2 * StateStore::charge_for(&first));
        state.store_sequence(sequence_key(1), first);
        state.store_sequence(sequence_key(2), first);
        let current = state
            .lookup_sequence(&sequence_key(1))
            .ok_or("missing stream")?;
        *current = next;
        assert_eq!(state.used(), state.limit());
        state.store_sequence(sequence_key(3), first);
        assert_eq!(state.lookup_sequence(&sequence_key(1)).copied(), Some(next));
        assert_eq!(state.lookup_sequence(&sequence_key(2)), None);
        Ok(())
    }
}
