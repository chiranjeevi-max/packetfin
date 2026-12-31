//! Bounded least-recently-used storage for cross-packet state.
//!
//! Every table a decoder keeps between frames is a [`StateStore`] owned by
//! [`SessionState`] and declared in `tables.rs`, and every table charges one
//! [`Budget`]. The budget's clock stamps each entry when it is stored or
//! used, and its order lists every retained entry of every table by that
//! stamp. A store only inserts, re-stamps and removes; [`SessionState`]
//! performs every insertion and then evicts the oldest entries in that
//! order, whichever tables hold them, until the ledger fits again.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::mem::size_of;

use super::SessionState;
use super::tables::Table;
use crate::tree::{ExpertInfo, Group, Severity};

/// A value retained between frames.
///
/// The store accounts `size_of::<Self>()` plus whatever heap buffers the
/// value reports here, so [`state_bytes`](Self::state_bytes) must cover every
/// allocation the value owns and nothing it borrows.
pub(crate) trait StateValue {
    /// Bytes allocated outside the value's inline representation.
    fn state_bytes(&self) -> usize;
}

/// A value type held by exactly one session table.
///
/// `tables.rs` declares each table once and implements this trait from that
/// list, so a store's table follows from its value type.
pub(super) trait Retained: StateValue + Sized {
    /// The table's key: inline data such as a copied address/port tuple,
    /// identifier or address. Heap buffers belong in the value.
    type Key: Copy + Eq + Hash;

    /// The table that holds this value type.
    const TABLE: Table;

    /// The value's table and the session budget.
    fn table(state: &mut SessionState) -> (&mut StateStore<Self>, &mut Budget);
}

/// Session-wide retention limit and least-recently-used order.
///
/// One ledger belongs to each [`SessionState`] and every state table borrows
/// it for each operation, so no table can exceed the budget configured for
/// the invocation.
#[derive(Debug)]
pub(super) struct Budget {
    limit: usize,
    used: usize,
    clock: u64,
    suspended: bool,
    dropped: bool,
    evicted: bool,
    /// Every retained entry's stamp, oldest first, with the table holding it.
    order: BTreeMap<u64, Table>,
}

impl Budget {
    /// Create a budget with `limit` bytes of retained-state allowance.
    ///
    /// Zero disables retention: every insertion is dropped without an
    /// eviction or a loss expert, because dropping is the requested
    /// behaviour.
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            used: 0,
            clock: 0,
            suspended: false,
            dropped: false,
            evicted: false,
            order: BTreeMap::new(),
        }
    }

    /// Whether analysis state is suspended while a quoted header decodes.
    pub(super) fn suspended(&self) -> bool {
        self.suspended
    }

    /// The configured retention limit in bytes.
    pub(super) fn limit(&self) -> usize {
        self.limit
    }

    /// Bytes currently retained by all state tables.
    pub(super) fn used(&self) -> usize {
        self.used
    }

    /// Whether a state value has been dropped since the last check.
    ///
    /// The decoder that completes a frame consumes this once and reports the
    /// loss as an expert item on that frame.
    pub(super) fn take_dropped(&mut self) -> bool {
        std::mem::take(&mut self.dropped)
    }

    /// Whether older state has been evicted to make room since the last
    /// check.
    ///
    /// Like [`Budget::take_dropped`], the frame being decoded consumes this
    /// once, so one expert covers every eviction that frame caused.
    pub(super) fn take_evicted(&mut self) -> bool {
        std::mem::take(&mut self.evicted)
    }

    /// Suspend or resume state retention, returning the previous setting.
    ///
    /// Quoted ICMP headers decode through the ordinary dispatch tables but
    /// suspend analysis and reassembly state: while suspended, a general
    /// state store neither returns nor retains entries. Conversation tables
    /// use their own accessors because quoted headers still consume stream
    /// numbers.
    pub(super) fn set_suspended(&mut self, suspended: bool) -> bool {
        std::mem::replace(&mut self.suspended, suspended)
    }

    /// A fresh stamp for `table`, entered in the session order.
    ///
    /// `None` once the clock is exhausted: a session would have to store or
    /// use state more than `u64::MAX` times, so from then on the order
    /// simply stops changing and new values are not retained.
    fn stamp(&mut self, table: Table) -> Option<u64> {
        let stamp = self.clock.checked_add(1)?;
        self.clock = stamp;
        self.order.insert(stamp, table);
        Some(stamp)
    }
}

/// Bytes charged per entry beyond its inline value, keys and stamps.
///
/// The ledger must bound resident memory, not just inline values. Floods of
/// short conversations and of fragment buffers showed the raw `Entry` charge
/// under-counting RSS several-fold: the hash-map bucket array, tombstones
/// from insert/evict churn, the stamp-index tree nodes and allocator slack
/// were free. The constant is the measured amortised cost of that
/// bookkeeping; `tools/memory` holds the flood cases that check it.
const MAP_ENTRY_OVERHEAD: usize = 640;

/// The expert item reported when a state value cannot be retained.
pub(crate) fn state_dropped_expert() -> ExpertInfo {
    ExpertInfo {
        severity: Severity::Warning,
        group: Group::Sequence,
        message: "state budget exhausted; state dropped".to_string(),
    }
}

/// The expert item reported when older state is evicted to make room.
///
/// The evicted state belonged to other conversations or datagrams, which
/// may later decode without it, so its loss is reported on the frame whose
/// state needed the room.
pub(crate) fn state_evicted_expert() -> ExpertInfo {
    ExpertInfo {
        severity: Severity::Note,
        group: Group::Sequence,
        message: "state budget exhausted; older state evicted".to_string(),
    }
}

#[derive(Debug)]
struct Entry<V> {
    value: V,
    bytes: usize,
    /// Stamp in the session's least-recently-used order.
    stamp: u64,
}

/// One typed table of values retained under the session budget.
#[derive(Debug)]
pub(super) struct StateStore<V: Retained> {
    entries: HashMap<V::Key, Entry<V>>,
    /// Each entry's stamp to its key, so the session can evict by stamp and
    /// a table with its own caps can find its oldest entry.
    keys: BTreeMap<u64, V::Key>,
}

impl<V: Retained> Default for StateStore<V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            keys: BTreeMap::new(),
        }
    }
}

impl<V: Retained> StateStore<V> {
    /// Read a retained value without touching its recency.
    pub(super) fn peek(&self, key: &V::Key) -> Option<&V> {
        self.entries.get(key).map(|entry| &entry.value)
    }

    /// Borrow a retained value without touching its recency.
    ///
    /// The charge is not recomputed, so the caller may change only what the
    /// value's [`StateValue::state_bytes`] does not count.
    pub(super) fn peek_mut(&mut self, key: &V::Key) -> Option<&mut V> {
        self.entries.get_mut(key).map(|entry| &mut entry.value)
    }

    /// Number of retained entries.
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Bytes this table retains, including the session's entry accounting.
    pub(super) fn used(&self) -> usize {
        self.entries.values().map(|entry| entry.bytes).sum()
    }

    /// Whether no entry is retained.
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Bytes one entry with this value is charged.
    ///
    /// The inline footprint covers the stored entry, the key copy in the
    /// stamp index and the stamp in the session order; variable-length key
    /// parts are not supported, so they do not need to be counted here.
    pub(super) fn charge_for(value: &V) -> usize {
        size_of::<Entry<V>>()
            .saturating_add(value.state_bytes())
            .saturating_add(size_of::<V::Key>().saturating_mul(2))
            .saturating_add(size_of::<(u64, Table)>())
            .saturating_add(MAP_ENTRY_OVERHEAD)
    }

    /// Whether a value is retained for `key`.
    pub(super) fn contains_key(&self, key: &V::Key) -> bool {
        self.entries.contains_key(key)
    }

    /// Mark `key` most recently used, returning its entry.
    ///
    /// With the clock exhausted the entry keeps its stamp.
    fn restamp(&mut self, budget: &mut Budget, key: &V::Key) -> Option<&mut Entry<V>> {
        let entry = self.entries.get_mut(key)?;
        if let Some(stamp) = budget.stamp(V::TABLE) {
            budget.order.remove(&entry.stamp);
            self.keys.remove(&entry.stamp);
            self.keys.insert(stamp, *key);
            entry.stamp = stamp;
        }
        Some(entry)
    }

    /// Read a retained value and mark it most recently used.
    ///
    /// Returns `None` while state is suspended, leaving the recency order
    /// untouched.
    pub(super) fn get_with(&mut self, budget: &mut Budget, key: &V::Key) -> Option<&V> {
        self.get_mut_with(budget, key).map(|value| &*value)
    }

    /// Borrow a retained value without changing its charge. As with
    /// `get_with`, suspended state is invisible.
    pub(super) fn get_mut_with(&mut self, budget: &mut Budget, key: &V::Key) -> Option<&mut V> {
        if budget.suspended {
            return None;
        }
        self.restamp(budget, key).map(|entry| &mut entry.value)
    }

    /// Borrow a retained conversation and mark it most recently used, even
    /// while quoted-header state is suspended.
    ///
    /// This is the common per-packet path: nothing is inserted, so the
    /// value's charge is unchanged unless the caller grows it and then has
    /// [`SessionState::recharge`] settle the ledger. Returning a borrow
    /// avoids the remove-and-reinsert round trip of [`SessionState::put`].
    pub(super) fn get_mut_for_conversation(
        &mut self,
        budget: &mut Budget,
        key: &V::Key,
    ) -> Option<&mut V> {
        self.restamp(budget, key).map(|entry| &mut entry.value)
    }

    /// Recompute an entry's charge after mutating its value in place;
    /// [`SessionState::recharge`] settles the ledger next.
    ///
    /// An entry that has grown past the limit can never be kept, so it is
    /// released at once rather than after every older entry of the session
    /// has been evicted for it, and [`SessionState::take_dropped`] becomes
    /// true.
    fn recharge(&mut self, budget: &mut Budget, key: &V::Key) {
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        let old = entry.bytes;
        let new = Self::charge_for(&entry.value);
        if new > budget.limit {
            self.take_value(budget, key);
            budget.dropped = true;
            return;
        }
        entry.bytes = new;
        budget.used = budget.used.saturating_sub(old).saturating_add(new);
    }

    /// Remove and return the value for `key`.
    ///
    /// Returns `None` while state is suspended, leaving the table untouched.
    pub(super) fn take_with(&mut self, budget: &mut Budget, key: &V::Key) -> Option<V> {
        if budget.suspended {
            return None;
        }
        self.take_value(budget, key)
    }

    /// Remove a value even while quoted-header state is suspended.
    ///
    /// Conversation stream numbers classify traffic and are assigned inside
    /// quoted ICMP headers too, so only analysis and reassembly state is
    /// suspended for those copies.
    pub(super) fn take_for_conversation(&mut self, budget: &mut Budget, key: &V::Key) -> Option<V> {
        self.take_value(budget, key)
    }

    fn take_value(&mut self, budget: &mut Budget, key: &V::Key) -> Option<V> {
        let entry = self.entries.remove(key)?;
        self.keys.remove(&entry.stamp);
        budget.order.remove(&entry.stamp);
        budget.used = budget.used.saturating_sub(entry.bytes);
        Some(entry.value)
    }

    /// Visit every retained value and release the table.
    ///
    /// The end-of-pass bookkeeping needs to see each remaining value (for
    /// example to mark unanswered DNS queries) without paying for a second
    /// collection.
    pub(super) fn drain_with(&mut self, budget: &mut Budget, mut visit: impl FnMut(&V::Key, &V)) {
        for (key, entry) in self.entries.drain() {
            budget.order.remove(&entry.stamp);
            budget.used = budget.used.saturating_sub(entry.bytes);
            visit(&key, &entry.value);
        }
        self.keys.clear();
    }

    /// Evict the entry stamped `stamp`, if this table holds it.
    pub(super) fn evict(&mut self, budget: &mut Budget, stamp: u64) {
        self.take_stamped(budget, stamp);
    }

    /// Remove and return the entry stamped `stamp` with its key, if this
    /// table holds it.
    pub(super) fn take_stamped(&mut self, budget: &mut Budget, stamp: u64) -> Option<(V::Key, V)> {
        let key = self.keys.get(&stamp).copied()?;
        self.take_value(budget, &key).map(|value| (key, value))
    }

    /// Evict this table's least recently used entry, returning whether it
    /// held one.
    ///
    /// Only a table with caps of its own evicts this way; the session budget
    /// evicts across tables.
    pub(super) fn evict_oldest(&mut self, budget: &mut Budget) -> bool {
        let Some((_, &key)) = self.keys.first_key_value() else {
            return false;
        };
        self.take_value(budget, &key).is_some()
    }

    /// Insert or replace the value for `key` without settling the ledger,
    /// handing it back if it is not retained.
    ///
    /// Only [`SessionState`] calls this, and it settles the ledger next. A
    /// value that alone exceeds the limit is not retained and
    /// [`SessionState::take_dropped`] becomes true.
    fn put_value(&mut self, budget: &mut Budget, key: V::Key, value: V) -> Result<(), V> {
        self.take_value(budget, &key);
        if budget.limit == 0 {
            // Retention was disabled by the operator, so dropping is the
            // configured behaviour rather than a loss worth reporting.
            return Err(value);
        }
        let charged = Self::charge_for(&value);
        if charged > budget.limit {
            budget.dropped = true;
            return Err(value);
        }
        let Some(stamp) = budget.stamp(V::TABLE) else {
            budget.dropped = true;
            return Err(value);
        };
        self.keys.insert(stamp, key);
        self.entries.insert(
            key,
            Entry {
                value,
                bytes: charged,
                stamp,
            },
        );
        budget.used = budget.used.saturating_add(charged);
        Ok(())
    }
}

impl SessionState {
    /// Store `value` in its table, then evict the least recently used state
    /// of any table until the budget fits; returns whether it was retained.
    ///
    /// A value that alone exceeds the limit is not stored, and evicts
    /// nothing; otherwise it is the newest entry and survives the eviction.
    /// Nothing is retained while state is suspended.
    pub(super) fn put<V: Retained>(&mut self, key: V::Key, value: V) -> bool {
        self.put_or_return(key, value).is_ok()
    }

    /// Store `value` like [`SessionState::put`], handing it back when it is
    /// not retained, so the caller can account for what it held.
    pub(super) fn put_or_return<V: Retained>(&mut self, key: V::Key, value: V) -> Result<(), V> {
        let (store, budget) = V::table(self);
        if budget.suspended {
            return Err(value);
        }
        let retained = store.put_value(budget, key, value);
        self.settle();
        retained
    }

    /// Store a conversation even while quoted-header state is suspended,
    /// then settle the budget like [`SessionState::put`].
    ///
    /// Conversation stream numbers classify traffic and are assigned inside
    /// quoted ICMP headers too, so only analysis and reassembly state is
    /// suspended for those copies. The budget is not: the conversation may
    /// evict older state of any table, so the memory bound holds while a
    /// quoted header decodes.
    pub(super) fn put_conversation<V: Retained>(&mut self, key: V::Key, value: V) {
        let (store, budget) = V::table(self);
        let _ = store.put_value(budget, key, value);
        self.settle();
    }

    /// Recharge an entry whose value grew or shrank in place, then settle
    /// the budget, suspended or not.
    ///
    /// The entry is the most recently used one after the borrow that
    /// changed it, so it survives the eviction unless it alone exceeds the
    /// limit; then it is released and the current frame reports the loss.
    pub(super) fn recharge<V: Retained>(&mut self, key: &V::Key) {
        let (store, budget) = V::table(self);
        store.recharge(budget, key);
        self.settle();
    }

    /// Evict the least recently used entries, whichever tables hold them,
    /// until the ledger fits, and record that the current frame evicted.
    ///
    /// An evicted HTTP/2 entry hands its body loss to what remains of its
    /// conversation; see [`SessionState::http2_evict_direction`].
    fn settle(&mut self) {
        while self.budget.used > self.budget.limit {
            let Some((stamp, table)) = self.budget.order.pop_first() else {
                break;
            };
            match table {
                Table::Http2 => self.http2_evict_direction(stamp),
                Table::Http2Streams => self.http2_evict_streams(stamp),
                _ => self.evict(table, stamp),
            }
            self.budget.evicted = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::sequence::sequence_key;
    use crate::state::template::{TemplateField, TemplateKind};
    use crate::state::{ConversationKey, SequenceState, TemplateEntry, TemplateKey};

    fn sequence(expected: u32) -> SequenceState {
        SequenceState {
            expected: Some(expected),
            previous_frame: 1,
        }
    }

    fn template_key(id: u16) -> TemplateKey {
        TemplateKey {
            stream: sequence_key(7),
            template_id: id,
        }
    }

    fn template(fields: usize) -> TemplateEntry {
        TemplateEntry {
            kind: TemplateKind::Data,
            scope_count: 0,
            frame: 1,
            fields: vec![
                TemplateField {
                    element: 8,
                    length: 4,
                    enterprise: None,
                };
                fields
            ],
        }
    }

    fn sequence_charge() -> usize {
        StateStore::<SequenceState>::charge_for(&sequence(0))
    }

    fn template_charge(fields: usize) -> usize {
        StateStore::<TemplateEntry>::charge_for(&template(fields))
    }

    /// The session order and the tables agree entry for entry and byte for
    /// byte.
    fn assert_consistent(state: &SessionState) {
        let (entries, bytes) = state.table_totals();
        assert_eq!(state.budget.order.len(), entries);
        assert_eq!(state.used(), bytes);
        assert!(state.used() <= state.limit());
    }

    #[test]
    fn used_tracks_exact_charges_and_take_releases_them() {
        let mut state = SessionState::new(1 << 20);
        assert!(state.put(sequence_key(1), sequence(1)));
        assert!(state.put(template_key(1), template(4)));
        assert_eq!(state.used(), sequence_charge() + template_charge(4));
        assert_eq!(state.sequences.used(), sequence_charge());
        assert_eq!(state.templates.used(), template_charge(4));
        assert_consistent(&state);

        assert!(state.remove_template(&template_key(1)));
        assert_eq!(state.used(), sequence_charge());
        let taken = state
            .sequences
            .take_with(&mut state.budget, &sequence_key(1));
        assert_eq!(taken, Some(sequence(1)));
        assert_eq!(state.used(), 0);
        assert_consistent(&state);
    }

    #[test]
    fn replacing_a_key_releases_the_old_charge_and_stamp() {
        let mut state = SessionState::new(1 << 20);
        state.put(template_key(1), template(1));
        state.put(template_key(1), template(3));
        assert_eq!(state.used(), template_charge(3));
        assert_eq!(state.templates.len(), 1);
        assert_consistent(&state);
    }

    #[test]
    fn a_lookup_changes_eviction_order() {
        let mut state = SessionState::new(sequence_charge() * 2);
        state.put(sequence_key(1), sequence(1));
        state.put(sequence_key(2), sequence(2));
        assert!(state.lookup_sequence(&sequence_key(1)).is_some());

        assert!(state.put(sequence_key(3), sequence(3)));
        assert!(state.sequences.peek(&sequence_key(1)).is_some());
        assert!(state.sequences.peek(&sequence_key(2)).is_none());
        assert!(state.sequences.peek(&sequence_key(3)).is_some());
        assert_consistent(&state);
    }

    #[test]
    fn eviction_keeps_the_inserted_entry() {
        let mut state = SessionState::new(sequence_charge());
        state.put(sequence_key(1), sequence(1));
        assert!(state.put(sequence_key(2), sequence(2)));
        assert!(state.sequences.peek(&sequence_key(1)).is_none());
        assert!(state.sequences.peek(&sequence_key(2)).is_some());
        assert!(!state.take_dropped(), "evicting older state is not a loss");
        assert!(state.take_evicted());
        assert!(!state.take_evicted(), "a frame consumes the note once");
        assert_consistent(&state);
    }

    #[test]
    fn a_newer_entry_evicts_the_oldest_entry_of_another_table() {
        // One byte short of room for both.
        let mut state = SessionState::new(template_charge(8) + sequence_charge() - 1);
        state.put(sequence_key(1), sequence(1));
        assert!(state.put(template_key(1), template(8)));

        assert!(state.sequences.is_empty());
        assert!(state.templates.peek(&template_key(1)).is_some());
        assert!(!state.take_dropped());
        assert_consistent(&state);
    }

    #[test]
    fn the_least_recently_used_entry_goes_first_whichever_table_holds_it() {
        let mut state = SessionState::new(template_charge(8) + sequence_charge());
        state.put(template_key(1), template(8));
        state.put(sequence_key(1), sequence(1));
        assert!(state.put(sequence_key(2), sequence(2)));

        assert!(state.templates.is_empty());
        assert_eq!(state.sequences.len(), 2);
        assert_consistent(&state);
    }

    #[test]
    fn growth_in_place_evicts_older_state_before_the_grown_entry() {
        let mut state = SessionState::new(template_charge(8) + sequence_charge() - 1);
        state.put(sequence_key(1), sequence(1));
        state.put(template_key(1), template(1));
        if let Some(entry) = state
            .templates
            .get_mut_for_conversation(&mut state.budget, &template_key(1))
        {
            entry.fields = template(8).fields;
        }
        state.recharge::<TemplateEntry>(&template_key(1));

        assert_eq!(state.used(), template_charge(8));
        assert!(state.sequences.is_empty());
        assert!(!state.take_dropped());
        assert_consistent(&state);
    }

    #[test]
    fn an_entry_that_grows_past_the_limit_is_reported_lost() {
        let mut state = SessionState::new(template_charge(1));
        state.put(template_key(1), template(1));
        if let Some(entry) = state
            .templates
            .get_mut_for_conversation(&mut state.budget, &template_key(1))
        {
            entry.fields = template(2).fields;
        }
        state.recharge::<TemplateEntry>(&template_key(1));

        assert_eq!(state.used(), 0);
        assert!(state.templates.is_empty());
        assert!(state.take_dropped());
        assert_consistent(&state);
    }

    #[test]
    fn an_entry_that_outgrows_the_limit_evicts_nothing_else() {
        let mut state = SessionState::new(template_charge(1) + sequence_charge());
        let oversized = state.limit() / size_of::<TemplateField>() + 1;
        state.put(sequence_key(1), sequence(1));
        state.put(template_key(1), template(1));
        if let Some(entry) = state
            .templates
            .get_mut_for_conversation(&mut state.budget, &template_key(1))
        {
            entry.fields = template(oversized).fields;
        }
        state.recharge::<TemplateEntry>(&template_key(1));

        assert!(state.templates.is_empty());
        assert!(
            state.sequences.peek(&sequence_key(1)).is_some(),
            "older state that fits stays"
        );
        assert_eq!(state.used(), sequence_charge());
        assert!(state.take_dropped());
        assert!(!state.take_evicted());
        assert_consistent(&state);
    }

    #[test]
    fn a_value_larger_than_the_budget_is_dropped() {
        let mut state = SessionState::new(template_charge(1));
        state.put(sequence_key(1), sequence(1));
        assert!(!state.put(template_key(1), template(2)));
        assert!(
            state.sequences.peek(&sequence_key(1)).is_some(),
            "a value that cannot fit evicts nothing"
        );
        assert!(state.templates.is_empty());
        assert!(state.take_dropped());
        assert!(!state.take_evicted());
        assert_consistent(&state);
        let expert = state_dropped_expert();
        assert_eq!(expert.severity, Severity::Warning);
        assert_eq!(expert.group, Group::Sequence);
        assert!(!expert.message.is_empty());
    }

    #[test]
    fn zero_budget_retains_nothing() {
        let mut state = SessionState::new(0);
        assert!(!state.put(sequence_key(1), sequence(1)));
        assert_eq!(state.used(), 0);
        assert!(state.sequences.is_empty());
        assert!(
            !state.take_dropped(),
            "disabled retention is not a state loss"
        );
        assert!(!state.take_evicted());
        assert_consistent(&state);
    }

    #[test]
    fn suspended_state_neither_reads_nor_writes() {
        let mut state = SessionState::new(1 << 20);
        state.put(sequence_key(1), sequence(1));

        assert!(!state.set_suspended(true));
        assert!(state.lookup_sequence(&sequence_key(1)).is_none());
        assert!(!state.put(sequence_key(2), sequence(2)));
        assert_eq!(state.sequences.len(), 1);
        assert_eq!(state.used(), sequence_charge());

        assert!(state.set_suspended(false));
        assert!(state.lookup_sequence(&sequence_key(1)).is_some());
        assert_consistent(&state);
    }

    #[test]
    fn a_conversation_stored_while_suspended_still_settles_the_budget() {
        let (conversation, _) = ConversationKey::ipv4([192, 0, 2, 1], 53, [192, 0, 2, 2], 1024);
        let mut probe = SessionState::new(1 << 20);
        probe.udp_stream_timed(conversation, true, None);
        let conversation_charge = probe.used();
        assert!(sequence_charge() <= conversation_charge);

        let mut state = SessionState::new(conversation_charge);
        state.put(sequence_key(1), sequence(1));
        state.set_suspended(true);
        state.udp_stream_timed(conversation, true, None);

        assert!(state.sequences.is_empty(), "older state made room");
        assert_eq!(state.conversations.len(), 1);
        assert_consistent(&state);
    }

    #[test]
    fn an_exhausted_clock_stops_retaining_new_values() {
        let mut state = SessionState::new(1 << 20);
        state.put(sequence_key(1), sequence(1));
        state.budget.clock = u64::MAX;

        assert!(!state.put(sequence_key(2), sequence(2)));
        assert!(state.take_dropped());
        assert!(
            state.lookup_sequence(&sequence_key(1)).is_some(),
            "a lookup keeps the old stamp"
        );
        assert_consistent(&state);
    }
}
