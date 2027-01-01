//! Bounded cache of NetFlow v9 and IPFIX templates.
//!
//! Template IDs belong to the same stream as the sequence counter
//! (RFC 3954 section 5.1 and RFC 7011 sections 2 and 8.1).
//!
//! The cache keeps at most 4096 templates and 8 MiB of metadata. Both limits
//! are independent of the session budget: the session ledger still accounts
//! every byte and may evict templates for other state, while this table
//! evicts its own least-recently-used entries when either limit would be
//! exceeded.

use std::mem::size_of;

use super::SequenceKey;
use super::budget::{Budget, StateStore, StateValue};

/// Most templates the cache retains.
pub(crate) const MAX_TEMPLATES: usize = 4096;

/// Most metadata bytes the cache retains.
pub(crate) const MAX_TEMPLATE_BYTES: usize = 8 * 1024 * 1024;

/// Most fields a single template may declare.
///
/// RFC 3954 and RFC 7011 put no small bound on the field count. Packetfin
/// refuses a template with more fields, which keeps a hostile field count
/// from multiplying the per-record decoding work.
pub(crate) const MAX_TEMPLATE_FIELDS: usize = 60;

/// Cache key for one template definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct TemplateKey {
    /// Stream that advertised the template.
    pub stream: SequenceKey,
    /// Template ID.
    pub template_id: u16,
}

/// Whether a template describes data records or option records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TemplateKind {
    /// Data template; every field is a flow field.
    Data,
    /// v9 options template; the first `scope_count` fields use the v9 scope
    /// field types of RFC 3954 section 6.1.
    OptionsV9,
    /// IPFIX options template; scope fields are ordinary information
    /// elements (RFC 7011 section 3.4.2).
    OptionsIpfix,
}

/// One template field: information element, encoded width and optional
/// private enterprise number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TemplateField {
    /// Information element ID, with the enterprise bit removed.
    pub element: u16,
    /// Encoded width in octets.
    pub length: u16,
    /// Private enterprise number for an enterprise-specific element.
    pub enterprise: Option<u32>,
}

/// A cached template definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TemplateEntry {
    /// Data or options template.
    pub kind: TemplateKind,
    /// Number of leading scope fields for an options template.
    pub scope_count: u16,
    /// Frame number that defined this version of the template.
    pub frame: u64,
    /// Fields in wire order.
    pub fields: Vec<TemplateField>,
}

impl TemplateEntry {
    /// Total encoded width of one data record, or `None` when it is empty or
    /// would overflow `usize`.
    pub fn record_length(&self) -> Option<usize> {
        let mut length = 0_usize;
        for field in &self.fields {
            length = length.checked_add(usize::from(field.length))?;
        }
        (length > 0).then_some(length)
    }
}

impl StateValue for TemplateEntry {
    fn state_bytes(&self) -> usize {
        self.fields
            .capacity()
            .saturating_mul(size_of::<TemplateField>())
    }
}

/// Evict least-recently-used templates until `entry` fits both the entry
/// count and metadata caps, returning whether it may be stored.
///
/// The session then stores it under the session budget, which may evict
/// templates for other state too.
pub(super) fn make_room(
    templates: &mut StateStore<TemplateEntry>,
    budget: &mut Budget,
    key: &TemplateKey,
    entry: &TemplateEntry,
) -> bool {
    if budget.suspended() {
        // A quoted header retains nothing, so it must not evict templates to
        // make room either.
        return false;
    }
    let charge = StateStore::<TemplateEntry>::charge_for(entry);
    let Some(available) = MAX_TEMPLATE_BYTES.checked_sub(charge) else {
        // Unreachable while MAX_TEMPLATE_FIELDS bounds the vector, but keep
        // the hard limit independent of that constant.
        return false;
    };
    while templates.len() >= MAX_TEMPLATES && !templates.contains_key(key) {
        if !templates.evict_oldest(budget) {
            break;
        }
    }
    // The session charge includes every template. Only sum the table
    // when the whole session could exceed the metadata cap.
    while budget.used() > available && templates.used() > available {
        if !templates.evict_oldest(budget) {
            break;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{ConversationKey, SessionState};

    fn key(id: u16) -> TemplateKey {
        TemplateKey {
            stream: crate::state::sequence::sequence_key(7),
            template_id: id,
        }
    }

    fn entry(id: u64, fields: usize) -> TemplateEntry {
        TemplateEntry {
            kind: TemplateKind::Data,
            scope_count: 0,
            frame: id,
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

    #[test]
    fn a_template_is_visible_only_under_its_full_key() {
        let mut state = SessionState::new(1 << 20);
        state.store_template(key(256), entry(1, 2));

        assert_eq!(state.lookup_template(&key(256)), Some(entry(1, 2)));
        assert_eq!(state.lookup_template(&key(257)), None);
        let mut other = key(256);
        other.stream.port = 40001;
        assert_eq!(state.lookup_template(&other), None);
        other = key(256);
        other.stream.domain = 8;
        assert_eq!(state.lookup_template(&other), None);
        other = key(256);
        other.stream.exporter = Some([192, 0, 2, 9].into());
        assert_eq!(state.lookup_template(&other), None);
    }

    #[test]
    fn refresh_replaces_the_previous_definition() {
        let mut state = SessionState::new(1 << 20);
        state.store_template(key(256), entry(1, 2));
        state.store_template(key(256), entry(2, 3));
        assert_eq!(state.lookup_template(&key(256)), Some(entry(2, 3)));
        assert_eq!(state.templates.len(), 1);
    }

    #[test]
    fn eviction_removes_templates_before_the_entry_cap() {
        let mut state = SessionState::new(1 << 24);
        for id in 0..MAX_TEMPLATES {
            let id = u16::try_from(id).unwrap_or(u16::MAX);
            state.store_template(key(id), entry(u64::from(id), 1));
        }
        assert_eq!(state.templates.len(), MAX_TEMPLATES);
        state.store_template(key(1), entry(9_998, 1));
        assert_eq!(state.templates.len(), MAX_TEMPLATES);
        state.store_template(key(MAX_TEMPLATES as u16), entry(9_999, 1));
        assert_eq!(state.templates.len(), MAX_TEMPLATES);
        assert_eq!(state.lookup_template(&key(0)), None);
        assert!(
            !state.take_evicted(),
            "the template cap is not the state budget"
        );
        assert!(state.lookup_template(&key(MAX_TEMPLATES as u16)).is_some());
    }

    #[test]
    fn the_metadata_guard_holds_for_a_full_cache() {
        let mut state = SessionState::new(1 << 30);
        for id in 0..MAX_TEMPLATES {
            let id = u16::try_from(id).unwrap_or(u16::MAX);
            state.store_template(key(id), entry(u64::from(id), 64));
        }
        assert_eq!(state.templates.len(), MAX_TEMPLATES);
        assert!(state.templates.used() <= MAX_TEMPLATE_BYTES);
        // The 4096-entry cap binds first for 64-field templates; the 8 MiB
        // guard is a hard upper bound for a future larger field bound.
        state.store_template(key(MAX_TEMPLATES as u16), entry(1, 64));
        assert_eq!(state.templates.len(), MAX_TEMPLATES);
        assert!(state.templates.used() <= MAX_TEMPLATE_BYTES);
        assert_eq!(state.lookup_template(&key(0)), None);
    }

    #[test]
    fn the_metadata_cap_evicts_before_the_entry_limit() {
        let mut state = SessionState::new(4 * MAX_TEMPLATE_BYTES);
        // Other state uses the session budget, not the template cap.
        let (tls, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 443);
        let bytes = Vec::with_capacity(MAX_TEMPLATE_BYTES);
        state.put_tls_handshake(tls, 0, None, bytes, "", 1);
        // Exercise the independent byte cap with spare vector capacity.
        let fields = MAX_TEMPLATE_BYTES / 3 / size_of::<TemplateField>();
        for id in [256, 257, 258] {
            let mut template = entry(1, 1);
            template.fields.reserve_exact(fields);
            state.store_template(key(id), template);
        }
        assert_eq!(state.lookup_template(&key(256)), None);
        assert!(state.lookup_template(&key(257)).is_some());
        assert!(state.lookup_template(&key(258)).is_some());
        assert!(state.templates.used() <= MAX_TEMPLATE_BYTES);
        assert!(!state.take_evicted());
    }

    #[test]
    fn removal_makes_a_later_lookup_miss() {
        let mut state = SessionState::new(1 << 20);
        state.store_template(key(256), entry(1, 2));
        assert!(state.remove_template(&key(256)));
        assert!(!state.remove_template(&key(256)));
        assert_eq!(state.lookup_template(&key(256)), None);
    }

    #[test]
    fn zero_budget_retains_no_templates() {
        let mut state = SessionState::new(0);
        state.store_template(key(256), entry(1, 2));
        assert_eq!(state.lookup_template(&key(256)), None);
        assert_eq!(state.used(), 0);
    }
}
