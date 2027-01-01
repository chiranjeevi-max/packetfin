//! The session's state tables, declared once.
//!
//! Each line names a table, the [`SessionState`] field that holds it, its
//! key and its value type. The list generates the [`Table`] tag kept in the
//! session's least-recently-used order, the [`Retained`] impl that finds a
//! value type's table, and the dispatch that evicts an entry by its tag.

use super::SessionState;
use super::budget::{Budget, Retained, StateStore};
use super::conversation::{ConversationKey, ConversationState, ConversationStateKey};
use super::dns::{DnsTransaction, DnsTransactionKey};
use super::fragment::{FragmentBuffer, FragmentKey};
use super::http2::{Http2Direction, Http2Key, Http2Streams};
use super::sequence::{Ipv4Sequence, SequenceKey, SequenceState};
use super::snmp::{SnmpTransaction, SnmpTransactionKey};
use super::stream::{
    DnsConversation, HttpConversation, TlsConversation, TlsHandshake, TlsHandshakeKey,
    TlsPlaintext, TlsPlaintextKey,
};
use super::template::{TemplateEntry, TemplateKey};
use crate::decode::tls::TlsFlow;

macro_rules! session_tables {
    ($($variant:ident => $field:ident: $key:ty => $value:ty;)*) => {
        /// The session table that holds an entry.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(super) enum Table {
            $($variant,)*
        }

        $(
            impl Retained for $value {
                type Key = $key;
                const TABLE: Table = Table::$variant;

                fn table(state: &mut SessionState) -> (&mut StateStore<Self>, &mut Budget) {
                    (&mut state.$field, &mut state.budget)
                }
            }
        )*

        impl SessionState {
            /// Evict the entry stamped `stamp` from `table`.
            pub(super) fn evict(&mut self, table: Table, stamp: u64) {
                match table {
                    $(Table::$variant => self.$field.evict(&mut self.budget, stamp),)*
                }
            }

            /// Entries and bytes retained by every table together.
            #[cfg(test)]
            pub(super) fn table_totals(&self) -> (usize, usize) {
                let mut totals = (0, 0);
                $(
                    totals.0 += self.$field.len();
                    totals.1 += self.$field.used();
                )*
                totals
            }
        }
    };
}

session_tables! {
    Conversations => conversations: ConversationStateKey => ConversationState;
    Fragments => fragments: FragmentKey => FragmentBuffer;
    Templates => templates: TemplateKey => TemplateEntry;
    Ipv4Sequences => ipv4_sequences: SequenceKey<std::net::Ipv4Addr> => Ipv4Sequence;
    Sequences => sequences: SequenceKey => SequenceState;
    Dns => dns: DnsTransactionKey => DnsTransaction;
    Snmp => snmp: SnmpTransactionKey => SnmpTransaction;
    DnsTcp => dns_tcp: ConversationKey => DnsConversation;
    Http => http: ConversationKey => HttpConversation;
    Http2 => http2: Http2Key => Http2Direction;
    Http2Streams => http2_streams: ConversationKey => Http2Streams;
    Tls => tls: ConversationKey => TlsConversation;
    TlsFlows => tls_flows: ConversationKey => TlsFlow;
    TlsHandshake => tls_handshake: TlsHandshakeKey => TlsHandshake;
    TlsPlaintext => tls_plaintext: TlsPlaintextKey => TlsPlaintext;
}
