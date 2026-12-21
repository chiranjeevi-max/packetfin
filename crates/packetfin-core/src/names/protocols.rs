//! IANA "Assigned Internet Protocol Numbers" lookups.
//!
//! One registry numbers the IPv4 Protocol field (RFC 791 section 3.1) and
//! the IPv6 Next Header field (RFC 8200 section 3), so every header that
//! carries an IP protocol number shares this table. `tools/gen-names`
//! generates it from the registry, which is dedicated to the public domain
//! (CC0 1.0). A number names its row's keyword, or the registry status
//! "Unassigned" or "Reserved" when the row has no keyword.

include!("protocols_data.rs");

/// The registry name of an IP protocol number, if the registry gives one.
pub fn ip_protocol_name(number: u8) -> Option<&'static str> {
    IP_PROTOCOLS
        .binary_search_by_key(&number, |(key, _)| *key)
        .ok()
        .and_then(|index| IP_PROTOCOLS.get(index))
        .map(|(_, name)| *name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keywords_name_assigned_numbers() {
        assert_eq!(ip_protocol_name(0), Some("HOPOPT"));
        assert_eq!(ip_protocol_name(4), Some("IPv4"));
        assert_eq!(ip_protocol_name(6), Some("TCP"));
        assert_eq!(ip_protocol_name(47), Some("GRE"));
        assert_eq!(ip_protocol_name(58), Some("IPv6-ICMP"));
        assert_eq!(ip_protocol_name(59), Some("IPv6-NoNxt"));
        assert_eq!(ip_protocol_name(89), Some("OSPFIGP"));
        assert_eq!(ip_protocol_name(13), Some("ARGUS (deprecated)"));
    }

    #[test]
    fn registry_status_names_numbers_without_a_keyword() {
        assert_eq!(ip_protocol_name(148), Some("Unassigned"));
        assert_eq!(ip_protocol_name(250), Some("Unassigned"));
        assert_eq!(ip_protocol_name(252), Some("Unassigned"));
        assert_eq!(ip_protocol_name(255), Some("Reserved"));
    }

    #[test]
    fn rows_without_a_keyword_or_status_name_nothing() {
        for number in [61, 63, 68, 99, 114, 253, 254] {
            assert_eq!(ip_protocol_name(number), None, "{number}");
        }
    }

    #[test]
    fn the_table_is_sorted_and_unique() {
        assert!(IP_PROTOCOLS.windows(2).all(|pair| match pair {
            [left, right] => left.0 < right.0,
            _ => true,
        }));
    }
}
