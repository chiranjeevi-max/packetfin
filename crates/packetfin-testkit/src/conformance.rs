//! Reviewed exceptions to the stored expected output.
//!
//! Each entry replaces one golden stdout with a complete output derived from
//! the capture and a published definition, recorded in
//! `tests/conformance/README.md`. Only the comparisons read this table
//! (`golden::compare_case` and `golden::load_expected`); `golden::load` and
//! the maintainers' generator always address the original files, which stay
//! intact.

pub(crate) struct Expectation {
    path: &'static str,
    pub(crate) basis: &'static str,
    pub(crate) contents: &'static str,
}

// A registered file that is missing fails the build; it never falls back to
// the golden.
macro_rules! expectations {
    ($($basis:literal => [$($path:literal),+ $(,)?]),+ $(,)?) => {
        &[$($(Expectation {
            path: $path,
            basis: $basis,
            contents: include_str!(concat!("../../../tests/conformance/", $path)),
        }),+),+]
    };
}

const CASES: &[Expectation] = expectations! {
    "frame delta from the previous frame's timestamp" => [
        "dns-pairs/dns-link-fields-m1.stdout",
        "dns-pairs/summary-sparse-r.stdout",
        "http-links/summary-sparse-r.stdout",
    ],
    "IANA service-name registry, primary name per transport" => [
        "names-services/summary-names-services.stdout",
    ],
    "RFC 4443 sections 3.1, 3.3 and 3.4 code names" => [
        "icmpv6-error/summary.stdout",
        "icmpv6-truncated/summary.stdout",
    ],
    "RFC 1035 section 5.1 presentation of a label" => [
        "dns-label-text/dns-fields.stdout",
        "dns-label-text/dns-tree.stdout",
        "dns-label-text/summary.stdout",
        "xml-escape/pdml-escape.stdout",
    ],
    "RFC 1035 section 4.1.4 name length of a decoded name only" => [
        "dns-malformed/dns-fields.stdout",
        "dns-malformed/dns-tree.stdout",
    ],
    "RFC 5010 section 3 one-octet Flags suboption" => [
        "dhcp-option-82/detail-tree.stdout",
        "dhcp-option-82/dhcp-fields.stdout",
        "dhcp-option-82/ek-tree.stdout",
        "dhcp-option-82/json-tree.stdout",
        "dhcp-option-82/pdml-tree.stdout",
    ],
    "RFC 8926 section 3.4 protocol type of each Geneve layer" => [
        "geneve-tunnel/summary.stdout",
    ],
    "RFC 9112 section 6 message body, each byte once" => [
        "follow-http/follow-http-no-desegment.stdout",
    ],
};

/// The reviewed expectation for one case's stdout, by `fixture/case.stdout`.
pub(crate) fn find(path: &str) -> Option<&'static Expectation> {
    CASES.iter().find(|case| case.path == path)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;

    use super::{CASES, find};
    use crate::golden::{self, Suite};

    #[test]
    fn every_file_is_registered_once() -> std::io::Result<()> {
        let root = golden::repo_root().join("tests/conformance");
        let mut paths = BTreeSet::new();
        for entry in CASES {
            assert!(
                paths.insert(root.join(entry.path)),
                "duplicate {}",
                entry.path
            );
        }
        for fixture in fs::read_dir(&root)? {
            let fixture = fixture?.path();
            if fixture == root.join("README.md") {
                continue;
            }
            for file in fs::read_dir(fixture)? {
                let file = file?.path();
                assert!(paths.remove(&file), "unregistered {}", file.display());
            }
        }
        assert!(paths.is_empty(), "missing files: {paths:?}");
        Ok(())
    }

    #[test]
    fn each_entry_replaces_exactly_one_differing_golden() -> Result<(), String> {
        let mut pending: BTreeSet<_> = CASES.iter().map(|entry| entry.path).collect();
        for (fixture, case, _) in golden::cases_of(Some) {
            let path = format!("{}/{}.stdout", fixture.name, case.id);
            let Some(entry) = find(&path) else { continue };
            let original = golden::load(fixture.name, case.id)?;
            let reviewed = entry.contents.as_bytes();
            assert_eq!(
                case.suite.normalization().apply(reviewed),
                reviewed,
                "{path}: store the normalized output"
            );
            // Every suite is named, so a new one has to choose how its
            // reviewed output is checked. A partial suite's test holds its
            // comparison, so it checks the entry there (`is_reviewed`).
            let whole_stdout = match case.suite {
                Suite::Fields
                | Suite::Summary
                | Suite::Filter
                | Suite::Detail
                | Suite::Hexdump
                | Suite::Print
                | Suite::Json
                | Suite::Pdml
                | Suite::Psml
                | Suite::TabsEk
                | Suite::Stats
                | Suite::Write(_) => true,
                Suite::PdmlLines(_) | Suite::EkTree => false,
                Suite::PdmlPlacement
                | Suite::EkLayer(_)
                | Suite::EkExtents(_)
                | Suite::EkQuoted
                | Suite::EkPlacement
                | Suite::Ps => {
                    return Err(format!(
                        "{path}: the {:?} test does not check a reviewed entry",
                        case.suite
                    ));
                }
            };
            if whole_stdout {
                let compare =
                    |bytes: &[u8], status| golden::compare_case(fixture.name, &case, bytes, status);
                compare(reviewed, original.status)?;
                assert!(
                    compare(&original.stdout, original.status).is_err(),
                    "{path}: the golden agrees, so the entry is redundant"
                );
                assert!(compare(reviewed, original.status ^ 1).is_err(), "{path}");
                let mut changed = reviewed.to_vec();
                changed.push(b'!');
                assert!(compare(&changed, original.status).is_err(), "{path}");
            }
            pending.remove(entry.path);
        }
        assert!(pending.is_empty(), "no matching case: {pending:?}");
        Ok(())
    }
}
