//! Harness tests: committed fixtures and goldens must match the registry, and
//! golden comparison must report differences clearly.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use packetfin_testkit::fixtures::{self, Fixture, GoldenCase};
use packetfin_testkit::golden::Suite;
use packetfin_testkit::{export, golden};

#[test]
fn fixture_registry_has_unique_names() {
    let fixtures = fixtures::all();
    assert_eq!(fixtures.len(), 307);
    let mut names = HashSet::new();
    for fixture in fixtures {
        assert!(
            names.insert(fixture.name),
            "duplicate fixture name: {}",
            fixture.name
        );
    }
}

#[test]
fn committed_fixtures_match_generated_bytes() -> Result<(), String> {
    for fixture in fixtures::all() {
        let path = golden::fixtures_dir().join(fixture.file_name());
        let committed =
            fs::read(&path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let generated = fixture.build()?;
        if committed != generated {
            return Err(format!(
                "fixture {} ({}) differs: committed {} bytes, generated {} bytes; run `cargo run -p packetfin-testkit --bin gen-fixtures`",
                fixture.name,
                path.display(),
                committed.len(),
                generated.len()
            ));
        }
    }
    Ok(())
}

#[test]
fn every_case_has_stored_golden_files() -> Result<(), String> {
    let directory = golden::golden_dir();
    for fixture in fixtures::all() {
        for case in fixture.cases() {
            let case = case.with_paths(Path::new("output"), Path::new("scratch"));
            let capture = case.capture.as_ref().map(|_| "file");
            for extension in ["stdout", "stderr", "status"].into_iter().chain(capture) {
                let path = directory
                    .join(fixture.name)
                    .join(format!("{}.{extension}", case.id));
                if !path.is_file() {
                    return Err(format!(
                        "missing golden file {}; maintainers regenerate expected output",
                        path.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

/// A suite no enabled test names would leave the cases that declare it
/// uncompared.
#[test]
fn every_declared_suite_is_named_by_a_test() -> Result<(), String> {
    let mut bodies = Vec::new();
    for path in read_dir(&golden::repo_root().join("crates/packetfin/tests"))? {
        if path.extension().is_some_and(|extension| extension == "rs") {
            let source = fs::read_to_string(&path)
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            bodies.extend(enabled_test_bodies(&source));
        }
    }
    let unnamed: BTreeSet<_> = golden::cases_of(Some)
        .map(|(_, _, suite)| suite.name())
        .filter(|name| !bodies.iter().any(|body| names_variant(body, name)))
        .collect();
    if unnamed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "no enabled test names these declared suites: {unnamed:?}"
        ))
    }
}

/// The code of the `#[test]` functions in `source` that run on every
/// platform: not `#[ignore]`d and not behind a `cfg` or `cfg_attr` gate.
///
/// Test files declare their tests at the top level, so a function runs
/// from its unindented `fn` line to its unindented closing brace.
fn enabled_test_bodies(source: &str) -> Vec<String> {
    let code = code_only(source);
    let mut bodies = Vec::new();
    let mut attributes: Vec<&str> = Vec::new();
    let mut lines = code.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("#[") {
            attributes.push(trimmed);
            continue;
        }
        let test = attributes.contains(&"#[test]");
        let enabled = !attributes.iter().any(|attribute| {
            ["#[ignore", "#[cfg(", "#[cfg_attr("]
                .iter()
                .any(|gate| attribute.starts_with(gate))
        });
        attributes.clear();
        if !line.starts_with("fn ") || !test {
            continue;
        }
        let mut body = String::new();
        for line in std::iter::once(line).chain(lines.by_ref()) {
            body.push_str(line);
            body.push('\n');
            if line == "}" {
                break;
            }
        }
        if enabled {
            bodies.push(body);
        }
    }
    bodies
}

/// `source` without its comments and its string and character literals,
/// keeping every line break so the lines still match the source.
fn code_only(source: &str) -> String {
    let mut code = String::with_capacity(source.len());
    let mut chars = source.chars().peekable();
    // The last two characters kept, to tell a raw string's `r` or `br`
    // from the end of an identifier.
    let mut previous = [' '; 2];
    let identifier = |character: char| character.is_alphanumeric() || character == '_';
    while let Some(character) = chars.next() {
        match character {
            '/' if chars.next_if_eq(&'/').is_some() => {
                for skipped in chars.by_ref() {
                    if skipped == '\n' {
                        code.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.next_if_eq(&'*').is_some() => {
                // Block comments nest.
                let mut depth = 1_usize;
                while depth > 0 {
                    let Some(skipped) = chars.next() else {
                        break;
                    };
                    if skipped == '/' && chars.next_if_eq(&'*').is_some() {
                        depth += 1;
                    } else if skipped == '*' && chars.next_if_eq(&'/').is_some() {
                        depth -= 1;
                    } else if skipped == '\n' {
                        code.push('\n');
                    }
                }
            }
            '"' => skip_string(&mut chars, &mut code, None),
            'r' if (!identifier(previous[1])
                || (previous[1] == 'b' && !identifier(previous[0])))
                && matches!(chars.peek(), Some('"' | '#')) =>
            {
                let mut hashes = 0_usize;
                let mut ahead = chars.clone();
                while ahead.next_if_eq(&'#').is_some() {
                    hashes += 1;
                }
                if ahead.next_if_eq(&'"').is_some() {
                    chars = ahead;
                    skip_string(&mut chars, &mut code, Some(hashes));
                } else {
                    // A raw identifier such as `r#type`.
                    code.push('r');
                    previous = [previous[1], 'r'];
                }
                continue;
            }
            '\'' => {
                let mut ahead = chars.clone();
                match (ahead.next(), ahead.next()) {
                    (Some('\\'), _) => {
                        chars.next();
                        chars.next();
                        for skipped in chars.by_ref() {
                            if skipped == '\'' {
                                break;
                            }
                        }
                    }
                    (Some(_), Some('\'')) => {
                        chars.next();
                        chars.next();
                    }
                    // A lifetime or a label.
                    _ => code.push('\''),
                }
            }
            _ => code.push(character),
        }
        let kept = if matches!(character, '"' | '\'' | '/') {
            ' '
        } else {
            character
        };
        previous = [previous[1], kept];
    }
    code
}

/// Skip a string literal whose opening quote was consumed: an escaped one,
/// or a raw one closed by a quote and `hashes` hash signs.
fn skip_string(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    code: &mut String,
    hashes: Option<usize>,
) {
    while let Some(skipped) = chars.next() {
        match skipped {
            '\n' => code.push('\n'),
            '\\' if hashes.is_none() => {
                if chars.next() == Some('\n') {
                    code.push('\n');
                }
            }
            '"' => {
                let wanted = hashes.unwrap_or(0);
                let mut ahead = chars.clone();
                if (0..wanted).all(|_| ahead.next_if_eq(&'#').is_some()) {
                    *chars = ahead;
                    return;
                }
            }
            _ => {}
        }
    }
}

/// Whether `code` names `Suite::name` as a whole path.
fn names_variant(code: &str, name: &str) -> bool {
    let path = format!("Suite::{name}");
    let identifier = |character: char| character.is_alphanumeric() || character == '_';
    code.match_indices(&path).any(|(start, _)| {
        let before = code.get(..start).and_then(|head| head.chars().next_back());
        let after = code
            .get(start + path.len()..)
            .and_then(|rest| rest.chars().next());
        !before.is_some_and(identifier) && !after.is_some_and(identifier)
    })
}

#[test]
fn only_enabled_tests_and_whole_paths_name_a_suite() {
    let source = "\
#[test]
fn compared() {
    golden::compare_owned_cases(Suite::Detail, BIN).ok();
    // Suite::Stats is only mentioned here.
}

#[test]
#[ignore = \"slow\"]
fn skipped() {
    golden::owned_cases(Suite::Hexdump);
}

fn helper() {
    golden::owned_cases(Suite::Print);
}

#[test]
fn other() {
    MySuite::Json;
    Suite::PdmlLines(&[]);
}

#[test]
#[cfg_attr(windows, ignore)]
fn gated() {
    golden::owned_cases(Suite::Ek);
}

#[cfg(unix)]
#[test]
fn unix_only() {
    golden::owned_cases(Suite::Summary);
}

#[test]
fn literals() {
    /* Suite::Fields is /* nested */ Suite::Filter here. */
    let _ = \"Suite::Write // Suite::JsonLines\";
    let _ = r#\"Suite::Psml \" Suite::Labels\"#;
    let _ = br\"Suite::Raw\";
    let _ = ['\\'', '\"'];
    let _: &'static str = \"\";
    golden::owned_cases(Suite::Xml);
}
";
    let bodies = enabled_test_bodies(source);
    let named = |name| bodies.iter().any(|body| names_variant(body, name));
    assert!(named("Detail"));
    assert!(named("PdmlLines"));
    assert!(!named("Stats"), "a comment does not compare");
    assert!(!named("Hexdump"), "an ignored test does not run");
    assert!(!named("Print"), "a helper alone is not a test");
    assert!(!named("Json"), "another type's variant is not a suite");
    assert!(!named("Pdml"), "a longer variant is not this one");
    assert!(
        !named("Ek"),
        "a test ignored on one platform does not count"
    );
    assert!(
        !named("Summary"),
        "a test gated to one platform does not count"
    );
    for literal in [
        "Fields",
        "Filter",
        "Write",
        "JsonLines",
        "Psml",
        "Labels",
        "Raw",
    ] {
        assert!(
            !named(literal),
            "{literal}: comments and literals do not compare"
        );
    }
    assert!(named("Xml"), "code after the literals still counts");
}

/// Only the write suite compares a written capture, so only its cases may
/// name an `{output}` file, and bytes beyond the stored capture need one.
#[test]
fn only_write_cases_produce_a_compared_capture() {
    for (fixture, case, _) in golden::cases_of(Some) {
        let writes = case
            .with_paths(Path::new("output"), Path::new("scratch"))
            .capture
            .is_some();
        match case.suite {
            Suite::Write(unstored) => assert!(
                writes || unstored.is_empty(),
                "{}/{}: declares unstored capture bytes but writes no capture",
                fixture.name,
                case.id
            ),
            _ => assert!(
                !writes,
                "{}/{}: writes a capture that its {:?} suite does not compare",
                fixture.name, case.id, case.suite
            ),
        }
    }
}

/// Every stored file must be the output of a registered case: a stale file
/// would otherwise look covered while no test reads it.
#[test]
fn every_stored_golden_file_belongs_to_a_case() -> Result<(), String> {
    let mut expected = HashSet::new();
    for fixture in fixtures::all() {
        for case in fixture.cases() {
            let case = case.with_paths(Path::new("output"), Path::new("scratch"));
            for extension in ["stdout", "stderr", "status"] {
                expected.insert(format!("{}/{}.{extension}", fixture.name, case.id));
            }
            if case.capture.is_some() {
                expected.insert(format!("{}/{}.file", fixture.name, case.id));
            }
        }
    }
    for case in export::CASES {
        expected.insert(format!("{}/export-{}.manifest", case.fixture, case.id));
    }
    let mut stray = Vec::new();
    for directory in read_dir(&golden::golden_dir())? {
        let Some(fixture) = directory.file_name().and_then(|name| name.to_str()) else {
            stray.push(directory.display().to_string());
            continue;
        };
        if !directory.is_dir() {
            stray.push(fixture.to_string());
            continue;
        }
        for file in read_dir(&directory)? {
            let name = file
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if !expected.contains(&format!("{fixture}/{name}")) {
                stray.push(format!("{fixture}/{name}"));
            }
        }
    }
    stray.sort();
    if stray.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "stored golden files with no registered case: {}",
            stray.join(", ")
        ))
    }
}

fn read_dir(directory: &Path) -> Result<Vec<PathBuf>, String> {
    fs::read_dir(directory)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.path()))
                .collect()
        })
        .map_err(|error| format!("cannot list {}: {error}", directory.display()))
}

#[test]
fn fixture_building_is_deterministic() -> Result<(), String> {
    for fixture in fixtures::all() {
        let first = fixture.build()?;
        let second = fixture.build()?;
        if first != second {
            return Err(format!(
                "fixture {} built different bytes on two runs",
                fixture.name
            ));
        }
    }
    Ok(())
}

#[test]
fn pcap_rejects_fraction_beyond_resolution() -> Result<(), String> {
    use packetfin_testkit::{ByteOrder, Timestamp, TimestampResolution};

    let mut file =
        packetfin_testkit::pcap::Pcap::new(ByteOrder::Little, TimestampResolution::Microsecond);
    let result = file.push(Timestamp::new(0, 1_000_000), Vec::new());
    if result.is_ok() {
        return Err("a microsecond pcap accepted a fraction of one second".to_string());
    }
    Ok(())
}

#[test]
fn compare_case_accepts_matching_output_and_ignores_stderr() -> Result<(), String> {
    let fixture = fixture_named("garbage")?;
    let case = fixture
        .cases()
        .into_iter()
        .find(|case| case.id == "frame-fields")
        .ok_or_else(|| "garbage fixture has no frame-fields case".to_string())?;
    let stored = golden::load(fixture.name, case.id)?;
    if stored.stderr.is_empty() {
        return Err("garbage golden should carry the expected stderr".to_string());
    }
    golden::compare_case(fixture.name, &case, &stored.stdout, stored.status)
}

#[test]
fn compare_case_rejects_changed_stdout() -> Result<(), String> {
    let (fixture, case, stored) = sample()?;
    let mut stdout = stored.stdout.clone();
    stdout.push(b'!');
    let message = expect_case_mismatch(fixture, &case, &stdout, stored.status)?;
    if !message.contains("stdout") {
        return Err(format!("message does not name stdout: {message}"));
    }
    Ok(())
}

#[test]
fn compare_case_rejects_changed_status() -> Result<(), String> {
    let (fixture, case, stored) = sample()?;
    let message = expect_case_mismatch(
        fixture,
        &case,
        &stored.stdout,
        stored.status.wrapping_add(1),
    )?;
    if !message.contains("status") {
        return Err(format!("message does not name status: {message}"));
    }
    Ok(())
}

/// A PDML case compares after its suite's normalization: a different
/// generation time is accepted, while any other changed byte is not.
#[test]
fn compare_case_normalizes_by_the_declared_suite() -> Result<(), String> {
    let (fixture, case, ()) = golden::cases_of(|suite| (suite == Suite::Pdml).then_some(()))
        .next()
        .ok_or("no PDML case is registered")?;
    let stored = golden::load(fixture.name, case.id)?;
    let text = String::from_utf8_lossy(&stored.stdout);
    if !text.contains(" time=\"time\"") {
        return Err(format!(
            "{}/{}: stored PDML has no normalized time",
            fixture.name, case.id
        ));
    }
    let retimed = text.replacen(" time=\"time\"", " time=\"Thu Jan  1 00:00:00 1970\"", 1);
    golden::compare_case(fixture.name, &case, retimed.as_bytes(), stored.status)?;
    let mut changed = retimed.into_bytes();
    changed.push(b'!');
    let message = expect_case_mismatch(fixture, &case, &changed, stored.status)?;
    if !message.contains("stdout") {
        return Err(format!("message does not name stdout: {message}"));
    }
    Ok(())
}

fn fixture_named(name: &str) -> Result<&'static Fixture, String> {
    fixtures::all()
        .iter()
        .find(|fixture| fixture.name == name)
        .ok_or_else(|| format!("fixture {name} is not registered"))
}

fn sample() -> Result<(&'static Fixture, GoldenCase, golden::Golden), String> {
    let fixture = fixtures::all().first().ok_or("fixture registry is empty")?;
    let case = fixture
        .cases()
        .into_iter()
        .next()
        .ok_or("golden case registry is empty")?;
    let stored = golden::load(fixture.name, case.id)?;
    Ok((fixture, case, stored))
}

fn expect_case_mismatch(
    fixture: &Fixture,
    case: &GoldenCase,
    stdout: &[u8],
    status: i32,
) -> Result<String, String> {
    match golden::compare_case(fixture.name, case, stdout, status) {
        Ok(()) => Err(format!(
            "changed stdout or status for {}/{} was accepted",
            fixture.name, case.id
        )),
        Err(message) => {
            if !message.contains(fixture.name) {
                return Err(format!("message does not name the fixture: {message}"));
            }
            if !message.contains(case.id) {
                return Err(format!("message does not name the case: {message}"));
            }
            Ok(message)
        }
    }
}
