//! Stored golden output: loading it and comparing a run against it.

use std::env;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::fixtures::{self, Fixture, GoldenCase};

/// The stored expected output of one golden case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Golden {
    /// Expected stdout bytes.
    pub stdout: Vec<u8>,
    /// Expected stderr bytes.
    pub stderr: Vec<u8>,
    /// Expected exit status.
    pub status: i32,
}

/// Locate the repository root from this crate's manifest directory.
pub fn repo_root() -> PathBuf {
    let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    root.pop();
    root.pop();
    root
}

/// Directory holding the generated capture fixtures.
pub fn fixtures_dir() -> PathBuf {
    repo_root().join("tests/fixtures")
}

/// Directory holding the stored golden output.
pub fn golden_dir() -> PathBuf {
    repo_root().join("tests/golden")
}

/// The test that compares a registered golden case with its stored output.
///
/// Every case declares its suite where it is registered. A suite's test
/// takes its cases from [`owned_cases`], or from [`cases_of`] when the suite
/// carries data, and compares every one of them, so a case can be neither
/// skipped nor claimed by two tests. Unless a variant says otherwise, the
/// comparison covers stdout and the exit status; stderr is left out because
/// diagnostics use Packetfin's own wording.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// `-T fields` output.
    Fields,
    /// Summary lines.
    Summary,
    /// Read and display filters.
    Filter,
    /// `-V` and `-O` trees.
    Detail,
    /// `-x` hex dumps.
    Hexdump,
    /// `-P` and `-S` with other print options.
    Print,
    /// `-T json` and `-T jsonraw`.
    Json,
    /// PDML, with the producer identity and generation time normalized.
    Pdml,
    /// PSML, with the producer identity normalized.
    Psml,
    /// PDML lines of the named fields; the rest of the tree has recorded
    /// output-model differences.
    PdmlLines(&'static [&'static str]),
    /// PDML protocol nesting around IPv6 extension headers.
    PdmlPlacement,
    /// `-T tabs`, and EK limited by `-e` or `-P`: stdout and status, byte
    /// for byte.
    TabsEk,
    /// EK documents compared one by one after parsing, because the stored
    /// documents keep hash key order.
    EkTree,
    /// The layer set and the named layer of one EK document.
    EkLayer(&'static str),
    /// The named `_raw` values of one EK document and their lengths in octets.
    EkExtents(&'static [(&'static str, usize)]),
    /// The layer set of an EK document with a quoted header, and the
    /// header's nesting inside the ICMP layer; the layers themselves carry
    /// recorded output-model differences.
    EkQuoted,
    /// The layer set and transport layer of an EK document whose transport
    /// follows IPv6 extension headers.
    EkPlacement,
    /// PostScript text records; the prolog is Packetfin's own.
    Ps,
    /// `-z` statistics and follow streams.
    Stats,
    /// Capture writing: stdout and status, and the written capture after
    /// normalizing writer identity. The bytes are what Packetfin writes
    /// after the stored capture, usually none.
    Write(&'static [u8]),
}

impl Suite {
    /// How this suite's stored and observed stdout are normalized.
    pub fn normalization(self) -> Normalization {
        match self {
            Self::Pdml | Self::PdmlLines(_) | Self::PdmlPlacement => Normalization::Pdml,
            Self::Psml => Normalization::Psml,
            Self::Ps => Normalization::PsRecords,
            Self::Write(_) => Normalization::Capture,
            Self::Fields
            | Self::Summary
            | Self::Filter
            | Self::Detail
            | Self::Hexdump
            | Self::Print
            | Self::Json
            | Self::TabsEk
            | Self::EkTree
            | Self::EkLayer(_)
            | Self::EkExtents(_)
            | Self::EkQuoted
            | Self::EkPlacement
            | Self::Stats => Normalization::Exact,
        }
    }

    /// The variant's name, without the data it carries.
    pub fn name(self) -> &'static str {
        match self {
            Self::Fields => "Fields",
            Self::Summary => "Summary",
            Self::Filter => "Filter",
            Self::Detail => "Detail",
            Self::Hexdump => "Hexdump",
            Self::Print => "Print",
            Self::Json => "Json",
            Self::Pdml => "Pdml",
            Self::Psml => "Psml",
            Self::PdmlLines(_) => "PdmlLines",
            Self::PdmlPlacement => "PdmlPlacement",
            Self::TabsEk => "TabsEk",
            Self::EkTree => "EkTree",
            Self::EkLayer(_) => "EkLayer",
            Self::EkExtents(_) => "EkExtents",
            Self::EkQuoted => "EkQuoted",
            Self::EkPlacement => "EkPlacement",
            Self::Ps => "Ps",
            Self::Stats => "Stats",
            Self::Write(_) => "Write",
        }
    }
}

/// The parts of stdout that are identity, wall-clock or encoder state.
///
/// Both the stored golden and the observed output pass through the same
/// normalization, so every other byte stays exact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Normalization {
    /// Every byte is compared.
    Exact,
    /// PDML's root `creator` and `time` attributes and its stylesheet
    /// comment carry the producing program's identity and generation time.
    Pdml,
    /// PSML's root carries the producing program's identity.
    Psml,
    /// Only the PostScript `putline` text records are kept.
    PsRecords,
    /// A written capture, normalized by [`normalize_capture`].
    Capture,
}

impl Normalization {
    /// Normalize `stdout` for comparison.
    pub fn apply(self, stdout: &[u8]) -> Vec<u8> {
        match self {
            Self::Exact => stdout.to_vec(),
            Self::Capture => normalize_capture(stdout),
            Self::PsRecords => {
                let text = String::from_utf8_lossy(stdout);
                let mut out = String::with_capacity(text.len());
                for line in text.lines() {
                    if is_putline_record(line) {
                        out.push_str(line);
                        out.push('\n');
                    }
                }
                out.into_bytes()
            }
            Self::Pdml | Self::Psml => self.normalize_xml(stdout),
        }
    }

    /// Replace the identity, and for PDML the generation time, in XML output.
    fn normalize_xml(self, stdout: &[u8]) -> Vec<u8> {
        let pdml = self == Self::Pdml;
        let text = String::from_utf8_lossy(stdout);
        let mut out = String::with_capacity(text.len());
        for line in text.split_inclusive('\n') {
            if pdml && line.starts_with("<!--") {
                out.push_str("<!-- normalized -->\n");
            } else if line.starts_with("<pdml ") || line.starts_with("<psml ") {
                let mut normalized = replace_attribute(line, "creator", "creator");
                if pdml {
                    normalized = replace_attribute(&normalized, "time", "time");
                }
                out.push_str(&normalized);
            } else {
                out.push_str(line);
            }
        }
        out.into_bytes()
    }
}

/// Every registered case whose suite `select` maps to a value, with its
/// fixture and that value, in registry order.
///
/// A suite that carries data hands it to its test this way:
/// `cases_of(|suite| match suite { Suite::EkLayer(layer) => Some(layer), _ => None })`.
pub fn cases_of<T>(
    select: impl Fn(Suite) -> Option<T>,
) -> impl Iterator<Item = (&'static Fixture, GoldenCase, T)> {
    fixtures::all()
        .iter()
        .flat_map(|fixture| fixture.cases().into_iter().map(move |case| (fixture, case)))
        .filter_map(move |(fixture, case)| select(case.suite).map(|value| (fixture, case, value)))
}

/// Every registered case that declares exactly `suite`, with its fixture.
pub fn owned_cases(suite: Suite) -> impl Iterator<Item = (&'static Fixture, GoldenCase)> {
    cases_of(move |declared| (declared == suite).then_some(()))
        .map(|(fixture, case, ())| (fixture, case))
}

/// Run every case that declares `suite` with `program`, and compare it with
/// [`compare_case`].
///
/// This is the whole check for a suite whose [`Suite`] variant names no
/// other policy. The program runs from [`repo_root`], where the cases'
/// fixture paths resolve, with stdin closed. Every case runs first, and
/// each one that differs is reported with its stderr, so one failing run
/// lists them all.
pub fn compare_owned_cases(suite: Suite, program: &str) -> Result<(), String> {
    let cases: Vec<_> = owned_cases(suite).collect();
    if cases.is_empty() {
        return Err(format!("no {suite:?} golden case was compared"));
    }
    let mut failures = Vec::new();
    for (fixture, case) in &cases {
        let output = Command::new(program)
            .args(&case.args)
            .current_dir(repo_root())
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("cannot run {program}: {error}"))?;
        let status = output.status.code().unwrap_or(-1);
        if let Err(message) = compare_case(fixture.name, case, &output.stdout, status) {
            let stderr = String::from_utf8_lossy(&output.stderr);
            failures.push(format!("{message}\n  stderr: {}", stderr.trim_end()));
        }
    }
    if failures.is_empty() {
        return Ok(());
    }
    for failure in &failures {
        eprintln!("{failure}");
    }
    Err(format!(
        "{} of {} {suite:?} golden cases differ",
        failures.len(),
        cases.len()
    ))
}

/// Compare a run of `case` with its stored stdout and exit status.
///
/// A case registered under `tests/conformance/` is compared with its reviewed
/// stdout instead of the stored one; the exit status always comes from the
/// golden. Both stdouts pass through the case's [`Suite::normalization`];
/// stderr is left out because diagnostics use Packetfin's own wording.
pub fn compare_case(
    fixture: &str,
    case: &GoldenCase,
    stdout: &[u8],
    status: i32,
) -> Result<(), String> {
    let expected = load(fixture, case.id)?;
    let normalization = case.suite.normalization();
    let (source, reference) =
        reviewed(fixture, case.id).unwrap_or(("golden", expected.stdout.as_slice()));
    compare_stream(
        fixture,
        case.id,
        source,
        &normalization.apply(reference),
        &normalization.apply(stdout),
    )?;
    compare_status(fixture, case.id, expected.status, status)
}

/// The expected run of one fixture case: the stored golden, with its
/// stdout replaced by the reviewed output when the case is registered under
/// `tests/conformance/`.
///
/// Tests that compare part of a stdout (named PDML lines, EK documents and
/// layers) read their expectation here, so a reviewed case is held to the
/// same output whichever comparison it uses.
pub fn load_expected(fixture: &str, case: &str) -> Result<Golden, String> {
    let mut golden = load(fixture, case)?;
    if let Some((_, stdout)) = reviewed(fixture, case) {
        golden.stdout = stdout.to_vec();
    }
    Ok(golden)
}

/// Whether `tests/conformance/` holds a reviewed stdout for this case.
///
/// A suite that compares part of a stdout checks such an entry in its own
/// test, where its comparison lives: the golden must differ from the entry
/// in the compared part, and the entry from the golden nowhere else.
pub fn is_reviewed(fixture: &str, case: &str) -> bool {
    reviewed(fixture, case).is_some()
}

/// The basis and reviewed stdout registered for a case, if any.
fn reviewed(fixture: &str, case: &str) -> Option<(&'static str, &'static [u8])> {
    crate::conformance::find(&format!("{fixture}/{case}.stdout"))
        .map(|entry| (entry.basis, entry.contents.as_bytes()))
}

/// Load the stored stdout, stderr and exit status for one fixture case.
pub fn load(fixture: &str, case: &str) -> Result<Golden, String> {
    let directory = golden_dir().join(fixture);
    let stdout = read(&directory.join(format!("{case}.stdout")), fixture, case)?;
    let stderr = read(&directory.join(format!("{case}.stderr")), fixture, case)?;
    let status_path = directory.join(format!("{case}.status"));
    let status_text = fs::read_to_string(&status_path).map_err(|error| {
        format!(
            "golden {fixture}/{case}: cannot read {}: {error}",
            status_path.display()
        )
    })?;
    let status_line = status_text.lines().next().ok_or_else(|| {
        format!(
            "golden {fixture}/{case}: {} is empty",
            status_path.display()
        )
    })?;
    let status = status_line.trim().parse::<i32>().map_err(|error| {
        format!(
            "golden {fixture}/{case}: {} does not contain an exit status: {error}",
            status_path.display()
        )
    })?;
    Ok(Golden {
        stdout,
        stderr,
        status,
    })
}

fn compare_status(fixture: &str, case: &str, expected: i32, status: i32) -> Result<(), String> {
    if expected != status {
        return Err(format!(
            "golden {fixture}/{case}: status differs: stored {expected}, observed {status}"
        ));
    }
    Ok(())
}

fn read(path: &std::path::Path, fixture: &str, case: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|error| {
        format!(
            "golden {fixture}/{case}: cannot read {}: {error}",
            path.display()
        )
    })
}

fn compare_stream(
    fixture: &str,
    case: &str,
    source: &str,
    expected: &[u8],
    observed: &[u8],
) -> Result<(), String> {
    if expected == observed {
        return Ok(());
    }
    let first = expected
        .iter()
        .zip(observed)
        .take_while(|(expected_byte, observed_byte)| expected_byte == observed_byte)
        .count();
    let line = expected
        .iter()
        .take(first)
        .filter(|byte| **byte == b'\n')
        .count()
        + 1;
    let stored_byte = expected
        .get(first)
        .map_or_else(|| "<end>".to_string(), |byte| format!("0x{byte:02x}"));
    let observed_byte = observed
        .get(first)
        .map_or_else(|| "<end>".to_string(), |byte| format!("0x{byte:02x}"));
    Err(format!(
        "{source} {fixture}/{case}: stdout differs at byte {first} (line {line}): \
         stored {stored_byte}, observed {observed_byte}; \
         stored {} bytes, observed {} bytes",
        expected.len(),
        observed.len()
    ))
}

/// Decompress a capture stream and normalise implementation-specific bytes.
///
/// gzip, lz4 and zstd output is stored decompressed because the compressed
/// frame bytes are encoder-specific. A pcapng stream then gets its
/// `shb_userappl` values replaced and its name-resolution block bodies
/// canonicalised; pcap bytes are returned unchanged.
pub fn normalize_capture(bytes: &[u8]) -> Vec<u8> {
    let decompressed = decompress_capture(bytes);
    normalize_pcapng(&decompressed).unwrap_or(decompressed)
}

/// Decode gzip, lz4 or zstd framing, leaving every other byte stream
/// unchanged.
fn decompress_capture(bytes: &[u8]) -> Vec<u8> {
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        if flate2::read::MultiGzDecoder::new(bytes)
            .read_to_end(&mut out)
            .is_ok()
        {
            return out;
        }
    } else if bytes.starts_with(&[0x04, 0x22, 0x4d, 0x18]) {
        let mut out = Vec::new();
        if lz4_flex::frame::FrameDecoder::new(bytes)
            .read_to_end(&mut out)
            .is_ok()
        {
            return out;
        }
    } else if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
        && let Some(out) = decompress_zstd_frames(bytes)
    {
        return out;
    }
    bytes.to_vec()
}

/// Decode every concatenated zstd frame (RFC 8878 section 3.1).
fn decompress_zstd_frames(mut bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let mut decoder = ruzstd::decoding::StreamingDecoder::new(bytes).ok()?;
        decoder.read_to_end(&mut out).ok()?;
        bytes = decoder.into_inner();
    }
    Some(out)
}

/// Replace the implementation-specific pcapng bytes both writers may choose.
///
/// Only little-endian pcapng is handled, which both writers produce. An
/// unparsable stream is returned untouched so a malformed output still fails
/// the byte comparison.
fn normalize_pcapng(bytes: &[u8]) -> Option<Vec<u8>> {
    if !bytes.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) || bytes.len() < 12 {
        return None;
    }
    if u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?) != 0x1a2b_3c4d {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut offset = 0_usize;
    while offset < bytes.len() {
        let header = bytes.get(offset..offset.checked_add(8)?)?;
        let block_type = u32::from_le_bytes(header.get(0..4)?.try_into().ok()?);
        let length =
            usize::try_from(u32::from_le_bytes(header.get(4..8)?.try_into().ok()?)).ok()?;
        if length < 12 || !length.is_multiple_of(4) || offset.checked_add(length)? > bytes.len() {
            return None;
        }
        let block = bytes.get(offset..offset + length)?;
        match block_type {
            0x0a0d_0d0a => out.extend_from_slice(&normalize_section(block)?),
            4 => out.extend_from_slice(&normalize_name_resolution()?),
            _ => out.extend_from_slice(block),
        }
        offset += length;
    }
    Some(out)
}

/// Rewrite one section header block with a fixed application identity.
fn normalize_section(block: &[u8]) -> Option<Vec<u8>> {
    let body = block.get(8..block.len().checked_sub(4)?)?;
    let fixed = body.get(0..16)?;
    let mut rewritten = Vec::with_capacity(body.len());
    rewritten.extend_from_slice(fixed);
    let mut cursor = 16_usize;
    loop {
        let header = body.get(cursor..cursor.checked_add(4)?)?;
        let code = u16::from_le_bytes(header.get(0..2)?.try_into().ok()?);
        let length = usize::from(u16::from_le_bytes(header.get(2..4)?.try_into().ok()?));
        cursor += 4;
        if code == 0 {
            break;
        }
        let padded = length.checked_add(3)? & !3;
        let value = body.get(cursor..cursor.checked_add(length)?)?;
        let value = if code == 4 { b"packetfin-test" } else { value };
        rewritten.extend_from_slice(&code.to_le_bytes());
        rewritten.extend_from_slice(&u16::try_from(value.len()).ok()?.to_le_bytes());
        rewritten.extend_from_slice(value);
        while !rewritten.len().is_multiple_of(4) {
            rewritten.push(0);
        }
        cursor = cursor.checked_add(padded)?;
    }
    rewritten.extend_from_slice(&[0, 0, 0, 0]);
    Some(encode_block(0x0a0d_0d0a, &rewritten))
}

/// Give every name-resolution block the same empty body.
///
/// Packetfin forwards the source body verbatim, while the stored golden has
/// rebuilt records. Replacing the body still checks block position and count.
fn normalize_name_resolution() -> Option<Vec<u8>> {
    Some(encode_block(4, &[0, 0, 0, 0, 0, 0, 0, 0]))
}

fn encode_block(block_type: u32, body: &[u8]) -> Vec<u8> {
    let total = u32::try_from(body.len() + 12).unwrap_or(u32::MAX);
    let mut block = Vec::with_capacity(body.len() + 12);
    block.extend_from_slice(&block_type.to_le_bytes());
    block.extend_from_slice(&total.to_le_bytes());
    block.extend_from_slice(body);
    block.extend_from_slice(&total.to_le_bytes());
    block
}

fn is_putline_record(line: &str) -> bool {
    let Some(rest) = line.strip_suffix(" putline") else {
        return false;
    };
    let Some(space) = rest.find(' ') else {
        return false;
    };
    rest.get(..space)
        .is_some_and(|digits| digits.chars().all(|character| character.is_ascii_digit()))
        && rest.get(space..).is_some_and(|tail| tail.starts_with(" ("))
        && rest.ends_with(')')
}

fn replace_attribute(line: &str, name: &str, value: &str) -> String {
    let marker = format!("{name}=\"");
    let Some(start) = line.find(&marker) else {
        return line.to_string();
    };
    let value_start = start + marker.len();
    let Some(end_offset) = line[value_start..].find('"') else {
        return line.to_string();
    };
    let value_end = value_start + end_offset;
    let mut replaced = String::with_capacity(line.len());
    replaced.push_str(&line[..value_start]);
    replaced.push_str(value);
    replaced.push_str(&line[value_end..]);
    replaced
}
