//! End-to-end tests for compressed capture input.
//!
//! Every gzip, zstd and lz4 fixture is opened by magic from a regular file and
//! from standard input. Failure cases assert Packetfin's exit taxonomy:
//! truncation before a capture header is exit 3, truncation or trailing data
//! after one is exit 14, gzip/lz4 payload corruption after a frame is exit 14
//! and a header-only stream stays exit 3, zstd payload corruption is exit 3,
//! and frames decoded before any failure are still printed. Skippable zstd/lz4
//! frames are consumed wherever they occur.

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use packetfin_testkit::fixtures::{self, Fixture};
use packetfin_testkit::{compress, golden};

const BIN: &str = env!("CARGO_BIN_EXE_packetfin");

const FRAME_FIELDS: &[&str] = &[
    "-n",
    "-T",
    "fields",
    "-e",
    "frame.number",
    "-e",
    "frame.len",
    "-e",
    "frame.cap_len",
    "-e",
    "frame.time_epoch",
];

/// Fixtures whose compressed input behaves exactly like their plain capture,
/// so their stored `frame-fields` golden applies unchanged.
const GOLDEN_COMPRESSED: &[&str] = &[
    "compressed-gzip",
    "compressed-zstd",
    "compressed-lz4",
    "compressed-gzip-concat",
    "compressed-gzip-mid-deflate",
    "compressed-gzip-multimember-truncated",
    "compressed-zstd-content-size",
    "compressed-zstd-reserved",
    "compressed-lz4-bad-checksum",
    "compressed-lz4-bad-header",
    "compressed-zstd-split",
    "compressed-lz4-split",
    "compressed-pcapng-gzip",
    "compressed-lz4-truncated",
    "compressed-zstd-concat",
    "compressed-lz4-concat",
    "compressed-gzip-bad-crc-frames",
    "compressed-gzip-bad-size-frames",
];

struct Run {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run(args: &[OsString], input: Option<&[u8]>) -> Run {
    let mut command = Command::new(BIN);
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if input.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            eprintln!("failed to execute packetfin: {error}");
            std::process::exit(1);
        }
    };
    if let Some(bytes) = input {
        match child.stdin.take() {
            Some(mut stdin) => {
                if let Err(error) = stdin.write_all(bytes) {
                    eprintln!("failed to write standard input: {error}");
                    std::process::exit(1);
                }
            }
            None => {
                eprintln!("packetfin's standard input was not piped");
                std::process::exit(1);
            }
        }
    }
    match child.wait_with_output() {
        Ok(output) => Run {
            status: output.status,
            stdout: output.stdout,
            stderr: output.stderr,
        },
        Err(error) => {
            eprintln!("failed to wait for packetfin: {error}");
            std::process::exit(1);
        }
    }
}

fn status_code(run: &Run) -> i32 {
    run.status.code().unwrap_or(-1)
}

fn line_count(run: &Run) -> usize {
    run.stdout.iter().filter(|byte| **byte == b'\n').count()
}

fn stderr_text(run: &Run) -> String {
    String::from_utf8_lossy(&run.stderr).into_owned()
}

fn fixture(name: &str) -> &'static Fixture {
    match fixtures::all().iter().find(|fixture| fixture.name == name) {
        Some(fixture) => fixture,
        None => {
            eprintln!("no fixture named {name}");
            std::process::exit(1);
        }
    }
}

fn fixture_path(fixture: &Fixture) -> PathBuf {
    golden::fixtures_dir().join(fixture.file_name())
}

fn fixture_bytes(fixture: &Fixture) -> Vec<u8> {
    match fixture.build() {
        Ok(bytes) => bytes,
        Err(message) => {
            eprintln!("failed to build {}: {message}", fixture.name);
            std::process::exit(1);
        }
    }
}

fn file_args(path: &Path) -> Vec<OsString> {
    field_args(Some(path))
}

fn stdin_args() -> Vec<OsString> {
    field_args(None)
}

fn field_args(path: Option<&Path>) -> Vec<OsString> {
    let mut args: Vec<OsString> = FRAME_FIELDS.iter().map(OsString::from).collect();
    args.push(OsString::from("-r"));
    match path {
        Some(path) => args.push(path.as_os_str().to_owned()),
        None => args.push(OsString::from("-")),
    }
    args
}

fn stored_frame_fields(name: &str) -> golden::Golden {
    match golden::load_expected(name, "frame-fields") {
        Ok(golden) => golden,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(1);
        }
    }
}

fn assert_golden(name: &str, run: &Run) {
    let Some(case) = fixture(name)
        .cases()
        .into_iter()
        .find(|case| case.id == "frame-fields")
    else {
        eprintln!("{name} has no frame-fields case");
        std::process::exit(1);
    };
    if let Err(message) = golden::compare_case(name, &case, &run.stdout, status_code(run)) {
        eprintln!("{message}");
        eprintln!("observed stderr: {}", stderr_text(run));
        eprintln!(
            "observed stdout: {:?}",
            String::from_utf8_lossy(&run.stdout)
        );
        std::process::exit(1);
    }
}

#[test]
fn standard_input_matches_the_stored_golden_for_every_format() {
    for name in GOLDEN_COMPRESSED {
        let fixture = fixture(name);
        let run = run(&stdin_args(), Some(&fixture_bytes(fixture)));
        assert_golden(name, &run);
    }
}

#[test]
fn unsupported_compression_magics_exit_three() {
    let bzip2 = b"BZh9\x31\x41\x59\x26\x53\x59\x00\x00\x00\x00";
    let xz = b"\xfd7zXZ\x00\x00\x04\xe6\xd6\xb4F";
    for (name, bytes) in [("bzip2", bzip2.as_slice()), ("xz", xz.as_slice())] {
        let run = run(&stdin_args(), Some(bytes));
        assert_eq!(status_code(&run), 3, "{name}: {}", stderr_text(&run));
        assert!(run.stdout.is_empty(), "{name} printed frames");
    }
}

#[test]
fn two_byte_gzip_magic_is_recognized_as_truncated() {
    let run = run(&stdin_args(), Some(&[0x1f, 0x8b]));
    assert_eq!(status_code(&run), 3, "{}", stderr_text(&run));
    assert!(run.stdout.is_empty());
    assert!(stderr_text(&run).starts_with("packetfin:"));
}

/// The damaged fixtures that no golden case covers.
#[test]
fn damaged_streams_keep_the_frames_before_the_damage() {
    for (name, status, frames) in [
        ("compressed-gzip-bad-deflate-frames", 14, 1),
        ("compressed-gzip-trailing-magic-byte", 14, 3),
        ("compressed-zstd-truncated", 3, 0),
        ("compressed-zstd-truncated-after-header", 14, 1),
        ("compressed-zstd-bad-checksum", 3, 3),
        ("compressed-zstd-content-size-bad", 3, 3),
        ("compressed-zstd-content-size-zero", 3, 3),
        ("compressed-skippable-truncated-header", 3, 0),
        ("compressed-skippable-truncated-payload", 3, 0),
        ("compressed-skippable-huge", 3, 0),
    ] {
        let run = run(&file_args(&fixture_path(fixture(name))), None);
        let stderr = stderr_text(&run);
        assert_eq!(status_code(&run), status, "{name}: {stderr}");
        assert_eq!(line_count(&run), frames, "{name}: {stderr}");
        assert!(stderr.starts_with("packetfin:"), "{name}: {stderr}");
    }
}

#[test]
fn a_stream_without_data_is_an_empty_capture() {
    for data in [
        compress::zstd_frame_with_content_size(&[], 0),
        compress::skippable_frame(14, b"seek table"),
    ] {
        let run = run(&stdin_args(), Some(&data));
        assert_eq!(status_code(&run), 0, "{}", stderr_text(&run));
        assert!(run.stdout.is_empty());
    }
}

#[test]
fn bomb_streams_stop_after_the_requested_count() {
    for name in [
        "compressed-gzip-bomb",
        "compressed-zstd-bomb",
        "compressed-lz4-bomb",
    ] {
        let mut args = file_args(&fixture_path(fixture(name)));
        args.push(OsString::from("-c"));
        args.push(OsString::from("2"));
        let run = run(&args, None);
        assert_eq!(status_code(&run), 0, "{name}: {}", stderr_text(&run));
        assert_eq!(line_count(&run), 2, "{name} did not stop at -c 2");
    }
}

#[test]
fn unnamed_container_failures_follow_the_taxonomy() {
    let gzip = fixture_bytes(fixture("compressed-gzip"));
    let zstd = fixture_bytes(fixture("compressed-zstd"));
    let lz4 = fixture_bytes(fixture("compressed-lz4"));

    // lz4 cut inside its frame header: no capture header was decoded.
    let cut = lz4.get(..10).unwrap_or_default();
    let observed = run(&stdin_args(), Some(cut));
    assert_eq!(status_code(&observed), 3, "{}", stderr_text(&observed));
    assert!(observed.stdout.is_empty());

    // zstd is complete, then trailing garbage.
    let mut trailing = zstd.clone();
    trailing.extend_from_slice(b"junk");
    let observed = run(&stdin_args(), Some(&trailing));
    assert_eq!(status_code(&observed), 14, "{}", stderr_text(&observed));
    assert_eq!(line_count(&observed), 3);

    // gzip loses the last three trailer bytes after the third frame.
    let cut = gzip.len().saturating_sub(3);
    let observed = run(&stdin_args(), gzip.get(..cut));
    assert_eq!(status_code(&observed), 14, "{}", stderr_text(&observed));
    assert_eq!(line_count(&observed), 3);

    // A corrupt deflate body is decoder corruption, not a cut-short capture.
    let mut broken = gzip;
    if let Some(byte) = broken.get_mut(40) {
        *byte ^= 0xff;
    }
    let observed = run(&stdin_args(), Some(&broken));
    assert_eq!(status_code(&observed), 3, "{}", stderr_text(&observed));
}

#[test]
fn skippable_frames_decode_like_the_plain_stream() {
    let expected = stored_frame_fields("compressed-gzip");
    for name in [
        "compressed-zstd-skippable-first",
        "compressed-zstd-skippable-middle",
        "compressed-zstd-skippable-trailing",
        "compressed-zstd-seekable",
        "compressed-lz4-skippable-first",
        "compressed-lz4-skippable-middle",
        "compressed-lz4-skippable-trailing",
    ] {
        let run = run(&file_args(&fixture_path(fixture(name))), None);
        assert_eq!(status_code(&run), 0, "{name}: {}", stderr_text(&run));
        assert_eq!(
            run.stdout, expected.stdout,
            "{name}: skippable metadata changed the decoded frames"
        );
    }
}
