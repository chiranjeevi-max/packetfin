//! End-to-end tests for `-x` and `--hexdump`.
//!
//! Every golden case the hexdump suite owns compares stdout and the exit
//! status with the golden output. The remaining tests pin the
//! option parser, the `-T fields` conflict and the help exit.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};

use packetfin_testkit::fixtures;
use packetfin_testkit::golden::{self, Suite};

const BIN: &str = env!("CARGO_BIN_EXE_packetfin");

struct Run {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run(args: &[OsString]) -> Run {
    let output = Command::new(BIN)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap_or_else(|error| {
            eprintln!("failed to run packetfin: {error}");
            std::process::exit(1);
        });
    Run {
        status: output.status,
        stdout: output.stdout,
        stderr: output.stderr,
    }
}

fn fixture_path(fixture: &fixtures::Fixture) -> PathBuf {
    golden::fixtures_dir().join(fixture.file_name())
}

fn fixture(name: &str) -> Option<PathBuf> {
    fixtures::all()
        .iter()
        .find(|fixture| fixture.name == name)
        .map(fixture_path)
}

#[test]
fn hexdump_cases_match_stored_goldens() -> Result<(), String> {
    golden::compare_owned_cases(Suite::Hexdump, BIN)
}

#[test]
fn fields_output_rejects_raw_hex() {
    let Some(path) = fixture("arp-request") else {
        eprintln!("no arp-request fixture");
        std::process::exit(1);
    };
    let run = run(&[
        OsString::from("-n"),
        OsString::from("-x"),
        OsString::from("-T"),
        OsString::from("fields"),
        OsString::from("-e"),
        OsString::from("frame.number"),
        OsString::from("-r"),
        path.into_os_string(),
    ]);
    assert_eq!(run.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&run.stderr).contains("cannot be printed with -T fields"),
        "the field-output conflict is reported"
    );
}

#[test]
fn hexdump_help_exits_zero() {
    let run = run(&[OsString::from("--hexdump"), OsString::from("help")]);
    assert_eq!(run.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(stdout.contains("Data source options:"));
    assert!(stdout.contains("frames"));
    assert!(stdout.contains("notime"));
}

#[test]
fn invalid_hexdump_option_exits_one() {
    let Some(path) = fixture("arp-request") else {
        eprintln!("no arp-request fixture");
        std::process::exit(1);
    };
    let run = run(&[
        OsString::from("-n"),
        OsString::from("--hexdump"),
        OsString::from("bogus"),
        OsString::from("-r"),
        path.into_os_string(),
    ]);
    assert_eq!(run.status.code(), Some(1));
    assert!(run.stdout.is_empty());
    assert!(String::from_utf8_lossy(&run.stderr).contains("bogus"));
}

#[test]
fn missing_hexdump_value_exits_one() {
    let run = run(&[OsString::from("-n"), OsString::from("--hexdump")]);
    assert_eq!(run.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&run.stderr).contains("requires a value"));
}
