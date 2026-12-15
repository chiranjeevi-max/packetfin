//! End-to-end tests for the default summary output and its time controls.
//!
//! Every golden case the summary suite owns runs the built binary and
//! compares stdout and the exit status.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use packetfin_testkit::fixtures;
use packetfin_testkit::golden::{self, Suite};

const BIN: &str = env!("CARGO_BIN_EXE_packetfin");

/// Run the binary and return its stdout.
fn run(args: &[OsString]) -> Vec<u8> {
    let mut command = Command::new(BIN);
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            eprintln!("failed to spawn packetfin: {error}");
            std::process::exit(1);
        }
    };
    let output = match child.wait_with_output() {
        Ok(output) => output,
        Err(error) => {
            eprintln!("failed to wait for packetfin: {error}");
            std::process::exit(1);
        }
    };
    output.stdout
}

fn fixture_path(fixture: &fixtures::Fixture) -> PathBuf {
    golden::fixtures_dir().join(fixture.file_name())
}

#[test]
fn tcp_truncated_options_do_not_invent_tsecr() {
    let Some(fixture) = fixtures::all()
        .iter()
        .find(|fixture| fixture.name == "tcp-truncated-options")
    else {
        eprintln!("no tcp-truncated-options fixture");
        std::process::exit(1);
    };
    let stdout = run(&[
        OsString::from("-n"),
        OsString::from("-r"),
        fixture_path(fixture).into_os_string(),
    ]);
    let stdout = String::from_utf8_lossy(&stdout);
    assert!(
        !stdout.contains("TSecr=0"),
        "a timestamp option without TSecr must not print one: {stdout}"
    );
    assert!(
        stdout.contains("TSval=287454020 TSecr=1432778632"),
        "the complete timestamp option must still print: {stdout}"
    );
    assert!(
        stdout.contains(
            "[Malformed Packet: length of contained item exceeds length of containing item]"
        ),
        "a truncated TCP option keeps the malformed detail: {stdout}"
    );
}

#[test]
fn tcp_bogus_header_length_omits_len() {
    let Some(fixture) = fixtures::all()
        .iter()
        .find(|fixture| fixture.name == "tcp-boundary")
    else {
        eprintln!("no tcp-boundary fixture");
        std::process::exit(1);
    };
    let stdout = run(&[
        OsString::from("-n"),
        OsString::from("-r"),
        fixture_path(fixture).into_os_string(),
    ]);
    let stdout = String::from_utf8_lossy(&stdout);
    let line = stdout
        .lines()
        .find(|line| line.contains("bogus TCP header length (16, must be at least 20)"));
    let Some(line) = line else {
        eprintln!("bogus header line missing: {stdout}");
        std::process::exit(1);
    };
    assert!(
        !line.contains("Len="),
        "bogus header frame must omit Len: {line}"
    );
    assert!(
        stdout.contains(
            "[Malformed Packet: length of contained item exceeds length of containing item]"
        ),
        "contained-item detail missing: {stdout}"
    );
}

#[test]
fn summary_cases_match_stored_goldens() -> Result<(), String> {
    golden::compare_owned_cases(Suite::Summary, BIN)
}
