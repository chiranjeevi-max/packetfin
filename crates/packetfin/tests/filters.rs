//! End-to-end tests for `-Y` display filters.
//!
//! Every golden case the filter suite owns runs the built binary and
//! compares stdout and the exit status with the golden output.
//! The remaining tests pin the error output, the exit code next to an unknown
//! output field and `-R` with every kind of output.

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
    let mut command = Command::new(BIN);
    command
        .args(args)
        .stdin(Stdio::null())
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
    Run {
        status: output.status,
        stdout: output.stdout,
        stderr: output.stderr,
    }
}

fn fixture_path(fixture: &fixtures::Fixture) -> PathBuf {
    golden::fixtures_dir().join(fixture.file_name())
}

fn ethernet_udp() -> Option<PathBuf> {
    fixtures::all()
        .iter()
        .find(|fixture| fixture.name == "ethernet-udp-le-us")
        .map(fixture_path)
}

#[test]
fn filter_cases_match_stored_goldens() -> Result<(), String> {
    golden::compare_owned_cases(Suite::Filter, BIN)
}

/// The capture does not exist: a filter is checked before the file is opened.
#[test]
fn a_rejected_filter_underlines_its_token() {
    for (filter, underline, message) in [
        (
            "ip.nope == 1",
            "^^^^^^^",
            "\"ip.nope\" is not a registered protocol or field",
        ),
        (
            "frame.number == 1 and nope",
            "                      ^^^^",
            "\"nope\" is not a registered protocol or field",
        ),
        (
            "frame[0:1] == 02",
            "^^^^^",
            "protocol cannot be sliced into a sequence of bytes",
        ),
    ] {
        let run = run(&["-r", "missing.pcap", "-Y", filter].map(OsString::from));
        assert_eq!(run.status.code(), Some(4), "{filter}");
        assert!(run.stdout.is_empty(), "{filter}");
        assert_eq!(
            String::from_utf8_lossy(&run.stderr),
            format!("packetfin: {message}\n    {filter}\n    {underline}\n")
        );
    }
}

#[test]
fn unknown_output_fields_keep_their_exit_code() {
    let Some(path) = ethernet_udp() else {
        eprintln!("no ethernet-udp-le-us fixture");
        std::process::exit(1);
    };
    let run = run(&[
        OsString::from("-n"),
        OsString::from("-r"),
        path.into_os_string(),
        OsString::from("-T"),
        OsString::from("fields"),
        OsString::from("-e"),
        OsString::from("not.a.field"),
        OsString::from("-Y"),
        OsString::from("ip.nope"),
    ]);
    assert_eq!(run.status.code(), Some(1));
}

#[test]
fn a_read_filter_selects_the_same_frames_whatever_is_printed() {
    let Some(path) = fixtures::all()
        .iter()
        .find(|fixture| fixture.name == "routing-bfd")
        .map(fixture_path)
    else {
        eprintln!("no routing-bfd fixture");
        std::process::exit(1);
    };
    let selected = |output: &[&str]| -> String {
        let mut args: Vec<OsString> = [
            "-n",
            "-2",
            "-R",
            "udp.time_relative >= 0 && udp.time_delta >= 0",
        ]
        .iter()
        .chain(output)
        .map(OsString::from)
        .collect();
        args.push(OsString::from("-r"));
        args.push(path.clone().into_os_string());
        let run = run(&args);
        assert_eq!(run.status.code(), Some(0), "{output:?}");
        String::from_utf8_lossy(&run.stdout).into_owned()
    };
    // Every one of the ten datagrams has stream timestamps, whether or not
    // the output prints them.
    let numbers: String = (1..=10).map(|number| format!("{number}\n")).collect();
    assert_eq!(selected(&["-T", "fields", "-e", "frame.number"]), numbers);
    assert_eq!(selected(&[]).lines().count(), 10);
}
