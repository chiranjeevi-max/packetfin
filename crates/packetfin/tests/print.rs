//! End-to-end tests for `-P` and `-S`.
//!
//! Every golden case the print suite owns compares stdout and the exit
//! status with the golden output. The remaining tests pin the
//! missing `-S` argument and the long `--print` form.

use std::ffi::OsString;
#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;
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
fn print_and_separator_cases_match_stored_goldens() -> Result<(), String> {
    golden::compare_owned_cases(Suite::Print, BIN)
}

#[test]
fn separator_requires_a_value() {
    let run = run(&[OsString::from("-n"), OsString::from("-S")]);
    assert_eq!(run.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&run.stderr).contains("option -S requires a value"));
}

#[test]
fn long_print_matches_short_print() {
    let Some(path) = fixture("arp-hardware-types") else {
        eprintln!("no arp-hardware-types fixture");
        std::process::exit(1);
    };
    let short = run(&[
        OsString::from("-n"),
        OsString::from("-P"),
        OsString::from("-q"),
        OsString::from("-r"),
        path.clone().into_os_string(),
    ]);
    let long = run(&[
        OsString::from("-n"),
        OsString::from("--print"),
        OsString::from("-q"),
        OsString::from("-r"),
        path.into_os_string(),
    ]);
    assert_eq!(short.stdout, long.stdout);
}

#[cfg(unix)]
#[test]
fn attached_non_utf8_separator_is_raw() {
    let Some(path) = fixture("arp-hardware-types") else {
        eprintln!("no arp-hardware-types fixture");
        std::process::exit(1);
    };
    let run = run(&[
        OsString::from("-n"),
        OsString::from("-O"),
        OsString::from("frame"),
        OsString::from_vec(b"-S\xff".to_vec()),
        OsString::from("-r"),
        path.into_os_string(),
    ]);
    assert_eq!(run.status.code(), Some(0));
    assert!(
        run.stdout.contains(&0xff),
        "the separator byte is written unchanged"
    );
}
