use std::ffi::OsString;
#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;
use std::process::{Command, ExitStatus, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_packetfin");

fn run(args: &[&str]) -> (ExitStatus, String, String) {
    let arguments: Vec<OsString> = args.iter().map(OsString::from).collect();
    run_os(&arguments)
}

fn run_os(args: &[OsString]) -> (ExitStatus, String, String) {
    let output = match Command::new(BIN)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(output) => output,
        Err(error) => {
            eprintln!("failed to execute packetfin: {error}");
            std::process::exit(1);
        }
    };
    (
        output.status,
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn fixture_path(name: &str) -> String {
    packetfin_testkit::golden::fixtures_dir()
        .join(name)
        .to_string_lossy()
        .into_owned()
}

#[test]
fn help_and_version_exit_zero() {
    const USAGE: &str = "Usage: packetfin [options]";
    const VERSION: &str = "packetfin 0.1.0 — a command-line packet analyzer.";
    for (args, expected) in [
        (&["--help"][..], USAGE),
        (&["-h"], USAGE),
        (&["-h", "--nonsense"], USAGE),
        (&["--version"], VERSION),
        (&["-v"], VERSION),
    ] {
        let (status, stdout, stderr) = run(args);
        assert!(status.success(), "{args:?}: {stderr}");
        assert!(stdout.starts_with(expected), "{args:?}: {stdout}");
        assert!(stderr.is_empty(), "{args:?}: {stderr}");
    }
}

#[test]
fn unknown_options_exit_one_with_the_usage() {
    // `-hv` is one unknown option, not two flags.
    for option in ["--nonsense", "-Z", "-hv"] {
        let (status, stdout, stderr) = run(&[option]);
        assert_eq!(status.code(), Some(1), "{option}: {stderr}");
        assert!(stdout.is_empty(), "{option}: {stdout}");
        assert!(
            stderr.starts_with(&format!(
                "packetfin: unrecognized option: {option}\nUsage: packetfin [options]"
            )),
            "{option}: {stderr}"
        );
    }
}

#[test]
fn an_option_without_its_value_exits_one() {
    for option in [
        "-O",
        "-z",
        "--pf-state-budget",
        "--pf-stats-budget",
        "--pf-annotation-budget",
    ] {
        let (status, stdout, stderr) = run(&[option]);
        assert_eq!(status.code(), Some(1), "{option}: {stderr}");
        assert!(stdout.is_empty(), "{option}: {stdout}");
        assert!(
            stderr.contains(&format!("option {option} requires a value")),
            "{option}: {stderr}"
        );
    }
}

// No-argument invocation is a live capture on the default interface, which
// cannot run in the test harness. The parser-level test in `cli.rs` pins that
// the default input is live instead of the old usage error.

#[test]
fn double_dash_ends_options() {
    let capture = fixture_path("ethernet-udp-le-us.pcap");
    let (status, stdout, stderr) =
        run(&["-T", "fields", "-e", "frame.number", "-r", &capture, "--"]);
    assert!(status.success(), "stderr: {stderr}");
    assert_eq!(stdout, "1\n");
    assert!(stderr.is_empty(), "stderr: {stderr}");
}

#[test]
fn argument_after_double_dash_exits_one() {
    let capture = fixture_path("ethernet-udp-le-us.pcap");
    let (status, stdout, stderr) = run(&[
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-r",
        &capture,
        "--",
        "udp.port==53",
    ]);
    assert_eq!(status.code(), Some(1), "stderr: {stderr}");
    assert!(stdout.is_empty(), "stdout: {stdout}");
    assert!(
        stderr.starts_with("packetfin: unexpected argument: udp.port==53"),
        "stderr: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn non_utf8_read_files_exit_three() {
    let path = &b"/tmp/packetfin-missing-\xff.pcap"[..];
    for args in [
        vec![[b"--read-file=", path].concat()],
        vec![[b"-r", path].concat()],
        vec![b"-r".to_vec(), path.to_vec()],
    ] {
        let args: Vec<OsString> = args.into_iter().map(OsString::from_vec).collect();
        let (status, stdout, stderr) = run_os(&args);
        assert_eq!(status.code(), Some(3), "{args:?}: {stderr}");
        assert!(stdout.is_empty(), "{args:?}: {stdout}");
        assert!(!stderr.is_empty(), "{args:?} must explain the open failure");
    }
}

#[test]
fn control_characters_in_field_diagnostic_are_escaped() {
    let capture = fixture_path("ethernet-udp-le-us.pcap");
    let (status, _, stderr) = run(&[
        "-T",
        "fields",
        "-e",
        "\u{1b}[31mred\nsecond",
        "-r",
        &capture,
    ]);
    assert_eq!(status.code(), Some(1), "stderr: {stderr}");
    assert!(!stderr.contains('\u{1b}'), "raw ESC in stderr: {stderr:?}");
    assert!(
        !stderr.contains("\nsecond"),
        "raw newline in stderr: {stderr:?}"
    );
    assert!(stderr.contains("\\u{1b}[31mred"), "stderr: {stderr:?}");
    assert!(stderr.contains("\\nsecond"), "stderr: {stderr:?}");
    assert_eq!(stderr.lines().count(), 1, "stderr: {stderr:?}");
}

#[test]
fn control_characters_in_path_diagnostic_are_escaped() {
    let mut path = std::env::temp_dir().into_os_string();
    path.push("packetfin-missing-\u{1b}[31m");
    path.push("\nname.pcap");
    let path = path.to_string_lossy();
    let (status, _, stderr) = run(&["-T", "fields", "-e", "frame.number", "-r", &path]);
    assert_eq!(status.code(), Some(3), "stderr: {stderr}");
    assert!(!stderr.contains('\u{1b}'), "raw ESC in stderr: {stderr:?}");
    assert_eq!(stderr.lines().count(), 1, "stderr: {stderr:?}");
    assert!(stderr.contains("\\u{1b}[31m"), "stderr: {stderr:?}");
    assert!(stderr.contains("\\nname.pcap"), "stderr: {stderr:?}");
}

#[test]
fn control_characters_in_unknown_option_are_escaped() {
    let (status, _, stderr) = run(&["--\u{1b}[31mred"]);
    assert_eq!(status.code(), Some(1), "stderr: {stderr}");
    assert!(!stderr.contains('\u{1b}'), "raw ESC in stderr: {stderr:?}");
    assert!(stderr.contains("\\u{1b}[31mred"), "stderr: {stderr:?}");
}

#[test]
fn help_documents_the_state_budget_option() {
    let (status, stdout, stderr) = run(&["--help"]);
    assert!(status.success(), "exit status: {status}");
    assert!(
        stdout.contains("--pf-state-budget BYTES"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains(&packetfin_core::DEFAULT_STATE_BUDGET.to_string()),
        "help must derive the default from DEFAULT_STATE_BUDGET: {stdout}"
    );
    assert!(stderr.is_empty(), "stderr: {stderr}");
}

/// Each budget takes a decimal byte count, including zero, as a separate or an
/// attached value.
#[test]
fn budget_values_are_decimal_byte_counts() {
    let capture = fixture_path("ethernet-udp-le-us.pcap");
    for option in [
        "--pf-state-budget",
        "--pf-stats-budget",
        "--pf-annotation-budget",
    ] {
        let attached = format!("{option}=0");
        for zero in [&[option, "0"][..], &[&attached]] {
            let args = [zero, &["-r", &capture, "-2", "-q", "-z", "io,phs"]].concat();
            let (status, stdout, stderr) = run(&args);
            assert!(status.success(), "{zero:?}: {stderr}");
            assert!(
                stdout.contains("Protocol Hierarchy Statistics"),
                "{zero:?}: {stdout}"
            );
        }
        for value in ["", "-1", "+1", "1.5", "abc", "18446744073709551616"] {
            let (status, stdout, stderr) = run(&[option, value, "-r", &capture]);
            assert_eq!(status.code(), Some(1), "{option} {value:?}: {stderr}");
            assert!(stdout.is_empty(), "{option} {value:?}: {stdout}");
            assert!(
                stderr.contains(&format!("{option} value {value:?}")),
                "{option} {value:?}: {stderr}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_attached_state_budget_exits_one() {
    let mut argument = b"--pf-state-budget=".to_vec();
    argument.push(0xff);
    let (status, stdout, stderr) = run_os(&[OsString::from_vec(argument)]);
    assert_eq!(status.code(), Some(1), "stderr: {stderr}");
    assert!(stdout.is_empty(), "stdout: {stdout}");
    assert!(
        stderr.contains("--pf-state-budget value is not valid UTF-8"),
        "stderr: {stderr}"
    );
}

#[test]
fn reset_count_validation_uses_fixed_messages() {
    let capture = fixture_path("ethernet-udp-le-us.pcap");
    for (value, fragment) in [
        ("abc", "isn't a decimal number"),
        ("1x", "isn't a decimal number"),
        ("2 ", "isn't a decimal number"),
        ("", "isn't a decimal number"),
        ("-1", "is a negative number"),
        ("-0", "is zero"),
        ("0", "is zero"),
        ("2147483648", "too large (greater than 2147483647)"),
        (
            "99999999999999999999",
            "too large (greater than 2147483647)",
        ),
    ] {
        let (status, stdout, stderr) = run(&["-M", value, "-c", "1", "-r", &capture]);
        assert_eq!(status.code(), Some(1), "value {value:?}: {stderr}");
        assert!(stdout.is_empty(), "value {value:?}: {stdout}");
        assert!(
            stderr.starts_with("packetfin: The specified session reset count"),
            "value {value:?}: {stderr}"
        );
        assert!(
            stderr.contains(fragment),
            "value {value:?}: expected {fragment:?} in {stderr}"
        );
    }
    for value in ["2", "+2", "007", " 2", "2147483647"] {
        let (status, stdout, stderr) = run(&[
            "-M",
            value,
            "-c",
            "1",
            "-T",
            "fields",
            "-e",
            "frame.number",
            "-r",
            &capture,
        ]);
        assert_eq!(status.code(), Some(0), "value {value:?}: {stderr}");
        assert_eq!(stdout, "1\n", "value {value:?}: {stderr}");
    }
}

#[test]
fn reset_and_two_pass_conflicts_report_at_the_second_option() {
    let capture = fixture_path("ethernet-udp-le-us.pcap");
    for (arguments, fragment) in [
        (
            vec!["-2", "-M", "0"],
            "-M does not support two-pass analysis.",
        ),
        (
            vec!["-2", "-M", "abc"],
            "-M does not support two-pass analysis.",
        ),
        (vec!["-2", "-M=2"], "-M does not support two-pass analysis."),
        (vec!["-M2", "-2"], "-2 does not support auto session reset."),
        (
            vec!["-M", "0", "-2"],
            "The specified session reset count is zero",
        ),
    ] {
        let mut full = arguments.clone();
        full.extend(["-r", &capture]);
        let (status, stdout, stderr) = run(&full);
        assert_eq!(status.code(), Some(1), "{arguments:?}: {stderr}");
        assert!(stdout.is_empty(), "{arguments:?}: {stdout}");
        assert!(
            stderr.contains(fragment),
            "{arguments:?}: expected {fragment:?} in {stderr}"
        );
    }
}
