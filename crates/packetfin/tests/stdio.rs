//! End-to-end tests for standard-stream failures and capture-size limits.
//!
//! The child's standard streams are injected with a pipe whose read end is
//! already closed (EPIPE) and, on Unix, with a file-size limit that fails
//! regular-file writes with EFBIG. Packetfin keeps its documented exit status
//! when a diagnostic cannot be written, exits 16 for packet-output write
//! failures and ignores glossary-report write failures.

use std::error::Error;
use std::fs::File;
use std::io::{self, Write as _};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard};

use packetfin_testkit::{ByteOrder, Timestamp, TimestampResolution, golden, pcap};

const BIN: &str = env!("CARGO_BIN_EXE_packetfin");

/// Serializes tests that spawn children. A child forked while another test
/// holds a broken-pipe descriptor inherits the read end, which keeps the
/// writer alive past the point where the test expects EPIPE.
static PROCESS_LOCK: Mutex<()> = Mutex::new(());

fn process_guard() -> MutexGuard<'static, ()> {
    PROCESS_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

/// Runs a command line in the fixture directory. On Unix it runs under
/// `RLIMIT_FSIZE=0` with `SIGXFSZ` ignored, so a write to a regular file
/// returns EFBIG instead of killing the process.
fn run(args: &str, stdin: Stdio, stdout: Stdio, stderr: Stdio) -> io::Result<Output> {
    let mut command = Command::new(if cfg!(unix) { "/bin/sh" } else { BIN });
    if cfg!(unix) {
        command.args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$0\" \"$@\"", BIN]);
    }
    command
        .args(args.split_whitespace())
        .current_dir(golden::fixtures_dir())
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr)
        .output()
}

/// Streams on which every write fails.
fn unwritable() -> io::Result<Vec<(&'static str, Stdio)>> {
    let (reader, writer) = io::pipe()?;
    drop(reader);
    let mut streams = vec![("closed pipe", Stdio::from(writer))];
    if cfg!(unix) {
        let file = File::create(concat!(env!("CARGO_TARGET_TMPDIR"), "/full"))?;
        streams.push(("full file", Stdio::from(file)));
    }
    Ok(streams)
}

#[test]
fn an_unwritable_stderr_keeps_the_exit_status() -> io::Result<()> {
    let _guard = process_guard();
    for (args, status) in [
        ("--nonsense", 1),
        ("-T fields -e frame.number -r missing.pcap", 3),
        ("-T fields -e frame.number -r truncated.pcap", 14),
    ] {
        for (sink, stderr) in unwritable()? {
            let output = run(args, Stdio::null(), Stdio::piped(), stderr)?;
            assert_eq!(output.status.code(), Some(status), "{args}, {sink}");
            assert!(output.stdout.is_empty(), "{args}, {sink}");
        }
    }
    Ok(())
}

/// Only a packet flush (`-l`) turns a failed write into exit 16. The final
/// flush is ignored, whether it holds packets, a prefix or a report.
#[test]
fn an_unwritable_stdout_only_fails_a_packet_flush() -> io::Result<()> {
    let _guard = process_guard();
    for (args, status) in [
        ("-T fields -e frame.number -r field-output.pcapng", 0),
        ("-T fields -e frame.number -l -r field-output.pcapng", 16),
        ("-T fields -e frame.number -E header=y -r empty.bin", 0),
        ("-T fields -e frame.number -E bom=y -r empty.bin", 0),
        (
            "-T fields -e frame.number -E header=y -r truncated.pcap",
            14,
        ),
        ("-G fields", 0),
    ] {
        for (sink, stdout) in unwritable()? {
            let output = run(args, Stdio::null(), stdout, Stdio::piped())?;
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.code(),
                Some(status),
                "{args}, {sink}: {stderr}"
            );
            // A closed pipe is the reader's choice, so it is not reported.
            assert_eq!(
                stderr.contains("cannot write output"),
                status == 16 && sink == "full file",
                "{args}, {sink}: {stderr}"
            );
        }
    }
    Ok(())
}

/// A run that has met a cut reports it even if its output fails.
#[test]
fn a_failed_output_does_not_hide_a_cut() -> io::Result<()> {
    let _guard = process_guard();
    // Neither fits into the output buffer.
    let tables = format!("-q {}", "-z io,phs ".repeat(400));
    let fields = "-e frame.number ".repeat(6_000);
    let header = format!("-2 -T fields -E header=y {fields}");
    // This writer holds small output back until it is finished, after the tables.
    let both = format!("{tables} -w - --compress zstd");
    let mut runs = vec![
        ("-2 -l -T fields -e frame.number", 16),
        ("-2 -w -", 15),
        (&tables, 16),
        (&both, 15),
    ];
    if cfg!(unix) {
        // Longer than a Windows command line can be.
        runs.push((&header, 16));
    }
    for (options, status) in runs {
        for (sink, stdout) in unwritable()? {
            let args = format!("-r stats-truncated-read.pcap {options}");
            let output = run(&args, Stdio::null(), stdout, Stdio::piped())?;
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(status), "{sink}: {stderr}");
            assert!(stderr.contains("in the middle"), "{sink}: {stderr}");
        }
    }
    Ok(())
}

#[test]
fn frame_above_reader_limit_exits_fourteen() -> Result<(), Box<dyn Error>> {
    let _guard = process_guard();
    let length = u32::try_from(packetfin_core::MAX_FRAME_SIZE + 1)?;
    let mut capture = pcap::Pcap::new(ByteOrder::Little, TimestampResolution::Microsecond);
    capture.push_packet(pcap::Packet {
        timestamp: Timestamp::new(1_700_000_000, 0),
        captured_len: length,
        original_len: length,
        data: Vec::new(),
    })?;
    let (stdin, mut writer) = io::pipe()?;
    writer.write_all(&capture.to_bytes()?)?;
    drop(writer);

    let output = run("-r -", stdin.into(), Stdio::piped(), Stdio::piped())?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(14), "{stderr}");
    assert!(output.stdout.is_empty());
    assert!(stderr.contains("exceeds the supported limit"), "{stderr}");
    Ok(())
}

/// An empty pipe or file is a capture without frames; a device is refused.
#[test]
fn standard_input_can_be_empty_but_not_a_device() -> io::Result<()> {
    let _guard = process_guard();
    let (empty_pipe, writer) = io::pipe()?;
    drop(writer);
    let empty_file = File::open(golden::fixtures_dir().join("empty.bin"))?;
    for (name, stdin, status) in [
        ("empty pipe", Stdio::from(empty_pipe), 0),
        ("empty file", Stdio::from(empty_file), 0),
        #[cfg(unix)]
        ("device", Stdio::null(), 3),
    ] {
        let output = run("-r -", stdin, Stdio::piped(), Stdio::piped())?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(status), "{name}: {stderr}");
        assert!(output.stdout.is_empty(), "{name}");
        assert_eq!(stderr.is_empty(), status == 0, "{name}: {stderr}");
    }
    Ok(())
}
