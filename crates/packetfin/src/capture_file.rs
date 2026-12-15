//! File input, two-pass selection, and capture output.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek};
use std::path::Path;
use std::sync::Arc;

use packetfin_core::{
    AnnotationStore, CaptureEvent, CaptureReader, DecodeSession, KeyLog, PassMode, RenumberMap,
};

use crate::capture_output::{
    CaptureOutput, ObjectExports, PacketSink, PassTls, SessionKeys, finish_writer, load_keylog,
};
use crate::session::WriterSession;
use crate::{CaptureOptions, capture_exit_code, diagnostic};

/// Sized so a short capture read is served from the buffer without growing
/// the per-process footprint beyond a few hundred kilobytes.
const READ_BUFFER_SIZE: usize = 256 * 1024;

/// Read a capture and send its packets to the selected output sink.
pub(super) fn drive<S: PacketSink>(options: &CaptureOptions<'_>, read_file: &Path, sink: S) -> i32 {
    // The writer truncates its path, so an output naming the input destroys
    // the capture. The read buffer may already hold the whole file, which
    // turned this into a silent overwrite instead of the documented failure.
    if let Err(status) = reject_same_input_output(options, read_file) {
        return status;
    }
    if options.write.two_pass {
        if let Err(status) = two_pass_input_status(read_file) {
            return status;
        }
        return drive_two_pass(options, read_file, sink);
    }

    let input = match open_input(read_file) {
        Ok(input) => input,
        Err(status) => return status,
    };
    let reader = match CaptureReader::new(input) {
        Ok(reader) => reader,
        Err(error) => {
            diagnostic(&error.to_string());
            return capture_exit_code(&error);
        }
    };
    let writer_session = match WriterSession::new(options.write) {
        Ok(session) => session,
        Err(failure) => {
            diagnostic(&failure.message);
            return failure.status;
        }
    };
    drive_frames(options, reader, writer_session, sink, FilePass::Single)
}

/// Rewind the open file for replay so both passes read the same file.
/// Reopening a descriptor path such as `/dev/stdin` can reuse the offset
/// left by pass one, and reopening by name can pick up a replacement file.
fn drive_two_pass<S: PacketSink>(options: &CaptureOptions<'_>, read_file: &Path, sink: S) -> i32 {
    let mut file = match File::open(read_file) {
        Ok(file) => file,
        Err(error) => {
            diagnostic(&format!("cannot open {}: {error}", read_file.display()));
            return 3;
        }
    };
    let pass_one = match file.try_clone() {
        Ok(file) => file,
        Err(error) => {
            diagnostic(&format!("cannot open the input twice: {error}"));
            return 3;
        }
    };
    let input: Box<dyn Read> = Box::new(BufReader::with_capacity(READ_BUFFER_SIZE, pass_one));
    let reader = match CaptureReader::new(input) {
        Ok(reader) => reader,
        Err(error) => {
            diagnostic(&error.to_string());
            return capture_exit_code(&error);
        }
    };
    let mut writer_session = match WriterSession::new(options.write) {
        Ok(session) => session,
        Err(failure) => {
            diagnostic(&failure.message);
            return failure.status;
        }
    };

    // The recording pass may write session keys into an export directory.
    let objects = ObjectExports::create(options.exports);
    let keylog = load_keylog(options.tls);
    let RecordedPass {
        selection,
        annotations,
    } = match first_pass(options, reader, &keylog) {
        Ok(recording) => recording,
        Err(status) => {
            finish_incomplete_replay(&mut writer_session, &file);
            return status;
        }
    };
    if let Err(error) = file.rewind() {
        diagnostic(&format!(
            "cannot rewind {} for the second pass: {error}",
            read_file.display()
        ));
        finish_incomplete_replay(&mut writer_session, &file);
        return 3;
    }
    let input: Box<dyn Read + '_> = Box::new(BufReader::with_capacity(READ_BUFFER_SIZE, &file));
    let reader = match CaptureReader::new(input) {
        Ok(reader) => reader,
        Err(error) => {
            diagnostic(&error.to_string());
            finish_incomplete_replay(&mut writer_session, &file);
            return capture_exit_code(&error);
        }
    };
    drive_frames(
        options,
        reader,
        writer_session,
        sink,
        FilePass::Replay {
            selection: &selection,
            annotations,
            keylog,
            objects,
        },
    )
}

/// Finalize a capture output that pass one or the rewind left unfinished.
///
/// Pass one keeps no metadata. The input is read again from its start, and
/// every section, interface and name-resolution block before the first
/// unreadable one goes straight to the writer, so the output holds what the
/// input revealed before the failure. An input that cannot be read again
/// leaves the output with what it already has. The caller reports the
/// original failure.
fn finish_incomplete_replay(writer: &mut Option<WriterSession>, mut file: &File) {
    if let Some(session) = writer.as_mut()
        && file.rewind().is_ok()
        && let Ok(mut reader) = CaptureReader::new(BufReader::with_capacity(READ_BUFFER_SIZE, file))
    {
        while let Ok(Some(event)) = reader.next_event() {
            drop(reader.take_name_records());
            if !matches!(event, CaptureEvent::Frame(_)) && session.observe(&event).is_err() {
                break;
            }
        }
    }
    let _ = finish_writer(writer);
}

struct RecordedPass {
    selection: RenumberMap,
    annotations: AnnotationStore,
}

/// Record cross-frame annotations and the file numbers selected by the read filter.
///
/// The read filter sees the decrypted payloads the output pass will print,
/// and this pass, which decodes every frame, exports the TLS session keys.
fn first_pass(
    options: &CaptureOptions<'_>,
    mut reader: CaptureReader<Box<dyn Read + '_>>,
    keylog: &Arc<KeyLog>,
) -> Result<RecordedPass, i32> {
    let mut session = DecodeSession::with_budgets(
        options.decode_options.clone(),
        options.state_budget,
        options.write.annotation_budget,
        PassMode::First,
    );
    session.set_keylog(Arc::clone(keylog));
    let mut session_keys = SessionKeys::attach(&mut session, options.tls);
    let mut selection = RenumberMap::default();
    let mut noticed_truncation = false;
    loop {
        match reader.next_event() {
            Ok(Some(CaptureEvent::Frame(mut frame))) => {
                let file_number = frame.number;
                // The read filter sees the prospective output position
                // in the recording pass: the count of accepted frames plus
                // one, whether or not this frame is accepted.
                frame.number = selection.len().saturating_add(1);
                let packet = session.decode_at(&frame, file_number);
                if let Some(keys) = &mut session_keys {
                    keys.write_new(&mut session);
                }
                if session.take_annotation_truncated() && !noticed_truncation {
                    noticed_truncation = true;
                    diagnostic("annotation budget exhausted; later link fields are omitted");
                }
                if options
                    .write
                    .read_filter
                    .as_ref()
                    .is_none_or(|filter| filter.matches(&packet.tree))
                {
                    selection.push(file_number);
                    // The recording pass stops after the accepted frame at
                    // or past the -c limit; rejected frames never stop it,
                    // so links are still recorded for a frame that will not
                    // be displayed.
                    if options
                        .packet_count
                        .is_some_and(|limit| file_number >= limit)
                    {
                        break;
                    }
                } else {
                    session.reject_frame();
                }
            }
            Ok(Some(_)) => {
                // The output pass reads its own metadata and name records.
                drop(reader.take_name_records());
            }
            Ok(None) => break,
            Err(error) => {
                diagnostic(&error.to_string());
                return Err(capture_exit_code(&error));
            }
        }
    }
    session.finish_pass();
    if session.take_annotation_truncated() && !noticed_truncation {
        diagnostic("annotation budget exhausted; later link fields are omitted");
    }
    Ok(RecordedPass {
        selection,
        annotations: session.into_annotations(),
    })
}

enum FilePass<'a> {
    Single,
    Replay {
        selection: &'a RenumberMap,
        annotations: AnnotationStore,
        keylog: Arc<KeyLog>,
        objects: ObjectExports,
    },
}

/// Run the output pass for either a fresh read or a two-pass selection.
fn drive_frames<S: PacketSink>(
    options: &CaptureOptions<'_>,
    mut reader: CaptureReader<Box<dyn Read + '_>>,
    writer_session: Option<WriterSession>,
    sink: S,
    pass: FilePass<'_>,
) -> i32 {
    let (session, tls, objects, selection) = match pass {
        FilePass::Single => (
            Some(DecodeSession::with_pass(
                options.decode_options.clone(),
                options.state_budget,
                PassMode::One,
            )),
            PassTls::Full,
            ObjectExports::create(options.exports),
            None,
        ),
        // A metadata-only replay still writes the capture headers. It has no
        // packets to decode.
        FilePass::Replay {
            selection,
            keylog,
            objects,
            ..
        } if selection.is_empty() => (None, PassTls::Shared(keylog), objects, None),
        FilePass::Replay {
            selection,
            annotations,
            keylog,
            objects,
        } => (
            Some(DecodeSession::with_annotations(
                options.decode_options.clone(),
                options.state_budget,
                annotations,
                PassMode::Second,
            )),
            PassTls::Shared(keylog),
            objects,
            Some(selection),
        ),
    };
    let mut output =
        match CaptureOutput::start(options, session, tls, objects, writer_session, sink) {
            Ok(output) => output,
            Err(status) => return status,
        };

    // The output pass counts every dissected frame for -c.
    // The selected count for -a packets also requires a display-filter match.
    let mut dissected_packets = 0_u64;
    let mut display_matches = 0_u64;
    while options
        .packet_count
        .is_none_or(|limit| dissected_packets < limit)
    {
        let event = match reader.next_event() {
            Ok(Some(event)) => event,
            Ok(None) => break,
            Err(error) => {
                if let Some(status) = output.abort() {
                    return status;
                }
                diagnostic(&error.to_string());
                return capture_exit_code(&error);
            }
        };
        output.add_capture_names(reader.take_name_records());
        let CaptureEvent::Frame(frame) = event else {
            if let Err(status) = output.observe_metadata(&event) {
                return status;
            }
            continue;
        };
        let at_source_limit = options
            .write
            .autostop
            .filesize
            .is_some_and(|limit| frame.source_offset >= limit);
        let next_number = dissected_packets.saturating_add(1);
        // The replay ends with the last selected frame.
        let last_selected =
            selection.is_some_and(|selection| selection.last() == Some(frame.number));
        let renumber = if let Some(selection) = selection {
            if !selection.contains(frame.number) {
                // Skipped frames still supply bytes and state for reassembly.
                output.observe_skipped(frame, next_number);
                // The first read-filter match is processed even when an
                // earlier, skipped frame crosses the source size limit.
                if dissected_packets > 0 && at_source_limit {
                    break;
                }
                continue;
            }
            Some(selection)
        } else {
            None
        };
        let matched = match output.process_frame(frame, next_number, renumber) {
            Ok(Some(matched)) => matched,
            Ok(None) => continue,
            Err(status) => return status,
        };
        dissected_packets = next_number;
        if matched {
            display_matches = display_matches.saturating_add(1);
        }
        if at_source_limit
            || options
                .write
                .autostop
                .packets
                .is_some_and(|limit| display_matches >= limit)
            || output.capture_should_stop()
            || last_selected
        {
            break;
        }
    }

    output.finish().err().unwrap_or(0)
}

/// Open a capture path or standard input, reporting an unreadable input.
fn open_input(read_file: &std::path::Path) -> Result<Box<dyn Read>, i32> {
    if read_file.as_os_str() == OsStr::new("-") {
        if stdin_is_special() {
            diagnostic("standard input is a special file; use a pipe or a regular file");
            return Err(3);
        }
        return Ok(Box::new(BufReader::with_capacity(
            READ_BUFFER_SIZE,
            io::stdin().lock(),
        )));
    }
    match File::open(read_file) {
        Ok(file) => Ok(Box::new(BufReader::with_capacity(READ_BUFFER_SIZE, file))),
        Err(error) => {
            diagnostic(&format!("cannot open {}: {error}", read_file.display()));
            Err(3)
        }
    }
}

/// Check that the two-pass input names a regular file.
///
/// This check returns status 3 for `-r -`, even when a regular file is
/// redirected to stdin. Named paths such as `/dev/stdin` and `/dev/fd/0`
/// pass the check when they resolve to a regular file.
fn two_pass_input_status(read_file: &Path) -> Result<(), i32> {
    if read_file == Path::new("-") {
        let message = if stdin_is_fifo() {
            "the standard input is a pipe or FIFO; two-pass mode cannot read it"
        } else {
            "the standard input cannot be opened for random access"
        };
        diagnostic(message);
        return Err(3);
    }
    let metadata = match std::fs::metadata(read_file) {
        Ok(metadata) => metadata,
        Err(error) => {
            diagnostic(&format!("cannot open {}: {error}", read_file.display()));
            return Err(3);
        }
    };
    if metadata.is_file() {
        return Ok(());
    }
    let message = if metadata_is_fifo(&metadata) {
        format!(
            "the file \"{}\" is a pipe or FIFO; two-pass mode cannot read it",
            read_file.display()
        )
    } else {
        format!(
            "the file \"{}\" is a special file, socket or other non-regular file; two-pass mode cannot read it",
            read_file.display()
        )
    };
    diagnostic(&message);
    Err(3)
}

/// Refuse a run whose output names the input file.
///
/// The writer truncates its path before the first frame is read, and the read
/// buffer can already hold the whole capture, so an in-place rewrite silently
/// replaces the input instead of failing.
fn reject_same_input_output(options: &CaptureOptions<'_>, read_file: &Path) -> Result<(), i32> {
    let Some(output) = options.write.file.as_deref() else {
        return Ok(());
    };
    if output == Path::new("-") || !same_file(read_file, output) {
        return Ok(());
    }
    diagnostic(
        "the input and output name the same file; refusing to overwrite the capture it is reading",
    );
    Err(1)
}

/// Whether the input and output resolve to the same file.
///
/// `-` reads standard input, and `metadata` would look for a file literally
/// named `-`. Linux exposes the descriptor's true identity through
/// `/dev/stdin`, so the full device-and-inode comparison works there. On other
/// Unix systems that path is a devfs symlink whose device number differs from
/// the file's while the inode survives, so the inode alone is compared. That
/// still catches a shell redirect from a regular file, which is the only way
/// `-` can name a file the writer might truncate, and a false positive only
/// refuses a run instead of destroying a capture.
#[cfg(unix)]
fn same_file(input: &Path, output: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let stdin = input.as_os_str() == OsStr::new("-");
    let input_metadata = std::fs::metadata(if stdin {
        Path::new("/dev/stdin")
    } else {
        input
    });
    match (input_metadata, std::fs::metadata(output)) {
        (Ok(input), Ok(output)) if stdin && !cfg!(target_os = "linux") => {
            input.ino() == output.ino()
        }
        (Ok(input), Ok(output)) => input.dev() == output.dev() && input.ino() == output.ino(),
        _ => false,
    }
}

/// Whether the input and output resolve to the same file.
///
/// Standard input is a handle rather than a path, so the comparison goes
/// through the handle instead of the name `-`. A pipe carries no file identity
/// and never conflicts with the output. Any other identity failure is treated
/// as a conflict: refusing a run the user meant to allow costs a command, while
/// allowing one that names the same file destroys the capture.
#[cfg(windows)]
fn same_file(input: &Path, output: &Path) -> bool {
    use winapi_util::file;

    let stdin = input.as_os_str() == OsStr::new("-");
    if !stdin {
        let Ok(input) = std::fs::File::open(input) else {
            return false;
        };
        return identifies_same(&input, output);
    }
    // A pipe cannot name a file the writer would truncate.
    let stdin = std::io::stdin();
    match file::typ(&stdin) {
        Ok(kind) if kind.is_pipe() => false,
        Ok(_) => identifies_same(&stdin, output),
        Err(_) => true,
    }
}

/// Whether `handle` and the file named by `output` are the same file.
///
/// An output that does not exist yet cannot be the file being read, and this
/// is the normal case: the writer creates it. Any other reason the output
/// cannot be inspected, such as a permissions error, leaves its identity
/// unknown, and that is treated as the same file: the only alternative is to
/// let the writer truncate what may be the input.
#[cfg(windows)]
fn identifies_same(handle: &impl winapi_util::AsHandleRef, output: &Path) -> bool {
    use winapi_util::file;

    match output_state(
        std::fs::metadata(output)
            .map(|_| ())
            .map_err(|error| error.kind()),
    ) {
        OutputState::Distinct => return false,
        OutputState::Unknown => return true,
        OutputState::Exists => {}
    }
    let Ok(output) = std::fs::OpenOptions::new().read(true).open(output) else {
        return true;
    };
    match (file::information(handle), file::information(&output)) {
        (Ok(input), Ok(output)) => same_identity(&input, &output),
        _ => true,
    }
}

/// What an output path's existence means for the identity check.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutputState {
    /// The path does not exist, so it cannot be the input.
    Distinct,
    /// The path exists but could not be inspected, so its identity is unknown.
    Unknown,
    /// The path exists and can be inspected.
    Exists,
}

/// Classify the result of looking up the output path.
///
/// Only `NotFound` proves the output is a new file. Any other error, such as a
/// permissions failure, leaves the identity unknown, and an unknown identity
/// must not be treated as a different file.
#[cfg(windows)]
fn output_state(status: Result<(), std::io::ErrorKind>) -> OutputState {
    match status {
        Ok(()) => OutputState::Exists,
        Err(std::io::ErrorKind::NotFound) => OutputState::Distinct,
        Err(_) => OutputState::Unknown,
    }
}

/// Whether two Windows identities describe the same file.
///
/// The volume serial number and file index together identify a file within a
/// volume, which is the same pair the Unix side gets from the device and inode.
/// The size is deliberately not compared: it changes while a file is written,
/// so a capture that grew between the two queries would look like a different
/// file and the writer would truncate it. A filesystem that reuses indices
/// (ReFS uses 128-bit identifiers this 64-bit pair truncates) can therefore
/// match two distinct files, which refuses a run rather than losing a capture.
#[cfg(windows)]
fn same_identity(
    input: &winapi_util::file::Information,
    output: &winapi_util::file::Information,
) -> bool {
    input.volume_serial_number() == output.volume_serial_number()
        && input.file_index() == output.file_index()
}

#[cfg(unix)]
fn metadata_is_fifo(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;

    metadata.file_type().is_fifo()
}

#[cfg(not(unix))]
fn metadata_is_fifo(_: &std::fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn stdin_is_fifo() -> bool {
    std::fs::metadata("/dev/stdin").is_ok_and(|metadata| metadata_is_fifo(&metadata))
}

#[cfg(not(unix))]
fn stdin_is_fifo() -> bool {
    false
}

/// Whether standard input is a character device, block device or socket.
///
/// Packetfin refuses `-r -` for those; Rust's standard library has no safe
/// `fstat`, so the platform's standard-input link is inspected instead. If
/// that link is unavailable the read proceeds as before.
#[cfg(unix)]
fn stdin_is_special() -> bool {
    use std::os::unix::fs::FileTypeExt;

    std::fs::metadata("/dev/stdin").is_ok_and(|metadata| {
        let kind = metadata.file_type();
        kind.is_char_device() || kind.is_block_device() || kind.is_socket()
    })
}

#[cfg(not(unix))]
fn stdin_is_special() -> bool {
    false
}

#[cfg(all(test, windows))]
mod tests {
    /// Only a missing path proves the output is a new file. A path that exists
    /// but cannot be inspected leaves the identity unknown, and treating that
    /// as a different file would let the writer truncate the input.
    #[test]
    fn only_a_missing_output_counts_as_distinct() {
        use super::{OutputState, output_state};
        use std::io::ErrorKind;

        assert_eq!(output_state(Ok(())), OutputState::Exists);
        assert_eq!(
            output_state(Err(ErrorKind::NotFound)),
            OutputState::Distinct
        );
        assert_eq!(
            output_state(Err(ErrorKind::PermissionDenied)),
            OutputState::Unknown
        );
        assert_eq!(output_state(Err(ErrorKind::Other)), OutputState::Unknown);
    }
}
