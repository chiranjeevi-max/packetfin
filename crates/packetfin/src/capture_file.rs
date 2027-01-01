//! File input, two-pass selection, and capture output.

use std::fs::File;
use std::io::{self, BufReader, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;

use packetfin_core::{
    AnnotationStore, CaptureError, CaptureEvent, CaptureReader, DecodeSession, KeyLog, PassMode,
    RenumberMap,
};

use crate::capture_output::{
    CaptureOutput, ObjectExports, PacketSink, PassTls, SessionKeys, finish_writer, load_keylog,
};
use crate::session::{SAME_FILE, WriterSession, duplicate_stdio, file_identity};
use crate::{CaptureOptions, capture_exit_code, diagnostic};

/// Sized so a short capture read is served from the buffer without growing
/// the per-process footprint beyond a few hundred kilobytes.
const READ_BUFFER_SIZE: usize = 256 * 1024;

fn capture_reader(file: &File) -> Result<CaptureReader<BufReader<&File>>, CaptureError> {
    CaptureReader::new(BufReader::with_capacity(READ_BUFFER_SIZE, file))
}

/// Read a capture and send its packets to the selected output sink.
pub(super) fn drive<S: PacketSink>(options: &CaptureOptions<'_>, read_file: &Path, sink: S) -> i32 {
    if options.write.two_pass
        && let Err(status) = two_pass_input_status(read_file)
    {
        return status;
    }
    #[cfg(unix)]
    {
        // Only -r and -w read `-` as a stream.
        let keys = options.tls.export_session_keys.as_ref();
        let keys = keys.map(|path| Path::new(".").join(path));
        if [options.write.file.as_ref(), keys.as_ref()]
            .into_iter()
            .flatten()
            .any(|output| same_fifo(read_file, output))
        {
            diagnostic(SAME_FILE);
            return 1;
        }
    }
    let (mut file, start) = match open_input(read_file, options.write.two_pass) {
        Ok(file) => file,
        Err(error) => {
            diagnostic(&format!("cannot open {}: {error}", read_file.display()));
            return 3;
        }
    };
    // Refuse before creating any other output; `claim_output` checks again.
    if let Some(keys) = &options.tls.export_session_keys
        && names_input(keys, &file)
    {
        diagnostic(SAME_FILE);
        return 1;
    }
    let reader = match capture_reader(&file) {
        Ok(reader) => reader,
        Err(error) => {
            diagnostic(&error.to_string());
            return capture_exit_code(&error);
        }
    };
    let mut writer_session = match WriterSession::new(options.write, &file) {
        Ok(session) => session,
        Err(failure) => {
            diagnostic(&failure.message);
            return failure.status;
        }
    };

    if !options.write.two_pass {
        return drive_frames(
            options,
            reader,
            writer_session,
            sink,
            FilePass::Single(&file),
        );
    }

    // The recording pass may write session keys into an export directory.
    let objects = ObjectExports::create(options.exports);
    let keylog = load_keylog(options.tls);
    let RecordedPass {
        selection,
        annotations,
    } = match first_pass(options, &file, reader, &keylog) {
        Ok(recording) => recording,
        Err(status) => {
            finish_incomplete_replay(&mut writer_session, &file, start);
            return status;
        }
    };
    // Replay the same handle from its original position. Opening /dev/fd/N
    // can inherit an offset inside the file.
    if let Err(error) = file.seek(SeekFrom::Start(start)) {
        diagnostic(&format!(
            "cannot rewind {} for the second pass: {error}",
            read_file.display()
        ));
        finish_incomplete_replay(&mut writer_session, &file, start);
        return 3;
    }
    let reader = match capture_reader(&file) {
        Ok(reader) => reader,
        Err(error) => {
            diagnostic(&error.to_string());
            finish_incomplete_replay(&mut writer_session, &file, start);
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
fn finish_incomplete_replay(writer: &mut Option<WriterSession>, mut file: &File, start: u64) {
    if let Some(session) = writer.as_mut()
        && file.seek(SeekFrom::Start(start)).is_ok()
        && let Ok(mut reader) = capture_reader(file)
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
    input: &File,
    mut reader: CaptureReader<BufReader<&File>>,
    keylog: &Arc<KeyLog>,
) -> Result<RecordedPass, i32> {
    let mut session = DecodeSession::with_budgets(
        options.decode_options.clone(),
        options.state_budget,
        options.write.annotation_budget,
        PassMode::First,
    );
    session.set_keylog(Arc::clone(keylog));
    let mut session_keys = SessionKeys::attach(&mut session, options.tls, Some(input))?;
    let mut selection = RenumberMap::default();
    let mut noticed_truncation = false;
    let packet_limit = options.packet_count.unwrap_or(u64::MAX);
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
                    if file_number >= packet_limit {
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
    Single(&'a File),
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
    mut reader: CaptureReader<BufReader<&File>>,
    writer_session: Option<WriterSession>,
    sink: S,
    pass: FilePass<'_>,
) -> i32 {
    let (session, tls, objects, selection) = match pass {
        FilePass::Single(input) => (
            Some(DecodeSession::with_pass(
                options.decode_options.clone(),
                options.state_budget,
                PassMode::One,
            )),
            PassTls::Full { input: Some(input) },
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
    let packet_limit = options.packet_count.unwrap_or(u64::MAX);
    while dissected_packets < packet_limit {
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

/// Opening a FIFO can block before the handle check in `claim_output`.
#[cfg(unix)]
fn same_fifo(input: &Path, output: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    fn metadata(path: &Path, output: bool) -> io::Result<std::fs::Metadata> {
        if path == Path::new("-") {
            let stream = if output {
                duplicate_stdio(io::stdout())
            } else {
                duplicate_stdio(io::stdin())
            };
            return stream?.metadata();
        }
        // macOS stat(2) on /dev/fd/N reports the descriptor filesystem's
        // device number and can mix in another process's file type. Opening it
        // duplicates the descriptor without waiting on a peer.
        #[cfg(target_os = "macos")]
        if let Ok(fd) = path.canonicalize()
            && fd.parent() == Some(Path::new("/dev/fd"))
        {
            return File::options()
                .read(!output)
                .write(output)
                .open(path)?
                .metadata();
        }
        std::fs::metadata(path)
    }

    let identity = |path, output| {
        metadata(path, output)
            .ok()
            .filter(metadata_is_fifo)
            .map(|fifo| (fifo.dev(), fifo.ino()))
    };
    identity(input, false).is_some_and(|id| identity(output, true) == Some(id))
}

/// Whether `output` names the open capture `input`.
///
/// The path is opened because macOS stat(2) reports the descriptor
/// filesystem's device number for /dev/fd/N. Opening a FIFO could block.
fn names_input(output: &Path, input: &File) -> bool {
    std::fs::metadata(output).is_ok_and(|metadata| metadata.is_file())
        && File::options()
            .write(true)
            .open(output)
            .and_then(|output| Ok(file_identity(&output)? == file_identity(input)?))
            .unwrap_or(false)
}

/// Keep one handle for both the capture reader and the output identity check.
fn open_input(read_file: &Path, two_pass: bool) -> io::Result<(File, u64)> {
    if read_file != Path::new("-") {
        let mut file = File::open(read_file)?;
        let start = if two_pass { file.stream_position()? } else { 0 };
        return Ok((file, start));
    }
    let file = duplicate_stdio(io::stdin())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;

        let kind = file.metadata()?.file_type();
        if kind.is_char_device() || kind.is_block_device() || kind.is_socket() {
            return Err(io::Error::other(
                "standard input is a special file; use a pipe or a regular file",
            ));
        }
    }
    Ok((file, 0))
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

#[cfg(unix)]
fn metadata_is_fifo(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;

    metadata.file_type().is_fifo()
}

#[cfg(not(unix))]
fn metadata_is_fifo(_: &std::fs::Metadata) -> bool {
    false
}

/// Ask the descriptor: macOS stat(2) can report a wrong type for /dev/stdin.
#[cfg(unix)]
fn stdin_is_fifo() -> bool {
    duplicate_stdio(io::stdin())
        .and_then(|stdin| stdin.metadata())
        .is_ok_and(|metadata| metadata_is_fifo(&metadata))
}

#[cfg(not(unix))]
fn stdin_is_fifo() -> bool {
    false
}
