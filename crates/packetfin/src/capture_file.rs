//! File input, two-pass selection, and capture output.

use std::fs::File;
use std::io::{self, BufReader, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;

use packetfin_core::{
    AnnotationStore, CaptureError, CaptureEvent, CaptureReader, DecodeSession, Frame, KeyLog,
    PassMode, RenumberMap,
};

use crate::capture_output::{
    CaptureOutput, ObjectExports, PacketSink, PassTls, SessionKeys, load_keylog,
};
use crate::output_file::{SAME_FILE, duplicate_stdio, same_file};
use crate::session::WriterSession;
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
    // Only -r and -w read `-` as a stream.
    let keys = options.tls.export_session_keys.as_ref();
    let keys = keys.map(|path| Path::new(".").join(path));
    #[cfg(unix)]
    if [options.write.file.as_ref(), keys.as_ref()]
        .into_iter()
        .flatten()
        .any(|output| same_fifo(read_file, output))
    {
        diagnostic(SAME_FILE);
        return 1;
    }
    let (mut file, start) = match open_input(read_file, options.write.two_pass) {
        Ok(file) => file,
        Err(error) => {
            diagnostic(&format!("cannot open {}: {error}", read_file.display()));
            return 3;
        }
    };
    // Refuse before creating any other output; `same_file` checks again.
    if let Some(keys) = &keys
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
    let writer_session = match WriterSession::new(options.write, &file) {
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
    let (recording, annotations) = match first_pass(options, &file, reader, &keylog) {
        Ok(recorded) => recorded,
        Err(status) => return status,
    };
    // Replay the same handle from its original position. Opening /dev/fd/N
    // can inherit an offset inside the file.
    if let Err(error) = file.seek(SeekFrom::Start(start)) {
        diagnostic(&format!(
            "cannot rewind {} for the second pass: {error}",
            read_file.display()
        ));
        return 3;
    }
    let reader = match capture_reader(&file) {
        Ok(reader) => reader,
        Err(error) => {
            diagnostic(&error.to_string());
            return capture_exit_code(&error);
        }
    };
    drive_frames(
        options,
        reader,
        writer_session,
        sink,
        FilePass::Replay {
            recording,
            annotations,
            keylog,
            objects,
        },
    )
}

/// What the output pass reads again.
#[derive(Default)]
struct Recording {
    /// The frames the read filter accepted.
    selection: RenumberMap,
    /// The events left, up to the last one to print or write.
    events: u64,
    /// The read error to report after them.
    error: Option<CaptureError>,
}

impl Recording {
    fn next_event(
        &mut self,
        reader: &mut CaptureReader<BufReader<&File>>,
    ) -> Result<Option<CaptureEvent>, CaptureError> {
        let Some(left) = self.events.checked_sub(1) else {
            return Ok(None);
        };
        self.events = left;
        let event = reader.next_event()?;
        event.map(Some).ok_or(CaptureError::Shortened)
    }
}

/// Record cross-frame annotations and the file numbers selected by the read filter.
///
/// The read filter sees the decrypted payloads the output pass will print,
/// and this pass, which decodes every frame, exports the TLS session keys.
/// A read error ends it like the end of the file. The output pass reports the
/// error after the packets before it, as a single pass does.
fn first_pass(
    options: &CaptureOptions<'_>,
    input: &File,
    mut reader: CaptureReader<BufReader<&File>>,
    keylog: &Arc<KeyLog>,
) -> Result<(Recording, AnnotationStore), i32> {
    let mut session = DecodeSession::with_budgets(
        options.decode_options.clone(),
        options.state_budget,
        options.write.annotation_budget,
        PassMode::First,
    );
    session.set_keylog(Arc::clone(keylog));
    let mut session_keys = SessionKeys::attach(&mut session, options.tls, Some(input))?;
    let mut noticed_truncation = false;
    let packet_limit = options.packet_count.unwrap_or(u64::MAX);
    let mut events_read = 0_u64;
    let mut recording = Recording::default();
    recording.error = loop {
        events_read = events_read.saturating_add(1);
        match reader.next_event() {
            Ok(Some(CaptureEvent::Frame(mut frame))) => {
                let file_number = frame.number;
                // The read filter sees the prospective output position
                // in the recording pass: the count of accepted frames plus
                // one, whether or not this frame is accepted.
                frame.number = recording.selection.len().saturating_add(1);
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
                    recording.selection.push(file_number);
                    recording.events = events_read;
                    // The recording pass stops after the accepted frame at
                    // or past the -c or -a filesize limit; rejected frames
                    // never stop it, so links are still recorded for a frame
                    // that will not be displayed.
                    if file_number >= packet_limit || reaches_source_limit(options, &frame) {
                        break None;
                    }
                } else {
                    session.reject_frame();
                }
            }
            Ok(Some(_)) => {
                // The output pass reads its own metadata and name records.
                drop(reader.take_name_records());
                if options.write.file.is_some() {
                    recording.events = events_read;
                }
            }
            Ok(None) => break None,
            Err(error) => break Some(error),
        }
    };
    session.finish_pass();
    if session.take_annotation_truncated() && !noticed_truncation {
        diagnostic("annotation budget exhausted; later link fields are omitted");
    }
    Ok((recording, session.into_annotations()))
}

enum FilePass<'a> {
    Single(&'a File),
    Replay {
        recording: Recording,
        annotations: AnnotationStore,
        keylog: Arc<KeyLog>,
        objects: ObjectExports,
    },
}

/// Run the output pass for either a fresh read or a two-pass selection.
fn drive_frames<S: PacketSink>(
    options: &CaptureOptions<'_>,
    reader: CaptureReader<BufReader<&File>>,
    writer_session: Option<WriterSession>,
    sink: S,
    pass: FilePass<'_>,
) -> i32 {
    let (session, tls, objects, mut recording) = match pass {
        FilePass::Single(input) => (
            DecodeSession::with_pass(
                options.decode_options.clone(),
                options.state_budget,
                PassMode::One,
            ),
            PassTls::Full { input: Some(input) },
            ObjectExports::create(options.exports),
            None,
        ),
        FilePass::Replay {
            recording,
            annotations,
            keylog,
            objects,
        } => (
            DecodeSession::with_annotations(
                options.decode_options.clone(),
                options.state_budget,
                annotations,
                PassMode::Second,
            ),
            PassTls::Shared(keylog),
            objects,
            Some(recording),
        ),
    };
    // This pass always stops before the damage that ended the first one.
    let mut read_error = recording
        .as_mut()
        .and_then(|recording| recording.error.take());
    let mut output = CaptureOutput::start(options, session, tls, objects, writer_session, sink);
    let failure = match &mut output {
        Ok(output) => output_frames(options, reader, recording, output, &mut read_error).err(),
        Err(status) => Some(*status),
    };
    let Some(error) = read_error else {
        return failure.unwrap_or(0);
    };
    // A failed output decides the exit status, but must not hide the damage.
    diagnostic(&error.to_string());
    failure.unwrap_or_else(|| capture_exit_code(&error))
}

/// Send the selected frames to the output and close it.
///
/// `read_error` starts as the error that ended the first pass. One met here
/// replaces it.
fn output_frames<S: PacketSink>(
    options: &CaptureOptions<'_>,
    mut reader: CaptureReader<BufReader<&File>>,
    mut recording: Option<Recording>,
    output: &mut CaptureOutput<'_, S>,
    read_error: &mut Option<CaptureError>,
) -> Result<(), i32> {
    // The output pass counts every dissected frame for -c.
    // The selected count for -a packets also requires a display-filter match.
    let mut dissected_packets = 0_u64;
    let mut display_matches = 0_u64;
    let packet_limit = options.packet_count.unwrap_or(u64::MAX);
    while dissected_packets < packet_limit {
        let next = match &mut recording {
            Some(recording) => recording.next_event(&mut reader),
            None => reader.next_event(),
        };
        let event = match next {
            Ok(Some(event)) => event,
            Ok(None) => break,
            Err(error) => {
                *read_error = Some(error);
                break;
            }
        };
        output.add_capture_names(reader.take_name_records());
        output.observe(&event)?;
        let CaptureEvent::Frame(frame) = event else {
            continue;
        };
        let at_source_limit = reaches_source_limit(options, &frame);
        let next_number = dissected_packets.saturating_add(1);
        let selection = recording.as_ref().map(|recording| &recording.selection);
        if let Some(selection) = selection
            && !selection.contains(frame.number)
        {
            // Skipped frames still supply bytes and state for reassembly, as
            // long as a selected one follows.
            if Some(frame.number) < selection.last() {
                output.observe_skipped(frame, next_number);
            }
            continue;
        }
        let matched = output.process_frame(frame, next_number, selection)?;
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
        {
            break;
        }
    }

    if read_error.is_some() {
        output.abort()
    } else {
        output.finish()
    }
}

/// Whether `-a filesize` ends reading after this frame.
fn reaches_source_limit(options: &CaptureOptions<'_>, frame: &Frame) -> bool {
    let limit = options.write.autostop.filesize;
    limit.is_some_and(|limit| frame.source_offset >= limit)
}

/// Opening a FIFO can block before the handle check in `same_file`.
#[cfg(unix)]
fn same_fifo(input: &Path, output: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let identity = |path, output| {
        path_metadata(path, output)
            .ok()
            .filter(metadata_is_fifo)
            .map(|fifo| (fifo.dev(), fifo.ino()))
    };
    identity(input, false).is_some_and(|id| identity(output, true) == Some(id))
}

/// Look up an input or output path, where `-` is a standard stream.
fn path_metadata(path: &Path, output: bool) -> io::Result<std::fs::Metadata> {
    if path == Path::new("-") {
        let stream = if output {
            duplicate_stdio(io::stdout())
        } else {
            duplicate_stdio(io::stdin())
        };
        return stream?.metadata();
    }
    // macOS stat(2) on /dev/fd/N reports the descriptor filesystem's device
    // number and can mix in another process's file type. Opening it duplicates
    // the descriptor without waiting on a peer.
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

/// Whether `output` names the open capture `input`.
///
/// The type is checked first because opening a FIFO could block.
fn names_input(output: &Path, input: &File) -> bool {
    path_metadata(output, true).is_ok_and(|metadata| metadata.is_file())
        && File::options()
            .write(true)
            .open(output)
            .and_then(|output| same_file(&output, input))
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
    let metadata = path_metadata(read_file, false);
    if read_file == Path::new("-") {
        let message = if metadata.is_ok_and(|metadata| metadata_is_fifo(&metadata)) {
            "the standard input is a pipe or FIFO; two-pass mode cannot read it"
        } else {
            "the standard input cannot be opened for random access"
        };
        diagnostic(message);
        return Err(3);
    }
    let metadata = match metadata {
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
pub(super) fn metadata_is_fifo(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;

    metadata.file_type().is_fifo()
}

#[cfg(not(unix))]
pub(super) fn metadata_is_fifo(_: &std::fs::Metadata) -> bool {
    false
}
