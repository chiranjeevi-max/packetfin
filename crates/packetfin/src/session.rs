//! Capture-writing session: one owner for the current writer, ring rotation
//! and the file-name log.
//!
//! The read loop forwards metadata events and selected frames here. All
//! format and sink choices were resolved by the command-line parser; this
//! module creates files, names ring members, enforces the files limit and
//! maps writer failures to read-mode exit statuses
//! (9 before any output byte, 15 afterwards).
//!
//! Autostop conditions that depend on the read stream (`-a packets`,
//! read-mode `-a filesize`) stay in the driver, which sees frame offsets and
//! the display-filter result. Wall-clock and output-size conditions live here
//! because only this module knows when a file was opened and how many
//! uncompressed bytes it holds.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions as FsOpenOptions};
use std::io::{self, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use packetfin_core::capture::InterfaceInfo;
use packetfin_core::{
    CaptureEvent, CaptureWriter, Frame, OutputFormat, PacketRecord, Resolution, WriteError,
    WriterOptions,
};

use crate::cli::{CREATOR, WriteOptions};

pub(super) const SAME_FILE: &str =
    "the input and output name the same file; refusing to overwrite the capture it is reading";

/// A writer failure with the exit status the read path must return.
#[derive(Debug)]
pub struct WriteFailure {
    /// Process exit status.
    pub status: i32,
    /// Packetfin's own wording, printed to standard error by the caller.
    pub message: String,
}

impl WriteFailure {
    fn new(status: i32, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

/// The output side of one capture-writing run.
pub struct WriterSession {
    file: PathBuf,
    format: OutputFormat,
    compression: packetfin_core::Compression,
    comments: Vec<String>,
    ring_packets: Option<u64>,
    ring_filesize: Option<u64>,
    ring_duration: std::time::Duration,
    ring_files: Option<u64>,
    stop_after_files: Option<u64>,
    writer: Option<CaptureWriter<OutputFile>>,
    current: Option<PathBuf>,
    sequence: u64,
    packets_in_file: u64,
    files_finished: u64,
    opened_at: Instant,
    ring_paths: VecDeque<PathBuf>,
    printname: Option<File>,
    metadata: Vec<CaptureEvent>,
    replay_metadata: bool,
    rotate_before_next: bool,
    stop: bool,
    live: bool,
    interfaces: Vec<InterfaceInfo>,
}

impl WriterSession {
    /// Create the session, opening the first output file eagerly.
    ///
    /// `None` means the command line did not request capture output. An open
    /// failure is exit 9: the output is created before the first record is
    /// read, and a path error wins over a later capture read error.
    pub fn new(write: &WriteOptions, input: &File) -> Result<Option<Self>, WriteFailure> {
        Self::create(write, Some(input), &[])
    }

    /// Create the session for a live capture, opening the output eagerly.
    ///
    /// The output switches to pcapng when more than one interface feeds
    /// one output, even when `-F pcap` was requested, because classic pcap
    /// cannot describe two interfaces. Live files are created mode 0600.
    pub fn new_live(
        write: &WriteOptions,
        interfaces: &[InterfaceInfo],
    ) -> Result<Option<Self>, WriteFailure> {
        if interfaces.is_empty() {
            return Err(WriteFailure::new(1, "no capture interfaces were opened"));
        }
        Self::create(write, None, interfaces)
    }

    fn create(
        write: &WriteOptions,
        input: Option<&File>,
        interfaces: &[InterfaceInfo],
    ) -> Result<Option<Self>, WriteFailure> {
        let Some(file) = write.file.clone() else {
            return Ok(None);
        };
        let live = !interfaces.is_empty();
        let ring = &write.ring;
        let mut session = Self {
            file: file.clone(),
            format: if live && interfaces.len() > 1 {
                // Classic pcap cannot describe two interfaces.
                OutputFormat::PcapNg
            } else if live && write.format == OutputFormat::NsecPcap {
                // A live nanosecond request writes microsecond pcap
                // rather than a nanosecond header.
                OutputFormat::Pcap(Resolution::Microsecond)
            } else {
                write.format
            },
            compression: write.compression,
            comments: write.comments.clone(),
            ring_packets: ring.packets,
            ring_filesize: ring.filesize,
            // A zero duration disables timed rotation.
            ring_duration: ring.duration.unwrap_or_default(),
            ring_files: ring.files,
            stop_after_files: write.autostop.files,
            writer: None,
            current: None,
            sequence: 0,
            packets_in_file: 0,
            files_finished: 0,
            opened_at: Instant::now(),
            ring_paths: VecDeque::new(),
            printname: None,
            metadata: Vec::new(),
            replay_metadata: !live && ring.rotates(),
            rotate_before_next: false,
            stop: false,
            live,
            interfaces: interfaces.to_vec(),
        };
        if file == Path::new("-") {
            let stdout = create_output(&file, live, input)?;
            session.writer = Some(session.make_writer(stdout));
            session.open_live_writer()?;
        } else {
            let first = if ring.rotates() {
                let name = ring_path(&file, 1, &local_timestamp());
                session.sequence = 1;
                name
            } else {
                file.clone()
            };
            session.open(&first, input)?;
        }
        if let Some(path) = &ring.printname {
            let status = if session.live { 1 } else { 9 };
            let file = match File::create(path) {
                Ok(file) => file,
                Err(error) => {
                    return Err(WriteFailure::new(
                        status,
                        format!("cannot create {}: {error}", path.display()),
                    ));
                }
            };
            session.printname = Some(file);
            if let Some(current) = session.current.clone() {
                session.record_printname(&current)?;
            }
        }
        Ok(Some(session))
    }

    /// Forward one metadata event to the current writer.
    ///
    /// The events are retained so a ring rotation can reproduce the section
    /// and interface descriptions in every file it opens.
    pub fn observe(&mut self, event: &CaptureEvent) -> Result<(), WriteFailure> {
        if self.replay_metadata && !matches!(event, CaptureEvent::Frame(_)) {
            self.metadata.push(event.clone());
        }
        let Some(writer) = &mut self.writer else {
            return Ok(());
        };
        writer.observe(event).map_err(|error| self.failure(error))
    }

    /// Write one selected frame and apply ring rotation.
    pub fn write_frame(&mut self, frame: &Frame) -> Result<(), WriteFailure> {
        if self.rotate_before_next {
            self.sequence = self.sequence.saturating_add(1);
            let path = ring_path(&self.file, self.sequence, &local_timestamp());
            self.rotate_before_next = false;
            self.open(&path, None)?;
        }
        let Some(writer) = &mut self.writer else {
            return Ok(());
        };
        writer
            .write_packet(PacketRecord {
                timestamp: frame.timestamp,
                timestamp_units: frame.timestamp_units,
                interface: frame.global_interface,
                captured: &frame.captured,
                original_len: frame.original_len,
                options: &frame.options,
            })
            .map_err(|error| self.failure(error))?;
        self.packets_in_file = self.packets_in_file.saturating_add(1);
        if self.rotation_due() {
            self.rotate(false)?;
        }
        Ok(())
    }

    /// Apply a live ring-buffer timer between packets.
    ///
    /// Packet-driven rotations stay lazy (the next member is created when
    /// another packet arrives), but a duration condition wakes on an idle
    /// poll and opens the next member immediately. Read-mode sessions never
    /// call this.
    pub fn tick(&mut self) -> Result<(), WriteFailure> {
        if self.live && self.writer.is_some() && self.rotation_due() {
            self.rotate(true)?;
        }
        Ok(())
    }

    /// Uncompressed bytes written to the current file.
    pub fn logical_bytes(&self) -> u64 {
        self.writer.as_ref().map_or(0, CaptureWriter::logical_bytes)
    }

    /// Flush the current capture output without finishing it.
    pub fn flush(&mut self) -> Result<(), WriteFailure> {
        let Some(writer) = &mut self.writer else {
            return Ok(());
        };
        writer.flush().map_err(|error| self.failure(error))
    }

    /// Whether `-a files` ended the run after a finished ring file.
    pub fn should_stop(&self) -> bool {
        self.stop
    }

    /// Finish the current file and the file-name log.
    ///
    /// Safe to call twice; a finished session has no writer and only flushes
    /// the log once.
    pub fn finish(&mut self) -> Result<(), WriteFailure> {
        if let Some(mut writer) = self.writer.take() {
            writer.finish().map_err(|error| self.failure(error))?;
        }
        if let Some(log) = &mut self.printname {
            log.flush().map_err(|error| {
                self.output_failure(format!("cannot write file names: {error}"))
            })?;
        }
        Ok(())
    }

    fn make_writer(&self, destination: OutputFile) -> CaptureWriter<OutputFile> {
        CaptureWriter::new(
            destination,
            WriterOptions {
                format: self.format,
                compression: self.compression,
                application: CREATOR,
                capture_comments: &self.comments,
            },
        )
    }

    /// Open `path` as the current output file.
    fn open(&mut self, path: &Path, input: Option<&File>) -> Result<(), WriteFailure> {
        let file = create_output(path, self.live, input)?;
        self.writer = Some(self.make_writer(file));
        self.current = Some(path.to_path_buf());
        self.packets_in_file = 0;
        self.opened_at = Instant::now();
        if let Some(limit) = self.ring_files {
            self.ring_paths.push_back(path.to_path_buf());
            let limit = usize::try_from(limit).unwrap_or(usize::MAX);
            while self.ring_paths.len() > limit {
                if let Some(oldest) = self.ring_paths.pop_front() {
                    let _ = std::fs::remove_file(oldest);
                }
            }
        }
        if self.printname.is_some() {
            self.record_printname(path)?;
        }
        self.open_live_writer()?;
        self.replay_metadata()
    }

    /// Write the live interface descriptions into the current writer.
    fn open_live_writer(&mut self) -> Result<(), WriteFailure> {
        if !self.live {
            return Ok(());
        }
        let interfaces = self.interfaces.clone();
        let result = {
            let Some(writer) = &mut self.writer else {
                return Ok(());
            };
            writer.open_live(&interfaces)
        };
        result.map_err(|error| self.failure(error))
    }

    /// Re-emit the source metadata a fresh ring file needs.
    fn replay_metadata(&mut self) -> Result<(), WriteFailure> {
        let metadata = self.metadata.clone();
        let result = {
            let Some(writer) = &mut self.writer else {
                return Ok(());
            };
            metadata.iter().try_for_each(|event| writer.observe(event))
        };
        match result {
            Ok(()) => Ok(()),
            Err(error) => Err(self.failure(error)),
        }
    }

    fn record_printname(&mut self, path: &Path) -> Result<(), WriteFailure> {
        let Some(log) = &mut self.printname else {
            return Ok(());
        };
        let bytes = print_name_bytes(path);
        log.write_all(&bytes)
            .map_err(|error| self.output_failure(format!("cannot write file names: {error}")))
    }

    fn rotation_due(&self) -> bool {
        if self.current.is_none() {
            return false;
        }
        if let Some(limit) = self.ring_packets
            && self.packets_in_file >= limit
        {
            return true;
        }
        if let Some(kib) = self.ring_filesize
            && self
                .writer
                .as_ref()
                .is_some_and(|writer| writer.logical_bytes() >= kib.saturating_mul(1024))
        {
            return true;
        }
        !self.ring_duration.is_zero() && self.opened_at.elapsed() >= self.ring_duration
    }

    fn rotate(&mut self, eager: bool) -> Result<(), WriteFailure> {
        if let Some(mut writer) = self.writer.take() {
            writer.finish().map_err(|error| self.failure(error))?;
        }
        self.current = None;
        self.files_finished = self.files_finished.saturating_add(1);
        if self
            .stop_after_files
            .is_some_and(|limit| self.files_finished >= limit)
        {
            self.stop = true;
            return Ok(());
        }
        if eager {
            self.sequence = self.sequence.saturating_add(1);
            let path = ring_path(&self.file, self.sequence, &local_timestamp());
            self.open(&path, None)?;
        } else {
            // A packet-driven rotation creates the next member only when
            // another packet arrives, so a run that ends exactly on the
            // boundary leaves no empty file.
            self.rotate_before_next = true;
        }
        Ok(())
    }

    /// One writer or file-log failure with the status for this run mode.
    fn output_failure(&self, message: impl Into<String>) -> WriteFailure {
        WriteFailure::new(if self.live { 1 } else { 15 }, message)
    }

    /// Close the output and map a writer error to its exit status.
    ///
    /// Read mode: `Incompatible` is discovered before the writer emits any
    /// byte and exits 9; any other failure exits 15. Live mode maps every
    /// writer failure to 1.
    fn failure(&mut self, error: WriteError) -> WriteFailure {
        if let Some(mut writer) = self.writer.take()
            && writer.logical_bytes() > 0
        {
            // End the compression stream, so the packets before a refused one
            // can be read. After an I/O error this writes nothing.
            let _ = writer.finish();
        }
        let status = if self.live {
            1
        } else if matches!(error, WriteError::Incompatible(_)) {
            9
        } else {
            15
        };
        WriteFailure::new(status, error.to_string())
    }
}

/// A capture output, left as it was by a run that writes nothing.
///
/// The output is opened before the first record is read, and only the records
/// show whether its format can hold the capture.
struct OutputFile {
    file: File,
    /// Truncate the file before the first write.
    truncate: bool,
    /// The file this run created, to remove if the run writes nothing.
    created: Option<PathBuf>,
}

impl OutputFile {
    fn write_with(
        &mut self,
        write: impl FnOnce(&mut File) -> io::Result<usize>,
    ) -> io::Result<usize> {
        if self.truncate {
            truncate(&mut self.file)?;
            self.truncate = false;
        }
        let written = write(&mut self.file)?;
        self.created = None;
        Ok(written)
    }
}

impl Write for OutputFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.write_with(|file| file.write(bytes))
    }

    fn write_vectored(&mut self, slices: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.write_with(|file| file.write_vectored(slices))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Drop for OutputFile {
    fn drop(&mut self) {
        // Someone else may have written to the file, moved it or replaced it.
        if let Some(path) = &self.created
            && self
                .file
                .metadata()
                .is_ok_and(|metadata| metadata.len() == 0)
            && let (Ok(Some(own)), Ok(Some(named))) =
                (file_identity(&self.file), path_identity(path))
            && own == named
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Create an output file, with live captures restricted to their owner.
///
/// The mode is requested at creation so no window exposes a new live capture
/// at the umask default. A later chmod is limited to regular files: devices
/// such as `/dev/null` and FIFOs must keep their own permissions.
fn create_output(
    path: &Path,
    live: bool,
    input: Option<&File>,
) -> Result<OutputFile, WriteFailure> {
    let failure = |error: io::Error| {
        let status = if live { 1 } else { 9 };
        WriteFailure::new(status, format!("cannot create {}: {error}", path.display()))
    };
    let stdout = path == Path::new("-");
    let mut options = FsOpenOptions::new();
    options.write(true).truncate(false);
    #[cfg(unix)]
    if live {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let (file, new) = if stdout {
        duplicate_stdio(io::stdout()).map(|file| (file, false))
    } else {
        open_or_create(path, &mut options)
    }
    .map_err(failure)?;
    let output = OutputFile {
        file,
        truncate: !stdout,
        created: new.then(|| path.to_path_buf()),
    };
    let file = &output.file;
    if let Some(input) = input
        && same_file(file, input).map_err(failure)?
    {
        return Err(WriteFailure::new(1, SAME_FILE));
    }
    #[cfg(unix)]
    if live && !stdout && file.metadata().map_err(failure)?.is_file() {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(failure)?;
    }
    Ok(output)
}

/// Open `path`, and tell whether that created the file.
///
/// Only an exclusive open proves it. That fails on a link, so a file created
/// through a link counts as someone else's.
fn open_or_create(path: &Path, options: &mut FsOpenOptions) -> io::Result<(File, bool)> {
    if let Ok(file) = options.create_new(true).open(path) {
        return Ok((file, true));
    }
    let file = options.create_new(false).create(true).open(path)?;
    Ok((file, false))
}

/// Whether two handles are open on the same regular file.
///
/// Compare handles, not paths: a path can be replaced between a metadata
/// lookup and an open.
pub(crate) fn same_file(first: &File, second: &File) -> io::Result<bool> {
    let identity = file_identity(first)?;
    Ok(identity.is_some() && identity == file_identity(second)?)
}

/// Truncate a regular file through its open handle.
pub(crate) fn truncate(file: &mut File) -> io::Result<()> {
    if file_identity(file)?.is_some() {
        // Opening /dev/fd/N can inherit a nonzero file offset.
        file.rewind()?;
        file.set_len(0)?;
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn file_identity(file: &File) -> io::Result<Option<(u64, u64)>> {
    file.metadata().map(|metadata| identity(&metadata))
}

/// Look the file up without opening it: a FIFO would wait for a writer, and
/// the file may not be readable. A link is not the file it names.
#[cfg(unix)]
fn path_identity(path: &Path) -> io::Result<Option<(u64, u64)>> {
    std::fs::symlink_metadata(path).map(|metadata| identity(&metadata))
}

#[cfg(unix)]
fn identity(metadata: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;

    metadata.is_file().then(|| (metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
pub(crate) fn file_identity(file: &File) -> io::Result<Option<(u64, u64)>> {
    use winapi_util::file;

    let kind = file::typ(file)?;
    if kind.is_pipe() || kind.is_char() {
        return Ok(None);
    }
    let info = file::information(file)?;
    Ok(Some((info.volume_serial_number(), info.file_index())))
}

#[cfg(windows)]
fn path_identity(path: &Path) -> io::Result<Option<(u64, u64)>> {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    // Open a link itself. Ask for no access: the file may not be readable.
    let file = File::options()
        .access_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    file_identity(&file)
}

#[cfg(unix)]
pub(crate) fn duplicate_stdio(stream: impl std::os::fd::AsFd) -> io::Result<File> {
    stream.as_fd().try_clone_to_owned().map(File::from)
}

#[cfg(windows)]
pub(crate) fn duplicate_stdio(stream: impl std::os::windows::io::AsHandle) -> io::Result<File> {
    stream.as_handle().try_clone_to_owned().map(File::from)
}

/// Build a ring member name: `stem_00001_YYYYmmddHHMMSS.ext`.
///
/// The suffix is inserted before the first dot in the base name, so
/// `capture.pcap.gz` becomes `capture_00001_....pcap.gz`; the name
/// keeps every extension there. A name without a dot keeps none. On Unix the
/// original bytes are preserved, so a non-UTF-8 live name still rotates
/// instead of overwriting the same path.
#[cfg(unix)]
fn ring_path(path: &Path, sequence: u64, timestamp: &str) -> PathBuf {
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let Some(name) = path.file_name() else {
        return path.to_path_buf();
    };
    let bytes = name.as_bytes();
    let split = bytes
        .iter()
        .position(|byte| *byte == b'.')
        .filter(|index| *index > 0)
        .unwrap_or(bytes.len());
    let Some(stem) = bytes.get(..split) else {
        return path.to_path_buf();
    };
    let extension = bytes.get(split..).unwrap_or_default();
    let mut member = Vec::with_capacity(bytes.len() + 24);
    member.extend_from_slice(stem);
    member.extend_from_slice(format!("_{sequence:05}_{timestamp}").as_bytes());
    member.extend_from_slice(extension);
    let member = OsString::from_vec(member);
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(member),
        _ => PathBuf::from(member),
    }
}

#[cfg(not(unix))]
fn ring_path(path: &Path, sequence: u64, timestamp: &str) -> PathBuf {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return path.to_path_buf();
    };
    let split = name.find('.').filter(|index| *index > 0);
    let (stem, extension) = match split {
        Some(index) => (&name[..index], &name[index..]),
        None => (name, ""),
    };
    let member = format!("{stem}_{sequence:05}_{timestamp}{extension}");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(member),
        _ => PathBuf::from(member),
    }
}

/// Render one printname line, prefixing a bare name with `./`.
#[cfg(unix)]
fn print_name_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;

    let bare = path
        .parent()
        .is_some_and(|parent| parent.as_os_str().is_empty());
    let mut bytes = Vec::with_capacity(path.as_os_str().as_bytes().len() + 3);
    if bare {
        bytes.extend_from_slice(b"./");
    }
    bytes.extend_from_slice(path.as_os_str().as_bytes());
    bytes.push(b'\n');
    bytes
}

#[cfg(not(unix))]
fn print_name_bytes(path: &Path) -> Vec<u8> {
    let text = path.to_string_lossy();
    if path
        .parent()
        .is_some_and(|parent| parent.as_os_str().is_empty())
    {
        format!("./{text}\n").into_bytes()
    } else {
        format!("{text}\n").into_bytes()
    }
}

/// Ring member timestamp format: `%Y%m%d%H%M%S` local wall clock, the
/// `YYYYmmddHHMMSS` in the `ring_path` naming scheme.
const RING_TIMESTAMP_FORMAT: &str = "%Y%m%d%H%M%S";

/// Format one zoned instant as a ring member timestamp.
fn format_ring_timestamp(zoned: &jiff::ZonedDateTime) -> String {
    zoned.strftime(RING_TIMESTAMP_FORMAT).to_string()
}

/// Current wall-clock time in the local zone, used in ring member names.
fn local_timestamp() -> String {
    format_ring_timestamp(&jiff::ZonedDateTime::now())
}

#[cfg(test)]
mod tests {
    use super::{WriterSession, ring_path};
    use crate::cli::{AutostopOptions, RingOptions, WriteOptions};
    use packetfin_core::capture::{CaptureEvent, CaptureReader, InterfaceInfo};
    use packetfin_core::{Frame, OutputFormat, Resolution};
    use std::fs;
    #[cfg(unix)]
    use std::io::Write as _;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};

    fn scratch(label: &str) -> PathBuf {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let mut path = std::env::temp_dir();
        path.push(format!(
            "packetfin-session-{}-{}-{label}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        path
    }

    fn frame(number: u64) -> Frame {
        Frame {
            number,
            timestamp: Some(packetfin_core::Timestamp {
                seconds: 1_700_000_000,
                nanos: 0,
            }),
            timestamp_precision: 6,
            captured: vec![0; 60],
            original_len: 60,
            link_type: 1,
            interface_id: 0,
            global_interface: 0,
            timestamp_units: Some(0),
            source_offset: 0,
            interface_name: None,
            section_number: None,
            comments: Vec::new(),
            options: Default::default(),
        }
    }

    fn options(file: &Path) -> WriteOptions {
        WriteOptions {
            file: Some(file.to_path_buf()),
            format: OutputFormat::Pcap(Resolution::Microsecond),
            ..WriteOptions::default()
        }
    }

    #[test]
    fn ring_names_insert_before_the_first_dot() {
        let cases = [
            ("r.pcapng", "r_00001_20261103224943.pcapng"),
            ("r.pcap.gz", "r_00001_20261103224943.pcap.gz"),
            ("r.tar.gz", "r_00001_20261103224943.tar.gz"),
            ("r", "r_00001_20261103224943"),
        ];
        for (input, expected) in cases {
            assert_eq!(
                ring_path(Path::new(input), 1, "20261103224943"),
                PathBuf::from(expected)
            );
        }
        assert_eq!(
            ring_path(Path::new("/tmp/out/r.pcapng"), 42, "20261103224943"),
            PathBuf::from("/tmp/out/r_00042_20261103224943.pcapng")
        );
    }

    #[test]
    fn a_missing_pcapng_timestamp_units_maps_to_fifteen() -> Result<(), String> {
        let directory = scratch("missing-units");
        fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        let file = directory.join("r.pcapng");
        let mut write = options(&file);
        write.format = OutputFormat::PcapNg;
        let mut session = WriterSession::create(&write, None, &[])
            .map_err(|failure| failure.message)?
            .ok_or("session missing")?;
        session
            .observe(&CaptureEvent::Interface(InterfaceInfo {
                global_index: 0,
                link_type: 1,
                snap_len: 262_144,
                options: Vec::new(),
            }))
            .map_err(|failure| failure.message)?;
        let mut frame = frame(1);
        frame.timestamp_units = None;
        let failure = match session.write_frame(&frame) {
            Ok(()) => return Err("a timestamp without raw units did not fail".to_string()),
            Err(failure) => failure,
        };
        assert_eq!(failure.status, 15, "{}", failure.message);
        fs::remove_dir_all(&directory).map_err(|error| error.to_string())?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn ring_names_preserve_non_utf8_bytes() {
        use std::ffi::OsString;
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let path = PathBuf::from(OsString::from_vec(b"r\xff.pcap.gz".to_vec()));
        let member = ring_path(&path, 7, "20261103224943");
        assert_eq!(
            member.file_name().map(|name| name.as_bytes()),
            Some(b"r\xff_00007_20261103224943.pcap.gz".as_slice())
        );
        assert_eq!(
            super::print_name_bytes(&member),
            b"./r\xff_00007_20261103224943.pcap.gz\n"
        );
    }

    #[test]
    fn local_timestamp_has_fourteen_digits() {
        let timestamp = super::local_timestamp();
        assert_eq!(timestamp.len(), 14);
        assert!(timestamp.bytes().all(|byte| byte.is_ascii_digit()));
    }

    #[test]
    fn a_failed_printname_log_follows_the_removal_rule() -> Result<(), String> {
        // The capture is opened before the `-b printname` log, so a failure
        // there removes an output that emitted no byte and keeps one that
        // already describes the capture. Read mode emits nothing on open; live
        // mode writes its section and interface blocks.
        let interfaces = [packetfin_core::capture::InterfaceInfo {
            global_index: 0,
            link_type: 1,
            snap_len: 262_144,
            options: Vec::new(),
        }];
        for live in [false, true] {
            let directory = scratch("printname-failure");
            fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
            let capture = directory.join("out.pcapng");
            let write = WriteOptions {
                file: Some(capture.clone()),
                ring: RingOptions {
                    printname: Some(directory.join("missing-dir").join("names.log")),
                    ..Default::default()
                },
                ..Default::default()
            };
            let result = if live {
                WriterSession::new_live(&write, &interfaces)
            } else {
                WriterSession::create(&write, None, &[])
            };
            assert!(result.is_err(), "the log cannot be created");
            let size = fs::metadata(&capture).map(|metadata| metadata.len());
            if live {
                assert!(
                    size.is_ok_and(|size| size > 0),
                    "a live output keeps its section and interface blocks"
                );
            } else {
                assert_eq!(size.ok(), None, "an empty read-mode output is removed");
            }
            let _ = fs::remove_dir_all(&directory);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn only_an_untouched_new_output_is_removed() -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = scratch("removal");
        fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        let create = |name| {
            super::create_output(&directory.join(name), false, None)
                .map_err(|failure| failure.message)
        };
        let write = |name, bytes: &[u8]| {
            fs::write(directory.join(name), bytes).map_err(|error| error.to_string())
        };
        let rename = |from, to| {
            fs::rename(directory.join(from), directory.join(to)).map_err(|error| error.to_string())
        };
        let link = |target, name| {
            std::os::unix::fs::symlink(target, directory.join(name))
                .map_err(|error| error.to_string())
        };
        let untouched = create("untouched")?;
        // A strict umask can leave the owner without read permission.
        let unreadable = create("unreadable")?;
        let write_only = fs::Permissions::from_mode(0o200);
        fs::set_permissions(directory.join("unreadable"), write_only)
            .map_err(|error| error.to_string())?;
        // The run can't prove that it created the file behind a link.
        link("missing", "linked")?;
        let linked = create("linked")?;
        // Someone else empties the output, fills it or puts a file, a FIFO or a
        // link in its place.
        let mut emptied = create("emptied")?;
        emptied
            .write_all(b"packets")
            .map_err(|error| error.to_string())?;
        write("emptied", b"")?;
        let filled = create("filled")?;
        write("filled", b"other data")?;
        let replaced = create("replaced")?;
        write("other", b"")?;
        rename("other", "replaced")?;
        let piped = create("piped")?;
        let mkfifo = std::process::Command::new("mkfifo")
            .arg(directory.join("fifo"))
            .status();
        assert!(mkfifo.is_ok_and(|status| status.success()), "mkfifo");
        rename("fifo", "piped")?;
        let moved = create("moved")?;
        rename("moved", "elsewhere")?;
        link("elsewhere", "moved")?;
        // Opening the FIFO would wait for a writer.
        let (done, cleaned) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop((
                untouched, unreadable, linked, emptied, filled, replaced, piped, moved,
            ));
            done.send(())
        });
        let waited = cleaned.recv_timeout(std::time::Duration::from_secs(10));
        waited.map_err(|_| "the cleanup hangs")?;
        for (name, kept) in [
            ("untouched", false),
            ("unreadable", false),
            ("linked", true),
            ("emptied", true),
            ("filled", true),
            ("replaced", true),
            ("piped", true),
            ("moved", true),
        ] {
            assert_eq!(directory.join(name).exists(), kept, "{name}");
        }
        fs::remove_dir_all(&directory).map_err(|error| error.to_string())
    }

    #[test]
    fn ring_timestamps_are_local_wall_clock() -> Result<(), String> {
        use jiff::tz::TimeZone;

        // A UTC civil instant, viewed in a named zone.
        fn in_zone(
            year: i16,
            month: i8,
            day: i8,
            hour: i8,
            minute: i8,
            second: i8,
            zone: TimeZone,
        ) -> Result<jiff::ZonedDateTime, String> {
            let utc = jiff::civil::date(year, month, day)
                .at(hour, minute, second, 0)
                .in_tz("UTC")
                .map_err(|error| error.to_string())?;
            Ok(utc.with_time_zone(zone))
        }

        // Every field below ten keeps its leading zero.
        let padded = in_zone(2026, 1, 2, 3, 4, 5, TimeZone::UTC)?;
        assert_eq!(super::format_ring_timestamp(&padded), "20260102030405");

        // One instant, two wall clocks: the string follows the zone, not UTC.
        let utc = in_zone(2026, 11, 18, 4, 11, 5, TimeZone::UTC)?;
        let kolkata = in_zone(
            2026,
            11,
            18,
            4,
            11,
            5,
            TimeZone::get("Asia/Kolkata").map_err(|error| error.to_string())?,
        )?;
        assert_eq!(kolkata.timestamp(), utc.timestamp());
        assert_eq!(super::format_ring_timestamp(&utc), "20261118041105");
        assert_eq!(super::format_ring_timestamp(&kolkata), "20261118094105");

        // US spring forward 2026-03-08: 01:59:59 EST jumps to 03:00:00 EDT;
        // the skipped wall hour never appears in a member name.
        let new_york = TimeZone::get("America/New_York").map_err(|error| error.to_string())?;
        let before = in_zone(2026, 3, 8, 6, 59, 59, new_york.clone())?;
        let after = in_zone(2026, 3, 8, 7, 0, 0, new_york.clone())?;
        assert_eq!(super::format_ring_timestamp(&before), "20260308015959");
        assert_eq!(super::format_ring_timestamp(&after), "20260308030000");
        assert_eq!(
            after.timestamp().as_second(),
            before.timestamp().as_second() + 1
        );

        // US fall back 2026-11-01: the last EDT second 01:59:59 is followed
        // by the repeated hour's first EST second 01:00:00.
        let before = in_zone(2026, 11, 1, 5, 59, 59, new_york.clone())?;
        let after = in_zone(2026, 11, 1, 6, 0, 0, new_york)?;
        assert_eq!(super::format_ring_timestamp(&before), "20261101015959");
        assert_eq!(super::format_ring_timestamp(&after), "20261101010000");
        assert_eq!(
            after.timestamp().as_second(),
            before.timestamp().as_second() + 1
        );

        Ok(())
    }

    #[test]
    fn ring_rotation_names_and_stops_after_the_files_limit() -> Result<(), String> {
        let directory = scratch("rotate");
        fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        let file = directory.join("r.pcap");
        let mut write = options(&file);
        write.ring = RingOptions {
            packets: Some(1),
            files: Some(2),
            ..RingOptions::default()
        };
        write.autostop = AutostopOptions {
            files: Some(2),
            ..AutostopOptions::default()
        };
        let mut session = WriterSession::create(&write, None, &[])
            .map_err(|failure| failure.message)?
            .ok_or("session missing")?;
        session
            .observe(&CaptureEvent::Interface(InterfaceInfo {
                global_index: 0,
                link_type: 1,
                snap_len: 262_144,
                options: Vec::new(),
            }))
            .map_err(|failure| failure.message)?;
        session
            .write_frame(&frame(1))
            .map_err(|failure| failure.message)?;
        session
            .write_frame(&frame(2))
            .map_err(|failure| failure.message)?;
        assert!(session.should_stop());
        session.finish().map_err(|failure| failure.message)?;

        let mut names: Vec<String> = fs::read_dir(&directory)
            .map_err(|error| error.to_string())?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(
            names
                .first()
                .is_some_and(|name| name.starts_with("r_00001_")),
            "{names:?}"
        );
        assert!(
            names
                .get(1)
                .is_some_and(|name| name.starts_with("r_00002_")),
            "{names:?}"
        );
        assert!(
            names.first().is_some_and(|name| name.ends_with(".pcap")),
            "{names:?}"
        );

        let second = names.get(1).ok_or("second ring file missing")?;
        let bytes = fs::read(directory.join(second)).map_err(|error| error.to_string())?;
        let mut reader = CaptureReader::new(bytes.as_slice()).map_err(|error| error.to_string())?;
        let frame = reader
            .next_frame()
            .map_err(|error| error.to_string())?
            .ok_or("missing frame")?;
        assert_eq!(frame.number, 1);
        fs::remove_dir_all(&directory).map_err(|error| error.to_string())?;
        Ok(())
    }

    #[test]
    fn files_limit_unlinks_the_oldest_member() -> Result<(), String> {
        let directory = scratch("retain");
        fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        let file = directory.join("r.pcap");
        let mut write = options(&file);
        write.ring = RingOptions {
            packets: Some(1),
            files: Some(1),
            ..RingOptions::default()
        };
        let mut session = WriterSession::create(&write, None, &[])
            .map_err(|failure| failure.message)?
            .ok_or("session missing")?;
        session
            .observe(&CaptureEvent::Interface(InterfaceInfo {
                global_index: 0,
                link_type: 1,
                snap_len: 262_144,
                options: Vec::new(),
            }))
            .map_err(|failure| failure.message)?;
        for number in 1..=3 {
            session
                .write_frame(&frame(number))
                .map_err(|failure| failure.message)?;
        }
        session.finish().map_err(|failure| failure.message)?;
        let names: Vec<String> = fs::read_dir(&directory)
            .map_err(|error| error.to_string())?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(
            names
                .first()
                .is_some_and(|name| name.starts_with("r_00003_")),
            "{names:?}"
        );
        fs::remove_dir_all(&directory).map_err(|error| error.to_string())?;
        Ok(())
    }

    fn live_interfaces() -> Vec<InterfaceInfo> {
        vec![
            InterfaceInfo {
                global_index: 0,
                link_type: 0,
                snap_len: 524_288,
                options: vec![
                    packetfin_core::capture::InterfaceOption::Name("lo0".to_owned()),
                    packetfin_core::capture::InterfaceOption::Description("Loopback".to_owned()),
                    packetfin_core::capture::InterfaceOption::TimestampResolution(
                        packetfin_core::capture::TimestampResolution::PowerOfTen(6),
                    ),
                ],
            },
            InterfaceInfo {
                global_index: 1,
                link_type: 1,
                snap_len: 524_288,
                options: vec![packetfin_core::capture::InterfaceOption::Name(
                    "en0".to_owned(),
                )],
            },
        ]
    }

    #[test]
    fn live_writer_forces_pcapng_and_private_files() -> Result<(), String> {
        let directory = scratch("live-multi");
        fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        let file = directory.join("live.pcap");
        let interfaces = live_interfaces();
        let write = options(&file);
        let mut session = WriterSession::new_live(&write, &interfaces)
            .map_err(|failure| failure.message)?
            .ok_or("session missing")?;
        session
            .write_frame(&frame(1))
            .map_err(|failure| failure.message)?;
        session.finish().map_err(|failure| failure.message)?;
        let bytes = fs::read(&file).map_err(|error| error.to_string())?;
        assert_eq!(
            bytes.get(..4),
            Some(0x0a0d_0d0a_u32.to_le_bytes().as_slice())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&file)
                .map_err(|error| error.to_string())?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let mut reader = CaptureReader::new(bytes.as_slice()).map_err(|error| error.to_string())?;
        let mut names = Vec::new();
        let mut frames = 0;
        while let Some(event) = reader.next_event().map_err(|error| error.to_string())? {
            match event {
                CaptureEvent::Section(_) => {}
                CaptureEvent::Interface(interface) => {
                    names.push(interface.name().unwrap_or_default().to_owned());
                }
                CaptureEvent::Frame(_) => frames += 1,
                CaptureEvent::NameResolution(_) => {}
            }
        }
        assert_eq!(names, ["lo0", "en0"]);
        assert_eq!(frames, 1);
        fs::remove_dir_all(&directory).map_err(|error| error.to_string())?;
        Ok(())
    }

    #[test]
    fn live_nsecpcap_writes_microsecond_pcap_like_the_reference() -> Result<(), String> {
        let directory = scratch("live-nsec");
        fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        let file = directory.join("live.pcap");
        let mut write = options(&file);
        write.format = OutputFormat::NsecPcap;
        let interfaces = vec![live_interfaces().remove(0)];
        let mut session = WriterSession::new_live(&write, &interfaces)
            .map_err(|failure| failure.message)?
            .ok_or("session missing")?;
        session
            .write_frame(&frame(1))
            .map_err(|failure| failure.message)?;
        session.finish().map_err(|failure| failure.message)?;
        let bytes = fs::read(&file).map_err(|error| error.to_string())?;
        assert_eq!(bytes.get(..4), Some(&[0xd4, 0xc3, 0xb2, 0xa1][..]));
        fs::remove_dir_all(&directory).map_err(|error| error.to_string())?;
        Ok(())
    }

    #[test]
    fn live_duration_rotation_opens_the_next_file_while_idle() -> Result<(), String> {
        let directory = scratch("live-duration");
        fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        let file = directory.join("r.pcapng");
        let mut write = options(&file);
        write.ring = RingOptions {
            duration: Some(std::time::Duration::from_millis(20)),
            ..RingOptions::default()
        };
        let interfaces = live_interfaces();
        let mut session = WriterSession::new_live(&write, &interfaces)
            .map_err(|failure| failure.message)?
            .ok_or("session missing")?;
        std::thread::sleep(std::time::Duration::from_millis(30));
        session.tick().map_err(|failure| failure.message)?;
        session.finish().map_err(|failure| failure.message)?;
        let names: Vec<String> = fs::read_dir(&directory)
            .map_err(|error| error.to_string())?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
        fs::remove_dir_all(&directory).map_err(|error| error.to_string())?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn live_output_to_a_device_keeps_its_permissions() -> Result<(), String> {
        use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
        let path = Path::new("/dev/null");
        let before = fs::metadata(path)
            .map_err(|error| error.to_string())?
            .permissions()
            .mode();
        let interfaces = live_interfaces();
        let write = options(path);
        let mut session = WriterSession::new_live(&write, &interfaces)
            .map_err(|failure| failure.message)?
            .ok_or("session missing")?;
        session
            .write_frame(&frame(1))
            .map_err(|failure| failure.message)?;
        session.finish().map_err(|failure| failure.message)?;
        let metadata = fs::metadata(path).map_err(|error| error.to_string())?;
        assert!(metadata.file_type().is_char_device(), "expected a device");
        assert_eq!(metadata.permissions().mode(), before);
        Ok(())
    }

    #[test]
    fn a_live_output_survives_a_failed_last_write() -> Result<(), String> {
        let directory = scratch("last-write");
        fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        let file = directory.join("out.pcapng");
        let mut session = WriterSession::new_live(&options(&file), &live_interfaces())
            .map_err(|failure| failure.message)?
            .ok_or("session missing")?;
        // A read-only handle fails the last write, as a full disk would.
        session.writer = Some(session.make_writer(super::OutputFile {
            file: fs::File::open(&file).map_err(|error| error.to_string())?,
            truncate: false,
            created: Some(file.clone()),
        }));
        let status = session.finish().map_err(|failure| failure.status);
        assert_eq!(status, Err(1));
        let size = fs::metadata(&file)
            .map_err(|error| error.to_string())?
            .len();
        assert!(size > 0, "the blocks written before the failure");
        fs::remove_dir_all(&directory).map_err(|error| error.to_string())
    }

    #[test]
    fn live_output_failures_use_exit_one() -> Result<(), String> {
        let interfaces = live_interfaces();
        let write = options(Path::new("/nonexistent/packetfin-live.pcapng"));
        match WriterSession::new_live(&write, &interfaces) {
            Ok(_) => Err("live writer unexpectedly opened".to_string()),
            Err(failure) => {
                assert_eq!(failure.status, 1);
                Ok(())
            }
        }
    }

    #[test]
    fn printname_prefixes_bare_names_with_a_dot_slash() -> Result<(), String> {
        let directory = scratch("printname");
        fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        let previous = std::env::current_dir().map_err(|error| error.to_string())?;
        std::env::set_current_dir(&directory).map_err(|error| error.to_string())?;
        let mut write = options(Path::new("r.pcap"));
        write.ring = RingOptions {
            packets: Some(1),
            printname: Some(PathBuf::from("names.txt")),
            ..RingOptions::default()
        };
        let session = WriterSession::create(&write, None, &[])
            .map_err(|failure| failure.message)?
            .ok_or("session missing")?;
        drop(session);
        let names = fs::read_to_string("names.txt").map_err(|error| error.to_string())?;
        assert!(names.starts_with("./r_00001_"), "{names}");
        std::env::set_current_dir(previous).map_err(|error| error.to_string())?;
        fs::remove_dir_all(&directory).map_err(|error| error.to_string())?;
        Ok(())
    }
}
