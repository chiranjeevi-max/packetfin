//! Output shared by file and live captures.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, ErrorKind, Write};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use packetfin_core::stats::StatsSet;
use packetfin_core::{
    CaptureEvent, DecodeSession, ExportedKey, Frame, KeyLog, Packet, RenumberMap, apply_annotations,
};
use zeroize::Zeroize;

#[cfg(unix)]
use crate::capture_file::metadata_is_fifo;
use crate::cli::{ExportObjects, ExportProtocol, Input, TlsOptions};
use crate::session::{SAME_FILE, WriteFailure, WriterSession, same_file, truncate};
use crate::{CaptureOptions, diagnostic, export};

/// Format decoded packets and report which ones reached stdout.
pub(super) trait PacketSink {
    /// Write the format's leading bytes before the first packet.
    fn start(&mut self, _writer: &mut impl Write) -> io::Result<()> {
        Ok(())
    }

    /// Restart presentation state that `-M` resets with the session.
    fn reset(&mut self) {}

    /// Observe a read-filter-rejected frame for time baselines and state.
    fn observe_skipped(&mut self, _frame: &Frame) {}

    /// Write or hide one decoded packet.
    ///
    /// The display-filter result is shared with capture writing. Hidden
    /// packets advance the format's state and return `false`.
    fn packet(
        &mut self,
        writer: &mut impl Write,
        frame: &Frame,
        packet: &mut Packet,
        matched: bool,
    ) -> io::Result<bool>;

    /// Write the format's trailing bytes after the last packet.
    fn finish(&mut self, _writer: &mut impl Write) -> io::Result<()> {
        Ok(())
    }

    /// Close a partial document after a capture read error.
    ///
    /// The capture's exit status wins over a write failure here.
    fn abort(&mut self, writer: &mut impl Write) {
        let _ = self.finish(writer);
    }
}

/// Owns decoding, statistics and writing for one capture output pass.
pub(super) struct CaptureOutput<'a, S> {
    options: &'a CaptureOptions<'a>,
    stdout: BufWriter<io::StdoutLock<'static>>,
    sink: S,
    statistics: StatsSet<'a>,
    tls_keys: Option<SessionKeys>,
    session: Option<DecodeSession>,
    capture: Option<WriterSession>,
    reset: SessionReset,
}

/// The TLS key material an output pass decodes with.
pub(super) enum PassTls<'a> {
    /// Load the key log, and export the session keys this pass learns to a
    /// file other than the capture it reads.
    Full { input: Option<&'a File> },
    /// Decode with a key log another pass loaded; that pass, which saw every
    /// frame, exports the session keys.
    Shared(Arc<KeyLog>),
}

impl<'a, S: PacketSink> CaptureOutput<'a, S> {
    pub(super) fn start(
        options: &'a CaptureOptions<'a>,
        mut session: Option<DecodeSession>,
        tls: PassTls<'_>,
        objects: ObjectExports,
        mut capture: Option<WriterSession>,
        sink: S,
    ) -> Result<Self, i32> {
        objects.attach(session.as_mut());
        let tls_keys = match (&mut session, tls) {
            (Some(session), PassTls::Full { input }) => {
                session.set_keylog(load_keylog(options.tls));
                SessionKeys::attach(session, options.tls, input).inspect_err(|_| {
                    let _ = finish_writer(&mut capture);
                })?
            }
            (Some(session), PassTls::Shared(keylog)) => {
                session.set_keylog(keylog);
                None
            }
            (None, _) => None,
        };
        let mut statistics = StatsSet::new(options.stats);
        statistics.set_http_desegment(options.decode_options.preferences.tcp_desegment_tcp_streams);
        let mut output = Self {
            options,
            stdout: BufWriter::with_capacity(64 * 1024, io::stdout().lock()),
            sink,
            statistics,
            tls_keys,
            session,
            capture,
            reset: SessionReset::new(options.write.reset_interval),
        };
        if let Err(error) = output.sink.start(&mut output.stdout) {
            let capture_result = finish_writer(&mut output.capture);
            // A file run gives the capture writer's failure precedence here.
            if matches!(options.input, Input::Read(_)) {
                capture_result?;
            }
            return Err(output_failure(&error));
        }
        Ok(output)
    }

    pub(super) fn add_capture_names(&mut self, names: Vec<(IpAddr, String)>) {
        if let Some(session) = &mut self.session {
            session.add_capture_names(names);
        }
    }

    pub(super) fn observe_metadata(&mut self, event: &CaptureEvent) -> Result<(), i32> {
        if let Some(capture) = &mut self.capture {
            capture.observe(event).map_err(report_writer_failure)?;
        }
        Ok(())
    }

    /// Advance reassembly and the sink's time baselines during replay.
    pub(super) fn observe_skipped(&mut self, mut frame: Frame, number: u64) {
        if let Some(session) = &mut self.session {
            let file_number = frame.number;
            frame.number = number;
            let _ = session.decode_observation(&frame, file_number);
            self.sink.observe_skipped(&frame);
        }
    }

    /// Return the display-filter result, or `None` during a metadata-only replay.
    pub(super) fn process_frame(
        &mut self,
        mut frame: Frame,
        count: u64,
        renumber: Option<&RenumberMap>,
    ) -> Result<Option<bool>, i32> {
        let Some(session) = &mut self.session else {
            return Ok(None);
        };
        let file_number = frame.number;
        if renumber.is_some() {
            frame.number = count;
        } else if let Some(number) = self.reset.advance(count, session, &mut self.sink) {
            frame.number = number;
        }
        let live = matches!(self.options.input, Input::Live(_));
        let file_number = if live { frame.number } else { file_number };
        let mut packet =
            session.decode_observed_at(&frame, file_number, self.statistics.stream_observer());
        if let Some(renumber) = renumber {
            apply_annotations(&mut packet, session.annotations(), file_number, renumber);
        }
        self.statistics.observe(&frame, &packet);
        let matched = self
            .options
            .display_filter
            .is_none_or(|filter| filter.matches(&packet.tree));
        if matched && let Some(capture) = &mut self.capture {
            let result = capture.write_frame(&frame).and_then(|()| {
                if self.options.flush && self.options.write.file.as_deref() == Some(Path::new("-"))
                {
                    capture.flush()
                } else {
                    Ok(())
                }
            });
            if let Err(failure) = result {
                return Err(self.discard_failed_writer(failure));
            }
        }
        let result = self
            .sink
            .packet(&mut self.stdout, &frame, &mut packet, matched)
            .and_then(|displayed| {
                if displayed && self.options.flush {
                    self.stdout.flush()
                } else {
                    Ok(())
                }
            });
        if let Err(error) = result {
            let status = output_failure(&error);
            return Err(finish_writer(&mut self.capture).err().unwrap_or(status));
        }

        if let Some(keys) = &mut self.tls_keys {
            keys.write_new(session);
        }
        if !live && session.take_name_drop() {
            diagnostic("the name tables are full; some learned names were not retained");
        }
        Ok(Some(matched))
    }

    pub(super) fn capture_should_stop(&self) -> bool {
        self.capture
            .as_ref()
            .is_some_and(WriterSession::should_stop)
    }

    pub(super) fn logical_capture_bytes(&self) -> Option<u64> {
        self.capture.as_ref().map(WriterSession::logical_bytes)
    }

    pub(super) fn tick(&mut self) -> Result<(), i32> {
        if let Some(capture) = &mut self.capture
            && let Err(failure) = capture.tick()
        {
            return Err(self.discard_failed_writer(failure));
        }
        Ok(())
    }

    fn discard_failed_writer(&mut self, failure: WriteFailure) -> i32 {
        let status = report_writer_failure(failure);
        drop(self.capture.take());
        status
    }

    /// Close a partial document before rendering statistics after a read error.
    /// A statistics write error takes precedence over the read error.
    pub(super) fn abort(&mut self) -> Option<i32> {
        self.sink.abort(&mut self.stdout);
        let _ = self.stdout.flush();
        let status = if self.session.is_some() {
            self.render_statistics().err()
        } else {
            None
        };
        let _ = finish_writer(&mut self.capture);
        status
    }

    pub(super) fn finish(&mut self) -> Result<(), i32> {
        finish_writer(&mut self.capture)?;
        self.sink
            .finish(&mut self.stdout)
            .map_err(|error| output_failure(&error))?;
        self.render_statistics()?;
        // Only a packet flush requested by -l reports failure.
        let _ = self.stdout.flush();
        Ok(())
    }

    fn render_statistics(&mut self) -> Result<(), i32> {
        if self.options.stats.specs.is_empty() {
            return Ok(());
        }
        let mut adapter = FmtWriter {
            writer: &mut self.stdout,
            error: None,
        };
        if self.statistics.finish(&mut adapter).is_err() {
            return Err(adapter.error.as_ref().map_or(16, output_failure));
        }
        if let Some(error) = adapter.error {
            return Err(output_failure(&error));
        }
        for notice in self.statistics.take_notices() {
            diagnostic(&notice);
        }
        Ok(())
    }
}

/// `-M`: reset the decode session every N frames and restart display
/// numbering.
///
/// The file loop and the live loop share this schedule, so the interval means
/// the same thing for a capture file and for live traffic.  The capture writer
/// is not reset: `-M` starts a new analysis session, not a new file.
struct SessionReset {
    interval: Option<u32>,
    displayed: u64,
}

impl SessionReset {
    fn new(interval: Option<u32>) -> Self {
        Self {
            interval,
            displayed: 0,
        }
    }

    /// Apply the reset due before the frame read `read`-th.
    ///
    /// Returns the number to display for the frame when `-M` is active, or
    /// `None` when the frame keeps its own number.
    fn advance<S: PacketSink>(
        &mut self,
        read: u64,
        session: &mut DecodeSession,
        sink: &mut S,
    ) -> Option<u64> {
        let interval = self.interval?;
        if read > 1 && (read - 1).is_multiple_of(u64::from(interval)) {
            // The notice goes to stderr, and neither -q nor -Q suppresses it,
            // unlike the summary line.
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "resetting session.");
            session.reset_session();
            sink.reset();
            self.displayed = 0;
        }
        self.displayed = self.displayed.saturating_add(1);
        Some(self.displayed)
    }
}

/// Bridge a statistics renderer that writes `fmt::Write` to a byte sink.
struct FmtWriter<'a, W: io::Write> {
    writer: &'a mut W,
    error: Option<io::Error>,
}

impl<W: io::Write> std::fmt::Write for FmtWriter<'_, W> {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        if self.error.is_some() {
            return Err(std::fmt::Error);
        }
        self.writer.write_all(text.as_bytes()).map_err(|error| {
            self.error = Some(error);
            std::fmt::Error
        })
    }
}

/// Finish capture writing, including on an error before the output pass.
pub(super) fn finish_writer(capture: &mut Option<WriterSession>) -> Result<(), i32> {
    if let Some(capture) = capture {
        capture.finish().map_err(report_writer_failure)?;
    }
    Ok(())
}

fn report_writer_failure(failure: WriteFailure) -> i32 {
    diagnostic(&failure.message);
    failure.status
}

/// Read the `tls.keylog_file` key log.
///
/// A file that cannot be opened is reported once and decoding continues
/// without it, so a mistyped path never silently disables decryption. A
/// two-pass run reads it once and decodes both passes with it, so the read
/// filter sees the same decrypted payloads the output does.
pub(super) fn load_keylog(tls: &TlsOptions) -> Arc<KeyLog> {
    let mut keylog = KeyLog::new();
    if let Some(path) = tls.keylog_file.as_ref() {
        match File::open(path) {
            Ok(file) => {
                keylog = KeyLog::read(BufReader::new(file));
                if keylog.truncated() {
                    diagnostic(
                        "TLS key log reached its size or entry limit; remaining lines ignored",
                    );
                }
            }
            // Decryption has no key material without the file; say so once
            // instead of leaving every record opaque with no explanation.
            Err(error) => diagnostic(&format!(
                "cannot open TLS key log \"{}\": {error}",
                path.display()
            )),
        }
    }
    Arc::new(keylog)
}

/// The `--export-tls-session-keys` file.
///
/// It is fed by the pass that decodes every frame: the only pass of a
/// one-pass run, or the recording pass of a two-pass run. The file then
/// holds every session key the capture reveals, whichever frames the read
/// filter selects.
pub(super) struct SessionKeys(File);

impl SessionKeys {
    /// Open the file, truncating it, and have `session` collect the keys.
    ///
    /// A file that cannot be opened is reported and the run goes on without
    /// it. The capture being read is refused with an exit status.
    pub(super) fn attach(
        session: &mut DecodeSession,
        tls: &TlsOptions,
        input: Option<&File>,
    ) -> Result<Option<Self>, i32> {
        let Some(path) = &tls.export_session_keys else {
            return Ok(None);
        };
        let keys = open_tls_key_file(path, input)?.map(Self);
        session.set_tls_key_export(keys.is_some());
        Ok(keys)
    }

    /// Write the keys `session` learned since the previous call.
    pub(super) fn write_new(&mut self, session: &mut DecodeSession) {
        write_exported_keys(&mut self.0, session.take_export_keys());
    }
}

/// The `--export-objects` destinations of one run.
///
/// Every directory is created once, after the capture opens and before the
/// first frame is read, so a session key file placed inside one can be
/// opened by either pass. A directory failure is reported and does not
/// change the exit status.
pub(super) struct ObjectExports(Vec<(ExportProtocol, export::ObjectWriter)>);

impl ObjectExports {
    /// Create every export destination.
    pub(super) fn create(exports: &[ExportObjects]) -> Self {
        Self(
            exports
                .iter()
                .map(|export| {
                    (
                        export.protocol,
                        export::ObjectWriter::setup(&export.directory),
                    )
                })
                .collect(),
        )
    }

    /// Give the HTTP writer to the session that prints frames. A pass with
    /// no frame to decode keeps only the directories.
    fn attach(self, mut session: Option<&mut DecodeSession>) {
        for (protocol, writer) in self.0 {
            if protocol == ExportProtocol::Http
                && let Some(session) = session.as_deref_mut()
            {
                session.set_object_sink(Box::new(writer));
            }
        }
    }
}

/// Open `--export-tls-session-keys` output, truncating an existing file
/// unless it is the capture being read.
fn open_tls_key_file(path: &Path, input: Option<&File>) -> Result<Option<File>, i32> {
    // macOS lstat(2) can report /dev/fd/N as a link while other processes
    // look it up.
    #[cfg(unix)]
    let symlink = std::fs::read_link(path).is_ok();
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(input.is_none());
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let opened = options.open(path).and_then(|mut file| {
        if let Some(input) = input {
            if same_file(&file, input)? {
                return Ok(None);
            }
            truncate(&mut file)?;
        }
        Ok(Some(file))
    });
    match opened {
        Ok(Some(file)) => {
            #[cfg(unix)]
            if !symlink
                && file
                    .metadata()
                    .is_ok_and(|metadata| metadata.is_file() || metadata_is_fifo(&metadata))
            {
                use std::os::unix::fs::PermissionsExt as _;
                // Any user who can open a FIFO could take the keys from it.
                // Never chmod a symlink target or a device such as /dev/null.
                let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            Ok(Some(file))
        }
        Ok(None) => {
            diagnostic(SAME_FILE);
            Err(1)
        }
        Err(error) => {
            diagnostic(&format!(
                "cannot open TLS session key file \"{}\": {error}",
                path.display()
            ));
            Ok(None)
        }
    }
}

/// Write key-log lines (`LABEL client_random secret`) without keeping a
/// secret copy.
fn write_exported_keys(file: &mut File, keys: Vec<ExportedKey>) {
    let mut buffer = [0_u8; 256];
    for key in keys {
        let length = export_line(&key, &mut buffer);
        if length == 0 {
            continue;
        }
        if let Err(error) = file.write_all(buffer.get(..length).unwrap_or(&[])) {
            diagnostic(&format!("cannot write TLS session keys: {error}"));
            buffer.zeroize();
            return;
        }
        buffer.zeroize();
    }
}

fn export_line(key: &ExportedKey, buffer: &mut [u8; 256]) -> usize {
    let mut length = 0_usize;
    let label = key.label.as_bytes();
    let Some(label_end) = length.checked_add(label.len()) else {
        return 0;
    };
    if label_end.saturating_add(1) > buffer.len() {
        return 0;
    }
    let Some(slot) = buffer.get_mut(length..label_end) else {
        return 0;
    };
    slot.copy_from_slice(label);
    length = label_end;
    let Some(slot) = buffer.get_mut(length) else {
        return 0;
    };
    *slot = b' ';
    length = length.saturating_add(1);
    for byte in key.client_random {
        let Some(pair) = hex_pair(byte) else {
            return 0;
        };
        let Some(end) = length.checked_add(2) else {
            return 0;
        };
        let Some(slot) = buffer.get_mut(length..end) else {
            return 0;
        };
        slot.copy_from_slice(&pair);
        length = end;
    }
    let Some(slot) = buffer.get_mut(length) else {
        return 0;
    };
    *slot = b' ';
    length = length.saturating_add(1);
    for byte in key.secret_bytes() {
        let Some(pair) = hex_pair(*byte) else {
            return 0;
        };
        let Some(end) = length.checked_add(2) else {
            return 0;
        };
        let Some(slot) = buffer.get_mut(length..end) else {
            return 0;
        };
        slot.copy_from_slice(&pair);
        length = end;
    }
    if length >= buffer.len() {
        return 0;
    }
    let Some(slot) = buffer.get_mut(length) else {
        return 0;
    };
    *slot = b'\n';
    length.saturating_add(1)
}

fn hex_pair(byte: u8) -> Option<[u8; 2]> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let high = HEX.get(usize::from(byte >> 4)).copied()?;
    let low = HEX.get(usize::from(byte & 0x0f)).copied()?;
    Some([high, low])
}

/// Report a stdout failure and return its exit status.
///
/// Every packet-output write error exits 16; a broken pipe is silent.
fn output_failure(error: &io::Error) -> i32 {
    if error.kind() != ErrorKind::BrokenPipe {
        diagnostic(&format!("cannot write output: {error}"));
    }
    16
}

#[cfg(test)]
mod tests {
    use super::*;
    use packetfin_core::PassMode;
    use packetfin_core::decode::DecodeOptions;

    /// A sink that records how often the driver restarted its state.
    #[derive(Default)]
    struct ResettingSink {
        resets: usize,
    }

    impl PacketSink for ResettingSink {
        fn reset(&mut self) {
            self.resets = self.resets.saturating_add(1);
        }

        fn packet(
            &mut self,
            _writer: &mut impl Write,
            _frame: &Frame,
            _packet: &mut Packet,
            _matched: bool,
        ) -> io::Result<bool> {
            Ok(false)
        }
    }

    fn session() -> DecodeSession {
        DecodeSession::with_pass(DecodeOptions::default(), 64 * 1024, PassMode::One)
    }

    #[test]
    fn the_session_reset_applies_at_every_interval() {
        let mut reset = SessionReset::new(Some(3));
        let mut session = session();
        let mut sink = ResettingSink::default();
        let numbers: Vec<u64> = (1..=8)
            .map(|read| {
                reset
                    .advance(read, &mut session, &mut sink)
                    .unwrap_or_default()
            })
            .collect();
        // The reset happens before the fourth and seventh frames read, so
        // display numbering restarts at one each time.
        assert_eq!(numbers, [1, 2, 3, 1, 2, 3, 1, 2]);
        assert_eq!(sink.resets, 2);
    }

    #[test]
    fn without_an_interval_the_frame_number_is_kept() {
        let mut reset = SessionReset::new(None);
        let mut session = session();
        let mut sink = ResettingSink::default();
        for read in 1..=5 {
            assert_eq!(reset.advance(read, &mut session, &mut sink), None);
        }
        assert_eq!(sink.resets, 0);
    }
}
