mod capture_file;
mod capture_output;
mod cli;
mod color;
mod detail;
mod ek;
mod export;
mod fields;
mod frame_clock;
mod hexdump;
mod json;
mod live;
mod mask;
mod output_file;
mod pdml;
mod ps;
mod psml;
mod raw;
mod record_buffer;
mod render_context;
mod reports;
mod session;
mod summary;
#[cfg(test)]
mod test_support;
mod xml;

use std::ffi::OsString;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::Path;
use std::process::exit;

use packetfin_core::decode::DecodeOptions;
use packetfin_core::stats::StatsOptions;
use packetfin_core::{
    CaptureError, DecodeSession, FieldDef, FieldSelection, Filter, FilterError, Frame, Packet,
    PassMode, ProtocolSelection,
};

use capture_output::{CaptureOutput, ObjectExports, PacketSink, PassTls};
use cli::{
    Action, EkOptions, ExportObjects, FieldsOptions, Input, JsonOptions, ListModes, LiveOptions,
    PdmlOptions, PsOptions, PsmlOptions, Report, SummaryOptions, TlsOptions, WriteOptions,
};
use detail::DetailWriter;
use ek::EkWriter;
use hexdump::HexdumpWriter;
use json::JsonWriter;
use live::LiveSession;
use pdml::PdmlWriter;
use ps::PsWriter;
use psml::PsmlWriter;
use session::WriterSession;

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    match cli::parse(&args) {
        Action::Help => {
            cli::print_help();
            exit(0);
        }
        Action::Version => {
            cli::print_version();
            exit(0);
        }
        Action::ListDevices => exit(run_list_devices()),
        Action::ListCaptureModes { options, modes } => {
            exit(run_list_capture_modes(&options, modes))
        }
        Action::Unknown(option) => {
            diagnostic(&format!("unrecognized option: {option}"));
            cli::print_usage(&mut io::stderr());
            exit(1);
        }
        Action::Argument(argument) => {
            diagnostic(&format!("unexpected argument: {argument}"));
            cli::print_usage(&mut io::stderr());
            exit(1);
        }
        Action::Usage(message) => {
            diagnostic(&message);
            cli::print_usage(&mut io::stderr());
            exit(1);
        }
        Action::Error(message) => {
            diagnostic(&message);
            exit(1);
        }
        Action::StatsHelp => {
            write_stats_message(&packetfin_core::stats::help_text());
            exit(0);
        }
        Action::StatsError(message) => {
            for (index, line) in message.lines().enumerate() {
                // Prefix the diagnostic lines but leave the indented
                // supported-name list unprefixed.
                if index == 0 || !line.starts_with(' ') {
                    diagnostic(line);
                } else {
                    raw_stderr_line(line);
                }
            }
            exit(1);
        }
        Action::ExitZero(message) => {
            diagnostic(&message);
            exit(0);
        }
        Action::Fields(options) => exit(run_fields(&options)),
        Action::Json(options) => exit(run_json(&options)),
        Action::Pdml(options) => exit(run_pdml(&options)),
        Action::Psml(options) => exit(run_psml(&options)),
        Action::Ek(options) => exit(run_ek(&options)),
        Action::Ps(options) => exit(run_ps(&options)),
        Action::Summary(options) => exit(run_summary(&options)),
        Action::Report(report) => exit(run_report(report)),
        Action::HexdumpHelp => {
            cli::print_hexdump_help();
            exit(0);
        }
        Action::DisplayFilter { filter, error } => {
            report_filter_error(&filter, &error);
            exit(4)
        }
    }
}

/// Write one statistics list line without the diagnostic prefix.
fn raw_stderr_line(line: &str) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "{}", escape_controls(line));
}

/// Print a multi-line statistics message without escaping its line breaks.
fn write_stats_message(message: &str) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "packetfin: {message}");
}

/// Read-path settings shared by every output mode.
struct CaptureOptions<'a> {
    input: &'a Input,
    packet_count: Option<u64>,
    flush: bool,
    decode_options: DecodeOptions,
    state_budget: usize,
    write: &'a WriteOptions,
    display_filter: Option<&'a Filter>,
    exports: &'a [ExportObjects],
    tls: &'a TlsOptions,
    stats: &'a StatsOptions,
}

/// Route the capture to its file or live driver.
fn drive<S: PacketSink>(options: &CaptureOptions<'_>, sink: S) -> i32 {
    for notice in &options.decode_options.notices {
        diagnostic(notice);
    }
    match options.input {
        Input::Read(read_file) => capture_file::drive(options, read_file, sink),
        Input::Live(live) => drive_live(options, live, sink),
    }
}

/// Poll a live capture until a limit or signal stops it.
fn drive_live<S: PacketSink>(
    options: &CaptureOptions<'_>,
    live_options: &LiveOptions,
    sink: S,
) -> i32 {
    let mut live = match LiveSession::open(live_options) {
        Ok(live) => live,
        Err(failure) => {
            diagnostic(&failure.message);
            return failure.status;
        }
    };
    if !live_options.suppress_messages {
        notice(&live::capturing_message(live.devices()));
        for warning in live.warnings() {
            diagnostic(&warning.to_string());
        }
    }
    let writer_session = match WriterSession::new_live(options.write, live.interfaces()) {
        Ok(session) => session,
        Err(failure) => {
            diagnostic(&failure.message);
            if !live_options.suppress_messages {
                notice(&live::stats_message(live.devices(), &[], 0));
            }
            return failure.status;
        }
    };
    let session = DecodeSession::with_pass(
        options.decode_options.clone(),
        options.state_budget,
        PassMode::One,
    );
    let mut output = match CaptureOutput::start(
        options,
        session,
        PassTls::Full { input: None },
        ObjectExports::create(options.exports),
        writer_session,
        sink,
    ) {
        Ok(output) => output,
        Err(status) => return status,
    };

    let mut captured = 0_u64;
    let mut selected = 0_u64;
    loop {
        if live.stop_requested()
            || options
                .write
                .autostop
                .duration
                .is_some_and(|limit| live.elapsed() >= limit)
            || options.packet_count.is_some_and(|limit| captured >= limit)
            || options
                .write
                .autostop
                .packets
                .is_some_and(|limit| selected >= limit)
            || output.capture_should_stop()
            || options
                .write
                .autostop
                .filesize
                .zip(output.logical_capture_bytes())
                .is_some_and(|(kib, bytes)| bytes >= kib.saturating_mul(1024))
        {
            break;
        }
        match live.next_frame() {
            Ok(Some(frame)) => {
                captured = captured.saturating_add(1);
                match output.process_frame(frame, captured, None) {
                    Ok(matched) => selected = selected.saturating_add(u64::from(matched)),
                    Err(status) => return status,
                }
            }
            Ok(None) => {}
            Err(error) => {
                if let Some(status) = output.abort() {
                    return status;
                }
                diagnostic(&error.to_string());
                return 1;
            }
        }
        if let Err(status) = output.tick() {
            return status;
        }
    }

    if let Err(status) = output.finish() {
        return status;
    }

    if !live_options.suppress_messages {
        let stats = match live.stats() {
            Ok(stats) => stats,
            Err(error) => {
                diagnostic(&error.to_string());
                Vec::new()
            }
        };
        notice(&live::stats_message(live.devices(), &stats, captured));
    }
    0
}

/// Print the numbered interface list for `-D`.
fn run_list_devices() -> i32 {
    match live::list_devices() {
        Ok(text) => {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(text.as_bytes());
            let _ = stdout.flush();
            0
        }
        Err(failure) => {
            diagnostic(&failure.message);
            failure.status
        }
    }
}

/// Print the requested interface capability reports for `-L` and
/// `--list-time-stamp-types`.
fn run_list_capture_modes(options: &LiveOptions, modes: ListModes) -> i32 {
    match live::list_capabilities(options, modes) {
        Ok(text) => {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(text.as_bytes());
            let _ = stdout.flush();
            0
        }
        Err(failure) => {
            diagnostic(&failure.message);
            failure.status
        }
    }
}

/// `-T fields` output.
struct FieldsSink {
    selection: FieldSelection,
    protocols: ProtocolSelection,
    formatter: fields::Formatter,
}

impl PacketSink for FieldsSink {
    fn start(&mut self, writer: &mut impl Write) -> io::Result<()> {
        self.formatter.write_prefix(writer)
    }

    fn packet(
        &mut self,
        writer: &mut impl Write,
        _frame: &Frame,
        packet: &mut Packet,
        matched: bool,
    ) -> io::Result<bool> {
        if !matched {
            return Ok(false);
        }
        packet.tree.prune_keeping(&self.selection, &self.protocols);
        self.formatter.write_packet(writer, &packet.tree)?;
        Ok(true)
    }
}

/// Read the capture, decode each frame, print the requested fields and return
/// the exit status.
fn run_fields(options: &FieldsOptions) -> i32 {
    let filter = options.display_filter.as_ref();
    let (filter_fields, filter_protocols) =
        filter.map(|filter| filter.references()).unwrap_or_default();
    let mut selected_fields: Vec<&'static FieldDef> = options.fields.clone();
    selected_fields.extend(filter_fields);
    let sink = FieldsSink {
        selection: FieldSelection::new(&selected_fields),
        protocols: ProtocolSelection::new(&filter_protocols),
        formatter: fields::Formatter::new(&options.fields, options.output),
    };
    drive(
        &CaptureOptions {
            input: &options.input,
            packet_count: options.packet_count,
            flush: options.flush,
            decode_options: options.decode_options.clone(),
            state_budget: options.state_budget,
            write: &options.write,
            stats: &options.stats,
            display_filter: options.display_filter.as_ref(),
            exports: &options.exports,
            tls: &options.tls,
        },
        sink,
    )
}

/// `-T json` and `-T jsonraw` output.
struct JsonSink<'a> {
    selection: Option<(FieldSelection, ProtocolSelection)>,
    formatter: JsonWriter<'a>,
}

impl PacketSink for JsonSink<'_> {
    fn observe_skipped(&mut self, frame: &Frame) {
        self.formatter.observe_skipped(frame);
    }

    fn packet(
        &mut self,
        writer: &mut impl Write,
        frame: &Frame,
        packet: &mut Packet,
        matched: bool,
    ) -> io::Result<bool> {
        if !matched {
            self.formatter.observe_hidden(frame);
            return Ok(false);
        }
        if let Some((selection, protocols)) = &self.selection {
            packet.tree.prune_keeping(selection, protocols);
        }
        self.formatter.write_packet(writer, frame, packet)?;
        Ok(true)
    }

    fn finish(&mut self, writer: &mut impl Write) -> io::Result<()> {
        self.formatter.finish(writer)
    }
}

/// Read the capture, decode each frame and print JSON packets.
fn run_json(options: &JsonOptions) -> i32 {
    let filter = options.display_filter.as_ref();
    let selection = if options.fields.is_empty() {
        None
    } else {
        let (filter_fields, filter_protocols) =
            filter.map(|filter| filter.references()).unwrap_or_default();
        let mut selected_fields: Vec<&'static FieldDef> = options.fields.clone();
        selected_fields.extend(filter_fields);
        Some((
            FieldSelection::new(&selected_fields),
            ProtocolSelection::new(&filter_protocols),
        ))
    };
    let sink = JsonSink {
        selection,
        formatter: JsonWriter::new(
            options.mode,
            options.protocol_filter.as_ref(),
            options.merge_keys,
            &options.fields,
            options.print_hex,
        ),
    };
    drive(
        &CaptureOptions {
            input: &options.input,
            packet_count: options.packet_count,
            flush: options.flush,
            decode_options: options.decode_options.clone(),
            state_budget: options.state_budget,
            write: &options.write,
            stats: &options.stats,
            display_filter: options.display_filter.as_ref(),
            exports: &options.exports,
            tls: &options.tls,
        },
        sink,
    )
}

/// `-T pdml` output.
struct PdmlSink<'a> {
    capture_file: &'a Path,
    formatter: PdmlWriter<'a>,
}

impl PacketSink for PdmlSink<'_> {
    fn start(&mut self, writer: &mut impl Write) -> io::Result<()> {
        self.formatter.write_header(writer, self.capture_file)
    }

    fn observe_skipped(&mut self, frame: &Frame) {
        self.formatter.observe_skipped(frame);
    }

    fn packet(
        &mut self,
        writer: &mut impl Write,
        frame: &Frame,
        packet: &mut Packet,
        matched: bool,
    ) -> io::Result<bool> {
        if !matched {
            self.formatter.observe_hidden(frame);
            return Ok(false);
        }
        self.formatter.write_packet(writer, frame, packet)?;
        Ok(true)
    }

    fn finish(&mut self, writer: &mut impl Write) -> io::Result<()> {
        self.formatter.finish(writer)
    }
}

/// Read the capture, decode each frame and print PDML packets.
fn run_pdml(options: &PdmlOptions) -> i32 {
    let sink = PdmlSink {
        capture_file: options.input.capture_path(),
        formatter: PdmlWriter::new(options.protocol_filter.as_ref(), &options.fields)
            .with_color(options.color),
    };
    drive(
        &CaptureOptions {
            input: &options.input,
            packet_count: options.packet_count,
            flush: options.flush,
            decode_options: options.decode_options.clone(),
            state_budget: options.state_budget,
            write: &options.write,
            stats: &options.stats,
            display_filter: options.display_filter.as_ref(),
            exports: &options.exports,
            tls: &options.tls,
        },
        sink,
    )
}

/// `-T psml` output.
struct PsmlSink {
    formatter: PsmlWriter,
}

impl PacketSink for PsmlSink {
    fn start(&mut self, writer: &mut impl Write) -> io::Result<()> {
        self.formatter.write_header(writer)
    }

    fn reset(&mut self) {
        self.formatter.reset_session();
    }

    fn observe_skipped(&mut self, frame: &Frame) {
        self.formatter.observe_skipped(frame);
    }

    fn packet(
        &mut self,
        writer: &mut impl Write,
        frame: &Frame,
        packet: &mut Packet,
        matched: bool,
    ) -> io::Result<bool> {
        if !matched {
            self.formatter.observe_hidden(frame, packet);
            return Ok(false);
        }
        self.formatter.write_packet(writer, frame, packet)?;
        Ok(true)
    }

    fn finish(&mut self, writer: &mut impl Write) -> io::Result<()> {
        self.formatter.finish(writer)
    }
}

/// Read the capture, decode each frame and print PSML packets.
fn run_psml(options: &PsmlOptions) -> i32 {
    let sink = PsmlSink {
        formatter: PsmlWriter::new(options.time).with_color(options.color),
    };
    drive(
        &CaptureOptions {
            input: &options.input,
            packet_count: options.packet_count,
            flush: options.flush,
            decode_options: options.decode_options.clone(),
            state_budget: options.state_budget,
            write: &options.write,
            stats: &options.stats,
            display_filter: options.display_filter.as_ref(),
            exports: &options.exports,
            tls: &options.tls,
        },
        sink,
    )
}

/// `-T ek` output.
struct EkSink<'a> {
    formatter: EkWriter<'a>,
}

impl PacketSink for EkSink<'_> {
    fn reset(&mut self) {
        self.formatter.reset_session();
    }

    fn observe_skipped(&mut self, frame: &Frame) {
        self.formatter.observe_skipped(frame);
    }

    fn packet(
        &mut self,
        writer: &mut impl Write,
        frame: &Frame,
        packet: &mut Packet,
        matched: bool,
    ) -> io::Result<bool> {
        if !matched {
            self.formatter.observe_hidden(frame, packet);
            return Ok(false);
        }
        self.formatter.write_packet(writer, frame, packet)?;
        Ok(true)
    }
}

/// Read the capture, decode each frame and print EK bulk documents.
fn run_ek(options: &EkOptions) -> i32 {
    let sink = EkSink {
        formatter: EkWriter::new(
            options.protocol_filter.as_ref(),
            &options.fields,
            options.print_hex,
            options.print_summary,
            options.time,
        ),
    };
    drive(
        &CaptureOptions {
            input: &options.input,
            packet_count: options.packet_count,
            flush: options.flush,
            decode_options: options.decode_options.clone(),
            state_budget: options.state_budget,
            write: &options.write,
            stats: &options.stats,
            display_filter: options.display_filter.as_ref(),
            exports: &options.exports,
            tls: &options.tls,
        },
        sink,
    )
}

/// `-T ps` output.
struct PsSink<'a> {
    capture_file: &'a Path,
    formatter: PsWriter,
}

impl PacketSink for PsSink<'_> {
    fn start(&mut self, writer: &mut impl Write) -> io::Result<()> {
        self.formatter.write_header(writer, self.capture_file)
    }

    fn reset(&mut self) {
        self.formatter.reset_session();
    }

    fn observe_skipped(&mut self, frame: &Frame) {
        self.formatter.observe_skipped(frame);
    }

    fn packet(
        &mut self,
        writer: &mut impl Write,
        frame: &Frame,
        packet: &mut Packet,
        matched: bool,
    ) -> io::Result<bool> {
        if !matched {
            self.formatter.observe_hidden(frame, packet);
            return Ok(false);
        }
        self.formatter.write_packet(writer, frame, packet)?;
        Ok(true)
    }

    fn finish(&mut self, writer: &mut impl Write) -> io::Result<()> {
        self.formatter.finish(writer)
    }
}

/// Read the capture, decode each frame and print PostScript pages.
fn run_ps(options: &PsOptions) -> i32 {
    let sink = PsSink {
        capture_file: options.input.capture_path(),
        formatter: PsWriter::new(options.time, options.detail.clone(), options.hexdump),
    };
    drive(
        &CaptureOptions {
            input: &options.input,
            packet_count: options.packet_count,
            flush: options.flush,
            decode_options: options.decode_options.clone(),
            state_budget: options.state_budget,
            write: &options.write,
            stats: &options.stats,
            display_filter: options.display_filter.as_ref(),
            exports: &options.exports,
            tls: &options.tls,
        },
        sink,
    )
}

/// Summary-line, detail and hexdump output.
struct SummarySink {
    has_filter: bool,
    summary: Option<summary::SummaryWriter>,
    detail: Option<DetailWriter>,
    hexdump: Option<HexdumpWriter>,
    blocks: bool,
    print: bool,
    print_summary: bool,
}

impl PacketSink for SummarySink {
    fn reset(&mut self) {
        if let Some(summary) = &mut self.summary {
            summary.reset_session();
        }
    }

    fn observe_skipped(&mut self, frame: &Frame) {
        if let Some(summary) = &mut self.summary {
            summary.observe_skipped(frame);
        }
        if let Some(detail) = &mut self.detail {
            detail.observe_skipped(frame);
        }
        if let Some(hexdump) = &mut self.hexdump {
            hexdump.observe_skipped(frame);
        }
    }

    fn packet(
        &mut self,
        writer: &mut impl Write,
        frame: &Frame,
        packet: &mut Packet,
        matched: bool,
    ) -> io::Result<bool> {
        let displayed = matched && (self.blocks || self.print || self.print_summary);
        if self.blocks {
            if matched {
                if let Some(summary) = &mut self.summary {
                    summary.write_packet(writer, frame, packet, true, false)?;
                }
                if self.summary.is_some() && self.hexdump.is_some() && self.detail.is_none() {
                    writer.write_all(b"\n")?;
                }
                if let Some(detail) = &mut self.detail {
                    detail.write_packet(writer, frame, packet)?;
                }
                if let Some(hexdump) = &mut self.hexdump {
                    hexdump.write_packet(writer, frame, packet)?;
                }
            } else {
                if let Some(detail) = &mut self.detail {
                    detail.observe_hidden(frame);
                }
                if let Some(hexdump) = &mut self.hexdump {
                    hexdump.observe_hidden(frame);
                }
                if let Some(summary) = &mut self.summary {
                    summary.write_packet(writer, frame, packet, false, true)?;
                }
            }
        } else if let Some(summary) = &mut self.summary {
            let summary_displayed = matched && (self.print || self.print_summary);
            let observe_hidden = self.has_filter && !summary_displayed;
            summary.write_packet(writer, frame, packet, summary_displayed, observe_hidden)?;
        }
        Ok(displayed)
    }
}

/// Read the capture, decode each frame and print the default summary.
fn run_summary(options: &SummaryOptions) -> i32 {
    let filter = options.display_filter.as_ref();
    let blocks = options.detail.is_some() || options.hexdump.is_some();
    let use_color =
        options.color && (options.force_terminal_color || std::io::stdout().is_terminal());
    let summary = if blocks {
        options.print_summary.then(|| {
            summary::SummaryWriter::new(options.time)
                .with_style(options.style)
                .with_color(use_color)
        })
    } else {
        Some(
            summary::SummaryWriter::new(options.time)
                .with_style(options.style)
                .with_color(use_color),
        )
    };
    let hexdump_active = options.hexdump.is_some();
    let detail_separator: &[u8] = if hexdump_active {
        &[]
    } else {
        &options.separator
    };
    let sink = SummarySink {
        has_filter: filter.is_some(),
        summary,
        detail: options
            .detail
            .as_ref()
            .map(|detail| DetailWriter::new(detail, detail_separator, hexdump_active)),
        hexdump: options
            .hexdump
            .map(|hexdump| HexdumpWriter::new(hexdump, options.time, &options.separator)),
        blocks,
        print: options.print,
        print_summary: options.print_summary,
    };
    drive(
        &CaptureOptions {
            input: &options.input,
            packet_count: options.packet_count,
            flush: options.flush,
            decode_options: options.decode_options.clone(),
            state_budget: options.state_budget,
            write: &options.write,
            stats: &options.stats,
            display_filter: options.display_filter.as_ref(),
            exports: &options.exports,
            tls: &options.tls,
        },
        sink,
    )
}

/// Print a `-G` glossary report and return the exit status.
fn run_report(report: Report) -> i32 {
    let mut writer = BufWriter::new(io::stdout().lock());
    let result = match report {
        Report::Fields => reports::write_fields(&mut writer),
        Report::Protocols => reports::write_protocols(&mut writer),
        Report::HeuristicDecodes => reports::write_heuristic_decodes(&mut writer),
        Report::Help => reports::write_help(&mut writer),
    };
    // Write errors from glossary reports are ignored: a broken pipe and
    // EFBIG both exit 0.
    let _ = result.and_then(|()| writer.flush());
    0
}

/// Map a capture-reader error to its exit status.
fn capture_exit_code(error: &CaptureError) -> i32 {
    match error {
        CaptureError::Truncated | CaptureError::Shortened | CaptureError::FrameTooLarge => 14,
        CaptureError::Io(_)
        | CaptureError::Unrecognized
        | CaptureError::Malformed(_)
        | CaptureError::LimitExceeded(_)
        | CaptureError::Compressed(_) => 3,
    }
}

/// Write capture notices (start, drops, counts) without Packetfin's error
/// prefix, escaping control characters from device-supplied text.
fn notice(text: &str) {
    let mut stderr = io::stderr().lock();
    for line in text.lines() {
        let _ = writeln!(stderr, "{}", escape_controls(line));
    }
}

/// Write one diagnostic line to standard error.
///
/// A closed or full standard error must not become a panic: the process still
/// exits with the code for the condition.
fn diagnostic(message: &str) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "packetfin: {}", escape_controls(message));
}

/// Render control characters as escapes so an untrusted path or option value
/// cannot drive the terminal or forge lines in a log.
fn escape_controls(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            control if control.is_control() => {
                escaped.push_str(&format!("\\u{{{:x}}}", u32::from(control)));
            }
            other => escaped.push(other),
        }
    }
    escaped
}

/// Report an unparsable `-Y` expression with a caret underline.
///
/// The byte position and underline mark the failing part of the filter. A
/// filter containing control characters is not echoed, so an untrusted
/// argument cannot drive the terminal.
fn report_filter_error(filter: &str, error: &FilterError) {
    if filter.chars().any(char::is_control) {
        diagnostic(&format!("{} (at byte {})", error.message(), error.offset()));
        return;
    }
    diagnostic(error.message());
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "    {filter}");
    if let Some(length) = error.length() {
        let _ = writeln!(
            stderr,
            "    {}{}",
            " ".repeat(error.offset()),
            "^".repeat(length)
        );
    }
}
