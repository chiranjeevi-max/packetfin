//! Output sinks: plain bytes, deterministic gzip, lz4 frames and zstd
//! frames.
//!
//! Logical byte accounting happens before compression so live `-a filesize`
//! and ring limits see the uncompressed capture size.

use std::io::{self, Write};

use flate2::write::GzEncoder;
use flate2::{Compression as GzipLevel, GzBuilder};
use lz4_flex::frame::FrameEncoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

use super::WriteError;

/// Compression applied to a capture output stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    /// No compression.
    None,
    /// gzip with a zero modification time, so identical input produces
    /// identical bytes.
    Gzip,
    /// One lz4 frame.
    Lz4,
    /// One or more zstd frames (RFC 8878), each holding at most
    /// [`ZSTD_CHUNK`] uncompressed bytes.
    Zstd,
}

/// Uncompressed bytes per zstd frame. A frame is compressed in memory before
/// it is written, so this bounds the extra memory a zstd output holds.
pub(crate) const ZSTD_CHUNK: usize = 1024 * 1024;

pub(crate) struct Output<W: Write> {
    /// The destination before its first use.
    unused: Option<(W, Compression)>,
    sink: Option<Sink<W>>,
    finished: Option<W>,
    logical_bytes: u64,
}

impl<W: Write> Output<W> {
    pub(crate) fn new(inner: W, compression: Compression) -> Self {
        Self {
            unused: Some((inner, compression)),
            sink: None,
            finished: None,
            logical_bytes: 0,
        }
    }

    /// Set up the sink on its first use. A gzip encoder ends its stream when
    /// dropped, so an unused one would write to an output that was given up.
    fn start(&mut self) {
        let Some((inner, compression)) = self.unused.take() else {
            return;
        };
        self.sink = Some(match compression {
            Compression::None => Sink::Plain(inner),
            Compression::Gzip => {
                Sink::Gzip(GzBuilder::new().mtime(0).write(inner, GzipLevel::default()))
            }
            Compression::Lz4 => Sink::Lz4(FrameEncoder::new(inner)),
            Compression::Zstd => Sink::Zstd(ZstdFrames::new(inner)),
        });
    }

    /// Write uncompressed bytes and account for them.
    pub(crate) fn write_all(&mut self, bytes: &[u8]) -> Result<(), WriteError> {
        self.start();
        let sink = self.sink.as_mut().ok_or(WriteError::Finished)?;
        match sink {
            Sink::Plain(inner) => inner.write_all(bytes),
            Sink::Gzip(encoder) => encoder.write_all(bytes),
            Sink::Lz4(encoder) => encoder.write_all(bytes),
            Sink::Zstd(frames) => frames.write_all(bytes),
        }
        .map_err(WriteError::from)?;
        self.logical_bytes = self.logical_bytes.saturating_add(bytes.len() as u64);
        Ok(())
    }

    /// Keep packet bytes borrowed and submit the block in one write when
    /// the sink supports scatter/gather I/O.
    pub(crate) fn write_slices<const N: usize>(
        &mut self,
        parts: [&[u8]; N],
    ) -> Result<(), WriteError> {
        self.start();
        let Some(Sink::Plain(writer)) = self.sink.as_mut() else {
            for part in parts {
                self.write_all(part)?;
            }
            return Ok(());
        };
        let mut slices = parts.map(io::IoSlice::new);
        let mut remaining = slices.as_mut_slice();
        while !remaining.is_empty() {
            match writer.write_vectored(remaining) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                Ok(n) => {
                    io::IoSlice::advance_slices(&mut remaining, n);
                    self.logical_bytes = self.logical_bytes.saturating_add(n as u64);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    pub(crate) fn logical_bytes(&self) -> u64 {
        self.logical_bytes
    }

    /// Push already-written bytes to the underlying writer without ending the
    /// compression stream.
    pub(crate) fn flush(&mut self) -> Result<(), WriteError> {
        self.start();
        let sink = self.sink.as_mut().ok_or(WriteError::Finished)?;
        match sink {
            Sink::Plain(inner) => inner.flush(),
            Sink::Gzip(encoder) => encoder.flush(),
            Sink::Lz4(encoder) => encoder.flush(),
            Sink::Zstd(frames) => frames.flush(),
        }
        .map_err(WriteError::from)
    }

    /// Finish the compression stream and flush the underlying writer.
    pub(crate) fn finish(&mut self) -> Result<(), WriteError> {
        self.start();
        let Some(sink) = self.sink.take() else {
            return Ok(());
        };
        let inner = match sink {
            Sink::Plain(mut inner) => {
                inner.flush().map_err(WriteError::from)?;
                inner
            }
            Sink::Gzip(encoder) => {
                let mut inner = encoder.finish().map_err(WriteError::from)?;
                inner.flush().map_err(WriteError::from)?;
                inner
            }
            Sink::Lz4(encoder) => {
                let mut inner = encoder
                    .finish()
                    .map_err(io::Error::from)
                    .map_err(WriteError::from)?;
                inner.flush().map_err(WriteError::from)?;
                inner
            }
            Sink::Zstd(frames) => {
                let mut inner = frames.finish().map_err(WriteError::from)?;
                inner.flush().map_err(WriteError::from)?;
                inner
            }
        };
        self.finished = Some(inner);
        Ok(())
    }

    /// Finish the stream, if needed, and return the wrapped writer.
    pub(crate) fn into_inner(mut self) -> Result<W, WriteError> {
        self.finish()?;
        self.finished.ok_or(WriteError::Finished)
    }
}

enum Sink<W: Write> {
    Plain(W),
    Gzip(GzEncoder<W>),
    Lz4(FrameEncoder<W>),
    Zstd(ZstdFrames<W>),
}

/// A zstd stream written as a sequence of frames.
///
/// A zstd stream is one or more frames (RFC 8878 section 3.1), so the output
/// is cut into frames of at most [`ZSTD_CHUNK`] uncompressed bytes, and a
/// flush ends the current frame early so the bytes written so far decode.
/// Each frame is compressed into memory and then written to the output, so
/// an output error is returned here rather than raised inside the encoder,
/// which treats a failed write as fatal.
struct ZstdFrames<W: Write> {
    inner: W,
    pending: Vec<u8>,
    /// Whether a frame has been written, so `finish` knows the stream
    /// already holds one.
    wrote_frame: bool,
}

impl<W: Write> ZstdFrames<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            wrote_frame: false,
        }
    }

    fn write_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let room = ZSTD_CHUNK.saturating_sub(self.pending.len());
            let (head, rest) = bytes.split_at_checked(room).unwrap_or((bytes, &[]));
            self.pending.extend_from_slice(head);
            bytes = rest;
            if self.pending.len() >= ZSTD_CHUNK {
                self.end_frame()?;
            }
        }
        Ok(())
    }

    /// Compress the pending bytes into one frame and write it.
    fn end_frame(&mut self) -> io::Result<()> {
        let frame = compress_to_vec(self.pending.as_slice(), CompressionLevel::Fastest);
        self.inner.write_all(&frame)?;
        self.pending.clear();
        self.wrote_frame = true;
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            self.end_frame()?;
        }
        self.inner.flush()
    }

    /// Write the last frame. A stream that received no bytes still gets one
    /// empty frame, since a zstd stream holds at least one.
    fn finish(mut self) -> io::Result<W> {
        if !self.pending.is_empty() || !self.wrote_frame {
            self.end_frame()?;
        }
        Ok(self.inner)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io::{self, Read, Write};
    use std::rc::Rc;

    use super::{Compression, Output, WriteError, ZSTD_CHUNK};

    #[test]
    fn interrupted_and_short_writes_resume_at_the_next_byte() -> Result<(), WriteError> {
        struct ShortWriter {
            interrupted: bool,
            bytes: Vec<u8>,
        }

        impl Write for ShortWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.bytes.write(bytes.get(..2).unwrap_or(bytes))
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let writer = ShortWriter {
            interrupted: false,
            bytes: Vec::new(),
        };
        let mut output = Output::new(writer, Compression::None);
        output.write_slices([b"", b"abc", b"", b"def", b""])?;
        assert_eq!(output.logical_bytes(), 6);
        assert_eq!(output.into_inner()?.bytes, b"abcdef");
        Ok(())
    }

    #[test]
    fn a_full_sink_counts_only_the_bytes_written() {
        let mut bytes = [0; 4];
        let mut output = Output::new(bytes.as_mut_slice(), Compression::None);
        assert!(matches!(
            output.write_slices([b"abc", b"def"]),
            Err(WriteError::Io(error)) if error.kind() == io::ErrorKind::WriteZero
        ));
        assert_eq!(output.logical_bytes(), 4);
        drop(output);
        assert_eq!(&bytes, b"abcd");
    }

    /// Decode every zstd frame in `bytes`, in order.
    fn decompress(mut bytes: &[u8]) -> Result<Vec<u8>, String> {
        let mut decoded = Vec::new();
        while !bytes.is_empty() {
            let mut decoder = ruzstd::decoding::StreamingDecoder::new(bytes)
                .map_err(|error| format!("zstd header: {error}"))?;
            decoder
                .read_to_end(&mut decoded)
                .map_err(|error| format!("zstd body: {error}"))?;
            bytes = decoder.into_inner();
        }
        Ok(decoded)
    }

    fn written(chunks: &[&[u8]], flush_between: bool) -> Result<(Vec<u8>, u64), String> {
        let mut output = Output::new(Vec::new(), Compression::Zstd);
        for chunk in chunks {
            output.write_all(chunk).map_err(|error| error.to_string())?;
            if flush_between {
                output.flush().map_err(|error| error.to_string())?;
            }
        }
        let logical = output.logical_bytes();
        let bytes = output.into_inner().map_err(|error| error.to_string())?;
        Ok((bytes, logical))
    }

    #[test]
    fn zstd_output_round_trips_across_frame_boundaries() -> Result<(), String> {
        let large: Vec<u8> = (0..ZSTD_CHUNK * 2 + 17)
            .map(|index| u8::try_from(index % 251).unwrap_or(0))
            .collect();
        let mut expected = b"head".to_vec();
        expected.extend_from_slice(&large);
        expected.extend_from_slice(b"tail");
        for flush_between in [false, true] {
            let (bytes, logical) = written(&[b"head", &large, b"tail"], flush_between)?;
            assert_eq!(bytes.get(..4), Some(&[0x28, 0xb5, 0x2f, 0xfd][..]));
            assert_eq!(logical, expected.len() as u64);
            assert_eq!(decompress(&bytes)?, expected);
        }
        Ok(())
    }

    /// A writer whose bytes stay readable while the output is open.
    #[derive(Clone, Default)]
    struct Shared(Rc<RefCell<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_flush_ends_the_frame_so_the_bytes_so_far_decode() -> Result<(), String> {
        let shared = Shared::default();
        let mut output = Output::new(shared.clone(), Compression::Zstd);
        output
            .write_all(b"first")
            .map_err(|error| error.to_string())?;
        assert!(shared.0.borrow().is_empty(), "a frame waits for its chunk");
        output.flush().map_err(|error| error.to_string())?;
        assert_eq!(decompress(&shared.0.borrow())?, b"first");
        output
            .write_all(b"second")
            .map_err(|error| error.to_string())?;
        output.finish().map_err(|error| error.to_string())?;
        assert_eq!(decompress(&shared.0.borrow())?, b"firstsecond");
        Ok(())
    }

    #[test]
    fn an_empty_zstd_output_is_one_empty_frame() -> Result<(), String> {
        let (bytes, logical) = written(&[], false)?;
        assert_eq!(logical, 0);
        assert!(!bytes.is_empty());
        assert_eq!(decompress(&bytes)?, b"");
        Ok(())
    }

    struct Failing;

    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_failing_zstd_output_reports_the_error() -> Result<(), String> {
        let mut output = Output::new(Failing, Compression::Zstd);
        output
            .write_all(b"buffered")
            .map_err(|error| error.to_string())?;
        assert!(output.finish().is_err());
        Ok(())
    }
}
