//! Output files, and the checks that keep a run from destroying one.

use std::fs::{File, OpenOptions};
use std::io::{self, IoSlice, Seek as _, Write};
use std::path::{Path, PathBuf};

pub(crate) const SAME_FILE: &str =
    "the input and output name the same file; refusing to overwrite the capture it is reading";

/// A capture output, left as it was by a run that writes nothing.
///
/// The output is opened before the first record is read, and only the records
/// show whether its format can hold the capture.
pub(crate) struct OutputFile {
    file: File,
    /// Truncate the file before the first write.
    truncate: bool,
    /// The file this run created, to remove if the run writes nothing.
    created: Option<PathBuf>,
}

impl OutputFile {
    /// Open `path`, or standard output for `-`. A `private` file is limited to
    /// its owner.
    pub(crate) fn open(path: &Path, private: bool) -> io::Result<Self> {
        if path == Path::new("-") {
            return duplicate_stdio(io::stdout()).map(Self::from);
        }
        let mut options = OpenOptions::new();
        options.write(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt as _;
            // A chmod after the open would first expose a new file.
            options.mode(0o600);
        }
        // Only an exclusive open proves that this run created the file. It
        // fails on a link, so a file created through one is someone else's.
        let (file, created) = match options.create_new(true).open(path) {
            Ok(file) => (file, Some(path.to_path_buf())),
            Err(_) => (options.create_new(false).create(true).open(path)?, None),
        };
        let output = Self {
            file,
            truncate: true,
            created,
        };
        // A FIFO or a device such as /dev/null keeps its own permissions.
        if private && output.file.metadata()?.is_file() {
            make_private(&output.file)?;
        }
        Ok(output)
    }

    /// Whether this output is the open file `other`.
    pub(crate) fn is(&self, other: &File) -> io::Result<bool> {
        same_file(&self.file, other)
    }
}

/// Write to an open handle from its current position, and never remove it.
impl From<File> for OutputFile {
    fn from(file: File) -> Self {
        Self {
            file,
            truncate: false,
            created: None,
        }
    }
}

impl Write for OutputFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.write_vectored(&[IoSlice::new(bytes)])
    }

    fn write_vectored(&mut self, slices: &[IoSlice<'_>]) -> io::Result<usize> {
        if self.truncate {
            truncate(&mut self.file)?;
            self.truncate = false;
        }
        let written = self.file.write_vectored(slices)?;
        self.created = None;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Drop for OutputFile {
    fn drop(&mut self) {
        // Someone else may have written to the file, moved it or replaced it.
        // macOS and Linux have no call that checks this and removes at once.
        if let Some(path) = &self.created
            && self
                .file
                .metadata()
                .is_ok_and(|metadata| metadata.len() == 0)
            && let Ok(own @ Some(_)) = file_identity(&self.file)
            && path_identity(path).is_ok_and(|named| named == own)
        {
            let _ = std::fs::remove_file(path);
        }
    }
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

/// Limit a file to its owner.
#[cfg(unix)]
pub(crate) fn make_private(file: &File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    file.set_permissions(std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
pub(crate) fn make_private(_: &File) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn file_identity(file: &File) -> io::Result<Option<(u64, u64)>> {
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
fn file_identity(file: &File) -> io::Result<Option<(u64, u64)>> {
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

#[cfg(all(test, unix))]
mod tests {
    use super::OutputFile;
    use std::io::{self, Write as _};
    use std::process::Command;

    #[test]
    fn only_an_untouched_new_output_is_removed() -> Result<(), Box<dyn std::error::Error>> {
        let directory =
            std::env::temp_dir().join(format!("packetfin-output-file-{}", std::process::id()));
        std::fs::create_dir_all(&directory)?;
        let shell = |script| -> Result<String, Box<dyn std::error::Error>> {
            let run = Command::new("sh")
                .current_dir(&directory)
                .args(["-ec", script])
                .output()?;
            assert!(run.status.success(), "{script}");
            Ok(String::from_utf8(run.stdout)?)
        };
        let open = |name| OutputFile::open(&directory.join(name), false);
        // The run can't prove that it created the file behind a link.
        shell("ln -s missing linked")?;
        let outputs = "untouched unreadable linked filled replaced piped moved"
            .split(' ')
            .map(open)
            .collect::<io::Result<Vec<_>>>()?;
        let mut emptied = open("emptied")?;
        emptied.write_all(b"packets")?;
        // A strict umask can leave the owner without read permission. The rest
        // is someone else's work.
        shell(
            "chmod 200 unreadable
             : >emptied
             echo data >filled
             : >other; mv other replaced
             mkfifo fifo; mv fifo piped
             mv moved elsewhere; ln -s elsewhere moved",
        )?;
        // Opening the FIFO would wait for a writer.
        let (done, cleaned) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop((outputs, emptied));
            done.send(())
        });
        cleaned.recv_timeout(std::time::Duration::from_secs(10))?;
        assert_eq!(
            shell("ls")?,
            "elsewhere\nemptied\nfilled\nlinked\nmissing\nmoved\npiped\nreplaced\n"
        );
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }
}
