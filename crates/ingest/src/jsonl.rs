//! Incremental reading of append-only JSONL files.
//!
//! A [`FileCursor`] records how far a file has been consumed: the byte offset
//! just after the last complete line, plus a hash of the file's head so a
//! rewritten (not appended) file is detected and rescanned. Partial trailing
//! lines are never consumed; they are picked up on the next poll once the
//! writer finishes them.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::UNIX_EPOCH;

use glassbox_core::ids::sha256_hex;

/// How many leading bytes `head_hash` covers (at most).
pub const HEAD_HASH_BYTES: u64 = 4096;

/// `mtime_ms` value for a cursor saved mid-file, so the next poll never
/// mistakes the file for unchanged.
pub const MTIME_PARTIAL: i64 = -1;

/// Persisted read position in one source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileCursor {
    pub path: String,
    pub size: u64,
    pub mtime_ms: i64,
    /// Byte offset just after the last complete line consumed.
    pub byte_offset: u64,
    /// Lines consumed so far (the next line is `line_no + 1`).
    pub line_no: u64,
    /// SHA-256 of the first `min(HEAD_HASH_BYTES, byte_offset)` bytes. The
    /// length is derived from `byte_offset`, so a small file that keeps
    /// growing still matches its earlier hash.
    pub head_hash: String,
}

/// Size and modification time of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStat {
    pub size: u64,
    pub mtime_ms: i64,
}

pub fn stat(file: &File) -> io::Result<FileStat> {
    let md = file.metadata()?;
    let mtime_ms = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    Ok(FileStat {
        size: md.len(),
        mtime_ms,
    })
}

/// Hash of the first `min(HEAD_HASH_BYTES, offset)` bytes. Returns `None` if
/// the file is now shorter than that.
pub fn head_hash(file: &mut File, offset: u64) -> io::Result<Option<String>> {
    let len = offset.min(HEAD_HASH_BYTES);
    file.seek(SeekFrom::Start(0))?;
    let mut buf = Vec::with_capacity(len as usize);
    file.by_ref().take(len).read_to_end(&mut buf)?;
    if (buf.len() as u64) < len {
        return Ok(None);
    }
    Ok(Some(sha256_hex(&buf)))
}

/// Where to resume reading a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resume {
    /// Same size and mtime as last time: nothing to do.
    Unchanged,
    /// Continue after the cursor.
    At { offset: u64, line_no: u64 },
    /// The file was rewritten or truncated (or never seen): read it all.
    /// Re-reading is safe because event ids are deterministic.
    FromStart,
}

pub fn resume_point(
    file: &mut File,
    st: FileStat,
    prev: Option<&FileCursor>,
) -> io::Result<Resume> {
    let Some(prev) = prev else {
        return Ok(Resume::FromStart);
    };
    if prev.size == st.size && prev.mtime_ms == st.mtime_ms && prev.mtime_ms != MTIME_PARTIAL {
        return Ok(Resume::Unchanged);
    }
    if st.size < prev.byte_offset {
        return Ok(Resume::FromStart);
    }
    match head_hash(file, prev.byte_offset)? {
        Some(h) if h == prev.head_hash => Ok(Resume::At {
            offset: prev.byte_offset,
            line_no: prev.line_no,
        }),
        _ => Ok(Resume::FromStart),
    }
}

/// Reads complete lines starting at a byte offset.
pub struct LineReader<'f> {
    reader: BufReader<&'f mut File>,
    offset: u64,
    line_no: u64,
    buf: Vec<u8>,
}

impl<'f> LineReader<'f> {
    pub fn new(file: &'f mut File, offset: u64, line_no: u64) -> io::Result<Self> {
        file.seek(SeekFrom::Start(offset))?;
        Ok(Self {
            reader: BufReader::with_capacity(256 * 1024, file),
            offset,
            line_no,
            buf: Vec::new(),
        })
    }

    /// The next complete line, without its `\n` / `\r\n`, and its 1-based
    /// line number. Returns `None` at end of file or when only a partial
    /// (unterminated) line remains; the partial bytes are not consumed.
    pub fn next_line(&mut self) -> io::Result<Option<(u64, &[u8])>> {
        self.buf.clear();
        let n = self.reader.read_until(b'\n', &mut self.buf)?;
        if n == 0 || self.buf.last() != Some(&b'\n') {
            return Ok(None);
        }
        self.offset += n as u64;
        self.line_no += 1;
        let mut end = self.buf.len() - 1;
        if end > 0 && self.buf[end - 1] == b'\r' {
            end -= 1;
        }
        Ok(Some((self.line_no, &self.buf[..end])))
    }

    /// Byte offset just after the last complete line returned.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn line_no(&self) -> u64 {
        self.line_no
    }

    /// The cursor to save for everything returned so far. `complete` is false
    /// for mid-file batch commits (see [`MTIME_PARTIAL`]).
    pub fn cursor(&mut self, path: &Path, st: FileStat, complete: bool) -> io::Result<FileCursor> {
        let cur = cursor_at(
            path,
            self.reader.get_mut(),
            st,
            self.offset,
            self.line_no,
            complete,
        )?;
        // Hashing moved the file position; re-sync (this also drops the
        // read-ahead buffer, so the next line is read fresh from `offset`).
        self.reader.seek(SeekFrom::Start(self.offset))?;
        Ok(cur)
    }
}

/// Build the cursor to save after consuming up to `offset`.
pub fn cursor_at(
    path: &Path,
    file: &mut File,
    st: FileStat,
    offset: u64,
    line_no: u64,
    complete: bool,
) -> io::Result<FileCursor> {
    let head = head_hash(file, offset)?.unwrap_or_default();
    Ok(FileCursor {
        path: path.to_string_lossy().into_owned(),
        size: st.size,
        mtime_ms: if complete { st.mtime_ms } else { MTIME_PARTIAL },
        byte_offset: offset,
        line_no,
        head_hash: head,
    })
}

/// Lines read between intermediate commits on huge files.
pub const COMMIT_EVERY_LINES: u64 = 10_000;

/// Read whatever is new in one JSONL file and hand each non-blank line to
/// `parse`, committing the cursor every [`COMMIT_EVERY_LINES`] lines and at
/// the end. `parse` counts its own malformed/unknown lines in the stats.
pub fn poll_file(
    path: &Path,
    sink: &mut dyn crate::ObservationSink,
    mut parse: impl FnMut(u64, &[u8], &mut crate::PollStats) -> Option<crate::Observation>,
) -> Result<crate::PollStats, crate::IngestError> {
    let io_err = |source| crate::IngestError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut stats = crate::PollStats {
        files_scanned: 1,
        ..crate::PollStats::default()
    };
    let mut file = File::open(path).map_err(io_err)?;
    let st = stat(&file).map_err(io_err)?;
    let prev = sink.cursor(&path.to_string_lossy())?;
    let (offset, line_no) = match resume_point(&mut file, st, prev.as_ref()).map_err(io_err)? {
        Resume::Unchanged => return Ok(stats),
        Resume::At { offset, line_no } => (offset, line_no),
        Resume::FromStart => (0, 0),
    };
    let mut reader = LineReader::new(&mut file, offset, line_no).map_err(io_err)?;
    let mut batch = 0u64;
    while let Some((n, line)) = reader.next_line().map_err(io_err)? {
        stats.bytes_read += line.len() as u64 + 1;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        stats.records_read += 1;
        if let Some(obs) = parse(n, line, &mut stats) {
            stats.events_emitted += obs.events.len() as u64;
            sink.accept(obs)?;
        }
        batch += 1;
        if batch >= COMMIT_EVERY_LINES {
            let cur = reader.cursor(path, st, false).map_err(io_err)?;
            sink.commit(&cur)?;
            batch = 0;
        }
    }
    let cur = reader.cursor(path, st, true).map_err(io_err)?;
    sink.commit(&cur)?;
    Ok(stats)
}

/// For files that are rewritten rather than appended to (a JSON document, a
/// database): if the file changed since the saved cursor, hand its full
/// bytes to `parse`, which returns the observations to accept. Repeats are
/// harmless because events dedupe by key.
pub fn poll_whole_file(
    path: &Path,
    sink: &mut dyn crate::ObservationSink,
    max_bytes: u64,
    parse: impl FnOnce(&[u8], &mut crate::PollStats) -> Vec<crate::Observation>,
) -> Result<crate::PollStats, crate::IngestError> {
    let io_err = |source| crate::IngestError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut stats = crate::PollStats {
        files_scanned: 1,
        ..crate::PollStats::default()
    };
    let mut file = File::open(path).map_err(io_err)?;
    let st = stat(&file).map_err(io_err)?;
    let prev = sink.cursor(&path.to_string_lossy())?;
    if prev
        .as_ref()
        .is_some_and(|c| c.size == st.size && c.mtime_ms == st.mtime_ms)
    {
        return Ok(stats);
    }
    if st.size > max_bytes {
        return Err(io_err(io::Error::other(format!(
            "file is larger than {max_bytes} bytes"
        ))));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(st.size).unwrap_or(0));
    file.read_to_end(&mut bytes).map_err(io_err)?;
    stats.bytes_read = bytes.len() as u64;
    for obs in parse(&bytes, &mut stats) {
        stats.records_read += 1;
        stats.events_emitted += obs.events.len() as u64;
        sink.accept(obs)?;
    }
    let head = head_hash(&mut file, st.size)
        .map_err(io_err)?
        .unwrap_or_default();
    sink.commit(&FileCursor {
        path: path.to_string_lossy().into_owned(),
        size: st.size,
        mtime_ms: st.mtime_ms,
        byte_offset: st.size,
        line_no: 0,
        head_hash: head,
    })?;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn lines(file: &mut File, offset: u64, line_no: u64) -> io::Result<(Vec<(u64, String)>, u64)> {
        let mut r = LineReader::new(file, offset, line_no)?;
        let mut out = Vec::new();
        while let Some((n, l)) = r.next_line()? {
            out.push((n, String::from_utf8_lossy(l).into_owned()));
        }
        Ok((out, r.offset()))
    }

    #[test]
    fn partial_line_is_left_for_later() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("a.jsonl");
        std::fs::write(&p, "one\r\ntwo\nthr")?;
        let mut f = File::open(&p)?;
        let (got, off) = lines(&mut f, 0, 0)?;
        assert_eq!(got, vec![(1, "one".into()), (2, "two".into())]);
        assert_eq!(off, 9);

        std::fs::OpenOptions::new()
            .append(true)
            .open(&p)?
            .write_all(b"ee\n")?;
        let mut f = File::open(&p)?;
        let (got, off) = lines(&mut f, off, 2)?;
        assert_eq!(got, vec![(3, "three".into())]);
        assert_eq!(off, 15);
        Ok(())
    }

    #[test]
    fn resume_detects_append_rewrite_and_shrink() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("a.jsonl");
        std::fs::write(&p, "aaa\nbbb\n")?;
        let mut f = File::open(&p)?;
        let st = stat(&f)?;
        let cur = cursor_at(&p, &mut f, st, 8, 2, true)?;
        assert_eq!(resume_point(&mut f, st, Some(&cur))?, Resume::Unchanged);
        assert_eq!(resume_point(&mut f, st, None)?, Resume::FromStart);

        // Append: resumes after the cursor even though the head (< 4 KiB) grew.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&p)?
            .write_all(b"ccc\n")?;
        let mut f = File::open(&p)?;
        let st2 = stat(&f)?;
        let moved = FileStat {
            mtime_ms: st2.mtime_ms + 1,
            ..st2
        };
        assert_eq!(
            resume_point(&mut f, moved, Some(&cur))?,
            Resume::At {
                offset: 8,
                line_no: 2
            }
        );

        // Rewrite with the same length: head differs.
        std::fs::write(&p, "XXX\nbbb\nccc\n")?;
        let mut f = File::open(&p)?;
        let st3 = FileStat {
            mtime_ms: st2.mtime_ms + 2,
            ..stat(&f)?
        };
        assert_eq!(resume_point(&mut f, st3, Some(&cur))?, Resume::FromStart);

        // Shrink below the cursor.
        std::fs::write(&p, "a\n")?;
        let mut f = File::open(&p)?;
        let st4 = stat(&f)?;
        assert_eq!(resume_point(&mut f, st4, Some(&cur))?, Resume::FromStart);
        Ok(())
    }

    #[test]
    fn partial_cursor_is_never_unchanged() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("a.jsonl");
        std::fs::write(&p, "aaa\nbbb\n")?;
        let mut f = File::open(&p)?;
        let st = stat(&f)?;
        let cur = cursor_at(&p, &mut f, st, 4, 1, false)?;
        assert_eq!(cur.mtime_ms, MTIME_PARTIAL);
        assert_eq!(
            resume_point(&mut f, st, Some(&cur))?,
            Resume::At {
                offset: 4,
                line_no: 1
            }
        );
        Ok(())
    }
}
