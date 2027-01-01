//! The `QUERY_DIRECTORY` command (MS-SMB2 section 2.2.33) and the status
//! codes a caller reads. A listing asks for `FileDirectoryInformation`
//! (MS-FSCC section 2.4.10): each entry carries its name with its
//! `EndOfFile` and `LastWriteTime`, the stamp that says a file is unchanged.

use std::collections::BTreeMap;

use codec::cursor::Cursor;
use codec::filetime;
use codec::writer::ByteWriter;
use transport::error::{Result, fitting, protocol_error};
use xcore::{Clock, SystemClock};

use crate::message::FileId;
use crate::wire::{self, HEADER_SIZE, region};

/// `FileDirectoryInformation`, the information class a listing asks for.
const FILE_DIRECTORY_INFORMATION: u8 = 1;
/// Where an entry's name starts, past its fixed fields.
const ENTRY: usize = 64;
/// Where an entry's `LastWriteTime`, with its `ChangeTime` after it, its
/// `EndOfFile`, `FileAttributes` and name length lie.
const LAST_WRITE: usize = 24;
const END_OF_FILE: usize = 40;
const ATTRIBUTES: usize = 56;
const NAME_LENGTH: usize = 60;
/// `FILE_ATTRIBUTE_NORMAL` and `FILE_ATTRIBUTE_DIRECTORY` (MS-FSCC section
/// 2.6): a file, and the bit that says a folder.
const NORMAL: u32 = 0x80;
const FOLDER: u32 = 0x10;

/// What says a listed file is unchanged: its length and when it was last
/// written, a `FILETIME`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stamp {
    pub length: u64,
    pub written: u64,
    /// When anything of it last changed, a `FILETIME`, which a producer that
    /// sets the write time cannot. A rename changes it too, so a Location
    /// that claims its files by one goes without it.
    pub changed: Option<u64>,
}

impl Stamp {
    /// When it was last written, in nanoseconds since the Unix epoch; nothing
    /// where the server says nought, which is no time (MS-FSCC section 2.4.7).
    #[must_use]
    pub fn modified(&self) -> Option<i128> {
        (self.written != 0).then(|| filetime::to_unix_nanos(i128::from(self.written)))
    }

    /// The times an answer carries of it: created, accessed, written and
    /// changed.
    #[must_use]
    pub fn times(&self) -> [u64; 4] {
        let written = self.written;
        [written, written, written, self.changed.unwrap_or(written)]
    }
}

/// A listed file's name and stamp.
pub type Listed = (String, Stamp);

/// One answer of a listing: how many entries it holds, folders too, the
/// files among them, and the names of files no request could give back, a
/// surrogate in them without its pair, as far as each reads.
#[derive(Debug, Default)]
pub struct Page {
    pub entries: usize,
    pub files: Vec<Listed>,
    pub passed_over: Vec<String>,
}

/// When each file on a far end's share was last written, as a `FILETIME`,
/// each write after the one before it, so a file written again lists as
/// changed however soon.
#[derive(Debug, Default)]
pub struct Written {
    /// When each was written, and when it last changed.
    at: BTreeMap<String, (u64, u64)>,
    newest: u64,
}

impl Written {
    /// Note `name` written now, a `FILETIME` (`codec::filetime`).
    pub fn touch(&mut self, name: &str) {
        let newest = self.now();
        // The name made owned only the first time it is written.
        if let Some(at) = self.at.get_mut(name) {
            *at = (newest, newest);
        } else {
            self.at.insert(name.to_owned(), (newest, newest));
        }
    }

    /// Note `from` renamed to `to` now: written when it was, and changed.
    pub fn rename(&mut self, from: &str, to: &str) {
        let newest = self.now();
        let (written, _) = self.at.remove(from).unwrap_or_default();
        self.at.insert(to.to_owned(), (written, newest));
    }

    /// Now, a `FILETIME`, after every one said before.
    fn now(&mut self) -> u64 {
        let now = filetime::from_unix_nanos(SystemClock.unix_timestamp_nanos().max(0));
        self.newest = u64::try_from(now)
            .unwrap_or(u64::MAX)
            .max(self.newest.saturating_add(1));
        self.newest
    }

    /// Forget `name`, removed.
    pub fn forget(&mut self, name: &str) {
        self.at.remove(name);
    }

    /// When `name` was last written, and when it last changed; never, for a
    /// file the share was given.
    #[must_use]
    pub fn at(&self, name: &str) -> (u64, u64) {
        self.at.get(name).copied().unwrap_or_default()
    }
}

/// A `QUERY_DIRECTORY` request over `id`, matching `pattern`, for at most
/// `most` bytes of listing.
///
/// # Errors
/// Where `pattern` is longer than its length field says.
pub fn request(id: FileId, pattern: &str, most: u32) -> Result<Vec<u8>> {
    let name = codec::utf16::encode(pattern);
    let mut out = Vec::with_capacity(name.len().saturating_add(32));
    out.u16_le(33)
        .byte(FILE_DIRECTORY_INFORMATION)
        .byte(0)
        .u32_le(0);
    out.bytes(&id.0).u16_le(HEADER_SIZE + 32);
    out.u16_le(fitting(name.len(), "a pattern over its two-byte length")?);
    out.u32_le(most).bytes(&name);
    Ok(out)
}

/// The file id a query directory names, and the most bytes of entries its
/// answer may hold.
///
/// # Errors
/// Where the request is cut short.
pub fn asked(body: &[u8]) -> Result<(FileId, u32)> {
    let mut fields = Cursor::new(body);
    fields.skip(8)?;
    let id = FileId::take(&mut fields)?;
    fields.skip(4)?;
    Ok((id, fields.u32_le()?))
}

/// A `QUERY_DIRECTORY` response listing `files`, one without a stamp a
/// folder, each a `FileDirectoryInformation` entry aligned to eight bytes;
/// and how many of them it holds: as many as `room` bytes take, and never
/// none.
///
/// # Errors
/// Where an entry or the listing is longer than its length field says.
pub fn response(files: &[(String, Option<Stamp>)], room: usize) -> Result<(Vec<u8>, usize)> {
    let mut buffer = Vec::new();
    let mut given = 0usize;
    let mut entries = files.iter().peekable();
    while let Some((name, stamp)) = entries.next() {
        given = given.saturating_add(1);
        let encoded = codec::utf16::encode(name);
        let aligned = (ENTRY.checked_add(encoded.len()))
            .and_then(|length| length.checked_next_multiple_of(8))
            .ok_or_else(|| protocol_error("a directory entry past the address space"))?;
        // The entry after this one, where there is one and room for it.
        let followed = entries.peek().is_some_and(|(name, _)| {
            let after = codec::utf16::encode(name).len().saturating_add(ENTRY);
            let end = buffer.len().saturating_add(aligned).saturating_add(after);
            end <= room
        });
        let next = if followed { aligned } else { 0 };
        let attributes = if stamp.is_some() { NORMAL } else { FOLDER };
        let stamp = stamp.unwrap_or_default();
        buffer
            .u32_le(fitting(
                next,
                "a directory entry over its four-byte offset",
            )?)
            .u32_le(0);
        for time in stamp.times() {
            buffer.u64_le(time);
        }
        buffer
            .u64_le(stamp.length)
            .u64_le(stamp.length)
            .u32_le(attributes);
        buffer.u32_le(fitting(
            encoded.len(),
            "a file name over its four-byte length",
        )?);
        buffer.bytes(&encoded);
        if !followed {
            break;
        }
        // Every entry starts aligned, so zeros to the next eight are the
        // entry's own padding.
        buffer.resize(buffer.len().next_multiple_of(8), 0);
    }
    let mut out = Vec::with_capacity(buffer.len().saturating_add(8));
    out.u16_le(9).u16_le(HEADER_SIZE + 8);
    out.u32_le(fitting(
        buffer.len(),
        "a listing over its four-byte length",
    )?)
    .bytes(&buffer);
    Ok((out, given))
}

/// What a query directory response lists; an entry the one before points
/// past ends it.
///
/// # Errors
/// Where the fixed part is cut short or an entry's name runs past the
/// buffer.
pub fn names(body: &[u8]) -> Result<Page> {
    let mut fields = Cursor::new(body);
    fields.skip(2)?;
    let (offset, length) = (fields.u16_le()?, fields.u32_le()?);
    let mut entries = region(body, offset, length)?;
    let mut page = Page::default();
    while entries.len() >= ENTRY {
        let mut entry = Cursor::new(entries);
        let next = entry.u32_le()?;
        entry.skip(LAST_WRITE - 4)?;
        let (written, changed) = (entry.u64_le()?, Some(entry.u64_le()?));
        entry.skip(END_OF_FILE - LAST_WRITE - 16)?;
        let length = entry.u64_le()?;
        entry.skip(ATTRIBUTES - END_OF_FILE - 8)?;
        let folder = entry.u32_le()? & FOLDER != 0;
        entry.skip(NAME_LENGTH - ATTRIBUTES - 4)?;
        let name_length = entry.u32_le()? as usize;
        let name = (entry.take(name_length))
            .map_err(|e| protocol_error(format!("a directory entry's name: {e}")))?;
        let stamp = Stamp {
            length,
            written,
            changed,
        };
        page.entries = page.entries.saturating_add(1);
        if !folder {
            match codec::utf16::decode(name) {
                Ok(name) => page.files.push((name, stamp)),
                Err(_) => page.passed_over.push(codec::utf16::decode_lossy(name)),
            }
        }
        let rest = entries.get(next as usize..);
        match rest {
            Some(rest) if next != 0 => entries = rest,
            _ => break,
        }
    }
    Ok(page)
}

/// The status code of a status, named for a message.
#[must_use]
pub fn status_name(status: u32) -> &'static str {
    match status {
        wire::STATUS_SUCCESS => "success",
        wire::STATUS_LOGON_FAILURE => "the logon failed",
        wire::STATUS_BAD_NETWORK_NAME => "no such share",
        wire::STATUS_OBJECT_NAME_NOT_FOUND => "no such file",
        wire::STATUS_OBJECT_NAME_COLLISION => "the name is taken",
        wire::STATUS_END_OF_FILE => "the end of the file",
        wire::STATUS_NO_MORE_FILES => "no more files",
        wire::STATUS_ACCESS_DENIED => "access is denied",
        wire::STATUS_SHARING_VIOLATION => "another holds the file open",
        wire::STATUS_DELETE_PENDING => "the file is being removed",
        wire::STATUS_FILE_IS_A_DIRECTORY => "a folder, not a file",
        wire::STATUS_OBJECT_NAME_INVALID => "no name the share takes",
        _ => "an error",
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn a_directory_listing_carries_its_names_and_stamps_and_a_status_names_itself() {
        let handle = FileId::of(1);
        assert_eq!(
            asked(&request(handle, "*", 65536).expect("request")).expect("asked"),
            (handle, 65536)
        );
        let stamp = |length, written| Stamp {
            length,
            written,
            changed: Some(written + 1),
        };
        let listing = [
            ("a.edi".to_string(), Some(stamp(5, 7))),
            ("old".to_string(), None),
            ("b.bin".to_string(), Some(stamp(0, 9))),
        ];
        let (whole, given) = response(&listing, usize::MAX).expect("response");
        let page = names(&whole).expect("names");
        assert_eq!((given, page.entries), (3, 3));
        let files = [
            ("a.edi".to_string(), stamp(5, 7)),
            ("b.bin".to_string(), stamp(0, 9)),
        ];
        assert_eq!(page.files, files, "the folder is no file");
        let (part, given) = response(&listing, 100).expect("response");
        assert_eq!(given, 1, "as many as there is room for");
        assert_eq!(names(&part).expect("names").files, files[..1]);
        let (none, given) = response(&[], 100).expect("empty");
        assert_eq!((given, names(&none).expect("empty").entries), (0, 0));
        assert_eq!(status_name(wire::STATUS_BAD_NETWORK_NAME), "no such share");
    }

    /// An entry whose name runs past the buffer is refused; one the entry
    /// before points past ends the listing, as it did before 2026-12-09.
    #[test]
    fn when_a_file_was_written_is_said_from_the_epoch_and_nought_is_no_time() {
        let written = |written| Stamp {
            written,
            ..Stamp::default()
        };
        assert_eq!(written(0).modified(), None);
        // 1970-01-01 as a FILETIME (MS-DTYP section 2.3.3), and a tenth of a
        // microsecond after it.
        assert_eq!(written(116_444_736_000_000_001).modified(), Some(100));
    }

    #[test]
    fn an_entry_past_the_buffer_is_refused_and_a_next_past_it_ends_the_listing() {
        let stamp = Stamp {
            length: 1,
            written: 2,
            changed: Some(3),
        };
        let two = ["a", "b"].map(|name| (name.to_string(), Some(stamp)));
        let (mut response, _) = response(&two, usize::MAX).expect("response");
        // The first entry's next, at eight past the fixed part, far off.
        response[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        let one = [("a".to_string(), stamp)];
        assert_eq!(names(&response).expect("one").files, one);
        // Its name, at sixty-four past its start: a surrogate alone.
        response[72..74].copy_from_slice(&0xd800_u16.to_le_bytes());
        let page = names(&response).expect("passed over");
        assert_eq!(page.passed_over, ["\u{fffd}"]);
        assert_eq!((page.entries, page.files.len()), (1, 0));
        // The first entry's name length, at sixty past its start.
        response[68..72].copy_from_slice(&999_u32.to_le_bytes());
        assert_matches!(names(&response), Err(_), "a name past the buffer");
        assert_matches!(names(&[9, 0]), Err(_), "no fixed part");
    }

    #[test]
    fn a_file_written_again_is_written_later_even_at_once_and_a_rename_keeps_when() {
        let mut written = Written::default();
        written.touch("a.edi");
        let first = written.at("a.edi");
        assert!(i128::from(first.0) > filetime::AT_UNIX_EPOCH, "written now");
        written.touch("a.edi");
        let again = written.at("a.edi");
        assert!(again > first);
        written.rename("a.edi", "b.edi");
        assert_eq!(written.at("a.edi"), (0, 0));
        assert_eq!(written.at("b.edi").0, again.0, "written when it was");
        assert!(written.at("b.edi").1 > again.1, "and changed since");
        written.forget("b.edi");
        assert_eq!(written.at("b.edi"), (0, 0));
    }
}
