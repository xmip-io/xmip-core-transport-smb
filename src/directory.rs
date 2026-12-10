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
/// Where an entry's `LastWriteTime`, `EndOfFile` and name length lie.
const LAST_WRITE: usize = 24;
const END_OF_FILE: usize = 40;
const NAME_LENGTH: usize = 60;

/// What says a listed file is unchanged: its length and when it was last
/// written, a `FILETIME`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub length: u64,
    pub written: u64,
}

/// A listed file's name and stamp.
pub type Listed = (String, Stamp);

/// When each file on a far end's share was last written, as a `FILETIME`,
/// each write after the one before it, so a file written again lists as
/// changed however soon.
#[derive(Debug, Default)]
pub struct Written {
    at: BTreeMap<String, u64>,
    newest: u64,
}

impl Written {
    /// Note `name` written now, a `FILETIME` (`codec::filetime`).
    pub fn touch(&mut self, name: &str) {
        let now = filetime::from_unix_nanos(SystemClock.unix_timestamp_nanos().max(0));
        let newest = u64::try_from(now)
            .unwrap_or(u64::MAX)
            .max(self.newest.saturating_add(1));
        self.newest = newest;
        // The name made owned only the first time it is written.
        if let Some(at) = self.at.get_mut(name) {
            *at = newest;
        } else {
            self.at.insert(name.to_owned(), newest);
        }
    }

    /// Forget `name`, removed.
    pub fn forget(&mut self, name: &str) {
        self.at.remove(name);
    }

    /// When `name` was last written; never, for a file the share was given.
    #[must_use]
    pub fn at(&self, name: &str) -> u64 {
        self.at.get(name).copied().unwrap_or(0)
    }
}

/// A `QUERY_DIRECTORY` request over `id`, matching `pattern`.
///
/// # Errors
/// Where `pattern` is longer than its length field says.
pub fn request(id: FileId, pattern: &str) -> Result<Vec<u8>> {
    let name = codec::utf16::encode(pattern);
    let mut out = Vec::with_capacity(name.len().saturating_add(32));
    out.u16_le(33)
        .byte(FILE_DIRECTORY_INFORMATION)
        .byte(0)
        .u32_le(0);
    out.bytes(&id.0).u16_le(HEADER_SIZE + 32);
    out.u16_le(fitting(name.len(), "a pattern over its two-byte length")?);
    out.u32_le(0x0001_0000).bytes(&name);
    Ok(out)
}

/// The file id a query directory names.
///
/// # Errors
/// Where the request is cut short.
pub fn id(body: &[u8]) -> Result<FileId> {
    let mut fields = Cursor::new(body);
    fields.skip(8)?;
    FileId::take(&mut fields)
}

/// A `QUERY_DIRECTORY` response listing `files`, each a
/// `FileDirectoryInformation` entry aligned to eight bytes.
///
/// # Errors
/// Where an entry or the listing is longer than its length field says.
pub fn response(files: &[Listed]) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    let mut entries = files.iter().peekable();
    while let Some((name, stamp)) = entries.next() {
        let encoded = codec::utf16::encode(name);
        let aligned = (ENTRY.checked_add(encoded.len()))
            .and_then(|length| length.checked_next_multiple_of(8))
            .ok_or_else(|| protocol_error("a directory entry past the address space"))?;
        let next = if entries.peek().is_some() { aligned } else { 0 };
        buffer
            .u32_le(fitting(
                next,
                "a directory entry over its four-byte offset",
            )?)
            .u32_le(0);
        // Created, accessed, written and changed: written is what is kept.
        for time in [stamp.written; 4] {
            buffer.u64_le(time);
        }
        buffer
            .u64_le(stamp.length)
            .u64_le(stamp.length)
            .u32_le(0x80);
        buffer.u32_le(fitting(
            encoded.len(),
            "a file name over its four-byte length",
        )?);
        buffer.bytes(&encoded);
        if next != 0 {
            // Every entry starts aligned, so zeros to the next eight are
            // the entry's own padding.
            buffer.resize(buffer.len().next_multiple_of(8), 0);
        }
    }
    let mut out = Vec::with_capacity(buffer.len().saturating_add(8));
    out.u16_le(9).u16_le(HEADER_SIZE + 8);
    out.u32_le(fitting(
        buffer.len(),
        "a listing over its four-byte length",
    )?)
    .bytes(&buffer);
    Ok(out)
}

/// The files a query directory response lists, each with its stamp; an
/// entry the one before points past ends the listing.
///
/// # Errors
/// Where the fixed part is cut short or an entry's name runs past the
/// buffer.
pub fn names(body: &[u8]) -> Result<Vec<Listed>> {
    let mut fields = Cursor::new(body);
    fields.skip(2)?;
    let (offset, length) = (fields.u16_le()?, fields.u32_le()?);
    let mut entries = region(body, offset, length)?;
    let mut listed = Vec::new();
    while entries.len() >= ENTRY {
        let mut entry = Cursor::new(entries);
        let next = entry.u32_le()?;
        entry.skip(LAST_WRITE - 4)?;
        let written = entry.u64_le()?;
        entry.skip(END_OF_FILE - LAST_WRITE - 8)?;
        let length = entry.u64_le()?;
        entry.skip(NAME_LENGTH - END_OF_FILE - 8)?;
        let name_length = entry.u32_le()? as usize;
        let name = (entry.take(name_length))
            .map_err(|e| protocol_error(format!("a directory entry's name: {e}")))?;
        listed.push((codec::utf16::decode_lossy(name), Stamp { length, written }));
        let rest = entries.get(next as usize..);
        match rest {
            Some(rest) if next != 0 => entries = rest,
            _ => break,
        }
    }
    Ok(listed)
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
            id(&request(handle, "*").expect("request")).expect("id"),
            handle
        );
        let stamp = |length, written| Stamp { length, written };
        let listing = vec![
            ("a.edi".to_string(), stamp(5, 7)),
            ("b.bin".to_string(), stamp(0, 9)),
        ];
        let response = response(&listing).expect("response");
        assert_eq!(names(&response).expect("names"), listing);
        assert_eq!(
            names(&super::response(&[]).expect("empty")).expect("empty"),
            [] as [(String, Stamp); 0]
        );
        assert_eq!(status_name(wire::STATUS_BAD_NETWORK_NAME), "no such share");
    }

    /// An entry whose name runs past the buffer is refused; one the entry
    /// before points past ends the listing, as it did before 2026-12-09.
    #[test]
    fn an_entry_past_the_buffer_is_refused_and_a_next_past_it_ends_the_listing() {
        let stamp = Stamp {
            length: 1,
            written: 2,
        };
        let two = [("a".to_string(), stamp), ("b".to_string(), stamp)];
        let mut response = response(&two).expect("response");
        // The first entry's next, at eight past the fixed part, far off.
        response[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(names(&response).expect("one"), [two[0].clone()]);
        // The first entry's name length, at sixty past its start.
        response[68..72].copy_from_slice(&999_u32.to_le_bytes());
        assert_matches!(names(&response), Err(_), "a name past the buffer");
        assert_matches!(names(&[9, 0]), Err(_), "no fixed part");
    }

    #[test]
    fn a_file_written_again_is_written_later_even_at_once() {
        let mut written = Written::default();
        written.touch("a.edi");
        let first = written.at("a.edi");
        assert!(i128::from(first) > filetime::AT_UNIX_EPOCH, "written now");
        written.touch("a.edi");
        assert!(written.at("a.edi") > first);
        written.forget("a.edi");
        assert_eq!(written.at("a.edi"), 0);
    }
}
