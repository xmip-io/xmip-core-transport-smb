//! A file opened to be compared and then removed (MS-SMB2 sections 2.2.13
//! and 2.2.39): the `CREATE` that opens it, and the `SET_INFO` that has it
//! removed as it is closed.

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use transport::error::Result;

use super::{FILE_OPEN, FileId, create};
use crate::wire::HEADER_SIZE;

/// What a removal's `SET_INFO` sets: `SMB2_0_INFO_FILE` and
/// `FileDispositionInformation` (MS-FSCC section 2.4.11).
const DISPOSITION: [u8; 2] = [1, 13];

/// `DELETE`, `SYNCHRONIZE` and `FILE_READ_ATTRIBUTES`.
const TO_REMOVE: u32 = 0x0011_0080;

/// `FILE_SHARE_READ`: no other writes, renames or removes it meanwhile.
const READERS: u32 = 1;

/// A `CREATE` request opening `name`, a file there already, to remove it.
///
/// # Errors
/// Where `name` is longer than its length field says.
pub fn open_to_remove(name: &str) -> Result<Vec<u8>> {
    create(name, (TO_REMOVE, READERS), (FILE_OPEN, 0))
}

/// A `SET_INFO` request that has `id` removed as it is closed.
#[must_use]
pub fn removal_request(id: FileId) -> Vec<u8> {
    let mut out = Vec::with_capacity(33);
    out.u16_le(33).bytes(&DISPOSITION).u32_le(1);
    out.u16_le(HEADER_SIZE + 32)
        .u16_le(0)
        .u32_le(0)
        .bytes(&id.0);
    // DeletePending.
    out.byte(1);
    out
}

/// The file id a `SET_INFO` has removed, `None` where it sets anything else.
///
/// # Errors
/// Where it is cut short.
pub fn removal_id(body: &[u8]) -> Result<Option<FileId>> {
    if body.get(2..4) != Some(&DISPOSITION[..]) {
        return Ok(None);
    }
    let mut fields = Cursor::new(body);
    fields.skip(16)?;
    FileId::take(&mut fields).map(Some)
}
