//! The `SET_INFO` that renames a sent file into place (MS-SMB2 section
//! 2.2.39): its request, what a server reads off it, and its response.

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use transport::error::{Result, fitting, protocol_error};

use super::FileId;
use crate::wire::{HEADER_SIZE, region};

/// What a rename's `SET_INFO` sets: `SMB2_0_INFO_FILE` and
/// `FileRenameInformation`.
const RENAME: [u8; 2] = [1, 10];

/// A `SET_INFO` request renaming `id` to `target`, a name from the share's
/// root, over a file lying there where `replace` says: the
/// `FILE_RENAME_INFORMATION_TYPE_2` of MS-FSCC section 2.4.37.2.
///
/// # Errors
/// Where `target` is longer than its length field says.
pub fn rename_request(id: FileId, target: &str, replace: bool) -> Result<Vec<u8>> {
    let name = codec::utf16::encode(target);
    let mut out = Vec::with_capacity(name.len().saturating_add(52));
    out.u16_le(33).bytes(&RENAME);
    let information = name.len().saturating_add(20);
    out.u32_le(fitting(information, "a rename over its four-byte length")?);
    out.u16_le(HEADER_SIZE + 32)
        .u16_le(0)
        .u32_le(0)
        .bytes(&id.0);
    // ReplaceIfExists, seven reserved bytes and no root directory.
    out.byte(u8::from(replace)).bytes(&[0; 15]);
    out.u32_le(fitting(name.len(), "a new name over its four-byte length")?)
        .bytes(&name);
    Ok(out)
}

/// The file id a rename names, the name it is renamed to, and whether it
/// replaces a file lying there.
///
/// # Errors
/// Where the `SET_INFO` sets anything but a rename, or is cut short.
pub fn rename_fields(body: &[u8]) -> Result<(FileId, String, bool)> {
    if body.get(2..4) != Some(&RENAME[..]) {
        return Err(protocol_error("a SET_INFO that is no rename"));
    }
    let mut fields = Cursor::new(body);
    fields.skip(4)?;
    let (length, offset) = (fields.u32_le()?, fields.u16_le()?);
    // The reserved word and the additional information.
    fields.skip(6)?;
    let id = FileId::take(&mut fields)?;
    let mut information = Cursor::new(region(body, offset, length)?);
    let replace = information.byte()? != 0;
    information.skip(15)?;
    let length = information.u32_le()? as usize;
    let name = (information.take(length))
        .map_err(|e| protocol_error(format!("the new name in a rename: {e}")))?;
    Ok((id, codec::utf16::decode_lossy(name), replace))
}

/// A `SET_INFO` response.
#[must_use]
pub fn set_info_response() -> Vec<u8> {
    vec![2, 0]
}
