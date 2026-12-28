//! What a file already on the share is opened for beside being read (MS-SMB2
//! section 2.2.13): to be renamed, to be asked its stamp, and to be read
//! while its writer holds it. Each names a file, so a folder of the name is
//! refused.

use transport::error::Result;

use super::{FILE_OPEN, create};

/// `FILE_NON_DIRECTORY_FILE`, a create option: no folder.
const A_FILE: u32 = 0x0000_0040;

/// `DELETE`, `SYNCHRONIZE` and `FILE_READ_ATTRIBUTES`: what a server asks of
/// a handle a file is renamed through.
const TO_RENAME: u32 = 0x0011_0080;

/// `SYNCHRONIZE` and `FILE_READ_ATTRIBUTES`: what no other's open conflicts
/// with.
const TO_LOOK: u32 = 0x0010_0080;

/// `FILE_GENERIC_READ`.
pub(super) const TO_READ: u32 = 0x0012_0089;

/// `FILE_SHARE_READ`: refused while another holds it open to write, and
/// none opens it so meanwhile.
pub(super) const READERS: u32 = 1;

/// Shared with every open there is.
pub(super) const EVERYONE: u32 = 7;

/// A `CREATE` request opening `name` to rename it.
///
/// # Errors
/// Where `name` is longer than its length field says.
pub fn open_to_rename(name: &str) -> Result<Vec<u8>> {
    create(name, (TO_RENAME, READERS), (FILE_OPEN, A_FILE))
}

/// A `CREATE` request opening `name` for the stamp its answer carries.
///
/// # Errors
/// Where `name` is longer than its length field says.
pub fn open_to_look(name: &str) -> Result<Vec<u8>> {
    create(name, (TO_LOOK, EVERYONE), (FILE_OPEN, A_FILE))
}

/// A `CREATE` request opening `name` to read it, whoever holds it.
///
/// # Errors
/// Where `name` is longer than its length field says.
pub fn open_beside(name: &str) -> Result<Vec<u8>> {
    create(name, (TO_READ, EVERYONE), (FILE_OPEN, A_FILE))
}
