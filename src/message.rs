//! The SMB2 command bodies this transport speaks (MS-SMB2 section 2.2):
//! the request a client sends and the response a server answers, for the
//! ten commands that carry one file — negotiate and the control that
//! confirms it (`message/negotiation.rs`), session setup, tree connect, create, write, read, close, query directory, and set info,
//! which renames a sent file into place (`message/rename.rs`). The fixed
//! parts and their structure sizes, offsets and dispositions are the
//! specification's; a directory entry is carried in a simplified shape,
//! since this crate's own server is the only reader of it.
//!
//! A body is written with codec's writer and read off codec's cursor: a
//! field past the end is refused, and a length its field cannot say is
//! refused rather than cut to fit ([`fitting`]; since 2026-12-09).

mod negotiation;
mod opening;
mod rename;

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use transport::error::{Result, fitting};

use crate::directory::Stamp;
use crate::wire::{HEADER_SIZE, region};

pub use negotiation::{
    Agreed, Limits, Offer, SIGNING_ENABLED, SIGNING_REQUIRED, agreed, negotiate_request,
    negotiate_response, offered, validate_fields, validate_request, validate_response, validated,
};
use opening::{EVERYONE, READERS, TO_READ};
pub use opening::{open_beside, open_to_look, open_to_rename};
pub use rename::{rename_fields, rename_request, set_info_response};

/// `FILE_OPEN`: open an existing file.
pub const FILE_OPEN: u32 = 1;
/// `FILE_CREATE`: create it, refused where it is there.
pub const FILE_CREATE: u32 = 2;
/// `FILE_OVERWRITE_IF`: create it, or replace it if it is there.
pub const FILE_OVERWRITE_IF: u32 = 5;
/// `FILE_DIRECTORY_FILE`, a create option: open a directory.
pub const FILE_DIRECTORY: u32 = 0x0000_0001;
/// `FILE_DELETE_ON_CLOSE`, a create option: remove the file when it is
/// closed.
pub const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;

/// `DELETE`, `SYNCHRONIZE` and `FILE_READ_ATTRIBUTES`: what a file is removed
/// with.
const TO_REMOVE: u32 = 0x0011_0080;
/// `FILE_GENERIC_WRITE` and `FILE_READ_ATTRIBUTES`: what a new file is
/// written with.
const TO_WRITE: u32 = 0x0012_0196;

/// Where a `READ` response's data starts, counted from the header: its
/// one-byte `DataOffset`, past the header and the sixteen fixed bytes.
const READ_DATA_OFFSET: u8 = 64 + 16;

/// A sixteen-byte SMB2 file id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileId(pub [u8; 16]);

impl FileId {
    /// The persistent and volatile halves both set to `seed`, so a server
    /// hands out an id no open file shares.
    #[must_use]
    pub fn of(seed: u64) -> Self {
        let halves = u128::from(seed) | (u128::from(seed.rotate_left(32)) << 64);
        Self(halves.to_le_bytes())
    }

    /// The sixteen bytes next off `fields`.
    pub(crate) fn take(fields: &mut Cursor<'_>) -> Result<Self> {
        Ok(Self(fields.u128_le()?.to_le_bytes()))
    }
}

/// `SMB2_SESSION_FLAG_IS_GUEST` and `SMB2_SESSION_FLAG_IS_NULL`: the logon
/// holds as a guest or as nobody, and the session has no key to sign by.
pub const GUEST: u16 = 0x0001;
pub const ANONYMOUS: u16 = 0x0002;
/// `SMB2_SESSION_FLAG_ENCRYPT_DATA`: the server takes encrypted messages
/// alone.
pub const ENCRYPTED: u16 = 0x0004;

/// A `SESSION_SETUP` request carrying `token` as its security buffer, past
/// a fixed part of twenty-four bytes, `security` the mode the client
/// negotiated.
///
/// # Errors
/// Where `token` is longer than its length field says.
pub fn session_setup_request(token: &[u8], security: u8) -> Result<Vec<u8>> {
    let length: u16 = fitting(token.len(), "a security token over its two-byte length")?;
    let mut out = Vec::with_capacity(token.len().saturating_add(24));
    out.u16_le(25).byte(0).byte(security).u32_le(0).u32_le(0);
    out.u16_le(HEADER_SIZE + 24).u16_le(length).u64_le(0);
    out.bytes(token);
    Ok(out)
}

/// A `SESSION_SETUP` response carrying `token` as its security buffer, past
/// a fixed part of eight bytes, and the `flags` of the session.
///
/// # Errors
/// Where `token` is longer than its length field says.
pub fn session_setup_response(token: &[u8], flags: u16) -> Result<Vec<u8>> {
    let length: u16 = fitting(token.len(), "a security token over its two-byte length")?;
    let mut out = Vec::with_capacity(token.len().saturating_add(8));
    out.u16_le(9)
        .u16_le(flags)
        .u16_le(HEADER_SIZE + 8)
        .u16_le(length);
    out.bytes(token);
    Ok(out)
}

/// The flags of the session a `SESSION_SETUP` response sets up.
///
/// # Errors
/// Where the response is cut short.
pub fn session_flags(body: &[u8]) -> Result<u16> {
    let mut fields = Cursor::new(body);
    fields.skip(2)?;
    Ok(fields.u16_le()?)
}

/// The security buffer a session setup carries.
///
/// # Errors
/// Where the fixed part is cut short or the buffer runs past the message.
pub fn session_token(body: &[u8]) -> Result<&[u8]> {
    let mut fields = Cursor::new(body);
    // A response names its buffer at four, a request at twelve.
    let to_buffer = if fields.u16_le()? == 9 { 2 } else { 10 };
    fields.skip(to_buffer)?;
    let (offset, length) = (fields.u16_le()?, fields.u16_le()?);
    region(body, offset, length.into())
}

/// A `TREE_CONNECT` request for `path` — `\\server\share`.
///
/// # Errors
/// Where `path` is longer than its length field says.
pub fn tree_connect_request(path: &str) -> Result<Vec<u8>> {
    let name = codec::utf16::encode(path);
    let mut out = Vec::with_capacity(name.len().saturating_add(8));
    out.u16_le(9).u16_le(0).u16_le(HEADER_SIZE + 8);
    out.u16_le(fitting(
        name.len(),
        "a share's path over its two-byte length",
    )?)
    .bytes(&name);
    Ok(out)
}

/// The path a tree connect names.
///
/// # Errors
/// Where the path runs past the message.
pub fn tree_connect_path(body: &[u8]) -> Result<String> {
    let mut fields = Cursor::new(body);
    fields.skip(4)?;
    let (offset, length) = (fields.u16_le()?, fields.u16_le()?);
    Ok(codec::utf16::decode_lossy(region(
        body,
        offset,
        length.into(),
    )?))
}

/// A `TREE_CONNECT` response for a disk share.
#[must_use]
pub fn tree_connect_response() -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.u16_le(16).byte(1).byte(0).u32_le(0).u32_le(0x001F_01FF);
    out
}

/// A `CREATE` request for `name` with `disposition` and `options`.
///
/// # Errors
/// Where `name` is longer than its length field says.
pub fn create_request(name: &str, disposition: u32, options: u32) -> Result<Vec<u8>> {
    // What each act needs and no more, so a user granted only that has it.
    let (access, sharing) = if options & FILE_DELETE_ON_CLOSE != 0 {
        (TO_REMOVE, EVERYONE)
    } else if options & FILE_DIRECTORY != 0 {
        (TO_READ, EVERYONE)
    } else if disposition == FILE_OPEN {
        // A receive opens for read and shares only reads: a producer must
        // close its writer before the consumer can take the file.
        (TO_READ, READERS)
    } else {
        (TO_WRITE, EVERYONE)
    };
    create(name, (access, sharing), (disposition, options))
}

/// A `CREATE` request asking `access` and sharing the file as `sharing`
/// says.
fn create(
    name: &str,
    (access, sharing): (u32, u32),
    (disposition, options): (u32, u32),
) -> Result<Vec<u8>> {
    let encoded = codec::utf16::encode(name);
    let mut out = Vec::with_capacity(encoded.len().saturating_add(56));
    out.u16_le(57).byte(0).byte(0).u32_le(2).u64_le(0).u64_le(0);
    // Access, attributes, sharing, then what to do and how.
    out.u32_le(access).u32_le(0x0000_0080).u32_le(sharing);
    out.u32_le(disposition)
        .u32_le(options)
        .u16_le(HEADER_SIZE + 56);
    out.u16_le(fitting(
        encoded.len(),
        "a file name over its two-byte length",
    )?);
    out.u32_le(0).u32_le(0).bytes(&encoded);
    Ok(out)
}

/// The name, disposition and options a create names.
///
/// # Errors
/// Where the fixed part is cut short or the name runs past the message.
pub fn create_fields(body: &[u8]) -> Result<(String, u32, u32)> {
    let mut fields = Cursor::new(body);
    fields.skip(36)?;
    let (disposition, options) = (fields.u32_le()?, fields.u32_le()?);
    let (offset, length) = (fields.u16_le()?, fields.u16_le()?);
    let name = codec::utf16::decode_lossy(region(body, offset, length.into())?);
    Ok((name, disposition, options))
}

/// A `CREATE` response handing out `id` for a file of `stamp`.
#[must_use]
pub fn create_response(id: FileId, stamp: Stamp) -> Vec<u8> {
    let mut out = Vec::with_capacity(80);
    out.u16_le(89).byte(0).byte(0).u32_le(1);
    for time in stamp.times() {
        out.u64_le(time);
    }
    out.u64_le(stamp.length)
        .u64_le(stamp.length)
        .u32_le(0x0000_0080);
    out.u32_le(0).bytes(&id.0);
    out
}

/// The file id a create response handed out, and the file's stamp.
///
/// # Errors
/// Where the response is cut short.
pub fn created(body: &[u8]) -> Result<(FileId, Stamp)> {
    let mut fields = Cursor::new(body);
    // The fixed part and when it was created and read last.
    fields.skip(24)?;
    let (written, changed) = (fields.u64_le()?, Some(fields.u64_le()?));
    // What it is allocated.
    fields.skip(8)?;
    let length = fields.u64_le()?;
    // The attributes and the reserved word.
    fields.skip(8)?;
    let stamp = Stamp {
        length,
        written,
        changed,
    };
    Ok((FileId::take(&mut fields)?, stamp))
}

/// A `WRITE` request putting `data` at `offset` of `id`.
///
/// # Errors
/// Where `data` is longer than its length field says.
pub fn write_request(id: FileId, offset: u64, data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len().saturating_add(48));
    out.u16_le(49).u16_le(HEADER_SIZE + 48);
    out.u32_le(fitting(data.len(), "a write over its four-byte length")?)
        .u64_le(offset);
    out.bytes(&id.0)
        .u32_le(0)
        .u32_le(0)
        .u16_le(0)
        .u16_le(0)
        .u32_le(0);
    out.bytes(data);
    Ok(out)
}

/// The file id, offset and data a write carries, the data borrowed from
/// `body`.
///
/// # Errors
/// Where the fixed part is cut short or the data runs past the message.
pub fn write_fields(body: &[u8]) -> Result<(FileId, u64, &[u8])> {
    let mut fields = Cursor::new(body);
    fields.skip(2)?;
    let (data_offset, length) = (fields.u16_le()?, fields.u32_le()?);
    let offset = fields.u64_le()?;
    let id = FileId::take(&mut fields)?;
    Ok((id, offset, region(body, data_offset, length)?))
}

/// A `WRITE` response reporting `count` bytes written.
#[must_use]
pub fn write_response(count: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.u16_le(17).u16_le(0).u32_le(count).u32_le(0).u32_le(0);
    out
}

/// The count a write response reports.
///
/// # Errors
/// Where the response is cut short.
pub fn written(body: &[u8]) -> Result<u32> {
    let mut fields = Cursor::new(body);
    fields.skip(4)?;
    Ok(fields.u32_le()?)
}

/// A `READ` request for `length` bytes at `offset` of `id`.
#[must_use]
pub fn read_request(id: FileId, offset: u64, length: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    out.u16_le(49).byte(0).byte(0).u32_le(length).u64_le(offset);
    out.bytes(&id.0)
        .u32_le(0)
        .u32_le(0)
        .u32_le(0)
        .u16_le(0)
        .u16_le(0);
    out
}

/// The file id, offset and length a read asks for.
///
/// # Errors
/// Where the request is cut short.
pub fn read_fields(body: &[u8]) -> Result<(FileId, u64, u32)> {
    let mut fields = Cursor::new(body);
    fields.skip(4)?;
    let (length, offset) = (fields.u32_le()?, fields.u64_le()?);
    Ok((FileId::take(&mut fields)?, offset, length))
}

/// A `READ` response carrying `data`.
///
/// # Errors
/// Where `data` is longer than its length field says.
pub fn read_response(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len().saturating_add(16));
    out.u16_le(17).byte(READ_DATA_OFFSET).byte(0);
    out.u32_le(fitting(data.len(), "a read over its four-byte length")?)
        .u32_le(0)
        .u32_le(0);
    out.bytes(data);
    Ok(out)
}

/// The data a read response carries.
///
/// # Errors
/// Where the fixed part is cut short or the data runs past the message.
pub fn read_data(body: &[u8]) -> Result<Vec<u8>> {
    let mut fields = Cursor::new(body);
    fields.skip(2)?;
    let offset = fields.byte()?;
    fields.skip(1)?;
    Ok(region(body, offset.into(), fields.u32_le()?)?.to_vec())
}

/// A `CLOSE` request for `id`.
#[must_use]
pub fn close_request(id: FileId) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.u16_le(24).u16_le(0).u32_le(0).bytes(&id.0);
    out
}

/// The file id a close names.
///
/// # Errors
/// Where the request is cut short.
pub fn close_id(body: &[u8]) -> Result<FileId> {
    let mut fields = Cursor::new(body);
    fields.skip(8)?;
    FileId::take(&mut fields)
}

/// A `CLOSE` response.
#[must_use]
pub fn close_response() -> Vec<u8> {
    let mut out = Vec::with_capacity(60);
    out.u16_le(60).bytes(&[0; 58]);
    out
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::wire::{CLOSE, CREATE, Message, READ, WRITE};

    /// As MS-SMB2 lays each out, not only as this crate's own far end reads
    /// it: one byte of
    /// a variable part where a request carries none of it.
    #[test]
    fn a_request_is_laid_out_as_a_server_checks_it() {
        let id = FileId::of(1);
        for (command, body) in [
            (
                CREATE,
                create_request("", FILE_OPEN, FILE_DIRECTORY).expect("root"),
            ),
            (READ, read_request(id, 0, 1)),
            (WRITE, write_request(id, 0, b"").expect("empty")),
        ] {
            let said = u16::from_le_bytes([body[0], body[1]]);
            let sent = Message::request(command, 1, body);
            assert_eq!(sent.body.len(), usize::from(said), "{command:#06x}");
        }
        let close = Message::request(CLOSE, 1, close_request(id));
        assert_eq!(close.body.len(), 24, "none due");
    }

    #[test]
    fn a_session_setup_and_a_tree_connect_carry_their_out_of_line_fields() {
        let token = b"NTLMSSP\0token";
        assert_eq!(
            session_token(&session_setup_request(token, 3).expect("req")).expect("req"),
            token
        );
        assert_eq!(
            session_token(&session_setup_response(token, GUEST).expect("resp")).expect("resp"),
            token
        );
        let path = r"\\server\share";
        assert_eq!(
            tree_connect_path(&tree_connect_request(path).expect("path")).expect("path"),
            path
        );
    }

    #[test]
    fn a_create_write_read_and_close_round_trip_their_ids_and_bytes() {
        let request = create_request("orders.edi", FILE_OPEN, FILE_DELETE_ON_CLOSE);
        let (name, disp, options) = create_fields(&request.expect("request")).expect("create");
        assert_eq!(
            (name.as_str(), disp, options),
            ("orders.edi", FILE_OPEN, FILE_DELETE_ON_CLOSE)
        );
        let id = FileId::of(42);
        let stamp = Stamp {
            length: 7,
            written: 9,
            changed: Some(11),
        };
        let opened = created(&create_response(id, stamp)).expect("created");
        assert_eq!(opened, (id, stamp));
        let opened = open_to_rename("orders.edi").expect("request");
        let (name, disp, _) = create_fields(&opened).expect("create");
        assert_eq!((name.as_str(), disp), ("orders.edi", FILE_OPEN));
        let request = write_request(id, 8, b"\0\xff").expect("request");
        let (wid, off, data) = write_fields(&request).expect("write");
        assert_eq!((wid, off, data), (id, 8, &b"\0\xff"[..]));
        assert_eq!(written(&write_response(2)).expect("count"), 2);
        let (rid, roff, rlen) = read_fields(&read_request(id, 0, 16)).expect("read");
        assert_eq!((rid, roff, rlen), (id, 0, 16));
        let response = read_response(b"data").expect("response");
        assert_eq!(read_data(&response).expect("data"), b"data");
        assert_eq!(close_id(&close_request(id)).expect("close"), id);
    }

    /// A rename carries its file id, its new name in UTF-16 and whether it
    /// replaces; a `SET_INFO` that sets anything else is refused.
    #[test]
    fn a_rename_round_trips_its_id_name_and_replacing() {
        let id = FileId::of(7);
        let request = rename_request(id, "in\\order.edi", true).expect("request");
        assert_eq!(
            rename_fields(&request).expect("rename"),
            (id, "in\\order.edi".to_string(), true)
        );
        let kept = rename_request(id, "1.edi", false).expect("request");
        assert!(
            !rename_fields(&kept).expect("kept").2,
            "not over a file lying there"
        );
        let mut other = request;
        other[3] = 4;
        assert_matches!(rename_fields(&other), Err(_), "FileBasicInformation");
        assert_eq!(set_info_response(), [2, 0]);
    }

    /// Until 2026-12-09 a field past the end of a body read as zero, and a
    /// name longer than its length field said was cut to fit; both are
    /// refused.
    #[test]
    fn a_body_cut_short_and_a_name_its_field_cannot_say_are_refused() {
        assert_matches!(written(&[17, 0]), Err(_), "a write response cut short");
        assert_matches!(created(&[0; 60]), Err(_), "a create response with no id");
        assert_matches!(read_data(&[17]), Err(_), "a read response cut short");
        assert_matches!(session_token(&[]), Err(_), "no fixed part");
        let long = "x".repeat(40_000);
        let refused = create_request(&long, FILE_CREATE, 0).expect_err("over a u16");
        assert!(
            refused
                .message
                .contains("a file name over its two-byte length: 80000"),
            "{refused}"
        );
        assert_matches!(tree_connect_request(&long), Err(_));
        assert_matches!(
            session_setup_request(long.as_bytes(), 1),
            Ok(_),
            "40000 bytes fit"
        );
    }
}
