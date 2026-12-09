//! The SMB2 packet header (MS-SMB2 section 2.2.1) and the way it crosses
//! TCP: a four-byte length a direct-TCP session prefixes each message
//! with, then the sixty-four-byte synchronous header — the `\xFESMB`
//! signature, the command, the message id, the tree and session ids, and
//! the status a response carries. Signing is not done here: with the
//! signature field left zero a server that does not require signing takes
//! the message, and the HMAC-SHA256 a server that does is the identity
//! capability's (ADR-0044). Nothing here knows a command's body.
//!
//! Fields are written with codec's writer and read off codec's cursor, a
//! field past the end refused, never read as zero (since 2026-12-09).

use std::io::{Read, Write};

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use transport::error::{Result, classify, protocol_error};

/// The four bytes that open every SMB2 message.
pub const SIGNATURE: [u8; 4] = [0xFE, b'S', b'M', b'B'];
/// The fixed size of the synchronous header: its `StructureSize`, and
/// where every offset a body names counts from.
pub const HEADER_SIZE: u16 = 64;
/// [`HEADER_SIZE`] as a length.
pub const HEADER: usize = HEADER_SIZE as usize;
/// `SMB2_FLAGS_SERVER_TO_REDIR`: this message is a response.
const FLAGS_RESPONSE: u32 = 0x0000_0001;
/// The largest message the direct-TCP transport's three-byte length can
/// say (MS-SMB2 section 2.1): the protocol's own ceiling.
pub const MAX_MESSAGE: usize = 0x00FF_FFFF;

/// `SMB2 NEGOTIATE`.
pub const NEGOTIATE: u16 = 0x0000;
/// `SMB2 SESSION_SETUP`.
pub const SESSION_SETUP: u16 = 0x0001;
/// `SMB2 LOGOFF`.
pub const LOGOFF: u16 = 0x0002;
/// `SMB2 TREE_CONNECT`.
pub const TREE_CONNECT: u16 = 0x0003;
/// `SMB2 TREE_DISCONNECT`.
pub const TREE_DISCONNECT: u16 = 0x0004;
/// `SMB2 CREATE`.
pub const CREATE: u16 = 0x0005;
/// `SMB2 CLOSE`.
pub const CLOSE: u16 = 0x0006;
/// `SMB2 READ`.
pub const READ: u16 = 0x0008;
/// `SMB2 WRITE`.
pub const WRITE: u16 = 0x0009;
/// `SMB2 QUERY_DIRECTORY`.
pub const QUERY_DIRECTORY: u16 = 0x000E;
/// `SMB2 SET_INFO`, which renames a file.
pub const SET_INFO: u16 = 0x0011;

/// `STATUS_SUCCESS`.
pub const STATUS_SUCCESS: u32 = 0x0000_0000;
/// `STATUS_MORE_PROCESSING_REQUIRED`, the challenge step of a session
/// setup.
pub const STATUS_MORE_PROCESSING: u32 = 0xC000_0016;
/// `STATUS_NO_MORE_FILES`, the end of a directory listing.
pub const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
/// `STATUS_LOGON_FAILURE`.
pub const STATUS_LOGON_FAILURE: u32 = 0xC000_006D;
/// `STATUS_OBJECT_NAME_NOT_FOUND`.
pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
/// `STATUS_OBJECT_NAME_COLLISION`, a name that is already there.
pub const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
/// `STATUS_BAD_NETWORK_NAME`, no such share.
pub const STATUS_BAD_NETWORK_NAME: u32 = 0xC000_00CC;
/// `STATUS_END_OF_FILE`.
pub const STATUS_END_OF_FILE: u32 = 0xC000_0011;

/// One SMB2 message: the header fields a session cares about, and the
/// body past the header.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::struct_field_names,
    reason = "`message_id` is the header's own MessageId (MS-SMB2 2.2.1.2)"
)]
pub struct Message {
    pub command: u16,
    pub status: u32,
    pub flags: u32,
    pub message_id: u64,
    pub tree_id: u32,
    pub session_id: u64,
    pub body: Vec<u8>,
}

impl Message {
    /// A request of `command`.
    #[must_use]
    pub fn request(command: u16, message_id: u64, body: Vec<u8>) -> Self {
        Self {
            command,
            status: STATUS_SUCCESS,
            flags: 0,
            message_id,
            tree_id: 0,
            session_id: 0,
            body,
        }
    }

    /// The answer to this request: same command and ids, the response
    /// flag, `status`, and `body`.
    #[must_use]
    pub fn respond(&self, status: u32, body: Vec<u8>) -> Self {
        Self {
            command: self.command,
            status,
            flags: FLAGS_RESPONSE,
            message_id: self.message_id,
            tree_id: self.tree_id,
            session_id: self.session_id,
            body,
        }
    }

    /// True where this is a response.
    #[must_use]
    pub const fn is_response(&self) -> bool {
        self.flags & FLAGS_RESPONSE != 0
    }

    /// The bytes of this message: the four-byte direct-TCP length, the
    /// header, the body.
    ///
    /// # Errors
    /// Where the message is over [`MAX_MESSAGE`], more than the length
    /// says. Until 2026-12-09 that length was cut to fit, and the peer read
    /// another message's bytes as this one's.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        // A body past the address space is past the ceiling, and refused.
        let length = HEADER.saturating_add(self.body.len());
        let said = u32::try_from(length)
            .ok()
            .filter(|_| length <= MAX_MESSAGE)
            .ok_or_else(|| {
                protocol_error(format!(
                    "an SMB2 message of {length} bytes, over the {MAX_MESSAGE} its length says"
                ))
            })?;
        let mut out = Vec::with_capacity(length.saturating_add(4));
        out.u32_be(said).bytes(&SIGNATURE).u16_le(HEADER_SIZE);
        // The credit charge, then the status and the command.
        out.u16_le(0).u32_le(self.status).u16_le(self.command);
        // One credit asked for, the flags, no next command.
        out.u16_le(1).u32_le(self.flags).u32_le(0);
        // The message id, the reserved process id, the tree and session.
        out.u64_le(self.message_id).u32_le(0).u32_le(self.tree_id);
        out.u64_le(self.session_id)
            .bytes(&[0; 16])
            .bytes(&self.body);
        Ok(out)
    }

    /// Write this message and flush.
    ///
    /// # Errors
    /// Where the message is over [`MAX_MESSAGE`], or the connection broke.
    pub fn write(&self, writer: &mut impl Write) -> Result<()> {
        writer
            .write_all(&self.to_bytes()?)
            .and_then(|()| writer.flush())
            .map_err(|e| classify("writing a message", &e))
    }

    /// Read one message; `None` where the connection closed cleanly before
    /// one began.
    ///
    /// # Errors
    /// Where the connection broke, the message is not SMB2, or it is over
    /// [`MAX_MESSAGE`].
    pub fn read(reader: &mut impl Read) -> Result<Option<Self>> {
        let Some(length) = net::read::header::<4>(reader, "a message length")? else {
            return Ok(None);
        };
        // Three bytes say at most MAX_MESSAGE; a message under its header
        // is refused.
        let length = (u32::from_be_bytes(length) & 0x00FF_FFFF) as usize;
        let Some(body_length) = length.checked_sub(HEADER) else {
            return Err(protocol_error(format!("an SMB2 message of {length} bytes")));
        };
        // The header on the stack, the body in its own buffer: nothing is
        // copied out of one into the other.
        let mut raw = [0u8; HEADER];
        let mut body = vec![0u8; body_length];
        reader
            .read_exact(&mut raw)
            .and_then(|()| reader.read_exact(&mut body))
            .map_err(|e| classify("reading a message", &e))?;
        let mut header = Cursor::new(&raw);
        if header.take(SIGNATURE.len())? != SIGNATURE {
            return Err(protocol_error("a message without the SMB2 signature"));
        }
        // The structure size and the credit charge.
        header.skip(4)?;
        let (status, command) = (header.u32_le()?, header.u16_le()?);
        // The credits granted, then the flags and the next command.
        header.skip(2)?;
        let flags = header.u32_le()?;
        header.skip(4)?;
        let message_id = header.u64_le()?;
        // The reserved process id.
        header.skip(4)?;
        let (tree_id, session_id) = (header.u32_le()?, header.u64_le()?);
        Ok(Some(Self {
            command,
            status,
            flags,
            message_id,
            tree_id,
            session_id,
            body,
        }))
    }

    /// Read one message, which must be there.
    ///
    /// # Errors
    /// As [`Message::read`], and where the connection closed.
    pub fn expect(reader: &mut impl Read) -> Result<Self> {
        Self::read(reader)?.ok_or_else(|| protocol_error("the peer closed the connection"))
    }
}

/// `length` as the field of `T` that says it — a `u16` or `u32` length or
/// offset — refused where it does not fit: never cut to the field's
/// largest, which says less than follows.
///
/// # Errors
/// Where `length` is over what `T` holds.
#[expect(
    clippy::map_err_ignore,
    reason = "a TryFromIntError says only that the length did not fit, which the message says \
              with the length"
)]
pub fn counted<T: TryFrom<usize>>(length: usize, what: &str) -> Result<T> {
    T::try_from(length).map_err(|_| {
        protocol_error(format!(
            "{what} of {length} bytes, longer than its length field says"
        ))
    })
}

/// A security buffer, a name or data a message carries out of line: the
/// bytes at `offset` from the header for `length`, none where either is
/// zero.
///
/// # Errors
/// Where the region lies inside the header or runs past the message.
pub fn region(body: &[u8], offset: u16, length: u32) -> Result<&[u8]> {
    if offset == 0 || length == 0 {
        return Ok(&[]);
    }
    let start = usize::from(offset)
        .checked_sub(HEADER)
        .ok_or_else(|| protocol_error("an offset inside the header"))?;
    usize::try_from(length)
        .ok()
        .and_then(|length| start.checked_add(length))
        .and_then(|end| body.get(start..end))
        .ok_or_else(|| protocol_error("a region past the end of the message"))
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "a test indexes what it built: a panic there is the test's failure"
)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn a_request_and_its_response_read_back_over_a_wire() {
        let request = Message::request(CREATE, 7, b"body".to_vec());
        let mut with_ids = request;
        with_ids.tree_id = 3;
        with_ids.session_id = 9;
        let mut wire = Vec::new();
        with_ids.write(&mut wire).expect("write");
        let response = with_ids.respond(STATUS_SUCCESS, b"answer".to_vec());
        response.write(&mut wire).expect("write");
        let mut cursor = &wire[..];
        let read = Message::expect(&mut cursor).expect("request");
        assert_eq!(read, with_ids);
        assert!(!read.is_response());
        let read = Message::expect(&mut cursor).expect("response");
        assert!(read.is_response());
        assert_eq!(read.tree_id, 3);
        assert_eq!(read.session_id, 9);
        assert_eq!(Message::read(&mut cursor).expect("closed"), None);
    }

    #[test]
    fn regions_and_a_bad_signature_are_handled() {
        let body = b"..data..".to_vec();
        assert_eq!(region(&body, HEADER_SIZE + 2, 4).expect("region"), b"data");
        assert_eq!(region(&body, 0, 0).expect("none"), b"");
        assert_matches!(region(&body, 4, 4), Err(_), "inside the header");
        assert_matches!(region(&body, HEADER_SIZE, 99), Err(_), "past the end");
        assert_matches!(region(&body, HEADER_SIZE, u32::MAX), Err(_), "far past it");
        let mut bad = Message::request(READ, 1, Vec::new())
            .to_bytes()
            .expect("bytes");
        bad[4] = 0;
        assert_matches!(Message::read(&mut &bad[..]), Err(_), "no signature");
    }

    /// Until 2026-12-09 a message over what its length says had that length
    /// cut to fit; it is refused, and a length that overflows its field is
    /// too.
    #[test]
    fn a_message_over_its_length_and_a_length_over_its_field_are_refused() {
        let over = Message::request(WRITE, 1, vec![0; MAX_MESSAGE]);
        let refused = over.to_bytes().expect_err("over the three bytes");
        assert!(refused.message.contains("over the"), "{refused}");
        assert_matches!(over.write(&mut Vec::new()), Err(_));
        assert_eq!(counted::<u16>(7, "a name").expect("fits"), 7);
        let long = counted::<u16>(70_000, "a name").expect_err("over a u16");
        assert!(long.message.contains("a name of 70000 bytes"), "{long}");
    }
}
