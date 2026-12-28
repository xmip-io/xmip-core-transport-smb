//! `NEGOTIATE`, which agrees the dialect a connection is spoken in (MS-SMB2
//! sections 2.2.3 and 2.2.4), and the `IOCTL` that has it confirmed once
//! messages are signed (sections 2.2.31.4 and 2.2.32.6).
//!
//! A client offers every dialect of [`DIALECTS`] and says it signs; for
//! 3.1.1 it names SHA-512 as the hash of what sets the session up, in a
//! negotiate context, and names no signing algorithm, so AES-128-CMAC is
//! the one. No capability is claimed: a message carries 64 KiB at most.

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use transport::error::{Result, fitting, protocol_error};

use crate::signing::{DIALECTS, LATEST};
use crate::wire::{HEADER_SIZE, region};

/// `SMB2_NEGOTIATE_SIGNING_ENABLED`: this end can sign.
pub const SIGNING_ENABLED: u8 = 1;
/// `SMB2_NEGOTIATE_SIGNING_REQUIRED` beside it: and takes nothing unsigned.
pub const SIGNING_REQUIRED: u8 = 3;

/// `SMB2_PREAUTH_INTEGRITY_CAPABILITIES`, the context 3.1.1 cannot go
/// without, and the one hash it may name, SHA-512.
const PREAUTH: u16 = 1;
const SHA_512: u16 = 1;
/// How many random bytes that context carries, as Windows does.
const SALT: u16 = 32;

/// Where a request's contexts lie: past the header, the fixed part, five
/// dialects and two bytes that bring them to a multiple of eight.
const REQUEST_CONTEXTS: u32 = 64 + 36 + 10 + 2;
/// A response's fixed part, and where its security buffer, which is empty,
/// and so its contexts lie.
const RESPONSE_FIXED: u16 = 64;

/// `FSCTL_VALIDATE_NEGOTIATE_INFO`.
const VALIDATE: u32 = 0x0014_0204;
/// Where an `IOCTL` request's input and a response's output lie.
const INPUT: u16 = HEADER_SIZE + 56;
const OUTPUT: u16 = HEADER_SIZE + 48;

/// What a client says of itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer {
    /// `ClientGuid`.
    pub client: [u8; 16],
    /// [`SIGNING_ENABLED`] or [`SIGNING_REQUIRED`].
    pub security: u8,
}

impl Offer {
    /// The offer as it is confirmed: its capabilities, none, its id, its
    /// security mode and its dialects.
    #[must_use]
    pub fn confirmation(&self) -> Vec<u8> {
        confirmation(0, &self.client, self.security.into(), &DIALECTS)
    }
}

fn confirmation(capabilities: u32, client: &[u8], security: u16, dialects: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(dialects.len().saturating_mul(2).saturating_add(24));
    out.u32_le(capabilities).bytes(client).u16_le(security);
    // Read off a two-byte count, so it is in one.
    out.u16_le(u16::try_from(dialects.len()).unwrap_or(u16::MAX));
    for dialect in dialects {
        out.u16_le(*dialect);
    }
    out
}

/// The context naming SHA-512, with a fresh salt.
fn preauth(out: &mut Vec<u8>) {
    out.u16_le(PREAUTH).u16_le(6 + SALT).u32_le(0);
    out.u16_le(1).u16_le(SALT).u16_le(SHA_512);
    out.bytes(&codec::random::array::<{ SALT as usize }>());
}

/// The hashes the one preauthentication context among `count` at `offset`
/// from the header names.
fn hashes(body: &[u8], offset: u32, count: u16) -> Result<Vec<u16>> {
    let start = usize::try_from(offset)
        .ok()
        .and_then(|offset| offset.checked_sub(usize::from(HEADER_SIZE)))
        .and_then(|start| body.get(start..))
        .ok_or_else(|| protocol_error("negotiate contexts outside the message"))?;
    let mut contexts = Cursor::new(start);
    let mut found = None;
    for _ in 0..count {
        // Each starts at a multiple of eight, as the first does.
        contexts.advance(contexts.position().wrapping_neg() & 7);
        let (kind, length) = (contexts.u16_le()?, contexts.u16_le()?);
        contexts.skip(4)?;
        let data = contexts.take(length.into())?;
        if kind != PREAUTH {
            continue;
        }
        let mut fields = Cursor::new(data);
        let named = fields.u16_le()?;
        fields.skip(2)?;
        let named = (0..named)
            .map(|_| fields.u16_le())
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if found.replace(named).is_some() {
            return Err(protocol_error(
                "two preauthentication contexts in one message",
            ));
        }
    }
    found.ok_or_else(|| protocol_error("SMB 3.1.1 with no preauthentication context"))
}

/// A `NEGOTIATE` request making `offer`.
#[must_use]
pub fn negotiate_request(offer: &Offer) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    // As many dialects as there are, five.
    out.u16_le(36)
        .u16_le(5)
        .u16_le(offer.security.into())
        .u16_le(0);
    out.u32_le(0).bytes(&offer.client);
    out.u32_le(REQUEST_CONTEXTS).u16_le(1).u16_le(0);
    for dialect in DIALECTS {
        out.u16_le(dialect);
    }
    out.u16_le(0);
    preauth(&mut out);
    out
}

/// What a client offered, as a server reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offered {
    pub dialects: Vec<u16>,
    /// The offer as the client has it confirmed.
    pub confirmation: Vec<u8>,
}

/// The offer a `NEGOTIATE` request makes.
///
/// # Errors
/// Where the request is cut short, or offers 3.1.1 without SHA-512.
pub fn offered(body: &[u8]) -> Result<Offered> {
    let mut fields = Cursor::new(body);
    fields.skip(2)?;
    let (count, security) = (fields.u16_le()?, fields.u16_le()?);
    fields.skip(2)?;
    let capabilities = fields.u32_le()?;
    let client = fields.take(16)?;
    let (contexts, contexts_count) = (fields.u32_le()?, fields.u16_le()?);
    fields.skip(2)?;
    let dialects = (0..count)
        .map(|_| fields.u16_le())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if dialects.contains(&LATEST) && !hashes(body, contexts, contexts_count)?.contains(&SHA_512) {
        return Err(protocol_error("SMB 3.1.1 offered without SHA-512"));
    }
    Ok(Offered {
        confirmation: confirmation(capabilities, client, security, &dialects),
        dialects,
    })
}

/// A `NEGOTIATE` response of the server `server` agreeing to `dialect`.
#[must_use]
pub fn negotiate_response(dialect: u16, server: [u8; 16]) -> Vec<u8> {
    let latest = dialect == LATEST;
    let mut out = Vec::with_capacity(112);
    out.u16_le(65)
        .u16_le(SIGNING_REQUIRED.into())
        .u16_le(dialect);
    out.u16_le(latest.into()).bytes(&server).u32_le(0);
    out.u32_le(65536).u32_le(65536).u32_le(65536);
    // When it is and when the server started, which it does not say; the
    // empty security buffer; and the contexts, where the buffer would be.
    let past = HEADER_SIZE + RESPONSE_FIXED;
    out.bytes(&[0; 16]).u16_le(past).u16_le(0);
    out.u32_le(if latest { past.into() } else { 0 });
    if latest {
        preauth(&mut out);
    }
    out
}

/// The most one message carries, by the server's word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Of a listing, `MaxTransactSize`.
    pub listing: u32,
    pub read: u32,
    pub write: u32,
}

/// What a server agreed to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agreed {
    pub dialect: u16,
    /// At most one credit's worth, 64 KiB, each.
    pub limits: Limits,
    /// What the server said of itself and the dialect, as it confirms them.
    pub confirmation: Vec<u8>,
}

/// What a `NEGOTIATE` response agrees to.
///
/// # Errors
/// Where the response is cut short, names a dialect not offered, or, of
/// 3.1.1, another hash than SHA-512.
pub fn agreed(body: &[u8]) -> Result<Agreed> {
    let mut fields = Cursor::new(body);
    if fields.u16_le()? != 65 {
        return Err(protocol_error("an invalid SMB negotiation response"));
    }
    let (security, dialect) = (fields.u16_le()?, fields.u16_le()?);
    if !DIALECTS.contains(&dialect) {
        return Err(protocol_error(
            "the server selected an unoffered SMB dialect",
        ));
    }
    let contexts_count = fields.u16_le()?;
    let server = fields.take(16)?;
    let capabilities = fields.u32_le()?;
    let mut limit = || match fields.u32_le()? {
        0 => Err(protocol_error("the server offered a zero transfer limit")),
        most => Ok(most.min(65536)),
    };
    let limits = Limits {
        listing: limit()?,
        read: limit()?,
        write: limit()?,
    };
    if dialect == LATEST {
        // The two times and the security buffer.
        fields.skip(20)?;
        if hashes(body, fields.u32_le()?, contexts_count)? != [SHA_512] {
            return Err(protocol_error(
                "the server agreed SMB 3.1.1 with another hash than SHA-512",
            ));
        }
    }
    let mut confirmation = Vec::with_capacity(24);
    confirmation.u32_le(capabilities).bytes(server);
    confirmation.u16_le(security).u16_le(dialect);
    Ok(Agreed {
        dialect,
        limits,
        confirmation,
    })
}

/// An `IOCTL` request having `offer` confirmed.
///
/// # Errors
/// Never: an offer fits its length field.
pub fn validate_request(offer: &Offer) -> Result<Vec<u8>> {
    let input = offer.confirmation();
    let mut out = Vec::with_capacity(96);
    out.u16_le(57).u16_le(0).u32_le(VALIDATE).bytes(&[0xff; 16]);
    out.u32_le(INPUT.into())
        .u32_le(fitting(input.len(), "an offer over its length")?);
    // No input back, no output yet, at most the twenty-four bytes of an
    // answer, and the flag that says this is a file system control.
    out.u32_le(0).u32_le(0).u32_le(0).u32_le(24).u32_le(1);
    out.u32_le(0).bytes(&input);
    Ok(out)
}

/// The offer an `IOCTL` request has confirmed.
///
/// # Errors
/// Where the request is cut short or asks for another control.
pub fn validate_fields(body: &[u8]) -> Result<&[u8]> {
    let mut fields = Cursor::new(body);
    fields.skip(4)?;
    if fields.u32_le()? != VALIDATE {
        return Err(protocol_error("a control that confirms no negotiation"));
    }
    fields.skip(16)?;
    let (offset, length) = (fields.u32_le()?, fields.u32_le()?);
    region(body, fitting(offset, "an input's offset")?, length)
}

/// An `IOCTL` response confirming `agreed`, as [`Agreed::confirmation`]
/// says it.
///
/// # Errors
/// Never: an answer fits its length field.
pub fn validate_response(agreed: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(72);
    out.u16_le(49).u16_le(0).u32_le(VALIDATE).bytes(&[0xff; 16]);
    out.u32_le(OUTPUT.into()).u32_le(0).u32_le(OUTPUT.into());
    out.u32_le(fitting(agreed.len(), "an answer over its length")?);
    out.u64_le(0).bytes(agreed);
    Ok(out)
}

/// What an `IOCTL` response confirms.
///
/// # Errors
/// Where the response is cut short.
pub fn validated(body: &[u8]) -> Result<&[u8]> {
    let mut fields = Cursor::new(body);
    fields.skip(32)?;
    let (offset, length) = (fields.u32_le()?, fields.u32_le()?);
    region(body, fitting(offset, "an output's offset")?, length)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    const OFFER: Offer = Offer {
        client: [7; 16],
        security: SIGNING_REQUIRED,
    };

    #[test]
    fn negotiated_limits_never_exceed_one_credit() {
        let mut reply = negotiate_response(0x0202, [1; 16]);
        let said = |reply: &[u8]| agreed(reply).map(|a| (a.limits, a.dialect));
        let limits = |listing, read, write| Limits {
            listing,
            read,
            write,
        };
        assert_eq!(
            said(&reply).expect("limits"),
            (limits(65536, 65536, 65536), 0x0202)
        );
        reply[28..32].copy_from_slice(&8192_u32.to_le_bytes());
        reply[32..36].copy_from_slice(&4096_u32.to_le_bytes());
        reply[36..40].copy_from_slice(&1_048_576_u32.to_le_bytes());
        assert_eq!(said(&reply).expect("limits").0, limits(8192, 4096, 65536));
        assert_matches!(said(&reply[..39]), Err(_));
        reply[28..32].copy_from_slice(&[0; 4]);
        assert_matches!(said(&reply), Err(_), "no listing at all");
    }

    /// As MS-SMB2 lays it out, not only as this crate's own far end reads
    /// it: the dialects past the fixed part (section 2.2.3), the contexts at
    /// a multiple of eight from the header.
    #[test]
    fn an_offer_is_laid_out_as_a_server_checks_it() {
        let request = negotiate_request(&OFFER);
        assert_eq!(request[..6], [36, 0, 5, 0, 3, 0]);
        assert_eq!(request[12..28], [7; 16]);
        assert_eq!(request[28..34], [112, 0, 0, 0, 1, 0]);
        assert_eq!(
            request[36..48],
            [
                0x02, 0x02, 0x10, 0x02, 0x00, 0x03, 0x02, 0x03, 0x11, 0x03, 0, 0
            ]
        );
        assert_eq!(
            request[48..62],
            [1, 0, 38, 0, 0, 0, 0, 0, 1, 0, 32, 0, 1, 0]
        );
        assert_eq!(request.len(), 48 + 8 + 38);
        let read = offered(&request).expect("read");
        assert_eq!(read.dialects, DIALECTS);
        assert_eq!(read.confirmation, OFFER.confirmation());
    }

    #[test]
    fn a_dialect_not_offered_or_3_1_1_without_its_hash_is_refused() {
        let refused = |reply: &[u8]| agreed(reply).expect_err("refused").message;
        let odd = negotiate_response(0x02ff, [1; 16]);
        assert!(refused(&odd).contains("unoffered"));
        let latest = negotiate_response(LATEST, [1; 16]);
        assert_eq!(agreed(&latest).expect("agreed").dialect, LATEST);
        let mut other = latest.clone();
        other[76] = 2;
        assert!(refused(&other).contains("another hash"));
        let mut none = latest.clone();
        none[6] = 0;
        assert!(refused(&none).contains("no preauthentication"));
        let mut far = latest.clone();
        far[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(refused(&far).contains("outside"));
        far[60..64].copy_from_slice(&1_u32.to_le_bytes());
        assert!(refused(&far).contains("outside"), "in the header");
        let mut twice = [&latest[..], &[0; 2], &latest[64..]].concat();
        twice[6] = 2;
        assert!(refused(&twice).contains("two"));
        assert_matches!(agreed(&latest[..80]), Err(_), "cut short");
        let mut request = negotiate_request(&OFFER);
        request[60] = 2;
        assert_matches!(offered(&request), Err(_), "no hash both know");
    }

    #[test]
    fn a_negotiation_is_confirmed_as_it_was_said() {
        let asked = validate_request(&OFFER).expect("asked");
        assert_eq!(validate_fields(&asked).expect("read"), OFFER.confirmation());
        let said = agreed(&negotiate_response(0x0302, [9; 16])).expect("agreed");
        let answer = validate_response(&said.confirmation).expect("answered");
        assert_eq!(validated(&answer).expect("read"), said.confirmation);
        assert_eq!(said.confirmation.len(), 24);
        let mut other = asked;
        other[4] = 0;
        assert_matches!(validate_fields(&other), Err(_), "another control");
    }
}
