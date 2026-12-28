//! What protects the messages of one connection (MS-SMB2 sections 3.1.4.1,
//! 3.1.4.2 and 3.1.5.1): each message signed under the key the logon
//! agreed, both ways, from the server's word that the logon holds, and one
//! that comes with no signature, or a wrong one, refused.
//!
//! ```text
//! 2.0.2, 2.1   HMAC-SHA256 under the session key, its first sixteen bytes
//! 3.0, 3.0.2   AES-128-CMAC under KDF(session key, "SMB2AESCMAC", "SmbSign")
//! 3.1.1        AES-128-CMAC under KDF(session key, "SMBSigningKey", the hash
//!              of every message before it: the preauthentication integrity)
//! ```
//!
//! The signature covers the header, its own sixteen bytes zero, and the
//! body. The hash of what went before the logon held is SHA-512, chained
//! message by message, so a dialect or a logon changed on its way gives the
//! two ends two keys. A guest's session has no key, and its messages go
//! unsigned.

use std::fmt;
use std::io::Write;

use codec::cmac::Cmac;
use codec::digest::{HmacSha256, SHA512_LENGTH, sha512};
use transport::error::{Result, protocol_error};

use crate::directory::status_name;
use crate::wire::{self, FLAGS_AT, FLAGS_SIGNED, Message, Received, SIGNATURE_AT};

/// The dialects spoken, 2.0.2 to 3.1.1.
pub const DIALECTS: [u16; 5] = [0x0202, 0x0210, 0x0300, 0x0302, LATEST];
/// SMB 3.1.1, whose key covers how the session was set up.
pub const LATEST: u16 = 0x0311;
/// The first dialect that signs with AES-128-CMAC.
const SMB_3: u16 = 0x0300;
/// A key, and a signature, is sixteen bytes.
const KEY: usize = 16;

/// How a session's messages are signed: under this key, by its dialect's
/// algorithm.
enum Signer {
    HmacSha256([u8; KEY]),
    AesCmac([u8; KEY]),
}

/// The algorithm alone: never the key.
impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::HmacSha256(_) => "HmacSha256",
            Self::AesCmac(_) => "AesCmac",
        })
    }
}

impl Signer {
    /// The signer of `dialect` from the key the logon agreed, its first
    /// sixteen bytes, zeros after a shorter one (section 3.2.5.3), and
    /// `before`, the hash of the messages that set the session up.
    fn new(dialect: u16, agreed: &[u8], before: &[u8]) -> Self {
        let mut session = [0; KEY];
        for (held, byte) in session.iter_mut().zip(agreed) {
            *held = *byte;
        }
        match dialect {
            LATEST => Self::AesCmac(derived(&session, b"SMBSigningKey\0", before)),
            SMB_3.. => Self::AesCmac(derived(&session, b"SMB2AESCMAC\0", b"SmbSign\0")),
            _ => Self::HmacSha256(session),
        }
    }

    /// The signature over `parts` in order.
    fn tag(&self, parts: &[&[u8]]) -> [u8; KEY] {
        match self {
            Self::HmacSha256(key) => {
                let mut mac = HmacSha256::new(key);
                for part in parts {
                    mac.update(part);
                }
                leading(mac.finish())
            }
            Self::AesCmac(key) => {
                let mut mac = Cmac::new(key);
                for part in parts {
                    mac.update(part);
                }
                mac.finish()
            }
        }
    }

    /// Sign `message`, header and body, whose signature is still zero.
    fn sign(&self, message: &mut [u8]) {
        if let Some(flags) = message.get_mut(FLAGS_AT) {
            *flags |= FLAGS_SIGNED;
        }
        let tag = self.tag(&[message]);
        if let Some(signature) = message.get_mut(SIGNATURE_AT) {
            signature.copy_from_slice(&tag);
        }
    }

    /// Whether `received` carries this key's signature over it, compared in
    /// constant time.
    fn verifies(&self, received: &Received) -> bool {
        let mut header = received.header;
        let Some(signature) = header.get_mut(SIGNATURE_AT) else {
            return false;
        };
        let carried = signature.to_vec();
        signature.fill(0);
        let made = self.tag(&[&header, &received.message.body]);
        codec::constant_time::equal(&made, &carried)
    }
}

/// `SMB3KDF`: SP 800-108's key derivation in counter mode, HMAC-SHA256 its
/// function, for sixteen bytes (section 3.1.4.2). `label` carries the zero
/// MS-SMB2 ends it with, beside the one the derivation puts after it.
fn derived(key: &[u8; KEY], label: &[u8], context: &[u8]) -> [u8; KEY] {
    let mut mac = HmacSha256::new(key);
    for part in [
        &1_u32.to_be_bytes()[..],
        label,
        &[0],
        context,
        &128_u32.to_be_bytes(),
    ] {
        mac.update(part);
    }
    leading(mac.finish())
}

/// The first sixteen of a digest's thirty-two bytes.
fn leading(digest: [u8; 32]) -> [u8; KEY] {
    std::array::from_fn(|at| digest.get(at).copied().unwrap_or_default())
}

/// Where a connection stands.
#[derive(Debug)]
enum State {
    /// Its session is being set up: the hash of every message so far.
    Opening(Box<[u8; SHA512_LENGTH]>),
    /// Its logon agreed a key: every message is signed.
    Signed(Signer),
    /// A guest's: no key, and nothing signed.
    Unsigned,
}

/// What protects the messages of one connection, at either end of it.
#[derive(Debug)]
pub struct Protection(State);

impl Protection {
    /// Of a connection nothing has crossed.
    #[must_use]
    pub fn opening() -> Self {
        Self(State::Opening(Box::new([0; SHA512_LENGTH])))
    }

    /// Sign every message from here on under `agreed`, the key the logon
    /// agreed, as `dialect` does. The messages that set the session up have
    /// crossed, but the server's word that the logon holds, which is the
    /// first one signed.
    pub fn sign_by(&mut self, dialect: u16, agreed: &[u8]) {
        if let State::Opening(before) = &self.0 {
            self.0 = State::Signed(Signer::new(dialect, agreed, &before[..]));
        }
    }

    /// Sign nothing: the session is a guest's.
    pub fn sign_nothing(&mut self) {
        self.0 = State::Unsigned;
    }

    /// Whether messages are signed.
    #[must_use]
    pub const fn signs(&self) -> bool {
        matches!(self.0, State::Signed(_))
    }

    /// Write `message`, signed where the session is.
    ///
    /// # Errors
    /// Where the message is over what its length says, or the connection
    /// broke.
    pub fn send(&mut self, message: &Message, writer: &mut impl Write) -> Result<()> {
        let mut framed = message.to_bytes()?;
        // Past the length direct TCP puts before each message.
        if let Some(message) = framed.get_mut(wire::LENGTH..) {
            match &mut self.0 {
                State::Opening(before) => chain(before, &[message]),
                State::Signed(signer) => signer.sign(message),
                State::Unsigned => {}
            }
        }
        wire::put(writer, &framed)
    }

    /// The message `received`, its signature checked where the session is
    /// signed.
    ///
    /// # Errors
    /// Where it carries no signature, or another's.
    pub fn take(&mut self, received: Received) -> Result<Message> {
        match &mut self.0 {
            State::Opening(before) => {
                chain(before, &[&received.header, &received.message.body]);
            }
            State::Signed(signer) => {
                let Message { flags, status, .. } = received.message;
                if flags & u32::from(FLAGS_SIGNED) == 0 {
                    return Err(protocol_error(format!(
                        "a message with no signature on a signed session: {} ({status:#010x})",
                        status_name(status)
                    )));
                }
                if !signer.verifies(&received) {
                    return Err(protocol_error(
                        "a message whose signature is wrong: it was changed on its way, or \
                         another than the server sent it",
                    ));
                }
            }
            State::Unsigned => {}
        }
        Ok(received.message)
    }
}

/// The hash of `before` and the message in `parts` after it.
fn chain(before: &mut [u8; SHA512_LENGTH], parts: &[&[u8]]) {
    *before = sha512(&[&before[..], &parts.concat()].concat());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        codec::hex::decode(hex).expect("the vector should be hex")
    }

    fn key(hex: &str) -> [u8; KEY] {
        bytes(hex).try_into().expect("a key is sixteen bytes")
    }

    /// The session key and the hash of Microsoft's worked SMB 3.1.1 session
    /// ("SMB 2 and SMB 3 security in Windows 10: the anatomy of signing and
    /// cryptographic keys", its appendix), whose keys the tests here hold.
    const SESSION: &str = "270e1ba896585eeb7af3472d3b4c75a7";
    const BEFORE: &str = concat!(
        "0dd13628cc3ed218ef9df9772d436d0887ab9814bfae63a80aa845f36909db7928622dddad52",
        "2d9751640a459762c5a9d6bb084cbb3ce6bdadef5d5bce3c6c01"
    );

    #[test]
    fn the_signing_keys_are_microsofts_published_ones() {
        let smb_3 = |session: &str| derived(&key(session), b"SMB2AESCMAC\0", b"SmbSign\0");
        assert_eq!(
            smb_3("7cd451825d0450d235424e44ba6e78cc"),
            key("0b7e9c5cac36c0f6ea9ab275298cedce")
        );
        assert_eq!(
            smb_3("4e01a2b313bcf660cc250bef021aede6"),
            key("ba1a17dbbfec349bca105563d598952f")
        );
        assert_eq!(
            derived(&key(SESSION), b"SMBSigningKey\0", &bytes(BEFORE)),
            key("73fe7a9a77bef0bde49c650d8ccb5f76")
        );
    }

    #[test]
    fn the_preauthentication_hash_is_microsofts_published_one() {
        let negotiate = bytes(concat!(
            "fe534d4240000100000000000000800000000000000000000100000000000000fffe00000000",
            "000000000000000000000000000000000000000000000000000024000500000000003f000000",
            "ecd86f326276024f9f7752b89bb33f3a70000000020000000202100200030203110300000100",
            "260000000000010020000100fa49e6578f1f3a9f4cd3e9cc14a67aa884b3d05844e0e5a11822",
            "5c15887f32ff00000200060000000000020002000100"
        ));
        let mut hash = [0; SHA512_LENGTH];
        chain(&mut hash, &[&negotiate]);
        assert_eq!(
            codec::hex::encode(&hash),
            concat!(
                "dd94efc5321bb618a2e208ba8920d2f422992526947a409b5037de1e0fe8c7362b8c47122594",
                "cde0ce26aa9dfc8bcdbde0621957672623351a7540f1e54a0426"
            )
        );
    }

    /// The answer a Windows server ended that session's setup with, signed.
    fn windows_answer() -> Vec<u8> {
        let message = bytes(concat!(
            "fe534d4240000100000000000100800009000000000000000300000000000000fffe00000000",
            "00001900000000100000ebe146da120ba25fc3376a49dfe31bc10900000048001d00a11b3019",
            "a0030a0100a3120410010000003b453cdc3524164200000000"
        ));
        let length = u32::try_from(message.len()).expect("short").to_be_bytes();
        [&length[..], &message].concat()
    }

    fn signed(dialect: u16) -> Protection {
        let before = bytes(BEFORE).try_into().expect("sixty-four bytes");
        let mut protection = Protection(State::Opening(Box::new(before)));
        protection.sign_by(dialect, &bytes(SESSION));
        protection
    }

    fn refused(protection: &mut Protection, framed: &[u8]) -> String {
        let received = Received::expect(&mut &framed[..]).expect("a message");
        protection.take(received).expect_err("refused").message
    }

    #[test]
    fn a_windows_servers_signature_holds_and_one_changed_or_missing_is_refused() {
        let mut protection = signed(LATEST);
        let answer = windows_answer();
        let received = Received::expect(&mut &answer[..]).expect("a message");
        protection.take(received).expect("as Windows signed it");

        // A bit of the header, the signature and the body, each changed.
        for at in [wire::LENGTH + 8, wire::LENGTH + 50, answer.len() - 1] {
            let mut changed = answer.clone();
            changed[at] ^= 1;
            let said = refused(&mut protection, &changed);
            assert!(said.contains("signature is wrong"), "{at}: {said}");
        }
        let mut unsigned = answer;
        unsigned[wire::LENGTH + FLAGS_AT] &= !FLAGS_SIGNED;
        let said = refused(&mut protection, &unsigned);
        assert!(said.contains("no signature"), "{said}");
    }

    #[test]
    fn each_dialect_signs_what_its_other_end_verifies_and_no_other_dialects() {
        let message = Message::request(wire::READ, 7, vec![49; 48]);
        for dialect in DIALECTS {
            let mut wire = Vec::new();
            signed(dialect).send(&message, &mut wire).expect("sent");
            let received = Received::expect(&mut &wire[..]).expect("a message");
            let taken = signed(dialect).take(received).expect("verified");
            assert_eq!(taken.body, message.body);
            let other = if dialect == LATEST { 0x0300 } else { LATEST };
            assert!(refused(&mut signed(other), &wire).contains("wrong"));
        }
    }
}
