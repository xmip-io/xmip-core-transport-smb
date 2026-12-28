//! Whether the far end admits a logon: the one check this crate's server
//! makes of the AUTHENTICATE a session setup carries (MS-NLMP 3.2.5.1.2).
//!
//! A far end given a login ([`admitted`]) admits only an AUTHENTICATE for its
//! user whose `NTProofStr` that password makes over the challenge it sent,
//! computed as the estate computes it once (`ntlm::response`), as a Windows
//! server holding the account does, and has of it the key the session is
//! signed by. Where it is given none it admits any logon, as a guest: it
//! holds no password to make a key from.
//!
//! What a client presents is no longer this crate's: a Location's identity
//! goes out through the presenter of its mechanism, ntlm's, handed in by
//! the build (ADR-0019 clause 3, amendment 2026-12-04). Until 2026-12-04
//! this file computed a client's `NTLMv2` response too, with no MIC and no
//! key exchange.

use ntlm::Authenticate;
use ntlm::response::{exported_key, nt_hash, proof, response_key};
use transport::Login;

/// The key the session of `read` is signed by, where `read`, answering the
/// server `challenge`, logs on as `expected`:
/// its user is `expected`'s, as Windows compares one, and its `NTProofStr`
/// is the one `expected`'s password makes, compared in constant time. An
/// `NTLMv1` response, or none, or an exchanged key that is not one, is no
/// logon.
#[must_use]
pub fn admitted(expected: &Login, challenge: [u8; 8], read: &Authenticate) -> Option<[u8; 16]> {
    let (offered, blob) = read.ntlmv2().ok()?;
    let key = response_key(&nt_hash(&expected.password), &read.user, &read.domain);
    let named = read.user.eq_ignore_ascii_case(&expected.user);
    let proven = codec::constant_time::equal(&proof(&key, &challenge, blob), offered);
    if named & proven {
        exported_key(&key, offered, read).ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture;

    #[test]
    fn a_logon_with_the_password_is_admitted_and_one_with_another_or_none_is_not() {
        let expected = Login::new("ORDERS", "pencil");
        let made = |user: &str, password: &str| {
            let sent = fixture::authenticate("PARTY", user, password, [7; 8]).to_bytes();
            Authenticate::parse(&sent).expect("read back")
        };
        let right = made("orders", "pencil");
        assert!(
            admitted(&expected, [7; 8], &right).is_some(),
            "the user as Windows compares it"
        );
        assert!(
            admitted(&expected, [8; 8], &right).is_none(),
            "another challenge"
        );
        assert!(
            admitted(&expected, [7; 8], &made("orders", "pen")).is_none(),
            "another password"
        );
        let other = Login::new("invoices", "pencil");
        assert!(admitted(&other, [7; 8], &right).is_none(), "another user");
        let guest = Authenticate {
            user: "orders".to_string(),
            ..Authenticate::default()
        };
        assert!(admitted(&expected, [7; 8], &guest).is_none(), "a guest");
    }
}
