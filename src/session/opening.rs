//! How a session opens at the far end: the dialect agreed, the logon
//! admitted and the tree connected, in that order, and the negotiation
//! confirmed where the client asks (MS-SMB2 sections 3.3.5.4, 3.3.5.5,
//! 3.3.5.7 and 3.3.5.15.12).
//!
//! A login it is given is admitted by its key, and every message after is
//! signed under it, both ways (`crate::signing`). Where it is given none it
//! holds no password to make a key from, so it says the session is a
//! guest's, and nothing is signed.

use ntlm::flags::{
    NEGOTIATE_128, NEGOTIATE_EXTENDED_SESSIONSECURITY, NEGOTIATE_KEY_EXCH, NEGOTIATE_NTLM,
    NEGOTIATE_SIGN, NEGOTIATE_UNICODE,
};
use ntlm::{Authenticate, Challenge, Negotiate};
use transport::Login;
use transport::error::{Result, protocol_error};

use super::{Event, SHARE, Session};
use crate::client::status_error;
use crate::message;
use crate::signing::DIALECTS;
use crate::wire::{self, Message};

/// What the CHALLENGE agrees to of what the client asks: names in UTF-16,
/// NTLM, and a session key exchanged to sign by.
const AGREES: u32 = NEGOTIATE_UNICODE
    | NEGOTIATE_SIGN
    | NEGOTIATE_NTLM
    | NEGOTIATE_EXTENDED_SESSIONSECURITY
    | NEGOTIATE_128
    | NEGOTIATE_KEY_EXCH;

impl Session {
    /// The latest dialect both speak, no later than `latest`.
    pub(super) fn negotiate(&mut self, latest: u16) -> Result<()> {
        let request = self.expect(wire::NEGOTIATE)?;
        let offered = message::offered(&request.body)?;
        self.dialect = (DIALECTS.into_iter().rev())
            .find(|dialect| *dialect <= latest && offered.dialects.contains(dialect))
            .ok_or_else(|| protocol_error("the client offers no dialect this end speaks"))?;
        let body = message::negotiate_response(self.dialect, codec::random::array());
        self.negotiated = (offered.confirmation, message::agreed(&body)?.confirmation);
        let answer = request.respond(wire::STATUS_SUCCESS, body);
        self.protection.send(&answer, &mut self.writer)
    }

    pub(super) fn session_setup(&mut self, admitted: Option<&Login>) -> Result<()> {
        let negotiate = self.expect(wire::SESSION_SETUP)?;
        let asked = Negotiate::parse(message::session_token(&negotiate.body)?)
            .map_err(|error| protocol_error(error.message))?;
        let nonce = fresh_nonce();
        let offered = Challenge::new(asked.flags & AGREES, nonce);
        let mut challenge = negotiate.respond(
            wire::STATUS_MORE_PROCESSING,
            message::session_setup_response(&offered.to_bytes(), 0)?,
        );
        challenge.session_id = self.id;
        self.protection.send(&challenge, &mut self.writer)?;
        let authenticate = self.expect(wire::SESSION_SETUP)?;
        let read = Authenticate::parse(message::session_token(&authenticate.body)?)
            .map_err(|error| protocol_error(error.message))?;
        let flags = if let Some(login) = admitted {
            let Some(key) = crate::logon::admitted(login, nonce, &read) else {
                let failed = wire::STATUS_LOGON_FAILURE;
                let refused = authenticate.respond(failed, Vec::new());
                self.protection.send(&refused, &mut self.writer)?;
                return Err(status_error("the client's logon", failed));
            };
            self.protection.sign_by(self.dialect, &key);
            0
        } else {
            self.protection.sign_nothing();
            message::GUEST
        };
        let body = message::session_setup_response(&[], flags)?;
        let answer = authenticate.respond(wire::STATUS_SUCCESS, body);
        self.protection.send(&answer, &mut self.writer)
    }

    pub(super) fn tree_connect(&mut self) -> Result<()> {
        let request = self.expect(wire::TREE_CONNECT)?;
        let path = message::tree_connect_path(&request.body)?;
        let share = path.rsplit('\\').next().unwrap_or(&path).to_string();
        let (status, body) = if share == SHARE {
            (wire::STATUS_SUCCESS, message::tree_connect_response())
        } else {
            (wire::STATUS_BAD_NETWORK_NAME, Vec::new())
        };
        let mut answer = request.respond(status, body);
        answer.tree_id = 1;
        self.protection.send(&answer, &mut self.writer)?;
        if status != wire::STATUS_SUCCESS {
            return Err(protocol_error(format!(
                "a tree connect for {share:?}, not {SHARE:?}"
            )));
        }
        self.tree = share;
        Ok(())
    }

    /// `IOCTL`, which confirms what was negotiated: a client that offered
    /// something else than what arrived ends the session, as one is ended
    /// between Windows machines.
    pub(super) fn on_ioctl(&mut self, request: &Message) -> Result<Option<Event>> {
        let (offered, agreed) = &self.negotiated;
        if message::validate_fields(&request.body)? != offered.as_slice() {
            return Err(protocol_error(
                "the client offered something else than what arrived: it was changed on its way",
            ));
        }
        let body = message::validate_response(agreed)?;
        self.answer(request, wire::STATUS_SUCCESS, body)?;
        Ok(None)
    }

    fn expect(&mut self, command: u16) -> Result<Message> {
        let received = wire::Received::expect(&mut self.reader)?;
        let request = self.protection.take(received)?;
        if request.command == command {
            Ok(request)
        } else {
            Err(protocol_error(format!(
                "command {:#06x} where {command:#06x} was due",
                request.command
            )))
        }
    }
}

/// Eight random bytes: the NTLM server challenge a logon answers.
fn fresh_nonce() -> [u8; 8] {
    codec::random::array()
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::wire::FLAGS_SIGNED;
    use crate::{SmbTransport, fixture};
    use transport::secured::Kept;
    use transport::{Configured as _, Transport as _, TransportError};

    #[test]
    fn a_nonce_is_eight_bytes_and_fresh() {
        let first = fresh_nonce();
        assert_eq!(first.len(), 8);
        assert_ne!(first, fresh_nonce());
    }

    fn standing(near: &str) -> SmbTransport {
        SmbTransport::new(near, SHARE).timing_out_after(Duration::from_secs(2))
    }

    /// What `near` presents, logging on as `xmip` with `password`.
    fn named(near: SmbTransport, password: &str) -> SmbTransport {
        let kept = Arc::new(Kept::default());
        kept.set("location.smb", xcore::SecretKind::Password, password);
        near.presenting(fixture::own(kept.secured("location.smb")))
            .expect("kept")
    }

    /// One message as it crosses, its length before it; `None` once closed.
    fn crossing(stream: &mut TcpStream) -> Option<Vec<u8>> {
        let mut framed = vec![0; 4];
        stream.read_exact(&mut framed).ok()?;
        let length = u32::from_be_bytes(framed[..4].try_into().expect("four bytes"));
        framed.resize(4 + length as usize, 0);
        stream.read_exact(&mut framed[4..]).ok()?;
        Some(framed)
    }

    /// Someone between the two ends, who does `act` to every message: the
    /// client's `true`, the server's `false`. The two speak in turn, so one
    /// thread carries both. The address to speak to it at.
    fn between(server: String, mut act: impl FnMut(bool, &mut Vec<u8>) + Send + 'static) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bound");
        let address = listener.local_addr().expect("address").to_string();
        std::thread::spawn(move || {
            let (mut client, _) = listener.accept().expect("accepted");
            let mut server = TcpStream::connect(server).expect("connected");
            while let Some(mut asked) = crossing(&mut client) {
                act(true, &mut asked);
                server.write_all(&asked).expect("carried");
                let Some(mut answer) = crossing(&mut server) else {
                    return;
                };
                act(false, &mut answer);
                if client.write_all(&answer).is_err() {
                    return;
                }
            }
        });
        address
    }

    /// What someone between does to a message.
    type Change = fn(&mut Vec<u8>);

    /// The command of a message as it crosses.
    fn command(framed: &[u8]) -> u16 {
        u16::from_le_bytes([framed[4 + 12], framed[4 + 13]])
    }

    /// A file sent by a named user through someone who does `act`, to a far
    /// end speaking no later than `latest`: what the send said, and what
    /// arrived.
    fn sent_through(
        latest: u16,
        act: impl FnMut(bool, &mut Vec<u8>) + Send + 'static,
    ) -> (Result<()>, Option<Vec<u8>>) {
        let drawn = Kept::drawn();
        let far_end = standing("127.0.0.1:0")
            .admitting(Login::new("xmip", &drawn))
            .speaking_up_to(latest);
        let (listener, address) = far_end.bind().expect("binding");
        let near = named(standing(&between(address, act)), &drawn);
        let sender = std::thread::spawn(move || near.send("1.edi", b"UNB signed"));
        let arrived = (far_end.accept_one(&listener))
            .and_then(|mut session| session.next_store())
            .ok()
            .flatten();
        let sent = sender.join().expect("thread");
        (sent, arrived.map(|taken| taken.bytes))
    }

    #[test]
    fn a_named_users_file_crosses_signed_both_ways_in_every_dialect() {
        for dialect in DIALECTS {
            let (told, seen) = std::sync::mpsc::channel();
            let (sent, arrived) = sent_through(dialect, move |_, framed| {
                let signed = framed[4 + 16] & FLAGS_SIGNED != 0;
                told.send((command(framed), signed)).expect("told");
            });
            sent.expect("sent");
            assert_eq!(arrived.as_deref(), Some(&b"UNB signed"[..]));
            let seen: Vec<(u16, bool)> = seen.iter().collect();
            // The negotiation, the logon's first leg and its second's
            // request cross before there is a key.
            assert!(seen[..5].iter().all(|(_, signed)| !signed), "{seen:?}");
            assert!(seen[5..].iter().all(|(_, signed)| *signed), "{seen:?}");
            let confirmed = seen.iter().any(|(command, _)| *command == wire::IOCTL);
            assert_eq!(confirmed, dialect != crate::signing::LATEST, "{seen:?}");
        }
    }

    #[test]
    fn an_answer_changed_or_stripped_of_its_signature_is_refused() {
        let changed = |framed: &mut Vec<u8>| *framed.last_mut().expect("a body") ^= 1;
        let stripped = |framed: &mut Vec<u8>| framed[4 + 16] &= !FLAGS_SIGNED;
        let ways: [(Change, &str); 2] =
            [(changed, "signature is wrong"), (stripped, "no signature")];
        for (way, said) in ways {
            // The server's word that the logon holds, and a file's opening.
            for at in [wire::SESSION_SETUP, wire::CREATE] {
                let (sent, arrived) = sent_through(crate::signing::LATEST, move |asks, framed| {
                    let signed = framed[4 + 16] & FLAGS_SIGNED != 0;
                    if !asks && signed && command(framed) == at {
                        way(framed);
                    }
                });
                let refused = sent.expect_err("refused").message;
                assert!(refused.contains(said), "{at:#06x}: {refused}");
                assert_eq!(arrived, None);
            }
        }
    }

    /// Someone who hides 3.1.1 from the server has the two agree 3.0.2: the
    /// client has its offer confirmed, signed, and the server ends the
    /// session. One who changes what sets a 3.1.1 session up gives the two
    /// ends two keys.
    #[test]
    fn a_negotiation_changed_on_its_way_sets_no_session_up() {
        let (sent, arrived) = sent_through(crate::signing::LATEST, |asks, framed| {
            if asks && command(framed) == wire::NEGOTIATE {
                // The last of five dialects, past the fixed part.
                framed[4 + 64 + 36 + 8] = 0xff;
            }
        });
        sent.expect_err("another dialect than the latest");
        assert_eq!(arrived, None);

        let (sent, arrived) = sent_through(crate::signing::LATEST, |asks, framed| {
            if asks && command(framed) == wire::NEGOTIATE {
                // The client's id, which a server only repeats.
                framed[4 + 64 + 12] ^= 1;
            }
        });
        let refused = sent.expect_err("another hash").message;
        assert!(refused.contains("signature is wrong"), "{refused}");
        assert_eq!(arrived, None);
    }

    /// A server that takes anyone answers a user as a guest, whose session
    /// has no key: refused where a user is named, and a guest's own is not.
    #[test]
    fn a_named_user_admitted_as_a_guest_is_refused_and_a_guest_is_not() {
        let far_end = standing("127.0.0.1:0");
        let (listener, address) = far_end.bind().expect("binding");
        let sender = std::thread::spawn(move || {
            let user = named(standing(&address), &Kept::drawn()).send("1.edi", b"x");
            let guest = standing(&address).send("1.edi", b"a guest's");
            Ok::<_, TransportError>((user.expect_err("refused"), guest?))
        });
        drop(far_end.accept_one(&listener).expect_err("the user leaves"));
        let mut session = far_end.accept_one(&listener).expect("the guest");
        let arrived = session.next_store().expect("stored").expect("one");
        assert_eq!(arrived.bytes, b"a guest's");
        let (refused, ()) = sender.join().expect("thread").expect("the guest sends");
        assert!(refused.message.contains("as a guest"), "{refused}");
        assert!(!refused.retryable, "{refused}");
    }
}
