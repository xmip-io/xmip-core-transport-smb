//! Xmip's side of one connection to an SMB2 server: agree the latest
//! dialect both speak, 2.0.2 to 3.1.1, set up a session with the `NTLMSSP` tokens, connect the tree,
//! then create, write, read, rename, remove, close and list files on the
//! share.
//!
//! The session setup carries the tokens of the [`Logon`] it is given: an
//! identity's, which its mechanism's presenter says — ntlm's NEGOTIATE, then
//! its AUTHENTICATE answering the server's CHALLENGE (ADR-0019 clause 3,
//! amendment 2026-12-04) — or a guest's, the names alone, laid out by
//! `xmip-core-library-ntlm`. This crate frames the tokens and computes
//! nothing of a logon.
//!
//! An identity's session is signed, always, both ways (`crate::signing`),
//! under the key its presenter agreed ([`Exchange::session_key`]): from the
//! server's word that the logon holds, a message with no signature or a wrong
//! one is refused. A server that admits it as a guest or as nobody, whose
//! session has no key, is refused; only a guest's own session goes unsigned.
//! What was negotiated below 3.1.1, whose key covers it, is confirmed under
//! signature (`FSCTL_VALIDATE_NEGOTIATE_INFO`), so nobody between the two
//! chose the dialect.

mod answer;
mod kept;

use std::io::BufReader;
use std::net::TcpStream;
use std::time::Duration;

use transport::error::{Result, TransportError, protocol_error};
use transport::{Exchange, socket};

use ntlm::flags::{NEGOTIATE_NTLM, NEGOTIATE_UNICODE};
use ntlm::{Authenticate, Challenge, Negotiate};

pub use self::answer::status_error;
use self::answer::{answer_to, signable, token};
use crate::directory::{self, Listed, Stamp};
use crate::message::{self, Agreed, FileId, Limits, Offer};
use crate::signing::{LATEST, Protection};
use crate::wire::{self, Message, Received};

/// The largest read or write in one message, well within the negotiated
/// message ceiling.
pub const CHUNK: usize = WANT as usize;

/// [`CHUNK`] as the length a `READ` asks for.
const WANT: u32 = 64 * 1024;

/// What a guest asks the server to agree to: names in UTF-16, NTLM.
const GUEST: u32 = NEGOTIATE_UNICODE | NEGOTIATE_NTLM;

/// Who a session setup logs on as.
pub enum Logon {
    /// An identity, presented by its mechanism's presenter: the token it
    /// says first, then the one answering the server's.
    Presented(Box<dyn Exchange>),
    /// The names alone, with no response: a guest's, which a server that
    /// admits guests takes.
    Guest {
        /// The domain the AUTHENTICATE names.
        domain: String,
        /// The user it names.
        user: String,
    },
}

/// By hand: a presentation is a mechanism's, with no `Debug`.
impl std::fmt::Debug for Logon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Presented(_) => f.debug_tuple("Presented").finish_non_exhaustive(),
            Self::Guest { domain, user } => (f.debug_struct("Guest"))
                .field("domain", domain)
                .field("user", user)
                .finish(),
        }
    }
}

/// One session on one tree, kept between files while the server keeps it
/// open.
#[derive(Debug)]
pub struct Client {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    session_id: u64,
    tree_id: u32,
    next_message_id: u64,
    limits: Limits,
    /// What this end said of itself as it negotiated.
    offer: Offer,
    /// How its messages are signed and checked.
    protection: Protection,
    /// Files a body let go of before its end: closed before the next
    /// request, so letting go never waits on the server.
    let_go: Vec<FileId>,
    /// The files the last listing named in no whole UTF-16, as far as each
    /// reads.
    pub(crate) passed_over: Vec<String>,
}

impl Client {
    /// Connect to `server`, set up a session presenting `logon`, and connect
    /// the tree at `share` — `\\server\share`.
    ///
    /// # Errors
    /// Where the server could not be reached, refused the logon, or has no
    /// such share.
    pub fn connect(
        server: &str,
        share: &str,
        logon: Logon,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        let stream = socket::connect_tcp(server, timeout)?;
        let (reader, writer) = socket::split(stream)?;
        let security = match &logon {
            Logon::Presented(_) => message::SIGNING_REQUIRED,
            Logon::Guest { .. } => message::SIGNING_ENABLED,
        };
        let mut client = Self {
            reader,
            writer,
            session_id: 0,
            tree_id: 0,
            next_message_id: 0,
            limits: Limits {
                listing: WANT,
                read: WANT,
                write: WANT,
            },
            offer: Offer {
                client: codec::random::array(),
                security,
            },
            protection: Protection::opening(),
            let_go: Vec::new(),
            passed_over: Vec::new(),
        };
        let agreed = client.negotiate()?;
        client.session_setup(logon, agreed.dialect)?;
        client.tree_connect(share)?;
        if client.protection.signs() && agreed.dialect != LATEST {
            client.confirm(&agreed)?;
        }
        Ok(client)
    }

    fn negotiate(&mut self) -> Result<Agreed> {
        let request = message::negotiate_request(&self.offer);
        let response = self.call(wire::NEGOTIATE, request)?;
        let agreed = message::agreed(&response.body)?;
        self.limits = agreed.limits;
        Ok(agreed)
    }

    /// Have the server say again, signed, what was negotiated before anything
    /// was (MS-SMB2 section 3.2.5.5). One that knows no such control says so
    /// signed, which is the server's own word too.
    fn confirm(&mut self, agreed: &Agreed) -> Result<()> {
        let request = message::validate_request(&self.offer)?;
        let answer = self.asked(wire::IOCTL, request)?;
        if answer.status == wire::STATUS_SUCCESS
            && message::validated(&answer.body)? != agreed.confirmation
        {
            return Err(protocol_error(
                "the server negotiated something else than what arrived: it was changed on its way",
            ));
        }
        Ok(())
    }

    /// The two legs of the session setup, carrying `logon`'s tokens.
    fn session_setup(&mut self, logon: Logon, dialect: u16) -> Result<()> {
        match logon {
            Logon::Presented(mut presentation) => {
                let negotiate = token(presentation.step(&[])?)?;
                let challenge = self.offered(negotiate.bytes())?;
                let authenticate = token(presentation.step(&challenge)?)?;
                let answer = self.logged_on(authenticate.bytes())?;
                signable(message::session_flags(&answer.message.body)?)?;
                let agreed = presentation.session_key().ok_or_else(|| {
                    TransportError::permanent(
                        "the logon agreed no session key, which SMB signs its messages by",
                    )
                })?;
                self.protection.sign_by(dialect, agreed);
                // The server's word that the logon holds is the first one signed.
                self.protection.take(answer).map(drop)
            }
            Logon::Guest { domain, user } => {
                let challenge = self.offered(&Negotiate::new(GUEST).to_bytes())?;
                let offered =
                    Challenge::parse(&challenge).map_err(|error| protocol_error(error.message))?;
                let names = Authenticate {
                    domain,
                    user,
                    flags: GUEST & offered.flags,
                    ..Authenticate::default()
                };
                self.logged_on(&names.to_bytes())?;
                self.protection.sign_nothing();
                Ok(())
            }
        }
    }

    /// The first leg: `negotiate` goes, and the server's CHALLENGE comes
    /// back as it came, with the session it opened.
    fn offered(&mut self, negotiate: &[u8]) -> Result<Vec<u8>> {
        let setup = message::session_setup_request(negotiate, self.offer.security)?;
        let request = Message::request(wire::SESSION_SETUP, self.take_id(), setup);
        let challenge = self.exchange(&request)?;
        if challenge.status != wire::STATUS_MORE_PROCESSING {
            return Err(status_error("the session setup", challenge.status));
        }
        self.session_id = challenge.session_id;
        Ok(message::session_token(&challenge.body)?.to_vec())
    }

    /// The second leg: `authenticate` goes, and the server says that the
    /// logon holds: its answer as it came, whose signature is made under the
    /// key this leg agreed.
    fn logged_on(&mut self, authenticate: &[u8]) -> Result<Received> {
        let setup = message::session_setup_request(authenticate, self.offer.security)?;
        let mut request = Message::request(wire::SESSION_SETUP, self.take_id(), setup);
        request.session_id = self.session_id;
        self.protection.send(&request, &mut self.writer)?;
        let answer = answer_to(request.message_id, &mut self.reader)?;
        match answer.message.status {
            wire::STATUS_SUCCESS => Ok(answer),
            refused => Err(status_error("the logon", refused)),
        }
    }

    fn tree_connect(&mut self, share: &str) -> Result<()> {
        let answer = self.call(wire::TREE_CONNECT, message::tree_connect_request(share)?)?;
        self.tree_id = answer.tree_id;
        Ok(())
    }

    /// Open `name` as an existing file, and its stamp.
    ///
    /// # Errors
    /// Where there is no such file, or the server refused.
    pub fn open(&mut self, name: &str) -> Result<(FileId, Stamp)> {
        let request = message::create_request(name, message::FILE_OPEN, 0)?;
        message::created(&self.call(wire::CREATE, request)?.body)
    }

    /// Create `name`, never over a file lying there, and its handle.
    ///
    /// # Errors
    /// Where the name is taken, or the server refused.
    pub fn create(&mut self, name: &str) -> Result<FileId> {
        let request = message::create_request(name, message::FILE_CREATE, 0)?;
        Ok(message::created(&self.call(wire::CREATE, request)?.body)?.0)
    }

    /// Open the share's root directory.
    ///
    /// # Errors
    /// Where the server refused.
    fn open_root(&mut self) -> Result<FileId> {
        let request = message::create_request("", message::FILE_OPEN, message::FILE_DIRECTORY)?;
        Ok(message::created(&self.call(wire::CREATE, request)?.body)?.0)
    }

    /// Write `outgoing`'s body to `id` from the start, a chunk per message as
    /// it is read, never whole in memory; an empty body one empty write.
    ///
    /// # Errors
    /// Where the server refused or wrote short.
    pub fn write_all(&mut self, id: FileId, outgoing: &transport::Outgoing<'_>) -> Result<()> {
        let mut offset = 0u64;
        outgoing.pieces(self.limits.write as usize, |chunk| {
            self.write_at(id, offset, chunk)?;
            offset = offset
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| protocol_error("a file past what an offset says"))?;
            Ok(())
        })?;
        Ok(())
    }

    /// The next chunk of `id` from `offset`, at most [`CHUNK`] in one
    /// message; `None` at its end.
    ///
    /// # Errors
    /// Where the server refused.
    pub fn read_at(&mut self, id: FileId, offset: u64) -> Result<Option<Vec<u8>>> {
        let request = message::read_request(id, offset, self.limits.read);
        let answer = self.call_allowing(wire::READ, request, wire::STATUS_END_OF_FILE)?;
        if answer.status == wire::STATUS_END_OF_FILE {
            return Ok(None);
        }
        let data = message::read_data(&answer.body)?;
        Ok((!data.is_empty()).then_some(data))
    }

    /// The files on the share, each with its stamp, its folders left out: as
    /// many answers as it takes until the server says there are no more
    /// files (MS-SMB2 section 3.2.4.17).
    ///
    /// # Errors
    /// Where the server refused, or answered neither an entry nor the end.
    pub fn list(&mut self, pattern: &str) -> Result<Vec<Listed>> {
        let root = self.open_root()?;
        let listed = self.listed(root, pattern);
        // Closed either way, so a listing that failed leaves no handle.
        let closed = self.close(root);
        listed.and_then(|listed| closed.map(|()| listed))
    }

    fn listed(&mut self, root: FileId, pattern: &str) -> Result<Vec<Listed>> {
        self.passed_over.clear();
        let mut files = Vec::new();
        loop {
            let request = directory::request(root, pattern, self.limits.listing)?;
            let ended = wire::STATUS_NO_MORE_FILES;
            let answer = self.call_allowing(wire::QUERY_DIRECTORY, request, ended)?;
            if answer.status == ended {
                return Ok(files);
            }
            let page = directory::names(&answer.body)?;
            if page.entries == 0 {
                return Err(protocol_error(
                    "a listing that names nothing and does not say it ended",
                ));
            }
            files.extend(page.files);
            self.passed_over.extend(page.passed_over);
        }
    }

    /// Close `id`.
    ///
    /// # Errors
    /// Where the server refused.
    pub fn close(&mut self, id: FileId) -> Result<()> {
        self.call(wire::CLOSE, message::close_request(id))?;
        Ok(())
    }

    /// Close `id` before the next request: what a body let go of before its
    /// end asks as it is dropped, which neither waits nor fails.
    pub fn close_later(&mut self, id: FileId) {
        self.let_go.push(id);
    }

    fn take_id(&mut self) -> u64 {
        let id = self.next_message_id;
        // One session never sends 2^64 messages.
        self.next_message_id = id.wrapping_add(1);
        id
    }

    fn call(&mut self, command: u16, body: Vec<u8>) -> Result<Message> {
        self.call_allowing(command, body, wire::STATUS_SUCCESS)
    }

    /// One message and its answer; a status other than success or `allow`
    /// is the error it names.
    fn call_allowing(&mut self, command: u16, body: Vec<u8>, allow: u32) -> Result<Message> {
        let answer = self.asked(command, body)?;
        if answer.status != allow {
            answer.successful()?;
        }
        Ok(answer)
    }

    /// One message and its answer, whatever the server answered.
    ///
    /// # Errors
    /// Where the server could not be asked.
    pub fn asked(&mut self, command: u16, body: Vec<u8>) -> Result<Message> {
        for id in std::mem::take(&mut self.let_go) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a file nobody reads; the request that follows says whether the session \
                          holds, and the session's end closes what this leaves"
            )]
            let _ = self.close(id);
        }
        let mut request = Message::request(command, self.take_id(), body);
        request.session_id = self.session_id;
        request.tree_id = self.tree_id;
        self.exchange(&request)
    }

    fn exchange(&mut self, request: &Message) -> Result<Message> {
        self.protection.send(request, &mut self.writer)?;
        let answer = answer_to(request.message_id, &mut self.reader)?;
        self.protection.take(answer)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    /// A server slow to answer says `STATUS_PENDING` first: it is no answer,
    /// and no server says it twice.
    #[test]
    fn an_interim_answer_is_waited_past_once() {
        let asked = Message::request(wire::CREATE, 7, vec![57, 0]);
        let wire_of = |statuses: &[u32]| -> Vec<u8> {
            let answers = statuses
                .iter()
                .map(|status| asked.respond(*status, vec![9, 0]));
            answers
                .flat_map(|answer| answer.to_bytes().expect("bytes"))
                .collect()
        };
        let pending = wire::STATUS_PENDING;
        let slow = wire_of(&[pending, wire::STATUS_ACCESS_DENIED]);
        let answer = answer_to(7, &mut &slow[..])
            .expect("the one that counts")
            .message;
        assert_eq!(answer.status, wire::STATUS_ACCESS_DENIED);
        let refused = answer.successful().expect_err("refused");
        assert!(refused.message.contains("access is denied"), "{refused}");
        let endless = wire_of(&[pending, pending, wire::STATUS_SUCCESS]);
        assert_matches!(answer_to(7, &mut &endless[..]), Err(_), "twice");
        assert_matches!(answer_to(8, &mut &slow[..]), Err(_), "another's");
    }

    /// A guest's session, nobody's and one encrypted alone cannot be signed.
    #[test]
    fn a_session_that_cannot_be_signed_is_refused_in_words() {
        assert_matches!(signable(0), Ok(()));
        for (flags, said) in [
            (message::GUEST, "as a guest"),
            (message::ANONYMOUS, "as a guest"),
            (message::ENCRYPTED, "encrypted"),
        ] {
            let refused = signable(flags).expect_err("refused");
            assert!(refused.message.contains(said), "{refused}");
            assert!(!refused.retryable, "{refused}");
        }
    }

    #[test]
    fn a_status_names_its_failure_and_a_transient_is_retryable() {
        let error = status_error("opening", wire::STATUS_OBJECT_NAME_NOT_FOUND);
        assert!(error.message.contains("no such file"), "{error}");
        assert!(!error.retryable);
        assert!(status_error("x", 0xC000_0203).retryable, "a network error");
    }
}
