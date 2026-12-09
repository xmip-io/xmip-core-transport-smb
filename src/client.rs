//! Xmip's side of one connection to an SMB2 server: negotiate the 2.0.2
//! dialect, set up a session with the `NTLMSSP` tokens, connect the tree,
//! then create, write, read, rename, remove, close and list files on the
//! share.
//!
//! The session setup carries the tokens of the [`Logon`] it is given: an
//! identity's, which its mechanism's presenter says — ntlm's NEGOTIATE, then
//! its AUTHENTICATE answering the server's CHALLENGE (ADR-0019 clause 3,
//! amendment 2026-12-04) — or a guest's, the names alone, laid out by
//! `xmip-core-library-ntlm`. This crate frames the tokens and computes
//! nothing of a logon. Messages are not signed, so a server that requires
//! signing refuses.

use std::io::BufReader;
use std::net::TcpStream;
use std::time::Duration;

use transport::error::{Result, TransportError, protocol_error};
use transport::pool::{Pooled, alive};
use transport::{Exchange, Said, Step, socket};

use ntlm::flags::{NEGOTIATE_NTLM, NEGOTIATE_UNICODE};
use ntlm::{Authenticate, Challenge, Negotiate};

use crate::directory::{self, Listed};
use crate::message::{self, FileId};
use crate::wire::{self, Message};

/// The largest read or write in one message, well within the negotiated
/// message ceiling.
pub const CHUNK: usize = WANT as usize;

/// [`CHUNK`] as the length a `READ` asks for.
const WANT: u32 = 1024 * 1024;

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
    /// Files a body let go of before its end: closed before the next
    /// request, so letting go never waits on the server.
    let_go: Vec<FileId>,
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
        let mut client = Self {
            reader,
            writer,
            session_id: 0,
            tree_id: 0,
            next_message_id: 0,
            let_go: Vec::new(),
        };
        client.negotiate()?;
        client.session_setup(logon)?;
        client.tree_connect(share)?;
        Ok(client)
    }

    fn negotiate(&mut self) -> Result<()> {
        self.call(wire::NEGOTIATE, message::negotiate_request())
            .map(|_| ())
    }

    /// The two legs of the session setup, carrying `logon`'s tokens.
    fn session_setup(&mut self, logon: Logon) -> Result<()> {
        match logon {
            Logon::Presented(mut presentation) => {
                let negotiate = token(presentation.step(&[])?)?;
                let challenge = self.offered(negotiate.bytes())?;
                let authenticate = token(presentation.step(&challenge)?)?;
                self.logged_on(authenticate.bytes())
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
                self.logged_on(&names.to_bytes())
            }
        }
    }

    /// The first leg: `negotiate` goes, and the server's CHALLENGE comes
    /// back as it came, with the session it opened.
    fn offered(&mut self, negotiate: &[u8]) -> Result<Vec<u8>> {
        let setup = message::session_setup_request(negotiate)?;
        let request = Message::request(wire::SESSION_SETUP, self.take_id(), setup);
        let challenge = self.exchange(&request)?;
        if challenge.status != wire::STATUS_MORE_PROCESSING {
            return Err(status_error("the session setup", challenge.status));
        }
        self.session_id = challenge.session_id;
        Ok(message::session_token(&challenge.body)?.to_vec())
    }

    /// The second leg: `authenticate` goes, and the server says whether the
    /// logon holds.
    fn logged_on(&mut self, authenticate: &[u8]) -> Result<()> {
        let answer = self.call(
            wire::SESSION_SETUP,
            message::session_setup_request(authenticate)?,
        )?;
        if answer.status != wire::STATUS_SUCCESS {
            return Err(status_error("the logon", answer.status));
        }
        Ok(())
    }

    fn tree_connect(&mut self, share: &str) -> Result<()> {
        let answer = self.call(wire::TREE_CONNECT, message::tree_connect_request(share)?)?;
        self.tree_id = answer.tree_id;
        Ok(())
    }

    /// Open `name` as an existing file, and its length.
    ///
    /// # Errors
    /// Where there is no such file, or the server refused.
    pub fn open(&mut self, name: &str) -> Result<(FileId, u64)> {
        let request = message::create_request(name, message::FILE_OPEN, 0)?;
        message::created(&self.call(wire::CREATE, request)?.body)
    }

    /// Open `name` as an existing file to be removed when it is closed.
    ///
    /// # Errors
    /// Where there is no such file, or the server refused.
    fn open_to_delete(&mut self, name: &str) -> Result<FileId> {
        let request =
            message::create_request(name, message::FILE_OPEN, message::FILE_DELETE_ON_CLOSE)?;
        Ok(message::created(&self.call(wire::CREATE, request)?.body)?.0)
    }

    /// Create `name`, never over a file lying there, and its handle.
    ///
    /// # Errors
    /// Where the name is taken, or the server refused.
    pub fn create(&mut self, name: &str) -> Result<FileId> {
        let request = message::create_request(name, message::FILE_CREATE, 0)?;
        Ok(message::created(&self.call(wire::CREATE, request)?.body)?.0)
    }

    /// `id` renamed to `target`, a name from the share's root, replacing a
    /// file lying there (`SET_INFO` with `FileRenameInformation` and
    /// `ReplaceIfExists`).
    ///
    /// # Errors
    /// Where the server refused.
    pub fn rename(&mut self, id: FileId, target: &str) -> Result<()> {
        self.call(wire::SET_INFO, message::rename_request(id, target, true)?)?;
        Ok(())
    }

    /// Remove `name`: opened to be removed as it is closed, and closed.
    ///
    /// # Errors
    /// Where there is no such file, or the server refused.
    pub fn remove(&mut self, name: &str) -> Result<()> {
        let id = self.open_to_delete(name)?;
        self.close(id)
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
        outgoing.pieces(CHUNK, |chunk| {
            let request = message::write_request(id, offset, chunk)?;
            let written = message::written(&self.call(wire::WRITE, request)?.body)? as usize;
            if written != chunk.len() {
                return Err(protocol_error(format!(
                    "the server wrote {written} of {} bytes",
                    chunk.len()
                )));
            }
            offset = offset
                .checked_add(written as u64)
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
        let answer = self.call(wire::READ, message::read_request(id, offset, WANT))?;
        if answer.status == wire::STATUS_END_OF_FILE {
            return Ok(None);
        }
        let data = message::read_data(&answer.body)?;
        Ok((!data.is_empty()).then_some(data))
    }

    /// The files on the share, each with its stamp, `.` and `..` left out.
    ///
    /// # Errors
    /// Where the server refused.
    pub fn list(&mut self, pattern: &str) -> Result<Vec<Listed>> {
        let root = self.open_root()?;
        let request = directory::request(root, pattern)?;
        let answer =
            self.call_allowing(wire::QUERY_DIRECTORY, request, wire::STATUS_NO_MORE_FILES)?;
        self.close(root)?;
        if answer.status == wire::STATUS_NO_MORE_FILES {
            return Ok(Vec::new());
        }
        Ok(directory::names(&answer.body)?
            .into_iter()
            .filter(|(name, _)| name != "." && name != "..")
            .collect())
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

    /// Log off and hang up.
    ///
    /// # Errors
    /// Where the server had already gone.
    pub fn logoff(mut self) -> Result<()> {
        let mut request = Message::request(wire::LOGOFF, self.take_id(), vec![4, 0, 0, 0]);
        request.session_id = self.session_id;
        request.write(&mut self.writer)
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
        let answer = self.exchange(&request)?;
        if answer.status != wire::STATUS_SUCCESS && answer.status != allow {
            return Err(status_error("the server answered", answer.status));
        }
        Ok(answer)
    }

    fn exchange(&mut self, request: &Message) -> Result<Message> {
        let id = request.message_id;
        request.write(&mut self.writer)?;
        let answer = Message::expect(&mut self.reader)?;
        if answer.message_id != id {
            return Err(protocol_error("an answer to another message"));
        }
        Ok(answer)
    }
}

impl Pooled for Client {
    /// While the server has not closed the connection. Every file a send
    /// opens is closed before the session is kept, so none is held open
    /// for the next.
    fn usable(&mut self) -> bool {
        alive(&self.writer)
    }
}

/// The security token a presentation's `step` says, kept as it was said so
/// it is zeroed as it is dropped; a presentation that ended before the
/// session setup did is refused.
fn token(step: Step) -> Result<Said> {
    match step {
        Step::Send(said) => Ok(said),
        Step::Done => Err(TransportError::permanent(
            "the logon's presentation ended before the session setup did",
        )),
    }
}

/// The failure a status names; retryable where it is the server briefly
/// busy or a share not yet up.
#[must_use]
pub fn status_error(what: &str, status: u32) -> TransportError {
    let text = format!(
        "{what}: {} ({status:#010x})",
        directory::status_name(status)
    );
    if matches!(status, 0xC000_0203 | 0x8000_0011 | 0xC000_0235) {
        TransportError::retryable(text)
    } else {
        TransportError::permanent(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_names_its_failure_and_a_transient_is_retryable() {
        let error = status_error("opening", wire::STATUS_OBJECT_NAME_NOT_FOUND);
        assert!(error.message.contains("no such file"), "{error}");
        assert!(!error.retryable);
        assert!(status_error("x", 0xC000_0203).retryable, "a network error");
    }
}
