//! The server's side of one connection: what a test puts at the far end,
//! and what a Receive Location that accepts writes directly runs.
//!
//! Not an SMB server. One session answers one client over one share kept
//! in memory: it negotiates the latest dialect the client offers, sets up a
//! session with the `NTLMSSP` challenge and admits the logon — only the login
//! it is given, where it is given one ([`crate::logon::admitted`]), its
//! messages signed, answering any other `STATUS_LOGON_FAILURE`, and as a
//! guest otherwise — connects the one tree (`session/opening.rs`), and serves create, write, read, rename, close and query-directory
//! over the files in memory. A file the client wrote is handed up as a
//! Stream when it is closed, and a sent file written beside its target
//! when the handle that renamed it into place is, never under the name it
//! was written as (`session/arrival.rs`); a file opened to delete is
//! removed as it is closed. One tree, one file at a time.

use std::collections::BTreeMap;
use std::io::BufReader;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use transport::Login;
use transport::error::{Result, fitting, protocol_error};
use transport::socket;
use transport::taken::Taken;

use crate::directory::{self, Stamp, Written};
use crate::message::{self, FileId};
use crate::signing::Protection;
use crate::wire::{self, Message, Received};

mod arrival;
mod opening;

/// The share this session serves.
pub const SHARE: &str = "xmip";

/// What the client did, as [`Session::next_event`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The client created this name.
    Created(String),
    /// The client wrote this many bytes to this name.
    Written(String, usize),
    /// A file arrived whole: the client closed one it wrote, or a sent file
    /// it renamed into place, under a name that may arrive; here is the
    /// Stream.
    Committed(Taken),
    /// The client read this name.
    Read(String),
    /// The client closed a file opened to delete; it is gone.
    Removed(String),
    /// The client listed the share to its end.
    Listed,
}

/// One open file: its name, whether it has been written, and whether it
/// is to be removed when it closes.
#[derive(Debug)]
struct Open {
    name: String,
    written: bool,
    delete_on_close: bool,
    /// Of a folder, how many of its entries a listing has given.
    listed: usize,
}

/// One client's connection to the share kept in memory.
#[derive(Debug)]
pub struct Session {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    peer: SocketAddr,
    id: u64,
    /// The dialect agreed.
    dialect: u16,
    /// What the client offered and what this end agreed, each as it is
    /// confirmed.
    negotiated: (Vec<u8>, Vec<u8>),
    /// How its messages are signed and checked.
    protection: Protection,
    tree: String,
    files: BTreeMap<String, Vec<u8>>,
    /// When each file was last written, which a listing gives.
    written: Written,
    handles: BTreeMap<[u8; 16], Open>,
    next_handle: u64,
}

/// A session id nobody can guess, one a connection, drawn from the
/// operating system's random source: a predictable id lets another
/// connection name a session it did not set up where it is a guest's,
/// unsigned.
/// Never zero, which names no session, nor all ones, which a compounded
/// request uses for the one before it (MS-SMB2 3.3.5.2.7.2).
fn session_id() -> u64 {
    loop {
        let id = u64::from_le_bytes(codec::random::array());
        if id != 0 && id != u64::MAX {
            return id;
        }
    }
}

impl Session {
    /// Accept one client on `listener`: negotiate a dialect no later
    /// than `latest`, set up the session, admitting only `admitted` where it
    /// is given, and connect the tree.
    ///
    /// # Errors
    /// Where the connection could not be accepted, the client did not open
    /// with the SMB2 handshake, or its logon was refused.
    pub fn accept(
        listener: &TcpListener,
        latest: u16,
        admitted: Option<&Login>,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        let (stream, peer) = socket::accept_tcp(listener, timeout)?;
        let (reader, writer) = socket::split(stream)?;
        let mut session = Self {
            reader,
            writer,
            peer,
            id: session_id(),
            dialect: latest,
            negotiated: (Vec::new(), Vec::new()),
            protection: Protection::opening(),
            tree: String::new(),
            files: BTreeMap::new(),
            written: Written::default(),
            handles: BTreeMap::new(),
            next_handle: 1,
        };
        session.negotiate(latest)?;
        session.session_setup(admitted)?;
        session.tree_connect()?;
        Ok(session)
    }

    /// Serve these files to opens, reads and listings.
    #[must_use]
    pub fn with_files(mut self, files: BTreeMap<String, Vec<u8>>) -> Self {
        self.files = files;
        self
    }

    /// What the share holds now, writes included.
    #[must_use]
    pub fn files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.files
    }

    /// The share the client connected.
    #[must_use]
    pub fn tree(&self) -> &str {
        &self.tree
    }

    /// The next file the client writes and closes, or `None` when it
    /// logged off.
    ///
    /// # Errors
    /// Where the connection broke, or nothing arrived before the timeout.
    pub fn next_store(&mut self) -> Result<Option<Taken>> {
        loop {
            match self.next_event()? {
                Some(Event::Committed(arrived)) => return Ok(Some(arrived)),
                Some(_) => {}
                None => return Ok(None),
            }
        }
    }

    /// The next thing the client did with the share, or `None` when it
    /// logged off or closed the connection.
    ///
    /// # Errors
    /// Where the connection broke, or nothing arrived before the timeout.
    pub fn next_event(&mut self) -> Result<Option<Event>> {
        loop {
            let Some(received) = Received::read(&mut self.reader)? else {
                return Ok(None);
            };
            let request = self.protection.take(received)?;
            if request.command == wire::LOGOFF {
                return Ok(None);
            }
            if let Some(event) = self.serve(&request)? {
                return Ok(Some(event));
            }
        }
    }

    fn serve(&mut self, request: &Message) -> Result<Option<Event>> {
        match request.command {
            wire::CREATE => self.on_create(request),
            wire::WRITE => self.on_write(request),
            wire::READ => self.on_read(request),
            wire::CLOSE => self.on_close(request),
            wire::SET_INFO => self.on_set_info(request),
            wire::QUERY_DIRECTORY => self.on_query(request),
            wire::IOCTL => self.on_ioctl(request),
            wire::TREE_DISCONNECT => {
                self.answer(request, wire::STATUS_SUCCESS, vec![4, 0, 0, 0])?;
                Ok(None)
            }
            other => Err(protocol_error(format!(
                "command {other:#06x} after the tree connect"
            ))),
        }
    }

    fn on_create(&mut self, request: &Message) -> Result<Option<Event>> {
        let (name, disposition, options) = message::create_fields(&request.body)?;
        let directory = options & message::FILE_DIRECTORY != 0;
        let there = self.files.contains_key(&name);
        if !directory && disposition == message::FILE_OPEN && !there {
            self.answer(request, wire::STATUS_OBJECT_NAME_NOT_FOUND, Vec::new())?;
            return Ok(None);
        }
        if disposition == message::FILE_CREATE && there {
            self.answer(request, wire::STATUS_OBJECT_NAME_COLLISION, Vec::new())?;
            return Ok(None);
        }
        if matches!(
            disposition,
            message::FILE_CREATE | message::FILE_OVERWRITE_IF
        ) {
            self.files.insert(name.clone(), Vec::new());
            self.written.touch(&name);
        }
        let id = FileId::of(self.next_handle);
        // One session never opens 2^64 files.
        self.next_handle = self.next_handle.wrapping_add(1);
        let stamp = self.stamp(&name);
        self.handles.insert(
            id.0,
            Open {
                name: name.clone(),
                written: false,
                delete_on_close: options & message::FILE_DELETE_ON_CLOSE != 0,
                listed: 0,
            },
        );
        self.answer(
            request,
            wire::STATUS_SUCCESS,
            message::create_response(id, stamp),
        )?;
        if directory {
            Ok(None)
        } else {
            Ok(Some(Event::Created(name)))
        }
    }

    fn on_write(&mut self, request: &Message) -> Result<Option<Event>> {
        let (id, offset, data) = message::write_fields(&request.body)?;
        let Some(open) = self.handles.get_mut(&id.0) else {
            self.answer(request, wire::STATUS_OBJECT_NAME_NOT_FOUND, Vec::new())?;
            return Ok(None);
        };
        open.written = true;
        let name = open.name.clone();
        let bytes = self.files.entry(name.clone()).or_default();
        // A write past what is held in memory ends the session: until
        // 2026-12-09 an offset near the end of the address space panicked.
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let end = (start.checked_add(data.len()))
            .filter(|end| *end <= net::MAX_BODY)
            .ok_or_else(|| protocol_error(format!("a write at {offset}, past the share")))?;
        if bytes.len() < end {
            bytes.resize(end, 0);
        }
        if let Some(region) = bytes.get_mut(start..end) {
            region.copy_from_slice(data);
        }
        self.written.touch(&name);
        let count = fitting(data.len(), "a write over its four-byte count")?;
        self.answer(
            request,
            wire::STATUS_SUCCESS,
            message::write_response(count),
        )?;
        Ok(Some(Event::Written(name, data.len())))
    }

    fn on_read(&mut self, request: &Message) -> Result<Option<Event>> {
        let (id, offset, length) = message::read_fields(&request.body)?;
        let Some(open) = self.handles.get(&id.0) else {
            self.answer(request, wire::STATUS_OBJECT_NAME_NOT_FOUND, Vec::new())?;
            return Ok(None);
        };
        let name = open.name.clone();
        // Borrowed: until 2026-12-09 every read cloned the whole file.
        let bytes = self.files.get(&name).map_or_default(Vec::as_slice);
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let end = start.saturating_add(length as usize).min(bytes.len());
        let status = if start == bytes.len() {
            wire::STATUS_END_OF_FILE
        } else {
            wire::STATUS_SUCCESS
        };
        let body = message::read_response(bytes.get(start..end).unwrap_or_default())?;
        self.answer(request, status, body)?;
        Ok(Some(Event::Read(name)))
    }

    fn on_query(&mut self, request: &Message) -> Result<Option<Event>> {
        let (id, room) = directory::asked(&request.body)?;
        let entries = self.entries();
        let Some(open) = self.handles.get_mut(&id.0) else {
            self.answer(request, wire::STATUS_OBJECT_NAME_NOT_FOUND, Vec::new())?;
            return Ok(None);
        };
        let rest = entries.get(open.listed..).unwrap_or_default();
        if rest.is_empty() {
            self.answer(request, wire::STATUS_NO_MORE_FILES, Vec::new())?;
            return Ok(Some(Event::Listed));
        }
        let (body, given) = directory::response(rest, room as usize)?;
        open.listed = open.listed.saturating_add(given);
        self.answer(request, wire::STATUS_SUCCESS, body)?;
        Ok(None)
    }

    /// What lies in the share's root: each file with its stamp, and each
    /// folder that holds one, without.
    fn entries(&self) -> Vec<(String, Option<Stamp>)> {
        let entries: BTreeMap<&str, Option<Stamp>> = (self.files.keys())
            .map(|name| match name.split_once(['/', '\\']) {
                Some((folder, _)) => (folder, None),
                None => (name.as_str(), Some(self.stamp(name))),
            })
            .collect();
        let owned = |(name, stamp): (&str, _)| (name.to_owned(), stamp);
        entries.into_iter().map(owned).collect()
    }

    /// What says the file `name` is unchanged.
    fn stamp(&self, name: &str) -> Stamp {
        let (written, changed) = self.written.at(name);
        Stamp {
            length: self.files.get(name).map_or_default(Vec::len) as u64,
            written,
            changed: Some(changed),
        }
    }

    fn answer(&mut self, request: &Message, status: u32, body: Vec<u8>) -> Result<()> {
        let mut answer = request.respond(status, body);
        answer.session_id = self.id;
        answer.tree_id = request.tree_id;
        self.protection.send(&answer, &mut self.writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_id_is_drawn_not_counted() {
        let ids: std::collections::BTreeSet<u64> = (0..64).map(|_| session_id()).collect();
        assert_eq!(ids.len(), 64, "no two alike");
        assert!(ids.iter().all(|id| *id != 0 && *id != u64::MAX));
        let steps = ids
            .iter()
            .zip(ids.iter().skip(1))
            .filter(|(a, b)| **b == **a + 1);
        assert_eq!(steps.count(), 0, "no id follows another");
    }
}
