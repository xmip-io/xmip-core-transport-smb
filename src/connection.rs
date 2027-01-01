//! The kept SMB session, shared by the pool and the arrivals of the
//! receive that listed on it.
//!
//! A receive lists the share, claims what is finished (`crate::site`) and
//! hands each file back unread. Its body opens the claimed file on its first
//! read and reads it a `READ` at a time as the runtime asks, closing it at
//! its end; its acknowledgement removes it on `Accepted` and renames it back
//! otherwise. A Location told to leave files claims nothing, and its body
//! reads the file as it lies, failing where it is no longer the one taken.
//! SMB2 carries any number of open files on one session, so the session is
//! locked for one request and its answer, or a few, never across a file: a
//! send on the same session goes between two reads.

use std::sync::{Arc, Mutex, MutexGuard};
use xcore::lock::Locked;

use transport::body::chunked;
use transport::claim::Taken;
use transport::error::{Result, TransportError, protocol_error};
use transport::pool::Pooled;
use transport::{Acknowledgement, Arrived};

use crate::client::Client;
use crate::directory::Stamp;
use crate::message::FileId;

/// A set-up session on one share, kept by the pool and shared with the
/// arrivals of the receive that listed on it.
#[derive(Clone, Debug)]
pub struct Connection {
    client: Arc<Mutex<Client>>,
    /// Whether its files are left in place: their stamps then say when
    /// anything of them changed ([`Stamp::changed`]).
    leaving: bool,
}

impl Connection {
    /// `client`'s session, on which a Location takes files, `leaving` them
    /// in place or claiming them.
    #[must_use]
    pub fn new(client: Client, leaving: bool) -> Self {
        Self {
            client: Arc::new(Mutex::new(client)),
            leaving,
        }
    }

    fn client(&self) -> MutexGuard<'_, Client> {
        self.client.locked()
    }

    /// Run `act` on the session: one request and its answer, or a few.
    ///
    /// # Errors
    /// As `act`.
    pub fn with<T>(&self, act: impl FnOnce(&mut Client) -> Result<T>) -> Result<T> {
        act(&mut self.client())
    }

    /// `stamp` as this Location compares one.
    #[must_use]
    pub fn stamped(&self, stamp: Stamp) -> Stamp {
        Stamp {
            changed: stamp.changed.filter(|_| self.leaving),
            ..stamp
        }
    }

    /// The file `taken`, claimed on this session, as an arrival from
    /// `origin`, its verdict told through `acknowledgement`.
    #[must_use]
    pub fn claimed(
        &self,
        origin: String,
        taken: Taken,
        acknowledgement: Acknowledgement,
    ) -> Arrived {
        self.arrival(origin, taken.claimed, None, acknowledgement)
            .named(taken.dropped)
            .written_at(taken.modified)
    }

    /// The file `name`, taken as it lies as `stamp`, as an arrival from
    /// `origin`: its record names it as it lies, across reconnects and
    /// restarts, so it is published once.
    #[must_use]
    pub fn left(
        &self,
        origin: &str,
        name: String,
        stamp: Stamp,
        acknowledgement: Acknowledgement,
    ) -> Arrived {
        let modified = stamp.modified();
        let changed = stamp.changed.unwrap_or(stamp.written);
        let [written, length, changed] =
            [stamp.written, stamp.length, changed].map(|said| said.to_string());
        self.arrival(
            origin.to_string(),
            name.clone(),
            Some(stamp),
            acknowledgement,
        )
        .with_record(&["smb", origin, &written, &length, &changed])
        .left_in_place()
        .named(name)
        .written_at(modified)
    }

    fn arrival(
        &self,
        origin: String,
        name: String,
        taken: Option<Stamp>,
        acknowledgement: Acknowledgement,
    ) -> Arrived {
        let mut file = ShareFile {
            connection: self.clone(),
            name,
            taken,
            open: None,
            offset: 0,
        };
        Arrived::new(origin, chunked(move || file.next_chunk()), acknowledgement).detected()
    }
}

impl Pooled for Connection {
    fn usable(&mut self) -> bool {
        self.client().usable()
    }
}

/// One file's body: opened on the first read, read a chunk at a time,
/// closed at its end or when let go.
struct ShareFile {
    connection: Connection,
    name: String,
    /// Its stamp as it was taken, where it lies unclaimed.
    taken: Option<Stamp>,
    /// The open file and its length as it was opened, or `None` before the
    /// first read and after the end.
    open: Option<(FileId, u64)>,
    /// Where the next `READ` starts.
    offset: u64,
}

impl ShareFile {
    /// The next chunk off the share, or `None` at the end, where the file
    /// is closed.
    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let mut client = self.connection.client();
        let (id, length) = match self.open {
            Some(open) => open,
            None if self.offset > 0 => return Ok(None),
            None => {
                let (id, stamp) = client.open(&self.name)?;
                let opened = self.connection.stamped(stamp);
                if self.taken.is_some_and(|taken| taken != opened) {
                    client.close_later(id);
                    return Err(TransportError::retryable("the file changed after listing"));
                }
                *self.open.insert((id, stamp.length))
            }
        };
        // The length the open answered ends the file without a `READ` more.
        let read = if self.offset < length {
            client.read_at(id, self.offset)?
        } else {
            None
        };
        if let Some(chunk) = read {
            drop(client);
            self.offset = (self.offset.checked_add(chunk.len() as u64))
                .ok_or_else(|| protocol_error("a file past what an offset says"))?;
            if self.offset > length {
                return Err(TransportError::retryable("the file grew during the read"));
            }
            return Ok(Some(chunk));
        }
        if self.offset != length {
            return Err(TransportError::retryable(
                "the file ended before its declared length",
            ));
        }
        let closed = client.close(id);
        drop(client);
        self.open = None;
        // Past the start, so a read after the end opens nothing.
        self.offset = self.offset.max(1);
        closed.map(|()| None)
    }
}

impl Drop for ShareFile {
    /// A body let go before its end has the file it opened closed before
    /// the session's next request: a drop neither waits on the server nor
    /// fails (C-DTOR-BLOCK).
    fn drop(&mut self) {
        if let Some((id, _)) = self.open.take() {
            self.connection.client().close_later(id);
        }
    }
}
