//! The kept SMB session, shared by the pool and the arrivals of the
//! receive that listed on it.
//!
//! A receive lists the share and hands each file back unread. Its body
//! opens the file on its first read and reads it a `READ` at a time as the
//! runtime asks, closing it at its end; its acknowledgement removes it on
//! `Accepted`, where the file under its name is still the one that was read
//! (`Client::remove_read`): one put in its place meanwhile is a new arrival,
//! listed next. A refused file is left where it lies
//! and remembered with its stamp, and a listing leaves it out while it lies
//! so (`transport::Refused`). SMB2 carries any number of open files
//! on one session, so the session is locked for one request and its answer,
//! never across a file: a send on the same session goes between two reads.

use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use xcore::lock::Locked;

use transport::body::chunked;
use transport::error::{Result, TransportError, protocol_error};
use transport::pool::Pooled;
use transport::{Acknowledgement, Arrived, Refused, Verdict};

use crate::client::Client;
use crate::directory::{Listed, Stamp};
use crate::message::FileId;

/// A set-up session on one share, kept by the pool and shared with the
/// arrivals of the receive that listed on it.
#[derive(Clone, Debug)]
pub struct Connection(Arc<Mutex<Client>>);

impl Connection {
    #[must_use]
    pub fn new(client: Client) -> Self {
        Self(Arc::new(Mutex::new(client)))
    }

    fn client(&self) -> MutexGuard<'_, Client> {
        self.0.locked()
    }

    /// Run `act` on the session: one request and its answer, or a few.
    ///
    /// # Errors
    /// As `act`.
    pub fn with<T>(&self, act: impl FnOnce(&mut Client) -> Result<T>) -> Result<T> {
        act(&mut self.client())
    }

    /// `listed`, listed on this session, as an arrival from `origin`: read
    /// as the runtime asks, removed on `Accepted` where `remove` says, left
    /// on `Failed`, and left on `Refused` and remembered in `refused` with
    /// its stamp — a refusal is not a consumption, and the file is the only
    /// copy.
    #[must_use]
    pub fn arrival(
        &self,
        origin: String,
        (name, stamp): Listed,
        remove: bool,
        refused: &Refused<String, Stamp>,
    ) -> Arrived {
        let connection = self.clone();
        let removing = name.clone();
        let read = Arc::new(OnceLock::new());
        let opened = Arc::clone(&read);
        let told = Acknowledgement::deferred(move |verdict| match verdict {
            // What the listing said, where nothing of it was read.
            Verdict::Accepted if remove => {
                let read = opened.get().copied().unwrap_or(stamp);
                (connection.with(|client| client.remove_read(&removing, read))).map(drop)
            }
            Verdict::Accepted | Verdict::Refused(_) | Verdict::Failed => Ok(()),
        });
        let acknowledgement = refused.retained(name.clone(), stamp, told, !remove);
        let mut file = ShareFile {
            connection: self.clone(),
            name,
            listed: stamp.length,
            read,
            open: None,
            offset: 0,
        };
        let body = chunked(move || file.next_chunk());
        if remove {
            return Arrived::new(origin, body, acknowledgement).detected();
        }
        // Keep the Ledger identity stable across reconnects and restarts.
        // A changed body under the same stamp is a receipt conflict.
        Arrived::new(origin.clone(), body, acknowledgement)
            .with_record(&[
                "smb",
                &origin,
                &stamp.written.to_string(),
                &stamp.length.to_string(),
            ])
            .detected()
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
    /// Its length as it was listed.
    listed: u64,
    /// Its stamp as it was opened: what its removal compares.
    read: Arc<OnceLock<Stamp>>,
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
                self.read.get_or_init(|| stamp);
                *self.open.insert((id, stamp.length))
            }
        };
        if length != self.listed {
            return Err(TransportError::retryable("the file changed after listing"));
        }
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
    /// fails (C-DTOR-BLOCK; until 2026-12-09 it closed the file here).
    fn drop(&mut self) {
        if let Some((id, _)) = self.open.take() {
            self.connection.client().close_later(id);
        }
    }
}
