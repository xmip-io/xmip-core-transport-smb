//! A file on the share removed: by its name, and only while it is the one
//! that was read.

use transport::error::Result;

use super::Client;
use crate::directory::Stamp;
use crate::{message, wire};

impl Client {
    /// Remove `name`: opened to be removed as it is closed, and closed.
    ///
    /// # Errors
    /// Where there is no such file, or the server refused.
    pub fn remove(&mut self, name: &str) -> Result<()> {
        let request =
            message::create_request(name, message::FILE_OPEN, message::FILE_DELETE_ON_CLOSE)?;
        let (id, _) = message::created(&self.call(wire::CREATE, request)?.body)?;
        self.close(id)
    }

    /// Remove `name` where the file lying there is still the one of `read`,
    /// and whether it was. The stamp is the opened file's own, and while it
    /// is open no other writes, renames or replaces it, so the file removed
    /// is the file compared. Until 2026-12-25 it was removed by its name
    /// alone: a file put in place of the one read went with it, unread.
    ///
    /// # Errors
    /// Where there is no such file, another holds it open to write, or the
    /// server refused.
    pub fn remove_read(&mut self, name: &str, read: Stamp) -> Result<bool> {
        let request = message::open_to_remove(name)?;
        let (id, lying) = message::created(&self.call(wire::CREATE, request)?.body)?;
        let same = lying == read;
        let told = if same {
            (self.call(wire::SET_INFO, message::removal_request(id))).map(drop)
        } else {
            Ok(())
        };
        let closed = self.close(id);
        told.and(closed).map(|()| same)
    }
}
