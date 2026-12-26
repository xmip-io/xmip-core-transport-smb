//! A session's arrivals: a file the client wrote under its own name, and a
//! sent file written beside its target and renamed into place
//! (`crate::placing`; ADR-0024 clause 5, amendment 2026-12-05), each handed
//! up as the handle that wrote or renamed it is closed — a sent file never
//! under the name it was written as, which no listing takes. A rename
//! replaces a file lying there where the client says so, as
//! `ReplaceIfExists` asks.

use transport::claim::{is_unfinished, may_arrive};
use transport::error::Result;
use transport::taken::Taken;

use super::{Event, Session};
use crate::message;
use crate::wire::{self, Message};

impl Session {
    /// `CLOSE`: a file opened to delete removed, and one written, or
    /// renamed into place, under a name that may arrive handed up.
    pub(super) fn on_close(&mut self, request: &Message) -> Result<Option<Event>> {
        let id = message::close_id(&request.body)?;
        let open = self.handles.remove(&id.0);
        self.answer(request, wire::STATUS_SUCCESS, message::close_response())?;
        let Some(open) = open else {
            return Ok(None);
        };
        if open.delete_on_close {
            self.files.remove(&open.name);
            self.written.forget(&open.name);
            return Ok(Some(Event::Removed(open.name)));
        }
        Ok((open.written && may_arrive(&open.name)).then(|| self.arrived(&open.name)))
    }

    /// `SET_INFO`: the open file to be removed as it is closed, or renamed.
    pub(super) fn on_set_info(&mut self, request: &Message) -> Result<Option<Event>> {
        let Some(id) = message::removal_id(&request.body)? else {
            return self.on_rename(request);
        };
        let status = if let Some(open) = self.handles.get_mut(&id.0) {
            open.delete_on_close = true;
            wire::STATUS_SUCCESS
        } else {
            wire::STATUS_OBJECT_NAME_NOT_FOUND
        };
        self.answer(request, status, message::set_info_response())?;
        Ok(None)
    }

    /// `SET_INFO`'s rename: the open file renamed to the name it gives,
    /// refused onto a file lying there unless it replaces it; a sent file
    /// renamed into place arrives as its handle is closed, the send's last
    /// step.
    fn on_rename(&mut self, request: &Message) -> Result<Option<Event>> {
        let (id, to, replace) = message::rename_fields(&request.body)?;
        let Some(from) = self.handles.get(&id.0).map(|open| open.name.clone()) else {
            self.answer(request, wire::STATUS_OBJECT_NAME_NOT_FOUND, Vec::new())?;
            return Ok(None);
        };
        if from != to && self.files.contains_key(&to) && !replace {
            self.answer(request, wire::STATUS_OBJECT_NAME_COLLISION, Vec::new())?;
            return Ok(None);
        }
        let bytes = self.files.remove(&from).unwrap_or_default();
        self.files.insert(to.clone(), bytes);
        self.written.forget(&from);
        self.written.touch(&to);
        let placed = is_unfinished(&from) && may_arrive(&to);
        if let Some(open) = self.handles.get_mut(&id.0) {
            open.name = to;
            open.written |= placed;
        }
        self.answer(request, wire::STATUS_SUCCESS, message::set_info_response())?;
        Ok(None)
    }

    /// The file `name` as it arrived.
    fn arrived(&self, name: &str) -> Event {
        let bytes = self.files.get(name).cloned().unwrap_or_default();
        let origin = format!("smb://{}/{}/{name}", self.peer, self.tree);
        Event::Committed(Taken::new(origin, bytes))
    }
}
