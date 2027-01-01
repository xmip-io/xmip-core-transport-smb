//! A share as the file family's claim sees one
//! (`transport::claim::ClaimSite`; ADR-0024), in SMB2's words.
//!
//! A turn is a file created only where nothing of its name lies
//! (`FILE_CREATE`), the claimant written in it, so a starting node finds its
//! own. The claim is `SET_INFO` with `FileRenameInformation` through a handle
//! opened to delete the file and sharing it with readers alone, so a server
//! refuses it while a producer holds the file open. A return is the same
//! rename without `ReplaceIfExists`: a file dropped under the name since is
//! never replaced.

use transport::claim::{ClaimSite, Listed, Restore, is_turn};
use transport::error::{Result, protocol_error};

use crate::client::{Client, status_error};
use crate::connection::Connection;
use crate::directory::{Stamp, status_name};
use crate::{message, wire};

/// The most UTF-16 code units a name on a share has, NTFS's and Samba's.
const LONGEST: usize = 255;

/// Whether `status` says nothing of the name lies there, or is on its way
/// out.
const fn gone(status: u32) -> bool {
    matches!(
        status,
        wire::STATUS_OBJECT_NAME_NOT_FOUND | wire::STATUS_DELETE_PENDING
    )
}

/// Whether `status` says the name is not to be had now: gone, taken, held
/// open, no file, or no name at all.
const fn not_had(status: u32) -> bool {
    gone(status)
        || matches!(
            status,
            wire::STATUS_OBJECT_NAME_COLLISION
                | wire::STATUS_SHARING_VIOLATION
                | wire::STATUS_FILE_IS_A_DIRECTORY
                | wire::STATUS_OBJECT_NAME_INVALID
        )
}

impl ClaimSite for Connection {
    type Stamp = Stamp;

    fn modified(&self, stamp: &Stamp) -> Option<i128> {
        stamp.modified()
    }

    fn listed(&self) -> Result<Vec<Listed<Stamp>>> {
        let listed = self.with(|client| client.list("*"))?;
        Ok((listed.into_iter())
            .map(|(name, stamp)| (name, Some(self.stamped(stamp))))
            .collect())
    }

    fn passed_over(&self) -> Vec<String> {
        self.with(|client| Ok(std::mem::take(&mut client.passed_over)))
            .unwrap_or_default()
    }

    fn turns(&self) -> Result<Vec<String>> {
        let listed = self.with(|client| client.list("*"))?;
        Ok((listed.into_iter())
            .map(|(name, _)| name)
            .filter(|name| is_turn(name))
            .collect())
    }

    fn stamp(&self, name: &str) -> Result<Option<Stamp>> {
        self.with(|client| {
            let opened = client.asked(wire::CREATE, message::open_to_look(name)?)?;
            if not_had(opened.status) {
                return Ok(None);
            }
            let (id, stamp) = opened.successful().and_then(message::created)?;
            client.close(id)?;
            Ok(Some(self.stamped(stamp)))
        })
    }

    fn take_turn(&self, turn: &str, claimant: &str) -> Result<bool> {
        self.with(|client| {
            let request = message::create_request(turn, message::FILE_CREATE, 0)?;
            let created = client.asked(wire::CREATE, request)?;
            if not_had(created.status) {
                return Ok(false);
            }
            let (id, _) = created.successful().and_then(message::created)?;
            let written = client.write_at(id, 0, claimant.as_bytes());
            let closed = client.close(id);
            let Err(failed) = written.and(closed) else {
                return Ok(true);
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the failure to name its holder is the one said; a turn its removal \
                          leaves names nobody"
            )]
            let _ = client.remove(turn);
            Err(failed)
        })
    }

    fn holder(&self, turn: &str) -> Result<Option<String>> {
        self.with(|client| {
            let opened = client.asked(wire::CREATE, message::open_beside(turn)?)?;
            if not_had(opened.status) {
                return Ok(None);
            }
            let (id, _) = opened.successful().and_then(message::created)?;
            let read = client.read_at(id, 0);
            let closed = client.close(id);
            let held = read?;
            closed?;
            Ok(held.and_then(|name| String::from_utf8(name).ok()))
        })
    }

    fn drop_turn(&self, turn: &str, _claimant: &str) -> Result<()> {
        self.delete(turn)
    }

    /// `false` too where this file alone is denied: its turn was had, so the
    /// share takes writes, and the listing goes on with the rest.
    fn rename(&self, from: &str, to: &str) -> Result<bool> {
        let status = self.with(|client| client.rename(from, to, false))?;
        if not_had(status) || status == wire::STATUS_ACCESS_DENIED {
            return Ok(false);
        }
        renamed(status).map(|()| true)
    }

    fn unnameable(&self, name: &str) -> Option<String> {
        let units = name.encode_utf16().count();
        (units > LONGEST).then(|| {
            format!("its claimed name, {units} characters, is over the {LONGEST} a share takes")
        })
    }

    fn restore(&self, claimed: &str, dropped: &str) -> Result<Restore> {
        self.with(|client| {
            let status = client.rename(claimed, dropped, false)?;
            Ok(match status {
                wire::STATUS_SUCCESS => Restore::Back,
                wire::STATUS_OBJECT_NAME_COLLISION => Restore::Kept(format!(
                    "returning {dropped}: a file of that name was dropped since"
                )),
                status if gone(status) => Restore::Gone,
                status => Restore::Kept(format!(
                    "returning {dropped}: the server answered {} ({status:#010x})",
                    status_name(status)
                )),
            })
        })
    }

    fn delete(&self, name: &str) -> Result<()> {
        self.with(|client| client.remove(name))
    }
}

impl Client {
    /// `from` renamed to `to`, over a file lying there where `replace` says,
    /// and the status of the step the server refused, or success.
    ///
    /// # Errors
    /// Where the server could not be asked.
    pub fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<u32> {
        let opened = self.asked(wire::CREATE, message::open_to_rename(from)?)?;
        if opened.status != wire::STATUS_SUCCESS {
            return Ok(opened.status);
        }
        let (id, _) = message::created(&opened.body)?;
        let renamed = message::rename_request(id, to, replace)
            .and_then(|request| self.asked(wire::SET_INFO, request));
        self.close(id)?;
        Ok(renamed?.status)
    }

    /// Remove `name`: opened to be removed as it is closed, and closed; one
    /// already gone is removed.
    ///
    /// # Errors
    /// Where the server refused.
    pub fn remove(&mut self, name: &str) -> Result<()> {
        let request =
            message::create_request(name, message::FILE_OPEN, message::FILE_DELETE_ON_CLOSE)?;
        let opened = self.asked(wire::CREATE, request)?;
        if gone(opened.status) {
            return Ok(());
        }
        let (id, _) = opened.successful().and_then(message::created)?;
        self.close(id)
    }

    /// Write `data` to `id` at `offset`, one message.
    ///
    /// # Errors
    /// Where the server refused or wrote short.
    pub fn write_at(&mut self, id: message::FileId, offset: u64, data: &[u8]) -> Result<()> {
        let request = message::write_request(id, offset, data)?;
        let written = message::written(self.asked(wire::WRITE, request)?.successful()?)?;
        if written as usize == data.len() {
            return Ok(());
        }
        Err(protocol_error(format!(
            "the server wrote {written} of {} bytes",
            data.len()
        )))
    }
}

/// A rename's `status`, the error it names where it is not success.
///
/// # Errors
/// Where the server refused.
pub fn renamed(status: u32) -> Result<()> {
    if status == wire::STATUS_SUCCESS {
        return Ok(());
    }
    Err(status_error("a rename", status))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::thread;
    use std::time::Duration;

    use transport::claim::{Claimant, Claiming, Taken};
    use transport::{
        Arrived, Configured as _, NodeLocation, NodeStart, Transport, TransportError, Verdict,
    };

    use super::*;
    use crate::session::{SHARE, Session};
    use crate::{Event, SmbTransport};

    /// `act` run on a transport of its own, against `files` on a share
    /// served until it is done, and what the share saw and holds then.
    fn on_share<T: Send>(
        files: &[(&str, &[u8])],
        act: impl FnOnce(SmbTransport) -> T + Send,
    ) -> (T, Vec<Event>, Session) {
        let limit = Duration::from_secs(2);
        let far_end = SmbTransport::new("127.0.0.1:0", SHARE).timing_out_after(limit);
        let (listener, address) = far_end.bind().expect("binding");
        let near = SmbTransport::new(address, SHARE).timing_out_after(limit);
        thread::scope(|scope| {
            let acting = scope.spawn(move || act(near));
            let files: BTreeMap<_, _> = (files.iter())
                .map(|(name, bytes)| ((*name).to_string(), bytes.to_vec()))
                .collect();
            let accepted = far_end.accept_one(&listener).expect("accepting");
            let mut session = accepted.with_files(files);
            let mut events = Vec::new();
            while let Some(event) = session.next_event().expect("serving") {
                events.push(event);
            }
            (acting.join().expect("thread"), events, session)
        })
    }

    fn names(session: &Session) -> Vec<&str> {
        session.files().keys().map(String::as_str).collect()
    }

    /// Two nodes over one share, racing: each file is claimed by one of
    /// them, and no turn is left.
    #[test]
    fn two_nodes_over_one_share_take_each_file_once() {
        let files: Vec<String> = (0..20).map(|n| format!("{n:02}.edi")).collect();
        let lying: Vec<(&str, &[u8])> = files.iter().map(|n| (n.as_str(), &b"UNB"[..])).collect();
        let (taken, _, session) = on_share(&lying, |near| {
            let share = Connection::new(near.connect().expect("connected"), false);
            let take = |node: &str| {
                let start = NodeStart::next(NodeLocation::new(format!("place-{node}")));
                let claims: Claiming<Stamp> = Claiming::recovering(Claimant::of(&start));
                (0..3).try_fold(Vec::new(), |mut all: Vec<Taken>, _| {
                    all.extend(claims.take(&share, usize::MAX)?);
                    Ok::<_, TransportError>(all)
                })
            };
            thread::scope(|scope| {
                let one = scope.spawn(|| take("a"));
                let two = scope.spawn(|| take("b"));
                let mut both = one.join().expect("thread").expect("taken");
                both.extend(two.join().expect("thread").expect("taken"));
                both
            })
        });
        let mut dropped: Vec<_> = taken.iter().map(|one| one.dropped.clone()).collect();
        dropped.sort();
        assert_eq!(dropped, files, "each by one of them");
        let mut claimed: Vec<_> = taken.iter().map(|one| one.claimed.as_str()).collect();
        claimed.sort_unstable();
        assert_eq!(names(&session), claimed, "under its claim, no turn left");
    }

    /// A share longer than one answer is listed to its end, its folders
    /// taken for no files.
    #[test]
    fn a_share_longer_than_one_answer_is_listed_to_its_end_without_its_folders() {
        let files: Vec<String> = (0..1500).map(|n| format!("order-{n:04}.edi")).collect();
        let mut lying: Vec<(&str, &[u8])> = files.iter().map(|n| (n.as_str(), &b""[..])).collect();
        lying.push(("old/c.edi", b""));
        let (listed, ..) = on_share(&lying, |near| {
            let mut client = near.connect().expect("connected");
            client.list("*").expect("listed")
        });
        let names = listed.into_iter().map(|(name, _)| name);
        assert!(names.eq(files));
    }

    /// A file still growing is found again, never taken; once it lies as it
    /// was found it is taken whole.
    #[test]
    fn a_file_still_written_is_not_taken_until_it_lies_unchanged() {
        let (taken, _, session) = on_share(&[], |near| {
            let share = Connection::new(near.connect().expect("connected"), false);
            let claims: Claiming<Stamp> = Claiming::new(Claimant::process());
            let take = || claims.take(&share, usize::MAX).expect("listed");
            let write = |id, at, data: &[u8]| share.with(|client| client.write_at(id, at, data));
            let id = share.with(|client| client.create("1.edi")).expect("begun");
            write(id, 0, b"UN").expect("written");
            assert_eq!(take(), [], "found");
            write(id, 2, b"B+").expect("written on");
            assert_eq!(take(), [], "grown since");
            share.with(|client| client.close(id)).expect("whole");
            take()
        });
        assert_eq!(taken.len(), 1);
        assert_eq!(session.files()[&taken[0].claimed], b"UNB+");
    }

    /// A Location that leaves what it accepts receives a file once, claims
    /// nothing on the share, and receives it again once it is written again.
    #[test]
    fn a_file_left_in_place_arrives_once_and_again_when_written() {
        let ((), events, session) = on_share(&[("1.edi", b"first")], |near| {
            let near = near.leaving_files();
            let received = || -> Vec<Arrived> { near.receive().expect("listed") };
            assert_eq!(received().len(), 0, "found");
            let mut first = received();
            let record = first[0].source_record().expect("a record");
            assert!(record.left, "its receipt is kept without end");
            assert_eq!(first.remove(0).taken().expect("read").bytes, b"first");
            assert_eq!(received().len() + received().len(), 0, "unchanged");
            near.send("1.edi", b"later").expect("written again");
            assert_eq!(received().len(), 0);
            let later = received().remove(0);
            assert_ne!(later.source_record(), Some(record), "another record");
            assert_eq!(later.taken().expect("read").bytes, b"later");
        });
        assert_eq!(names(&session), ["1.edi"]);
        let removed = events.iter().any(|e| matches!(e, Event::Removed(_)));
        assert!(!removed, "claimed and removed nothing: {events:?}");
    }

    /// A refused claimed file goes back under its name, never over one
    /// dropped there since, and keeps when it was written.
    #[test]
    fn a_return_never_replaces_what_was_dropped_since() {
        let ((), _, session) = on_share(&[("1.edi", b"first")], |near| {
            assert_eq!(near.receive().expect("listed").len(), 0, "found");
            let first = near.receive().expect("listed").remove(0);
            near.send("1.edi", b"later").expect("dropped since");
            let (_, body, told) = first.into_parts();
            drop(body);
            let kept = told.acknowledge(Verdict::Failed).expect_err("held");
            assert!(kept.message.contains("was dropped since"), "{kept}");
        });
        assert_eq!(names(&session).len(), 2, "{:?}", names(&session));
        assert_eq!(session.files()["1.edi"], b"later");
    }
}
