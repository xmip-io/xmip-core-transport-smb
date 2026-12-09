//! A sent file put in place on an SMB share: written beside its target
//! under a name no receive takes, and renamed over it (`SET_INFO` with
//! `FileRenameInformation` and `ReplaceIfExists`) once whole and kept, as
//! the file family puts every sent file in place
//! (`transport::claim::Claimant::place`; ADR-0024 clause 5, amendment
//! 2026-12-05). A reader at the far end, Xmip's receive or a Party's own
//! poller, finds the target as it was or whole, never in between. Until
//! 2026-12-05 a send created its target's name and wrote into it, so a
//! poller could take it half written and a send that failed left a part
//! under the real name (open problem 297).
//!
//! The file is created new, never over a file lying there, written and
//! closed, then opened again and renamed; a server that cannot replace the
//! target refuses the rename, and the send fails with the target as it
//! was. A send that fails removes what it wrote. Where the connection broke
//! first, the file stays under the mark (open problem 299).

use transport::Outgoing;
use transport::claim::{Claimant, Placing};
use transport::error::Result;

use crate::client::Client;

impl Client {
    /// `outgoing`'s body put in place as `name` on the share: written
    /// beside it under the name `claimant` gives, and renamed over it once
    /// whole and kept ([`Outgoing::kept`]).
    ///
    /// # Errors
    /// Where the body could not be read, the Ledger did not keep it, or the
    /// server refused a step; the target is left as it was.
    pub fn place(
        &mut self,
        claimant: &Claimant,
        name: &str,
        outgoing: &Outgoing<'_>,
    ) -> Result<()> {
        claimant.place(
            name,
            &mut Beside {
                client: self,
                outgoing,
            },
            || outgoing.kept(),
        )
    }
}

/// A send's file on the share: the session it is written over, and the
/// body it is written from.
struct Beside<'c, 'o, 'b> {
    client: &'c mut Client,
    outgoing: &'o Outgoing<'b>,
}

impl Placing for Beside<'_, '_, '_> {
    /// Created new, written a `WRITE` at a time as the body is read, and
    /// closed whether or not the body was whole.
    fn write(&mut self, written: &str) -> Result<()> {
        let id = self.client.create(written)?;
        let wrote = self.client.write_all(id, self.outgoing);
        let closed = self.client.close(id);
        wrote.and(closed)
    }

    /// Opened, renamed over the target and closed, the close the last
    /// step: Xmip's own far end hands the file up as it is closed.
    fn replace(&mut self, written: &str, target: &str) -> Result<()> {
        let (id, _) = self.client.open(written)?;
        let renamed = self.client.rename(id, target);
        let closed = self.client.close(id);
        renamed.and(closed)
    }

    fn discard(&mut self, written: &str) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the send already failed and says so; a file the remove leaves stays \
                      under the mark, open problem 299"
        )]
        let _ = self.client.remove(written);
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "a test indexes what it built: a panic there is the test's failure"
)]
mod tests {
    use std::assert_matches;
    use std::collections::BTreeMap;
    use std::time::Duration;

    use transport::claim::{SENDING, is_unfinished};
    use transport::taken::Taken;
    use transport::{Arrived, Configured as _, Outgoing, Transport, TransportError};

    use crate::session::SHARE;
    use crate::{Event, SmbTransport};

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Open problem 297, 2026-12-05: a send created its target's name and
    /// wrote into it, so a reader could take it half written. It is written
    /// beside the target and renamed over it, the file lying there
    /// replaced; the far end hands up the file under its name once it is
    /// renamed into place, never the name it was written under, and a send
    /// that fails leaves the target as it was and nothing beside it.
    #[test]
    fn a_sent_file_is_renamed_into_place_whole_or_not_at_all() {
        let far_end = SmbTransport::new("127.0.0.1:0", SHARE).timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let near = SmbTransport::new(address, SHARE).timing_out_after(secs(2));
        assert_matches!(near.holds_back(), Some(_));
        let sender = std::thread::spawn(move || {
            near.send("1.edi", b"UNB new")?;
            let short = Outgoing::new(100_000, || Ok(Box::new(&b"UNB"[..])));
            Ok::<_, TransportError>(near.send_from("1.edi", short).is_err())
        });
        let files = BTreeMap::from([("1.edi".to_string(), b"UNB old".to_vec())]);
        let mut session = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_files(files);
        let mut events = Vec::new();
        while let Some(event) = session.next_event().expect("serving") {
            events.push(event);
        }
        assert!(
            sender.join().expect("thread").expect("sent"),
            "the short one"
        );
        let committed: Vec<&Taken> = (events.iter())
            .filter_map(|event| match event {
                Event::Committed(taken) => Some(taken),
                _ => None,
            })
            .collect();
        assert_eq!(committed.len(), 1, "{events:?}");
        assert!(committed[0].origin_uri.ends_with("/xmip/1.edi"));
        assert_eq!(committed[0].bytes, b"UNB new");
        // Every open is a create here: the write's, the rename's and the
        // removal's, each of the one name.
        let mut created: Vec<&String> = (events.iter())
            .filter_map(|event| match event {
                Event::Created(name) if is_unfinished(name) => Some(name),
                _ => None,
            })
            .collect();
        created.dedup();
        assert_eq!(created.len(), 2, "each send beside its target: {events:?}");
        assert!(created[0].starts_with(&format!("1.edi{SENDING}process-")));
        let left = session.files();
        assert_eq!(left.keys().collect::<Vec<_>>(), ["1.edi"], "{left:?}");
        assert_eq!(left["1.edi"], b"UNB new");
    }

    /// A receive passes over a file a send is still writing beside its
    /// target, and leaves it where it lies.
    #[test]
    fn a_receive_passes_over_a_file_not_yet_in_place() {
        let far_end = SmbTransport::new("127.0.0.1:0", SHARE).timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let receiver = std::thread::spawn(move || {
            (SmbTransport::new(address, SHARE).timing_out_after(secs(2)))
                .receive()?
                .into_iter()
                .map(Arrived::taken)
                .collect::<transport::error::Result<Vec<_>>>()
        });
        let writing = format!("2.edi{SENDING}process-1.0.1");
        let files = BTreeMap::from([
            ("1.edi".to_string(), b"UNB whole".to_vec()),
            (writing.clone(), b"UNB ha".to_vec()),
        ]);
        let mut session = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_files(files);
        while session.next_event().expect("serving").is_some() {}
        let taken = receiver.join().expect("thread").expect("received");
        assert_eq!(taken.len(), 1, "{taken:?}");
        assert!(taken[0].origin_uri.ends_with("/xmip/1.edi"));
        let left: Vec<&String> = session.files().keys().collect();
        assert_eq!(left, [&writing], "left where it lies");
    }
}
