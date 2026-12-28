//! What a server answers: the message that counts, the failure its status
//! names, and the logon it admits.

use std::io::Read;

use transport::error::{Result, TransportError, protocol_error};
use transport::{Said, Step};

use crate::directory;
use crate::message;
use crate::wire::{self, Message, Received};

/// The answer to message `id` off `reader`. A server that takes its time
/// says so first with `STATUS_PENDING`, once (MS-SMB2 section 3.3.4.4): the
/// answer that counts follows it. That word goes unsigned (section 3.2.5.1.3)
/// and says nothing else, so nothing of it is taken.
pub(super) fn answer_to(id: u64, reader: &mut impl Read) -> Result<Received> {
    let mut said_pending = false;
    loop {
        let answer = Received::expect(reader)?;
        if answer.message.message_id != id {
            return Err(protocol_error("an answer to another message"));
        }
        if answer.message.status != wire::STATUS_PENDING {
            return Ok(answer);
        }
        if said_pending {
            return Err(protocol_error("a second interim answer to one message"));
        }
        said_pending = true;
    }
}

impl Message {
    /// This answer's body, where its status says success.
    ///
    /// # Errors
    /// The failure its status names.
    pub fn successful(&self) -> Result<&[u8]> {
        if self.status == wire::STATUS_SUCCESS {
            return Ok(&self.body);
        }
        Err(status_error("the server answered", self.status))
    }
}

/// Refuse the session of a user that `flags` says is none this transport can
/// sign: a guest's or nobody's, which has no key, or one encrypted alone.
pub(super) fn signable(flags: u16) -> Result<()> {
    if flags & (message::GUEST | message::ANONYMOUS) != 0 {
        return Err(TransportError::permanent(
            "the server admitted the logon as a guest, whose messages nobody can sign: it holds \
             no such user, or takes any",
        ));
    }
    if flags & message::ENCRYPTED != 0 {
        return Err(TransportError::permanent(
            "the server takes encrypted messages alone, and SMB 3 encryption is not spoken",
        ));
    }
    Ok(())
}

/// The security token a presentation's `step` says, kept as it was said so
/// it is zeroed as it is dropped; a presentation that ended before the
/// session setup did is refused.
pub(super) fn token(step: Step) -> Result<Said> {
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
    if matches!(
        status,
        0xC000_0043 | 0xC000_0203 | 0x8000_0011 | 0xC000_0235
    ) {
        TransportError::retryable(text)
    } else {
        TransportError::permanent(text)
    }
}
