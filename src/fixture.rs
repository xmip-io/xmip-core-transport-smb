//! What this crate's tests log on with: a stand-in for ntlm's presenter,
//! which a technology's tests never link (ADR-0068, amendment 2026-12-04),
//! saying the two tokens a logon with a password says — a NEGOTIATE, then
//! an AUTHENTICATE carrying the `NTLMv2` response — and the
//! session key it agreed, through the estate's one arithmetic
//! (`ntlm::response`). What ntlm's presenter says, its MIC and
//! its key exchange among it, is its own module's to test against MS-NLMP's
//! worked example and its gate; the two meet where the build links them,
//! the estate's far-end tests (`.src/test/service/far_ends/secured.rs`).

use std::sync::Arc;

use identity::authenticate::AuthenticateError;
use identity::authenticate::present::{Identity, Presenter, unpresented};
use ntlm::flags::{NEGOTIATE_NTLM, NEGOTIATE_UNICODE};
use ntlm::response::{exported_key, nt_hash, nt_response, response_key};
use ntlm::{Authenticate, Challenge, ClientChallenge, Negotiate};
use transport::{
    Channel, Configured as _, Exchange, Form, Presented, Presenting, Said, Secured, Step,
};
use xcore::{Mechanism, SecretKind};

use crate::SmbTransport;

/// What the stand-in asks a server to agree to: names in UTF-16, NTLM.
const FLAGS: u32 = NEGOTIATE_UNICODE | NEGOTIATE_NTLM;

/// An AUTHENTICATE for `user` in `domain`, its `NTLMv2` response the one
/// `password` makes over the server's `challenge`, and `Z(24)` its LM one.
pub(crate) fn authenticate(
    domain: &str,
    user: &str,
    password: &str,
    challenge: [u8; 8],
) -> Authenticate {
    let key = response_key(&nt_hash(password), user, domain);
    let blob = ClientChallenge::at(1_800_000_000).to_blob(codec::random::array());
    Authenticate {
        domain: domain.to_string(),
        user: user.to_string(),
        flags: FLAGS,
        lm_response: vec![0; 24],
        nt_response: nt_response(&key, &challenge, &blob),
        ..Authenticate::default()
    }
}

/// The Location's own secret `secured`, going out in the security token
/// SMB carries it in, by the stand-in.
pub(crate) fn own(secured: Secured) -> Presenting {
    Presenting::own(secured, vec![by()])
}

/// The Party `party`'s identity `value`, `DOMAIN\user`, by the secret
/// `secured`, going out by the stand-in.
///
/// # Panics
///
/// Never: one identity is handed.
pub(crate) fn party(party: &str, value: &str, secured: Secured) -> Presenting {
    let presented = Presented::new(value, secured, vec![by()]);
    Presenting::party(party, vec![presented]).expect("an identity")
}

/// The stand-in, in the form SMB's own secret goes out in.
fn by() -> (Arc<dyn Presenter>, Form) {
    let form = SmbTransport::OWN.first().copied();
    (
        Arc::new(Ntlm),
        form.expect("SMB names the form its own secret goes out in"),
    )
}

/// A stand-in for ntlm's presenter.
struct Ntlm;

impl Presenter for Ntlm {
    fn mechanism(&self) -> Mechanism {
        transport::stand_in::mechanism()
    }

    fn forms(&self) -> &'static [Form] {
        SmbTransport::OWN
    }

    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if !SmbTransport::OWN.contains(&form) {
            return Err(unpresented(&self.mechanism(), form));
        }
        // The tests' far ends are on loopback: what a server held to its own
        // name reads in the response.
        if channel.service() != Some("cifs/127.0.0.1") {
            return Err(AuthenticateError::new(format!(
                "a logon names the server it is for, and this one names {:?}",
                channel.service()
            )));
        }
        let password = identity.held(SecretKind::Password, "ntlm")?.to_string();
        let (domain, user) = identity
            .value
            .split_once('\\')
            .unwrap_or(("", identity.value));
        Ok(Box::new(LoggingOn {
            domain: domain.to_string(),
            user: user.to_string(),
            password: Some(password),
            negotiated: false,
            agreed: None,
        }))
    }
}

/// One stand-in logon: the NEGOTIATE, then the AUTHENTICATE, then nothing.
struct LoggingOn {
    domain: String,
    user: String,
    password: Option<String>,
    negotiated: bool,
    agreed: Option<[u8; 16]>,
}

impl Exchange for LoggingOn {
    fn step(&mut self, challenge: &[u8]) -> Result<Step, AuthenticateError> {
        if !self.negotiated {
            self.negotiated = true;
            return Ok(Step::Send(Said::new(Negotiate::new(FLAGS).to_bytes())));
        }
        let Some(password) = self.password.take() else {
            return Ok(Step::Done);
        };
        let offered = Challenge::parse(challenge)?;
        let made = authenticate(
            &self.domain,
            &self.user,
            &password,
            offered.server_challenge,
        );
        let key = response_key(&nt_hash(&password), &self.user, &self.domain);
        let (proof, _) = made.ntlmv2()?;
        self.agreed = Some(exported_key(&key, proof, &made)?);
        Ok(Step::Send(Said::new(made.to_bytes())))
    }

    fn session_key(&self) -> Option<&[u8]> {
        self.agreed.as_ref().map(<[u8; 16]>::as_slice)
    }
}
