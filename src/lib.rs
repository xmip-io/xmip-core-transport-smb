#![forbid(unsafe_code)]
// It reads bytes a Party sent: SMB2 messages and their fields.
#![cfg_attr(
    not(test),
    warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)
)]

//! Streams that arrive as files on an SMB share. One file is one Stream,
//! its name kept beside it.
//!
//! SMB is the file share every Windows network already has, and a folder
//! on one is a drop box a Party writes into and an integrator reads out
//! of. What is spoken here is SMB2 and SMB 3, the latest dialect both ends
//! speak from 2.0.2 to 3.1.1 ([`signing::DIALECTS`]), over TCP on port 445
//! (`wire.rs`): `NEGOTIATE`, `SESSION_SETUP` with the three `NTLMSSP`
//! messages as `xmip-core-library-ntlm` lays them out, `TREE_CONNECT` to one
//! share, then `CREATE`, `WRITE`, `READ`,
//! `CLOSE` and `QUERY_DIRECTORY` over one file (`message.rs`). A Receive
//! Location lists the share and hands each file back unread, read a `READ`
//! at a time as the runtime asks and removed only when its receive cycle
//! accepted it ([`connection`]); a refused file goes back under its name and
//! is not received again while it is unchanged, and a file a send is still
//! writing is passed over. A Send Location writes each Message's file
//! beside its target and renames it into place once whole and kept
//! ([`placing`]; ADR-0024, amendment 2026-12-05), named as the file family
//! names one (`transport::file_name`; amendment 2026-12-02): the name it
//! was received under, else its `name` pattern or the identifier.
//! [`Session`] is one client's worth of server over one share in memory,
//! the far end a test stands up (ADR-0051); no Location accepts clients
//! through it.
//!
//! A Location that names a secret logs on with its password, for the
//! `domain` and `user` its settings name, and one handed a Party's
//! `password` identity for the user its value names, in the domain the
//! value names or else the Location's; one that names none logs on as a
//! guest. The logon is presented by ntlm's
//! presenter, handed in by the build (`Configured::OWN`, `FRAMES`; ADR-0019
//! clause 3, amendment 2026-12-04), its secret read as each session is set
//! up: the NEGOTIATE, then the AUTHENTICATE answering the server's
//! CHALLENGE, which this crate frames in the session setup ([`client`]) and
//! computes nothing of. Its far end checks a logon ([`logon`]).
//!
//! **Signed.** Every message of a session a user is named for is signed,
//! both ways, under the key that logon agreed ([`signing`]), and one that
//! comes unsigned or changed is refused; so is a server that admits the user
//! as a guest, whose session cannot be signed. A guest's own session is not.
//!
//! A file is taken once two listings found it alike, by one node, as the
//! file family takes one (`transport::claim`; ADR-0024 clause 5): claimed by
//! a rename made holding its turn ([`site`]). A Location told to leave what
//! it accepts (`transport::LEAVE_IN_PLACE`) renames and removes nothing, and
//! receives each file once while it lies unchanged.
//!
//! The origin URI carries what the server knew: `smb://server/share/name`.
//! A Send Location names the empty target, its server and share; a test or
//! a tool names `smb://host:445/share/name`, or a name alone there.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "default")]
pub mod client;
#[cfg(feature = "default")]
pub mod connection;
#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
pub mod directory;
#[cfg(feature = "default")]
pub mod logon;
#[cfg(feature = "default")]
pub mod message;
#[cfg(feature = "default")]
pub mod placing;
#[cfg(feature = "default")]
pub mod session;
#[cfg(feature = "default")]
pub mod signing;
#[cfg(feature = "default")]
pub mod site;
#[cfg(feature = "default")]
pub mod wire;

#[cfg(test)]
mod fixture;

#[cfg(feature = "default")]
use std::{net::TcpListener, time::Duration};

#[cfg(feature = "default")]
pub use client::{Client, Logon};
#[cfg(feature = "default")]
pub use connection::Connection;
#[cfg(feature = "default")]
pub use directory::Stamp;
#[cfg(feature = "default")]
use net::Target;
#[cfg(feature = "default")]
pub use session::{Event, Session};
#[cfg(feature = "default")]
use transport::claim::{Claimant, Claiming, Site, Sited};
#[cfg(feature = "default")]
use transport::error::{Result, TransportError, protocol_error};
#[cfg(feature = "default")]
use transport::listening::{Accepting, Listening};
#[cfg(feature = "default")]
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
#[cfg(feature = "default")]
use transport::{ArrivalIdentity, file_name::Naming, socket, taken::Taken};
#[cfg(feature = "default")]
use transport::{
    Arrived, Channel, Configured, Directions, Form, Frame, NodeStart, Pool, ResourceClaim,
    Transport,
};
#[cfg(feature = "default")]
use xcore::settings::{Read, Settings};

/// The one file the loopback pair puts on the share.
#[cfg(feature = "default")]
const LOOPBACK_FILE: &str = "probe.bin";

#[cfg(feature = "default")]
#[derive(Clone, Debug)]
pub struct SmbTransport {
    server: String,
    share: String,
    /// How a send names the file it writes: its Location's `name` pattern.
    naming: Naming,
    /// What its receive claimed and what lies refused or left, claimed as
    /// the node once it is given one ([`Configured::on_node`]), as this
    /// process before; a send's file beside its target names the same.
    /// Cloned, the transport shares it.
    claiming: Claiming<Stamp>,
    /// The domain and the user its settings name: the Location's own
    /// secret's, `DOMAIN\user`, or a guest's.
    domain: String,
    user: String,
    /// The identity it is handed, which ntlm's presenter presents.
    presenting: Option<transport::Presenting>,
    /// The one login a far end admits, where it is given one.
    admitted: Option<transport::Login>,
    /// The latest dialect a far end agrees to.
    latest: u16,
    /// Whether it leaves what it accepts in place, claiming nothing.
    leaving: bool,
    timeout: Option<Duration>,
    /// The sessions a send writes on and a receive reads on, set up once per
    /// server and share and kept, shared with what a receive handed back.
    sessions: Pool<Connection>,
}

#[cfg(feature = "default")]
impl SmbTransport {
    /// Speak to the server at `server` — `host:445` — about `share`, as a
    /// guest, `WORKGROUP\xmip`, until it is handed an identity
    /// ([`Configured::presenting`]).
    #[must_use]
    pub fn new(server: impl Into<String>, share: impl Into<String>) -> Self {
        Self {
            server: server.into(),
            share: share.into(),
            naming: Naming::default(),
            claiming: Claiming::new(Claimant::process()),
            domain: "WORKGROUP".to_string(),
            user: "xmip".to_string(),
            presenting: None,
            admitted: None,
            latest: signing::LATEST,
            leaving: false,
            timeout: None,
            sessions: Pool::new(),
        }
    }

    /// As a far end, admit `login` alone, refusing any other logon.
    #[must_use]
    pub fn admitting(mut self, login: transport::Login) -> Self {
        self.admitted = Some(login);
        self
    }

    /// As a far end, agree to no dialect later than `dialect`, as an older
    /// server does; 3.1.1 is the latest there is.
    #[must_use]
    pub const fn speaking_up_to(mut self, dialect: u16) -> Self {
        self.latest = dialect;
        self
    }

    /// Leave accepted files in place rather than claiming and removing
    /// them.
    #[must_use]
    pub const fn leaving_files(mut self) -> Self {
        self.leaving = true;
        self
    }

    /// The share path a tree connect names.
    fn share_path(server: &str, share: &str) -> String {
        format!(r"\\{}\{share}", Self::host(server))
    }

    /// The name or address `server` is reached by, its port left out.
    fn host(server: &str) -> &str {
        server.split(':').next().unwrap_or(server)
    }

    /// Connect and connect the tree.
    ///
    /// # Errors
    /// Where the server could not be reached or refused.
    pub fn connect(&self) -> Result<Client> {
        self.connect_to(&self.server, &self.share)
    }

    /// The session kept for this Location's own server and share.
    fn on_own_share<T>(&self, act: impl FnMut(&mut Connection) -> Result<T>) -> Result<T> {
        self.sessions.exchange(
            &format!("{}/{}", self.server, self.share),
            || Ok(Connection::new(self.connect()?, self.leaving)),
            act,
        )
    }

    /// Connect to `share` on `server`, the identity it is handed read now:
    /// each new session reads it, a kept one never again.
    fn connect_to(&self, server: &str, share: &str) -> Result<Client> {
        let path = Self::share_path(server, share);
        Client::connect(server, &path, self.logon(server)?, self.timeout)
    }

    /// Who a new session logs on as: the identity it is handed, in the
    /// security token ntlm's presenter says, its secret read now, for the
    /// user [`Self::named`] names; a guest, by the settings' names, where it
    /// is handed none. SMB2 over TCP is a clear channel, to the service
    /// `cifs/` and the name `server` is reached by: a Windows server may be
    /// set to take no logon made for another (its *Server SPN target name
    /// validation level*).
    fn logon(&self, server: &str) -> Result<Logon> {
        let Some(presenting) = self.presenting.as_ref() else {
            return Ok(Logon::Guest {
                domain: self.domain.clone(),
                user: self.user.clone(),
            });
        };
        let Some((presented, form)) = presenting.framed(Frame::Token) else {
            return Err(TransportError::permanent(format!(
                "{} goes out in no security token, which smb carries",
                presenting.whose()
            )));
        };
        let named = self.named(presented.value());
        let channel = Channel::clear().reaching(&format!("cifs/{}", Self::host(server)));
        let presentation = presented.exchange_for(form, &named, &channel, "smb")?;
        Ok(Logon::Presented(presentation))
    }

    /// The user a logon presents, `DOMAIN\user`: a Party's `value` as it is
    /// where it names its domain, `PARTY-X\orders`; in the Location's
    /// `domain` where it names none; the `domain` and `user` the settings
    /// name for the Location's own secret, which has no value.
    fn named(&self, value: Option<&str>) -> String {
        match value {
            Some(value) if value.contains('\\') => value.to_string(),
            Some(user) => format!("{}\\{user}", self.domain),
            None => format!("{}\\{}", self.domain, self.user),
        }
    }

    /// Bind as the far end clients connect to, and report the address.
    ///
    /// # Errors
    /// Where the address is taken, malformed, or not permitted.
    pub fn bind(&self) -> Result<(TcpListener, String)> {
        socket::bind_tcp(&self.server)
    }

    /// Accept one client on an already-bound listener, admitting only the
    /// login [`Self::admitting`] gave, where it gave one.
    ///
    /// # Errors
    /// Where the connection could not be accepted, or the logon was refused.
    pub fn accept_one(&self, listener: &TcpListener) -> Result<Session> {
        Session::accept(listener, self.latest, self.admitted.as_ref(), self.timeout)
    }

    /// Where a target names the server, share and file itself —
    /// `smb://host:445/share/name` — or is a name alone on this
    /// transport's share; the empty target, a Send Location's, names the
    /// share alone.
    fn resolve<'a>(&'a self, target: &'a str) -> Result<(&'a str, &'a str, &'a str)> {
        match Target::under(Self::SCHEMES, target).map(|named| (named.authority(), named.path())) {
            Some((server, path)) => {
                let (share, name) = path.split_once('/').unwrap_or((path, ""));
                if share.is_empty() {
                    return Err(protocol_error(format!(
                        "{target:?} is not smb://host/share/name"
                    )));
                }
                Ok((server, share, name))
            }
            None if target.contains('/') => Err(protocol_error(format!(
                "{target:?} is not a name on {}",
                self.share
            ))),
            None => Ok((&self.server, &self.share, target)),
        }
    }
}

#[cfg(feature = "default")]
impl Transport for SmbTransport {
    fn name(&self) -> &'static str {
        "smb"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Ordered("a receive lists again what is not yet told")
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Polled("a receive lists the share and returns")
    }

    /// Every file on the share that is finished, not refused as it lies, and
    /// won, listed and claimed on the session kept for the server and share,
    /// set up on the first receive, and handed back unread: each body opens
    /// the claimed file on its first read and reads it a `READ` at a time as
    /// the runtime asks. `Accepted` removes it, `Refused` renames it back
    /// and remembers it, `Failed` renames it back for the next receive. Told
    /// to leave files, it takes each as it lies, once while it is unchanged.
    fn receive_up_to(&self, most: usize) -> Result<Vec<Arrived>> {
        let from = |name: &str| format!("smb://{}/{}/{name}", self.server, self.share);
        self.on_own_share(|connection| {
            if self.leaving {
                let left = self.claiming.take_as_it_lies(&*connection, most)?;
                return Ok((left.into_iter())
                    .map(|(name, stamp)| {
                        let told = self.claiming.leaving(name.clone(), stamp);
                        connection.left(&from(&name), name, stamp, told)
                    })
                    .collect());
            }
            let taken = self.claiming.take(&*connection, most)?;
            Ok((taken.into_iter())
                .map(|taken| {
                    let (site, claimed) = (connection.clone(), taken.claimed.clone());
                    let told = self.claiming.acknowledgement(site, claimed);
                    connection.claimed(from(&taken.dropped), taken, told)
                })
                .collect())
        })
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Streamed("each WRITE carries the next piece of the body as it is read")
    }

    fn taking(&self) -> transport::Taking {
        transport::Taking::Streamed("each READ asks for the next piece of the file")
    }

    /// The file put in place on the session kept for the server and share,
    /// set up on the first send to them ([`Client::place`]), named as the
    /// Message says ([`Naming::placed`]); the name a test or a tool gave,
    /// where it sent bytes it holds.
    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        let (server, share, path) = self.resolve(target)?;
        let place = format!("{server}/{share}");
        let name = self.naming.placed(&outgoing, path, "", &place)?;
        let claimant = self.claiming.claimant();
        self.sessions.exchange(
            &place,
            || {
                Ok(Connection::new(
                    self.connect_to(server, share)?,
                    self.leaving,
                ))
            },
            |connection| connection.with(|client| client.place(claimant, &name, &outgoing)),
        )
    }

    fn holds_back(&self) -> Option<&'static str> {
        Some("the file is written beside its target and renamed into place once kept")
    }

    /// The files a listing left where they lie ([`Claiming::turned_away`]).
    fn turned_away(&self) -> transport::Turned {
        self.claiming.turned_away()
    }

    /// The file family's claim, in SMB2's words ([`site`]).
    fn claims(&self) -> Option<&dyn ResourceClaim> {
        Some(self)
    }
}

#[cfg(feature = "default")]
impl Sited for SmbTransport {
    type Stamp = Stamp;

    fn claiming(&self) -> &Claiming<Stamp> {
        &self.claiming
    }

    fn with_site<T>(&self, act: &mut dyn FnMut(Site<'_, Stamp>) -> Result<T>) -> Result<T> {
        self.on_own_share(|connection| act(&*connection))
    }
}

#[cfg(feature = "default")]
impl Configured for SmbTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    /// The empty target: the share the Location's settings name, on the
    /// server its address names (ADR-0024, amendment 2026-12-02).
    fn own_target(_address: &str) -> &str {
        transport::destination::OWN
    }

    /// The password is the secret the Location names, never a setting.
    fn configured(address: &str, settings: &Read) -> Result<Self> {
        let mut transport = Self::new(address, settings.text("share"));
        transport.naming = Naming::read(settings);
        if let Some(domain) = settings.optional_text("domain") {
            transport.domain = domain.to_string();
        }
        if let Some(user) = settings.optional_text("user") {
            transport.user = user.to_string();
        }
        if settings.optional_boolean(transport::LEAVE_IN_PLACE.name) == Some(true) {
            transport = transport.leaving_files();
        }
        Ok(transport)
    }

    /// The session setup's security token: a Party's `password` identity,
    /// for the user and domain its value names, presented by ntlm's
    /// presenter, which presents a password.
    const FRAMES: &'static [Frame] = &[Frame::Token];

    /// The Location's own secret, a password, in the same token, for the
    /// `domain` and `user` its settings name.
    const OWN: &'static [Form] = &[Form::new(Frame::Token, "NTLM")];

    /// The identity it is handed, its secret read at each session setup.
    fn presenting(mut self, presenting: transport::Presenting) -> Result<Self> {
        self.presenting = Some(presenting);
        Ok(self)
    }

    /// Claims made, and a send's file beside its target named, as `node`,
    /// its node and that start of it; what the node's earlier starts still
    /// hold on the share goes back at the first receive that reaches it.
    fn on_node(mut self, node: &NodeStart) -> Result<Self> {
        self.claiming = Claiming::recovering(Claimant::of(node));
        Ok(self)
    }
}

#[cfg(feature = "default")]
impl SmbTransport {
    /// Both ends on this machine: an ephemeral local port, the share this
    /// crate's server serves, the loopback timeout on every read.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("127.0.0.1:0", session::SHARE).timing_out_after(LOOPBACK_TIMEOUT)
    }
}

#[cfg(feature = "default")]
impl Accepting for SmbTransport {
    fn take_one(self, listener: &TcpListener) -> Result<Taken> {
        // The client keeps its session for the next file.
        self.accept_one(listener)?
            .next_store()?
            .ok_or_else(|| protocol_error("the client logged off without writing"))
    }
}

#[cfg(feature = "default")]
impl Loopback for SmbTransport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::Unnamed(
            "a file names no sender: the share it was taken from is in its origin",
        )
    }

    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        Ok(Box::new(Listening::new(self.clone(), self.bind()?)))
    }

    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        Self::new(address, &self.share)
            .timing_out_after(LOOPBACK_TIMEOUT)
            .send(LOOPBACK_FILE, payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use transport::claim::{MARK, claim_of};
    use transport::payload::edge_payloads;
    use xcore::settings::Applies;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// What `near` takes of the share: found by one receive, and taken by
    /// the next, unchanged.
    fn received(near: &SmbTransport) -> Vec<Arrived> {
        assert_eq!(near.receive().expect("listed").len(), 0, "found first");
        near.receive().expect("listed")
    }

    #[test]
    fn smb_declares_its_settings_and_reads_through_them() {
        use xcore::settings::{Given, given};
        SmbTransport::SETTINGS.assert_sound();
        let given = [
            given("share", "inbox"),
            given("domain", "PARTY"),
            ("leave_in_place".to_string(), Given::Boolean(true)),
            given("timeout", "2s"),
        ];
        let built = SmbTransport::open("server:445", Applies::Receive, &given).expect("configured");
        assert_eq!(built.share, "inbox");
        assert_eq!(
            (built.domain.as_str(), built.user.as_str()),
            ("PARTY", "xmip")
        );
        assert_eq!(SmbTransport::FRAMES, [Frame::Token]);
        assert_eq!(SmbTransport::OWN, [Form::new(Frame::Token, "NTLM")]);
        // The domain a logon is in: the one a Party's value names, else
        // the Location's, as the settings name both for its own secret.
        assert_eq!(built.named(Some("PARTY-X\\orders")), "PARTY-X\\orders");
        assert_eq!(built.named(Some("orders")), "PARTY\\orders");
        assert_eq!(built.named(None), "PARTY\\xmip");
        assert!(built.leaving);
        assert_eq!(built.timeout, Some(secs(2)));
        let Err(refused) = SmbTransport::open("server:445", Applies::Send, &given) else {
            panic!("a Send Location removes nothing");
        };
        assert!(refused.message.contains("\"leave_in_place\""), "{refused}");
    }

    #[test]
    fn the_loopback_writes_one_file_and_takes_it() {
        let pair = SmbTransport::loopback();
        let arrived = pair.round(b"UNA:+.? '").expect("round");
        assert_eq!(arrived.bytes, b"UNA:+.? '");
        assert!(arrived.origin_uri.starts_with("smb://127.0.0.1:"));
        assert!(arrived.origin_uri.ends_with("/xmip/probe.bin"));
        let long: Vec<u8> = (0..2_000_000u32).map(|n| (n % 251) as u8).collect();
        assert_eq!(pair.round(&long).expect("chunks").bytes, long);
        assert_eq!(pair.name(), "smb");
        assert_eq!(pair.directions(), Directions::BOTH);
        assert!(pair.claims().is_some(), "files are artifacts");
    }

    /// Two Messages sent to one Location land as two files on its share,
    /// each under the name it was received under, and one carrying none
    /// under the Location's pattern, as the file family names a file; held
    /// bytes sent to the Location's own target name nothing, and are
    /// refused before a session is set up.
    #[test]
    fn each_message_is_written_under_its_own_name_on_the_share() {
        use transport::file_name::received_as;
        use xcore::settings::given;
        let far_end = SmbTransport::new("127.0.0.1:0", session::SHARE).timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let given = [
            given("share", session::SHARE),
            given("name", "order-{message}.edi"),
        ];
        let location = format!("smb://{address}");
        let near = SmbTransport::open(&location, Applies::Send, &given)
            .expect("built")
            .timing_out_after(secs(2));
        let refused = near
            .send(SmbTransport::own_target(&location), b"held")
            .expect_err("names nothing");
        assert!(refused.message.contains("names no file"), "{refused}");
        let message = "0199f0a1-7c2e";
        let sender = std::thread::spawn(move || {
            for name in [Some("1.edi"), Some("2.edi"), None] {
                let context = received_as(name);
                let body = name.unwrap_or("patterned").as_bytes();
                let outgoing = transport::Outgoing::held(body).carrying(&context);
                near.send_from(
                    SmbTransport::own_target(&location),
                    outgoing.of_message(message),
                )?;
            }
            Ok::<_, TransportError>(())
        });
        let mut session = far_end.accept_one(&listener).expect("accepting");
        let stored: Vec<Taken> = (0..3)
            .map(|_| session.next_store().expect("stored").expect("one"))
            .collect();
        sender.join().expect("thread").expect("sent");
        let patterned = format!("order-{message}.edi");
        let expected = [
            ("1.edi", "1.edi"),
            ("2.edi", "2.edi"),
            (patterned.as_str(), "patterned"),
        ];
        for (taken, (name, bytes)) in stored.iter().zip(expected) {
            let written = format!("/{}/{name}", session::SHARE);
            assert!(taken.origin_uri.ends_with(&written), "{}", taken.origin_uri);
            assert_eq!(taken.bytes, bytes.as_bytes());
        }
        assert_eq!(session.files().len(), 3, "none written over another");
    }

    #[test]
    fn the_loopback_returns_the_edge_payloads_whole() {
        let pair = SmbTransport::loopback();
        assert_matches!(pair.ceiling(), None);
        for (name, payload) in edge_payloads() {
            assert_matches!(pair.refuses(&payload), None, "{name}");
            let arrived = pair.round(&payload).expect(name);
            assert_eq!(arrived.bytes, payload, "{name}");
        }
    }

    #[test]
    fn a_receive_lists_reads_and_removes_each_file() {
        let far_end = SmbTransport::new("127.0.0.1:0", session::SHARE).timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let receiver = std::thread::spawn(move || {
            // Two transports, so two sessions: each keeps its own.
            let near = SmbTransport::new(address.clone(), session::SHARE);
            let first = received(&near.timing_out_after(secs(2)))
                .into_iter()
                .map(Arrived::taken)
                .collect::<Result<Vec<_>>>()?;
            let near = SmbTransport::new(address, session::SHARE).leaving_files();
            let again = received(&near.timing_out_after(secs(2)))
                .into_iter()
                .inspect(|arrival| assert!(arrival.source_record().is_some()))
                .map(Arrived::taken)
                .collect::<Result<Vec<_>>>()?;
            Ok::<_, TransportError>((first, again))
        });
        let mut files = BTreeMap::new();
        files.insert("1.edi".to_string(), b"UNA:+.? '".to_vec());
        files.insert("2.bin".to_string(), vec![0xff, 0x00]);
        let mut session = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_files(files.clone());
        assert_eq!(session.tree(), session::SHARE);
        let mut events = Vec::new();
        while let Some(event) = session.next_event().expect("event") {
            events.push(event);
        }
        // Each under the name it was claimed by, never the one it was
        // dropped with.
        let claimed = |name: &String| name.starts_with(&format!("1.edi{MARK}"));
        assert!((events.iter()).any(|e| matches!(e, Event::Read(name) if claimed(name))));
        assert!((events.iter()).any(|e| matches!(e, Event::Removed(name) if claimed(name))));
        assert!(session.files().is_empty(), "removed after read");
        let mut session = far_end
            .accept_one(&listener)
            .expect("again")
            .with_files(files);
        while session.next_event().expect("event").is_some() {}
        assert_eq!(session.files().len(), 2, "left in place");
        let (first, again) = receiver.join().expect("thread").expect("receiving");
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].bytes, b"UNA:+.? '");
        assert!(first[0].origin_uri.ends_with("/xmip/1.edi"));
        assert_eq!(first[1].bytes, [0xff, 0x00]);
        assert_eq!(again.len(), 2);
    }

    #[test]
    fn a_failed_file_stays_on_the_share_and_an_accepted_one_is_removed() {
        let far_end = SmbTransport::new("127.0.0.1:0", session::SHARE).timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let long: Vec<u8> = (0..2_500_000u32).map(|n| (n % 251) as u8).collect();
        let expected = long.clone();
        let receiver = std::thread::spawn(move || {
            let near = SmbTransport::new(address, session::SHARE).timing_out_after(secs(2));
            let first = transport::arrived::one_arrival(received(&near), "taken")?;
            assert!(first.defers());
            let (_, mut body, acknowledgement) = first.into_parts();
            let mut read = Vec::new();
            std::io::Read::read_to_end(&mut body, &mut read).expect("reading");
            drop(body);
            acknowledgement.acknowledge(transport::Verdict::Failed)?;
            let again = transport::arrived::one_arrival(received(&near), "taken again")?;
            let taken = again.taken()?;
            Ok::<_, TransportError>((read, taken, received(&near).len()))
        });
        let files = BTreeMap::from([("1.bin".to_string(), long)]);
        let mut session = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_files(files);
        let mut events = Vec::new();
        while let Some(event) = session.next_event().expect("event") {
            events.push(event);
        }
        let (read, taken, after) = receiver.join().expect("thread").expect("receiving");
        assert_eq!(read, expected, "read in chunks to its end");
        assert_eq!(taken.bytes, expected);
        assert_eq!(after, 0, "accepted, so not listed again");
        let under_its_name =
            |event: &&Event| matches!(event, Event::Removed(name) if claim_of(name).is_some());
        assert_eq!(
            events.iter().filter(under_its_name).count(),
            1,
            "the failed read removed nothing: {events:?}"
        );
        assert!(session.files().is_empty(), "removed once accepted");
    }

    /// A file put in place of the one read, before that one was accepted, is
    /// another file: it is not removed with it.
    #[test]
    fn a_file_put_in_place_of_the_one_read_is_left_and_arrives_itself() {
        let far_end = SmbTransport::new("127.0.0.1:0", session::SHARE).timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let receiver = std::thread::spawn(move || {
            let near = SmbTransport::new(address, session::SHARE).timing_out_after(secs(2));
            let first = transport::arrived::one_arrival(received(&near), "taken")?;
            let (_, mut body, acknowledgement) = first.into_parts();
            let mut read = Vec::new();
            std::io::Read::read_to_end(&mut body, &mut read).expect("reading");
            drop(body);
            // As long as the first: its length alone would not tell them apart.
            near.send("1.bin", b"later")?;
            acknowledgement.acknowledge(transport::Verdict::Accepted)?;
            let later = transport::arrived::one_arrival(received(&near), "the later")?;
            Ok::<_, TransportError>((read, later.taken()?.bytes, received(&near).len()))
        });
        let files = BTreeMap::from([("1.bin".to_string(), b"first".to_vec())]);
        let mut session = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_files(files);
        while session.next_event().expect("event").is_some() {}
        let (read, later, after) = receiver.join().expect("thread").expect("receiving");
        assert_eq!(read, b"first");
        assert_eq!(later, b"later", "left where it lies, and received itself");
        assert_eq!(after, 0, "removed once accepted");
    }

    #[test]
    fn a_refused_file_stays_unlisted_while_unchanged_and_written_again_arrives_again() {
        let far_end = SmbTransport::new("127.0.0.1:0", session::SHARE).timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let receiver = std::thread::spawn(move || {
            let near = SmbTransport::new(address, session::SHARE).timing_out_after(secs(2));
            let first = transport::arrived::one_arrival(received(&near), "taken")?;
            first.refused(transport::Refusal::Forbidden)?;
            let unchanged = received(&near).len();
            near.send("1.bin", b"written again")?;
            let again = transport::arrived::one_arrival(received(&near), "written again")?;
            let (_, mut body, acknowledgement) = again.into_parts();
            let mut read = Vec::new();
            std::io::Read::read_to_end(&mut body, &mut read).expect("reading");
            drop(body);
            acknowledgement
                .acknowledge(transport::Verdict::Refused(transport::Refusal::Forbidden))?;
            Ok::<_, TransportError>((unchanged, read, received(&near).len()))
        });
        let files = BTreeMap::from([("1.bin".to_string(), b"refused".to_vec())]);
        let mut session = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_files(files);
        let mut events = Vec::new();
        while let Some(event) = session.next_event().expect("event") {
            events.push(event);
        }
        let (unchanged, read, after) = receiver.join().expect("thread").expect("receiving");
        assert_eq!(unchanged, 0, "the refused file lies there unchanged");
        assert_eq!(read, b"written again", "written again, a new arrival");
        assert_eq!(after, 0, "refused again, and unchanged since");
        let of_a_file =
            |event: &Event| matches!(event, Event::Removed(name) if claim_of(name).is_some());
        assert!(!events.iter().any(of_a_file), "{events:?}");
        assert_eq!(
            session
                .files()
                .get("1.bin")
                .expect("the refused file lies there"),
            b"written again"
        );
    }

    #[test]
    fn a_thousand_files_set_up_once_and_a_session_the_server_closed_is_replaced() {
        const SENDS: usize = 1000;
        let far_end = SmbTransport::new("127.0.0.1:0", session::SHARE).timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let near = SmbTransport::new(address, session::SHARE).timing_out_after(secs(5));
        let sending = near.clone();
        let sender = std::thread::spawn(move || {
            for n in 0..SENDS {
                sending.send(&format!("{n}.edi"), n.to_string().as_bytes())?;
            }
            sending.send("last.edi", b"after the close")
        });
        // One negotiate, session setup and tree connect for every file.
        let mut session = far_end.accept_one(&listener).expect("accepting");
        for n in 0..SENDS {
            let stored = session.next_store().expect("store").expect("one");
            assert_eq!(stored.bytes, n.to_string().as_bytes());
        }
        drop(session);
        let mut again = far_end.accept_one(&listener).expect("a new session");
        let last = again.next_store().expect("store").expect("one");
        assert_eq!(last.bytes, b"after the close");
        sender.join().expect("thread").expect("sending");
        assert_eq!(near.sessions.opened(), 2);
    }

    #[test]
    fn a_thousand_receives_set_up_once_and_a_session_the_server_closed_is_replaced() {
        const RECEIVES: usize = 1000;
        let far_end = SmbTransport::new("127.0.0.1:0", session::SHARE).timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let near = SmbTransport::new(address, session::SHARE).timing_out_after(secs(5));
        let (go, going) = std::sync::mpsc::channel();
        let receiver = std::thread::spawn(move || {
            for _ in 0..RECEIVES {
                assert!(near.receive()?.is_empty());
            }
            // A send on the same kept session says the receives are done.
            near.send("received.edi", b"received")?;
            going.recv().expect("go");
            Ok::<_, TransportError>((near.receive()?, near.sessions.opened()))
        });
        let mut session = far_end.accept_one(&listener).expect("accepting");
        let marker = session.next_store().expect("served").expect("the marker");
        assert_eq!(marker.bytes, b"received");
        drop(session);
        go.send(()).expect("went");
        let mut again = far_end.accept_one(&listener).expect("accepting");
        while again.next_event().expect("served").is_some() {}
        let (arrived, opened) = receiver.join().expect("thread").expect("received");
        assert!(arrived.is_empty());
        assert_eq!(opened, 2);
    }

    #[test]
    fn the_password_is_the_locations_secret_read_at_each_session_setup() {
        use transport::secured::Kept;
        use xcore::SecretKind::Password;
        use xcore::settings::given;
        let kept = Arc::new(Kept::default());
        let drawn = Kept::drawn();
        let far_end = SmbTransport::new("127.0.0.1:0", session::SHARE)
            .admitting(transport::Login::new("orders", &drawn))
            .timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let given = [
            given("share", session::SHARE),
            given("user", "orders"),
            given("timeout", "2s"),
        ];
        let near = SmbTransport::open(&format!("smb://{address}"), Applies::Send, &given)
            .expect("built")
            .presenting(fixture::own(kept.secured("location.smb")))
            .expect("kept");
        let unset = near.send("1.edi", b"x").expect_err("not set");
        assert!(unset.retryable, "asked again at the next session setup");
        assert!(unset.message.contains("is not set"), "{unset}");

        kept.set("location.smb", Password, &format!("{drawn}-wrong"));
        let sending = near.clone();
        let sender = std::thread::spawn(move || sending.send("1.edi", b"x").err());
        let refused = far_end.accept_one(&listener).expect_err("refused");
        assert!(refused.message.contains("the logon failed"), "{refused}");
        let wrong = sender.join().expect("thread").expect("refused");
        assert!(
            wrong.message.contains("the logon failed (0xc000006d)"),
            "{wrong}"
        );
        assert!(!wrong.retryable, "{wrong}");

        kept.set("location.smb", Password, &drawn);
        let sending = near;
        let sender = std::thread::spawn(move || sending.send("1.edi", b"right"));
        let mut session = far_end.accept_one(&listener).expect("admitted");
        let stored = session.next_store().expect("stored").expect("one");
        assert_eq!(stored.bytes, b"right");
        sender.join().expect("thread").expect("sent");

        let guest = SmbTransport::new(address, session::SHARE).timing_out_after(secs(2));
        let sender = std::thread::spawn(move || guest.send("1.edi", b"x").err());
        let refused = far_end.accept_one(&listener).expect_err("a guest refused");
        assert!(refused.message.contains("the logon failed"), "{refused}");
        sender.join().expect("thread").expect("refused");

        // A Party's `password` identity logs on as the user and in the
        // domain its value names, never the settings', and is never said
        // (ADR-0019, clause 3, amendments 2026-12-03 and 2026-12-04).
        let theirs = Kept::drawn();
        kept.set("party-x.smb", Password, &theirs);
        let secured = kept.secured("party-x.smb");
        let party = fixture::party("party-x", "PARTY-X\\party-x-user", secured);
        assert!(!format!("{party:?}").contains(&theirs), "{party:?}");
        let far_end = SmbTransport::new("127.0.0.1:0", session::SHARE)
            .admitting(transport::Login::new("party-x-user", &theirs))
            .timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let near = SmbTransport::open(&format!("smb://{address}"), Applies::Send, &given)
            .expect("built")
            .presenting(party)
            .expect("kept");
        let sender = std::thread::spawn(move || near.send("1.edi", b"theirs"));
        let mut session = far_end.accept_one(&listener).expect("the Party admitted");
        let stored = session.next_store().expect("stored").expect("one");
        assert_eq!(stored.bytes, b"theirs");
        sender
            .join()
            .expect("thread")
            .expect("sent as the Party's user");
    }

    /// An identity in no frame SMB carries — a login's password, which a
    /// session setup has no field for — is refused in words as the session
    /// is set up, before anything is sent.
    #[test]
    fn an_identity_in_no_security_token_is_refused_in_words() {
        use transport::secured::Kept;
        let kept = Arc::new(Kept::default());
        kept.set("party-x.smb", xcore::SecretKind::Password, &Kept::drawn());
        let login = (Frame::Login, "orders", "party-x.smb");
        let near = SmbTransport::new("127.0.0.1:9", session::SHARE)
            .presenting(kept.party("party-x", &[login]))
            .expect("kept");

        let refused = near.send("1.edi", b"x").expect_err("refused");

        assert!(
            refused
                .message
                .contains("the Party 'party-x' goes out in no security token"),
            "{refused}"
        );
        assert!(!refused.retryable, "{refused}");
    }

    #[test]
    fn the_wrong_share_a_missing_file_and_a_bad_target_are_refused() {
        let far_end = SmbTransport::new("127.0.0.1:0", session::SHARE).timing_out_after(secs(2));
        assert_matches!(far_end.resolve("a/b"), Err(_), "not a name");
        assert_matches!(far_end.resolve("smb://h"), Err(_), "no share");
        assert_eq!(
            far_end.resolve("smb://h/only").expect("a share alone"),
            ("h", "only", "")
        );
        assert_eq!(
            far_end.resolve("").expect("the Location's own"),
            ("127.0.0.1:0", session::SHARE, "")
        );
        assert_eq!(
            far_end.resolve("smb://h:445/data/1.edi").expect("full"),
            ("h:445", "data", "1.edi")
        );
        assert_eq!(
            far_end.resolve("1.edi").expect("name"),
            ("127.0.0.1:0", session::SHARE, "1.edi")
        );
        let (listener, address) = far_end.bind().expect("binding");
        let sender = std::thread::spawn(move || {
            let wrong = SmbTransport::new(address.clone(), "nosuch")
                .timing_out_after(secs(2))
                .send("x.edi", b"x");
            let missing = SmbTransport::new(address, session::SHARE)
                .timing_out_after(secs(2))
                .receive();
            (wrong, missing)
        });
        let refused = far_end.accept_one(&listener).expect_err("bad share");
        assert!(refused.message.contains("nosuch"), "{refused}");
        let mut session = far_end.accept_one(&listener).expect("empty share");
        while session.next_event().expect("event").is_some() {}
        let (wrong, missing) = sender.join().expect("thread");
        assert!(
            wrong
                .expect_err("bad share")
                .message
                .contains("no such share")
        );
        assert!(missing.expect("empty receive").is_empty());
    }
}
