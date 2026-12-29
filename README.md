# xmip-core-transport-smb

SMB (Server Message Block) transport: one file on a share is one Stream, its
name kept beside it, `smb://server/share/name`. It speaks SMB2 and
SMB 3, the latest dialect both ends speak from 2.0.2 to 3.1.1, signed, over
TCP (Transmission Control Protocol) on port 445, connected to one share. A Receive Location lists the share and takes each file; a Send
Location writes each Message as a file of the share. A technology of
[xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

`Session` is the far end the tests and the System Tests stand up, one
client's worth of server over one share in memory; no Location serves
clients itself. Names on the wire are UTF-16 through
[xmip-core-library-codec](https://github.com/xmip-io/xmip-core-library-codec).

## Receiving and sending

A Location sets up its session once per server and share and keeps it
(`transport::Pool`); a receive and a send on one session each hold it for
one request and its answer, never across a file.

A Receive Location lists the share and takes each file as the file family
takes one (`transport::claim`; ADR-0024 clause 5), no more of a listing than
the runtime has room for:

- **Whole.** A file is found by one receive and taken by the next that finds
  its `EndOfFile` and `LastWriteTime` alike; one a producer still writes, or
  still holds open, waits. A file a send is still writing beside its target
  is passed over.
- **Once.** The file is claimed: its turn is a file created only where none
  lies (`FILE_CREATE`), and under it the file is renamed to
  `<name>.xmip-claim.<node location, percent-encoded>~<start>.<nanoseconds>`,
  so of several nodes over one share one takes it (`src/site.rs`). What a
  node that stopped had claimed goes back as it starts again.

The Location's user must be let create, rename and delete in the folder. The
body opens the claimed file on its first read and reads it a `READ` of at
most 64 KiB (`client::CHUNK`), or as much as the server offers, at a time as
the runtime asks, never whole in memory.

A Send Location's address is the server, and every send names the empty
target (`Configured::own_target`, `transport::destination::OWN`): the share
its `share` setting names. Each Message is written there as one file, a
`WRITE` at a time as it is read from the Ledger (`Sending::Streamed`),
named as the file family names a file (`transport::file_name::Naming::placed`;
ADR-0024, amendment 2026-12-02): the name the Message was received under,
`file.name` in its context; else the Send Location's `name` pattern,
`{message}` in it the Message's identifier; else the identifier alone. A
name naming a path rather than a file of the share (`..`, `sub/order.edi`,
`C:x`) is refused in words, and nothing is written. A file already of the
name is replaced. A test or a tool that sends bytes it holds names the file
itself, a name alone or `smb://host:445/share/name`.

A file is put in place whole or not at all, as the file family puts every
sent file (`transport::claim::Claimant::place`; ADR-0024 clause 5, amendment
2026-12-05): created new (`FILE_CREATE`) beside its target under
`<name>.xmip-sending.<node location, percent-encoded>~<start>.<count>.<nanoseconds>`,
which no receive takes, written and closed, then opened again and renamed
over the target once whole and kept in the Ledger (`Transport::holds_back`,
`Outgoing::kept`), so a Party's poller never takes it half written
(`src/placing.rs`). The rename is `SET_INFO` with `FileRenameInformation`
and `ReplaceIfExists` (MS-FSCC section 2.4.37.2), which replaces the target
at once; a server that cannot refuses the rename, and the send fails with
the target as it was. Xmip's own server hands a sent file up as the handle
that renamed it into place is closed, never under the name it was written
as (`src/session/arrival.rs`). A send that fails removes what it wrote; one
whose connection broke first leaves it under the mark (open problem 299).

```toml
[[send_locations]]
name = "Billing"
address = "smb://files.example:445"
secret = "billing-share"
[send_locations.settings]
share = "billing"                # billing\order-1001.edi, for order-1001.edi dropped in
user = "xmip"
name = "order-{message}.edi"     # billing\order-<identifier>.edi, for one received otherwise
```

## Acknowledgement

A file is consumed only after the runtime's whole receive cycle:

- **Accepted**: the claimed file is removed. A file dropped under its name
  meanwhile is another, and arrives itself.
- **Refused**: it goes back under its name: a refusal at a transport gate
  keeps nothing in Xmip, so the file is the only copy. This Location does not
  receive it again while its `EndOfFile` and `LastWriteTime` are unchanged;
  written again, it is a new arrival. What is remembered as refused is the
  node process's: a node started again receives a refused file once more.
- **Failed**: it goes back under its name, and a later receive takes it
  again.

A file never goes back over one dropped under its name since: it is then
held under its claimed name until that name is free.

**`leave_in_place = true`** leaves what is accepted where it lies, for a
share another system reads too, or one Xmip may only read: nothing is
claimed, renamed or removed. A file is received once while it lies
unchanged, by its size, write time and change time, however many nodes read
the share and however often they start: Xmip Storage keeps the receipt of
each without end. Written again, it is received again.

## Security

- **The wire.** Signed both ways, always, where a user is named: every
  message from the server's word that the logon holds, so Windows 11 24H2,
  Windows Server 2025 and a domain controller, which require it, take the
  session. A message that comes with no signature, or a wrong one, is
  refused and the session let go (`src/signing.rs`). SMB 3.1.1 signs with
  AES-128-CMAC under a key made over the SHA-512 of every message that set
  the session up; 3.0 and 3.0.2 with AES-128-CMAC, 2.0.2 and 2.1 with
  HMAC-SHA256, and there what was negotiated is confirmed under signature
  (`FSCTL_VALIDATE_NEGOTIATE_INFO`), so nobody between the two chose the
  dialect. The content is not encrypted: a server or a share that takes
  encrypted messages alone refuses the session.
- **Guests.** A server that admits the user as a guest or as nobody is
  refused in words: such a session has no key to sign by. A Location that
  names no secret logs on as a guest, and its session goes unsigned.
- **What it presents.** An NTLM (NT LAN Manager) logon in the session
  setup (`Configured::FRAMES` and `Configured::OWN`, `Token`), presented by
  [xmip-core-authenticate-ntlm](https://github.com/xmip-io/xmip-core-authenticate-ntlm)'s
  presenter, which the service links with this transport: its NEGOTIATE
  and, answering the server's CHALLENGE, its NTLMv2 AUTHENTICATE with the
  MIC (message integrity code) where the server says its time, at the
  node's clock (ADR-0019 and ADR-0068, amendments 2026-12-04; the owner,
  2026-12-04: *Each authentication should be in its module aka repo*). This
  crate frames the messages and computes nothing of them. The identity is
  the Location's own secret, a password for `domain\user` from its `domain`
  and `user` settings, or a Party's `password` identity, its value the user
  in the domain it names, `PARTNER\orders`, else in the Location's `domain`
  (ADR-0019 clause 3). It is read as each session is set up, never per file
  on a kept one (ADR-0019, amendment 2026-11-25). A Location that names no
  secret logs on with the names alone, as a guest.
- **Whom a logon is for.** It names the service `cifs/` and the server as the
  address writes it, so a Windows server set to require its own name
  (*Server SPN target name validation level*) takes it. A server reached by an
  alias or an address must list that name.
- **Not spoken yet.** SMB 3's encryption, signing with AES-128-GMAC and
  Kerberos (open problems 33 and 278).

The in-process server, given a login (`SmbTransport::admitting`), admits
only an AUTHENTICATE for that user whose proof its password makes, through
`ntlm::response`, and signs its session, answering any other
`STATUS_LOGON_FAILURE`; given none, it admits any logon as a guest, so a
Location that names a secret refuses it. It draws each session id from the
operating system's random source (`codec::random`), never zero or all ones.

## The declaration

`src/declaration.rs` declares the settings below and the scheme `smb`,
which `Configured` reads; the crate builds with its `declaration` feature
alone, NTLM behind its default, as the capability's guide says:
[The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration).

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `share` | both | required | the share listed, and written into where a target names none |
| `domain` | both | `WORKGROUP` | the domain of the user the logon presents |
| `user` | both | `xmip` | the user the logon presents, its password the secret |
| `leave_in_place` | receive | `false` | leaves accepted files where they lie, each received once while unchanged |
| `name` | send | optional | the file family's name pattern, `{message}` the identifier |
| `timeout` | both | unbounded | how long a server stopping mid-answer is waited on |

## Verification

The signing keys, the preauthentication hash and a Windows server's signed
answer are held to Microsoft's published ones (`src/signing.rs`). Against a
real server, with ntlm's own presenter, the estate's root holds the test
(`.src/test/smb.rs`), ignored where none is named: `XMIP_SMB` is
`DOMAIN\user@host:445/share`, the share empty, and `XMIP_SMB_SECRET` a file
holding the password.

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
