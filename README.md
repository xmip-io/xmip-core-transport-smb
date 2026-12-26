# xmip-core-transport-smb

SMB (Server Message Block) transport: one file on a share is one Stream, its
name kept beside it, `smb://server/share/name`. It speaks SMB2, dialect
2.0.2, over TCP (Transmission Control Protocol) on port 445, connected to
one share. A Receive Location lists the share and takes each file; a Send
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

A Receive Location lists the share and hands each file back unread,
passing over a file a send is still writing beside its target
(`transport::claim::may_arrive`), and no more files of a listing than the
runtime has room for. Its body opens the file on its first read and reads
it a `READ` of at most 1 MiB (`client::CHUNK`) at a time as the runtime
asks, never whole in memory. The share has no exclusive step this
transport takes, so `Transport::claims` answers `NoNativeClaim` (ADR-0024
clause 5).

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

- **Accepted**: it is removed, unless `leave_files = true`, where the file
  under its name is still the one that was read. Its removal opens it,
  sharing it with readers only, compares the `EndOfFile` and
  `LastWriteTime` its `CREATE` answers with those it was read under, and
  only then has it deleted as it is closed (`FileDispositionInformation`).
  A file put in its place meanwhile is left, and arrives itself.
- **Refused**: it is left where it lies, whatever the setting: a refusal at
  a transport gate keeps nothing in Xmip, so the file is the only copy. This
  Location does not receive it again while it is unchanged, by the
  `EndOfFile` and `LastWriteTime` its `QUERY_DIRECTORY` entry carries
  (`FileDirectoryInformation`); written again, it is a new arrival. What is
  remembered as refused is the node process's: a node started again
  receives a refused file once more.
- **Failed**: it is left, and the next receive lists it again.

## Security

- **The wire.** In the clear both ways: SMB2 with no signing and no
  encryption. A server that requires signing, as Windows 11 24H2 and
  Windows Server 2025 do by default, refuses the session, and this
  transport says so.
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
- **Not spoken yet.** Signing, SMB 3's encryption and Kerberos (open
  problems 33 and 278); NTLM's workstation, target name and channel binding
  (open problem 292).

The in-process server, given a login (`SmbTransport::admitting`), admits
only an AUTHENTICATE for that user whose proof its password makes, through
`ntlm::response`, answering any other `STATUS_LOGON_FAILURE`; given none,
it admits any logon as a guest. It draws each session id from the operating
system's random source (`codec::random`), never zero or all ones.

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
| `leave_files` | receive | optional | leaves accepted files in place; removed when left out |
| `name` | send | optional | the file family's name pattern, `{message}` the identifier |
| `timeout` | both | unbounded | how long a server stopping mid-answer is waited on |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
