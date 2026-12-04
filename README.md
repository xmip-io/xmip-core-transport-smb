# xmip-core-transport-smb

SMB transport: one file on a share is one Stream — SMB2 over TCP, one tree, against a server or the in-process one this crate carries. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

The session setup carries the three NTLM messages as MS-NLMP lays them out,
read through `xmip-core-library-ntlm`, the one layout the identity gates and
the `ntlm` presenter use too; until 2026-09-24 this crate carried a
counted-field simplification of its own. Names on the wire are UTF-16 through
`xmip-core-library-codec`.

A Location that names a secret logs on with the identity ADR-0019 clause 3
hands it, presented by the `ntlm` module's presenter (ADR-0019 and
ADR-0068, amendments 2026-12-04; the owner, 2026-12-04: *Each
authentication should be in its module aka repo*): the session setup
carries the presenter's NEGOTIATE and, answering the server's CHALLENGE,
its AUTHENTICATE, and this crate holds neither the response nor the hash.
The identity is a Party's `password` identity, which the `ntlm` presenter
presents as a MySQL login plugin does, where the Location's Party has one:
its value the user, in the domain it names, `PARTNER\orders`, or else in
the Location's `domain` setting. Otherwise it is the Location's own
password, presented as `domain\user` from its `domain` and `user` settings
(`Configured::FRAMES`, `Token`, and `Configured::OWN`, `Token` `NTLM`). An
identity in no security token is refused in words as the session is set up.
The secret is read as each session is set up, never per file on a kept one
(ADR-0019, amendment 2026-11-25). A Location that names none logs on with
the names alone, as a guest, the one NTLM this crate still writes itself,
through `xmip-core-library-ntlm`. Until 2026-11-25 every logon was a
guest's, and a Location naming a secret was refused as the node started;
until 2026-12-04 this crate computed the `NTLMv2` response itself and
named the `workstation` setting in its AUTHENTICATE; the presenter makes it
at the node's Clock as this crate did. Messages are still not
signed, so a server that requires signing — Windows 11 24H2 and Windows
Server 2025 by default — refuses the session. The in-process server, given
a login (`SmbTransport::admitting`), admits only an AUTHENTICATE for that
user whose proof its password makes, through `ntlm::response`, answering
any other `STATUS_LOGON_FAILURE`; given none, it admits any logon as a
guest.

The in-process server draws each session id from the operating system's
random source (`codec::random`), never zero or all ones; until 2026-09-28 it
counted them, and a counted id is one another connection can name where
signing is off.

A Send Location creates, writes and closes on a session set up once per server and share and kept (`transport::Pool`). Until 2026-09-27 every file negotiated, set up a session, connected the tree and logged off. A send writes the Message a `WRITE` at a time as it is read from the Ledger, never whole in memory (`Sending::Streamed`, 2026-10-19), and a receive hands over no more files of a listing than the runtime has room for.

A Receive Location lists, reads and removes on the same kept session. Until 2026-09-28 every receive set up a session and logged off.

## Acknowledgement

A file is consumed only after the runtime's whole receive cycle. A receive lists the share and hands each file back unread; its body opens the file on its first read and reads it a `READ` (1 MiB at most) at a time as the runtime asks, never whole in memory, closing it at the length its open answered. `Accepted` removes it, opened with delete-on-close and closed, unless `leave_files = true`. `Refused` leaves it where it lies, whatever the setting: a refusal at a transport gate keeps nothing in Xmip, so the file is the only copy. This Location does not receive it again while it is unchanged — the `EndOfFile` and `LastWriteTime` its `QUERY_DIRECTORY` entry carries (`FileDirectoryInformation`); written again, it is a new arrival. What is remembered as refused is the node process's: a node started again receives a refused file once more, and refuses it again. `Failed` leaves it, and the next receive lists it again. The session is locked for one request and its answer, never across a file, so a send on the same session goes between two reads. Until 2026-10-02 a receive read and removed every file before handing it back.

A send target is read by `net::Target` in [xmip-core-library-net](https://github.com/xmip-io/xmip-core-library-net), the one reading of a URI every technology calls: scheme, authority, path and decoded query. Until 2026-09-28 it was read through the transport capability's `socket::target`, which split it on its first slash and left the query in the path.

## What a send writes

A Send Location's address is the server, and every send names the empty target (`Configured::own_target`, `transport::destination::OWN`): the share its `share` setting names. Each Message is written there as one file, named as the file family names a file, written once in the transport capability (`transport::file_name::Naming::placed`; ADR-0024, amendment 2026-12-02): the name the Message was received under, `file.name` in its context; where it carries none, the Send Location's `name` pattern, `{message}` in it the Message's identifier; or the identifier alone. A name naming a path rather than a file of the share (`..`, `sub/order.edi`, `C:x`) is refused in words, permanently, and nothing is written; any other a share refuses, the server refuses in its own status. A file already of the name is written over (`FILE_OVERWRITE_IF`): two Messages received under one name leave the last one's file. A test or a tool that sends bytes it holds names the file itself, a name alone or `smb://host:445/share/name`. Until 2026-12-02 a Send Location wrote every Message to a file named after the server's address, each over the one before (open problem 172).

```toml
[[applications.send_ports]]
name = "Billing"
address = "smb://files.example:445"
secret = "billing-share"
[applications.send_ports.settings]
share = "billing"                # billing\order-1001.edi, for order-1001.edi dropped in
user = "xmip"
name = "order-{message}.edi"     # billing\order-<identifier>.edi, for one received otherwise
```

## The declaration

What a Location of this technology is configured with is two `const`s in its `declaration` module, `src/declaration.rs`, beside the code, which `Configured` reads (ADR-0064, amendment 2026-11-26): `declaration::SETTINGS`, `share`, `domain`, `user`, `leave_files`, the capability's `name` (`transport::file_name::PATTERN`) and `timeout`, and `SCHEMES`, `smb`. Built with its `declaration` feature alone (`--no-default-features --features declaration`), the crate is those and nothing more: its code and every crate the code is built on — NTLM among them — are behind the default feature. So the library the surfaces load carries it without the code, through the gathering crate xmip-core-declaration (open problem 48), and the language server and the desktop suggest and check an SMB Location's settings though no node in their process loaded the technology. `test/Declaration.Test.ps1` in the estate holds that the declaration builds nothing the transport capability does not.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
