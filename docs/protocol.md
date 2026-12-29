# Wire protocol

What goes over the wire, and how both sides know whom they talk to. The rules for messages are also in
`crates/rosefs-proto/src/lib.rs`.

## Layers, handshake and evolution

- **Protocol** (v1, built to last; rules in `rosefs-proto/src/lib.rs`). Three layers:
  1. *Preamble* (`preamble.rs`, frozen forever): client sends `ROSEFS` + `u16` min/max version, server answers
     `ROSEFS` + chosen (0 = none, then closes) + its min/max. Highest common version wins (`PROTOCOL_VERSION`
     / `MIN_PROTOCOL_VERSION`).
  2. *Frames*: `u32` BE length + flags byte (bit 0 = zstd, bit 1 = padded: next byte is the padding length,
     bit 2 = sealed: the rest is an encrypted frame body + tag) + payload; 16 MiB cap (+ seal overhead),
     decompression capped too.
  3. *Messages*: MessagePack (`rmp_serde::to_vec_named`: named fields, variants by name).
- Handshake `Hello` (client nonce, no secret) → `Challenge::Token{nonce}` → `Auth::Token{proof}` →
  `ServerHello` (`Welcome` carries `server_proof`) negotiates compression, `features` (e.g. `notify`; active
  only if the server names it in `Welcome::features`) and `Welcome::limits` (chunk, dir page, in-flight).
- Then multiplexed: `ClientFrame{id, req}` → `ServerFrame::Response{id, resp}` in any order, plus
  `ServerFrame::Notify`. The server runs requests of a connection concurrently (`max_in_flight`), so a client
  must not send a request that depends on another before that one's reply arrived.
- **Evolving v1**: never rename/remove/retype fields or variants; new fields get `#[serde(default)]` (no
  `skip_serializing_if`: proto types are also stored without names in `state.bin`); new
  requests/responses/enum values only behind a feature.
- Tolerance: the server answers undecodable requests with `ErrorKind::Unsupported` via `ClientFrameHead{id}`
  and keeps the connection; the client fails only that request for an undecodable response
  (`ServerFrameHead`), treats unknown notifications as `Overflow`, unknown `ErrorKind` as `Io`
  (`serde(other)`, must stay the last variant).
- `tests/wire-v1.txt` is the append-only record of the v1 encoding: `wire_format_v1` checks that each line
  still decodes and that today's encoding only adds fields; new samples are appended with
  `ROSEFS_BLESS_WIRE=1 cargo test -p rosefs-proto`. Anything else (new encoding/framing/semantics) is protocol
  2 via the preamble.

## Untrusted values and paths

- **Values from the other side** may be anything: `Timestamp::to_system_time` never panics, the server refuses
  invalid times (`check_time`; some mean "now" to the kernel), messages may be nested 32 deep
  (`frame::MAX_DEPTH`), a listing may take 512 MiB in the client (`Remote::read_dir`).
- **Paths** are share-relative, `/`-separated, normalized by `rosefs_proto::path::normalize`; root is `""`.
  Names starting with `.rosefs-tmp.` are reserved.
- **Names that are not UTF-8** (`path::escape`, `unescape`): names are strings in messages and in `state.bin`, so
  a byte that is not part of valid UTF-8 travels as the character U+10FE00 + byte (private use). A real name
  with such a character has *its* bytes escaped, so the mapping is one to one; `valid_name` refuses any other
  spelling, else one file had two names. Programs and disks only see the real bytes: convert where names come
  from or go to the kernel, nowhere else. The cache's files have the real names, too: escaped ones are up to
  four times as long and could exceed 255 bytes.
- **Contents that need a feature** (`features::CONTENTS`): `raw-names`, `special-files`, `hard-links`, `xattrs`.
  Without one the client does not send such requests (`Request::check_features`: `Unsupported`), and the server
  leaves out or disguises what the client would not understand (`for_client` in `requests.rs`): raw names are
  missing, special files look like empty files.
- **Directory listings** are paginated (`ReadDir{cursor, limit}`, `MAX_DIR_PAGE`), with symlink targets up to
  `MAX_LISTED_LINK`, so that a page always fits into a frame; the server keeps a
  short-lived sorted snapshot per directory so pages are consistent.

## Authentication

- **Authentication** (`auth.rs`): `S` = SHA-256(token) is what `tokens.toml` stores. A transcript hash `H`
  covers both preambles, the `Hello` and `Challenge` frame bodies and, on TLS, a channel binding (TLS exporter
  `EXPORTER-rosefs-auth-v1`, passed into `serve_connection`).
- `proof = token XOR PRF(S, H)`: the server tries each token entry, recovers the token and compares its hash
  (constant time). `server_proof = HMAC(S, "server proof" ‖ H)`: a client refuses a server that cannot produce
  it (`ConnectError::Impostor`).
- No replay (fresh nonces), a stolen `tokens.toml` alone does not allow logging in. A stolen `tokens.toml`
  *plus* a recorded handshake (on `token`/`none`) reveals the token, as in SCRAM.
- On `none` an active man in the middle can still hijack the session after authentication.

## Token encryption

- **Token encryption** (`seal.rs`, `encryption = "token"`): `Hello::encryption` offers an ephemeral X25519 key
  and ciphers (aes-256-gcm, chacha20-poly1305; the server takes the client's first supported),
  `Challenge::Token::encryption` answers; both are in `H`, so the proofs authenticate the exchange.
- Keys = HKDF(salt `H`, X25519 secret ‖ `S`), one key + IV per direction; nonce = IV XOR frame counter.
- Every frame from the server's answer to `Auth` on is sealed (`FLAG_SEALED`, AAD = length + flags; inner body
  compressed/padded as usual); a plain `Rejected` is the only unsealed answer. The client seals in its writer
  task, the server in its writer task (wire order = counter order). Any unsealed or unauthentic frame closes
  the connection.
- Forward secrecy against a later token/`tokens.toml` theft. Visible on the wire: preambles, `Hello` (share,
  client name/id, software) and frame sizes.

## Compression

- **Compression vs. secrecy** (CRIME/BREACH): compressing secrets together with attacker-written data in one
  frame leaks them through the frame length, even under TLS. Each frame is compressed on its own (no shared
  context), frames < 1 KiB and the handshake (token) never are. `Compression` per share: `metadata` compresses
  everything but file contents (`Response::Data`, `UploadChunk`; see `carries_content`). On encrypted (TLS,
  token, SSH) connections compressed frames are padded to `PAD_BLOCK` (256) bytes: this hides the byte-exact
  size, which raises the attack cost but does not remove it — `metadata`/`off` do.

## TLS trust and certificate rotation

- **TLS trust**: `TrustVerifier` order: revoked fingerprint → reject; trusted fingerprint (client.toml
  `fingerprint(s)` ∪ `known_servers` trusted) → accept (pin = identity, no hostname/expiry check); else
  `ca_file` WebPKI; else reject. `known_servers.toml` is re-read on every connect.
- Rotation: `rosefsd tls stage` writes `next_cert`; its fingerprint is sent in `Welcome`/`Pong` and clients
  with `accept_rotation` store it as `announced`; `rosefsd tls activate` swaps files (old kept as `*.prev`),
  `TlsState` hot-reloads by mtime (it remembers the times from *before* loading, or a change during a failed
  attempt would go unnoticed).
- Revocation always wins and cannot be overridden by announcements.
- An unreadable `known_servers.toml` means no connection. It is changed only by `KnownServers::update`, under
  a lock: clients write to it, too.

## SSH

- **SSH** (`encryption = "ssh"`, `ssh.rs` on both sides): the plain protocol over stdin/stdout of
  `rosefsd ssh-session`, which runs as the SSH user next to the daemon or without one.
- It only works with `ssh = true` in `server.toml`: that SSH works does not mean that RoseFS may be used that
  way.
- Access is that of the user, there is no token: on the wire both sides use the well-known `auth::SSH_TOKEN`,
  which nothing else may accept.
- A share that is not configured is a directory in the user's home (not a hidden one: `.ssh` holds keys),
  hence the user is part of the cache directory's name.
- Nothing but the protocol may go to stdout.
  - Client: `ssh` never asks anything (`BatchMode`; an unknown host key is accepted once, a changed one is
    not), and all it says about a failure is its stderr: `ssh::explain` turns that into an error. A refused
    login is repeated after 30 s at the earliest (`SSH_LOGIN_PAUSE`): `sshd` blocks addresses from which more
    than one login in 5 s fails (`PerSourcePenalties`). The process has its own group (Ctrl-C must not cut the
    last uploads) and ends with its stdin if we are killed, so it must not inherit files that matter
    (`/dev/fuse`).
  - `ssh -G` is asked first what `ssh_config` says for the server (`Configured`): a strict host key check
    stays strict, and settings that keep `ssh` from being a stream are reset, only then, as older versions do
    not know them.
  - Every such client has a server process of its own, so nothing on the server may rely on the memory of one
    process: leases are seen by others through their locks, `Share::changing` also locks the directories
    (`flock`; ignored after 0.5 s, as it is not one of us then), and before a rename
    `LeaseManager::leased_elsewhere` looks for leases of other processes in `/proc/locks`.
