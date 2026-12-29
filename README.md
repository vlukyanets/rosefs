# RoseFS

A network filesystem for Linux that feels like a Windows network share: a server exports directories, clients mount
them, also through systemd `.mount` and `.automount` units. Clients keep working offline and send their changes when
the server is back.

- `rosefsd`, the server: exports directories as shares, with access tokens and TLS, or through SSH.
- `rosefs`, the client: mounts through FUSE, with a cache on disk. Also works as `mount.rosefs` for `mount -t rosefs`.

Status: early development. Read [what does not work](docs/known-gaps.md) first.

## Install

- Arch Linux: `rosefs` (client) and `rosefs-server` from the AUR.
- Other distributions: the archives of a [release](https://github.com/vlukyanets/rosefs/releases), for x86-64. Copy
  `rosefs` or `rosefsd` to `/usr/bin`, and for the client also `ln -s /usr/bin/rosefs /sbin/mount.rosefs`. The client
  needs `fusermount3` (package `fuse3`).
- From source: `cargo build --release`.
- The server in a container: [dist/docker/README.md](dist/docker/README.md).

## Server

Write `/etc/rosefs/server.toml` ([example](dist/config/server.toml)), then:

```sh
rosefsd tls generate
rosefsd token add --name laptop --share docs=rw      # prints the token, only once
systemctl enable --now rosefsd
```

The service may write to `/srv/rosefs` only. Add other exported directories to `ReadWritePaths=` with
`systemctl edit rosefsd`.

## Client

Write `/etc/rosefs/client.toml` ([example](dist/config/client.toml)) and put the token into the file it names
(`chmod 600`), then:

```sh
rosefs trust add rosefs://nas/docs                   # compare with `rosefsd tls fingerprint` on the server
rosefs check rosefs://nas/docs
mount -t rosefs rosefs://nas/docs /mnt/docs
rosefs status
```

To mount at boot or at the first access, see the units in [dist/systemd](dist/systemd). To mount through SSH, without
tokens and certificates, see [dist/ssh/README.md](dist/ssh/README.md).

## Development

[docs/architecture.md](docs/architecture.md) is the place to start, [docs/testing.md](docs/testing.md) tells how to test.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), as you like.
