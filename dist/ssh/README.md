# RoseFS through SSH (`encryption = "ssh"`)

If you can log in to a server with SSH, you can mount its directories: nothing else to set up on the client, no
certificates, no token, no port but that of SSH. The client runs `ssh HOST rosefsd ssh-session`, like `sftp` does with
its server, and has the same access to files as the SSH user.

## Server

`rosefsd` has to be installed; its service need not run. The mode is off until it is enabled in
`/etc/rosefs/server.toml`, which the SSH users must be able to read:

```toml
[server]
ssh = true
# Only if the service runs as well, for clients without SSH: listen, encryption, …

[share.docs]
path = "/srv/rosefs/docs"
```

A client gets the share of the name it asks for, or, if there is none, the directory of that name in the home directory
of the SSH user (not a hidden one like `.ssh`, unless it is configured).

This setting is a policy, not a barrier: somebody with a shell on the server can read the same files by other means.

## Client

`/etc/rosefs/client.toml`:

```toml
[server.nas]
address = "nas.lan"           # or "nas.lan:2222"; as `ssh` knows it, may be a `Host` of ssh_config
encryption = "ssh"
ssh_user = "valentin"
ssh_key = "/home/valentin/.ssh/id_ed25519"
```

Then mount `rosefs://nas/docs` as usual. Or without a file:
`mount -t rosefs rosefs://nas.lan/docs /mnt/docs -o transport=ssh,ssh_user=valentin,ssh_key=/home/valentin/.ssh/id_ed25519`

- As a mount option the mode is called `transport=`: `mount` drops `encryption=` without a word.
- systemd mounts as root, so the login must work without a question: with a key that has no passphrase. What is not set
  here is taken from root's `~/.ssh/config`.
- The host key of the server is remembered at the first connection (in root's `~/.ssh/known_hosts`). If it changes later,
  the connection is refused. To be safe the first time as well, add the key there before; with
  `StrictHostKeyChecking yes` in `~/.ssh/config` nothing else is accepted.
- The host key of a jump host (`ProxyJump` in `~/.ssh/config`) is not accepted by itself: log in to it once.
- After a refused login the next attempt is made after 30 s: `sshd` blocks machines from which many logins fail.
- `rosefs check rosefs://nas/docs` tells whether it works, or what is missing.
- The cache belongs to host, port, SSH user and share. Before an existing mount is changed to SSH, run
  `rosefs sync MOUNTPOINT`: changes that have not been sent yet stay in the old cache.

## A key for RoseFS only

Optional: a line in `~/.ssh/authorized_keys` on the server for a key that starts nothing but RoseFS:

```
restrict,command="rosefsd ssh-session" ssh-ed25519 AAAA… laptop
```

It still gives access to the configured shares and to the directories in the home directory. Whoever can change
programs there that the user runs (`~/bin`, projects) can do more than that. For a key you do not trust use a user of its
own.
