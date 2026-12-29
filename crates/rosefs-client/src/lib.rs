//! RoseFS client: a FUSE filesystem backed by a `rosefsd` share, with a
//! block-level local cache, offline operation, background delta uploads and
//! conflict resolution.
//!
//! Module map:
//! - [`config`]  — `client.toml`, `rosefs://` URLs and mount options → [`config::MountSpec`]
//! - [`remote`]  — multiplexed connection to the server (TCP or TLS with pinning)
//! - [`ssh`]     — connection through the system's `ssh` (`encryption = "ssh"`)
//! - [`trust`]   — trusted / revoked server certificate fingerprints
//! - [`blocks`]  — block bitmaps of partially cached / changed files
//! - [`cache`]   — on-disk cache of metadata + file content and the journal (upload queue)
//! - [`lock`]    — lock of the cache directory: one client per cache
//! - [`bin_format`] — encoding of the state files
//! - [`statelog`] — append-only log of changes to the cache's state file
//! - [`sync`]    — uploader, reconnects, notifications and conflict resolution
//! - [`control`] — control socket behind `rosefs status | sync | cache clear`
//! - [`fs`]      — the FUSE `Filesystem` implementation
//! - [`watchdog`] — companion process that keeps the mount from hanging if the client dies
//! - [`mount`]   — foreground mount and the `mount.rosefs` helper for systemd

pub mod bin_format;
pub mod blocks;
pub mod cache;
pub mod config;
pub mod control;
pub mod flow;
pub mod fs;
pub mod lock;
pub mod mount;
pub mod remote;
pub mod ssh;
pub mod statelog;
pub mod sync;
pub mod trust;
pub mod watchdog;
