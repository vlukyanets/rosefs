//! Requests that move file contents.

use std::{collections::VecDeque, fs::File, os::unix::fs::FileExt, sync::Arc, time::Duration};

use rosefs_proto::{Attr, CHUNK_SIZE, ErrorKind, LeaseId, Request, Response, Timestamp, UploadMode, Version};

use crate::flow::{Flow, Piece};
use super::{Remote, connection::Connection, error::{RResult, RemoteError, io_local}};

/// What an upload sends: everything, or a delta against the base version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadPlan {
    pub mode: UploadMode,
    /// Byte ranges `(offset, len)` of the local file to transmit.
    pub ranges: Vec<(u64, u64)>,
}

impl UploadPlan {
    pub fn full(size: u64) -> Self {
        UploadPlan { mode: UploadMode::Full, ranges: if size > 0 { vec![(0, size)] } else { vec![] } }
    }

    pub fn bytes(&self) -> u64 {
        self.ranges.iter().map(|r| r.1).sum()
    }
}

#[derive(Debug, Clone, Default)]
pub struct TransferStats {
    pub bytes_down: u64,
    pub bytes_up: u64,
}

impl Remote {
    /// `call_on` for a request for which the server has to copy or sync up to
    /// `bytes`. If it is gone, the pings tell us before the time is up.
    pub(super) fn call_with_work(&self, c: &Arc<Connection>, req: Request, bytes: u64) -> RResult<Response> {
        req.check_features(|f| c.welcome.has(f)).map_err(|(kind, message)| RemoteError::Server(kind, message.into()))?;
        /// Bytes per second, for a slow disk.
        const SLOW: u64 = 5 << 20;
        let timeout = self.target.io_timeout + Duration::from_secs(bytes / SLOW);
        match c.send(req).and_then(|rx| c.wait(rx, timeout)) {
            Ok(r) => Self::map(r),
            Err(e) => {
                self.lost(c, &e);
                Err(RemoteError::Offline)
            }
        }
    }

    /// Transfer the byte `ranges` of a file, several pieces at once as `flow`
    /// allows: `request` makes the request for a piece (offset, length),
    /// `answered` takes the answer. The requests must not depend on each other.
    fn transfer(
        &self,
        c: &Arc<Connection>,
        flow: &Flow,
        ranges: &[(u64, u64)],
        request: impl Fn(u64, u64) -> RResult<Request>,
        mut answered: impl FnMut(u64, u64, Response) -> RResult<()>,
    ) -> RResult<()> {
        let max = CHUNK_SIZE.min(c.welcome.limits.max_chunk).max(4096) as u64;
        let mut under_way = VecDeque::new();
        let mut finish = |(offset, len, rx, piece): (u64, u64, _, Piece)| match c.wait(rx, self.target.io_timeout) {
            Ok(resp) => {
                piece.answered();
                answered(offset, len, Self::map(resp)?)
            }
            Err(e) => {
                piece.lost();
                self.lost(c, &e);
                Err(RemoteError::Offline)
            }
        };
        for &(start, len) in ranges {
            let (mut offset, end) = (start, start + len);
            while offset < end {
                let n = flow.piece_len(max).min(end - offset);
                let piece = loop {
                    if let Some(p) = flow.try_start(n) {
                        break p;
                    }
                    match under_way.pop_front() {
                        Some(oldest) => finish(oldest)?,
                        None => break flow.wait_start(n),
                    }
                };
                let rx = c.send(request(offset, n)?).map_err(|e| {
                    self.lost(c, &e);
                    RemoteError::Offline
                })?;
                under_way.push_back((offset, n, rx, piece));
                offset += n;
            }
        }
        under_way.into_iter().try_for_each(finish)
    }

    /// Fetch byte ranges of version `expect` of `path` into `dest` at the
    /// same offsets. Fails with `Conflict` if the file is no longer that
    /// version. Returns the bytes received.
    pub fn fetch(&self, path: &str, ranges: &[(u64, u64)], expect: Version, dest: &File) -> RResult<u64> {
        let c = self.live().ok_or(RemoteError::Offline)?;
        let mut total = 0;
        self.transfer(
            &c,
            &self.down,
            ranges,
            |offset, len| Ok(Request::Read { path: path.into(), offset, len: len as u32, expect: Some(expect) }),
            |offset, len, resp| match resp {
                // Truncated while the server read it.
                Response::Data(d) if (d.len() as u64) < len => Err(RemoteError::Conflict(None)),
                Response::Data(d) if d.len() as u64 > len => {
                    let message = format!("the server sent {} bytes instead of {len}", d.len());
                    Err(RemoteError::Server(ErrorKind::Protocol, message))
                }
                Response::Data(d) => {
                    dest.write_all_at(&d, offset).map_err(io_local)?;
                    total += d.len() as u64;
                    Ok(())
                }
                r => Self::unexpected(r),
            },
        )?;
        self.stats.lock().unwrap().bytes_down += total;
        Ok(total)
    }

    /// Upload `src` (`size` bytes) atomically as `path`. `base` is the
    /// server version the content derives from (`None` = must not exist).
    #[allow(clippy::too_many_arguments)]
    pub fn upload(
        &self,
        path: &str,
        base: Option<Version>,
        lease: Option<LeaseId>,
        perm: u16,
        mtime: Option<Timestamp>,
        src: &File,
        size: u64,
        plan: &UploadPlan,
        force: bool,
    ) -> RResult<Attr> {
        // An upload belongs to the connection it was started on.
        let c = self.live().ok_or(RemoteError::Offline)?;
        let call = |req| self.call_on(&c, req);
        let kept = match plan.mode {
            UploadMode::Patch { keep } => keep,
            UploadMode::Full => 0,
        };
        let begin = Request::BeginUpload { path: path.into(), base, lease, perm, mode: plan.mode };
        let upload = match self.call_with_work(&c, begin, kept)? {
            Response::Upload(id) => id,
            r => return Self::unexpected(r),
        };
        let chunk = |offset: u64, len: u64| {
            let mut data = vec![0u8; len as usize];
            let mut filled = 0;
            while filled < data.len() {
                match src.read_at(&mut data[filled..], offset + filled as u64).map_err(io_local)? {
                    0 => break,
                    k => filled += k,
                }
            }
            data.truncate(filled);
            Ok(Request::UploadChunk { upload, offset, data })
        };
        let received = |_, _, resp| match resp {
            Response::Ok => Ok(()),
            r => Self::unexpected(r),
        };
        let result = self.transfer(&c, &self.up, &plan.ranges, chunk, received).and_then(|_| {
            self.stats.lock().unwrap().bytes_up += plan.bytes();
            match self.call_with_work(&c, Request::CommitUpload { upload, size, mtime, force }, size)? {
                Response::Attr(a) => Ok(a),
                r => Self::unexpected(r),
            }
        });
        if let Err(RemoteError::Server(..)) = &result {
            let _ = call(Request::AbortUpload { upload });
        }
        result
    }
}
