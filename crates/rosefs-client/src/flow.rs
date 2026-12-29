//! How much file data is under way to or from the server at once.
//!
//! All transfers of a connection share the link, and every other request waits
//! behind the data sent before it. So the amount follows the speed of the
//! link: enough to use it fully, but no more than it carries in a small part
//! of the I/O timeout. Otherwise a slow link would look like a dead server.

use std::{
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

const START: u64 = 1 << 20;
const MIN: u64 = 64 << 10;
/// The server prepares no more than this for one client.
const MAX: u64 = 32 << 20;
/// Pieces are at most this part of what may be under way.
const PIECES: u64 = 4;

struct State {
    limit: u64,
    used: u64,
    /// Somebody would have sent more, had it been allowed.
    wanted_more: bool,
    /// When `limit` was reduced last. What was sent before says nothing about
    /// the new one.
    reduced: Option<Instant>,
}

/// One direction of a link.
pub struct Flow {
    state: Mutex<State>,
    freed: Condvar,
    /// Answers faster than this: more is possible.
    fast: Duration,
    /// Answers slower than this: too much is under way.
    slow: Duration,
}

/// A piece of data under way.
pub struct Piece<'a> {
    flow: &'a Flow,
    len: u64,
    sent: Instant,
}

impl Flow {
    pub fn new(io_timeout: Duration) -> Flow {
        Flow {
            state: Mutex::new(State { limit: START, used: 0, wanted_more: false, reduced: None }),
            freed: Condvar::new(),
            fast: io_timeout / 30,
            slow: io_timeout / 6,
        }
    }

    /// How large pieces should be now, at most `max`.
    pub fn piece_len(&self, max: u64) -> u64 {
        (self.state.lock().unwrap().limit / PIECES).min(max)
    }

    fn start(&self, st: &mut State, len: u64) -> Option<Piece<'_>> {
        // One piece is always possible.
        if st.used > 0 && st.used + len > st.limit {
            st.wanted_more = true;
            return None;
        }
        st.used += len;
        Some(Piece { flow: self, len, sent: Instant::now() })
    }

    /// Room for a piece to be sent now, if there is any.
    pub fn try_start(&self, len: u64) -> Option<Piece<'_>> {
        self.start(&mut self.state.lock().unwrap(), len)
    }

    /// Wait for room. The caller must not have pieces under way itself: those
    /// only end when it takes the answers.
    pub fn wait_start(&self, len: u64) -> Piece<'_> {
        let mut st = self.state.lock().unwrap();
        loop {
            if let Some(p) = self.start(&mut st, len) {
                return p;
            }
            st = self.freed.wait(st).unwrap();
        }
    }
}

impl Piece<'_> {
    /// The answer has arrived.
    pub fn answered(self) {
        self.took(self.sent.elapsed());
    }

    /// The connection was lost: perhaps because it is this slow.
    pub fn lost(self) {
        self.took(Duration::MAX);
    }

    fn took(&self, time: Duration) {
        let mut st = self.flow.state.lock().unwrap();
        if time > self.flow.slow {
            if st.reduced.is_none_or(|t| t < self.sent) {
                st.limit = (st.limit / 2).max(MIN);
                st.reduced = Some(Instant::now());
            }
        } else if time < self.flow.fast && st.wanted_more {
            st.limit = (st.limit + self.len).min(MAX);
            st.wanted_more = false;
        }
    }
}

impl Drop for Piece<'_> {
    fn drop(&mut self) {
        self.flow.state.lock().unwrap().used -= self.len;
        self.flow.freed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Send `total` bytes over a simulated link; every answer comes when all
    /// that was sent before it has been carried. Returns the longest time an
    /// answer took once the first `warm_up` bytes were through.
    fn transfer(flow: &Flow, bytes_per_sec: f64, total: u64, warm_up: u64) -> Duration {
        let mut under_way = std::collections::VecDeque::new();
        let (mut queued, mut done, mut longest) = (0, 0, Duration::ZERO);
        while done < total {
            let len = flow.piece_len(4 << 20);
            if let Some(p) = flow.try_start(len) {
                queued += len;
                under_way.push_back((p, Duration::from_secs_f64(queued as f64 / bytes_per_sec)));
                continue;
            }
            let (p, time) = under_way.pop_front().unwrap();
            queued -= p.len;
            done += p.len;
            if done > warm_up {
                longest = longest.max(time);
            }
            p.took(time);
        }
        longest
    }

    #[test]
    fn amount_follows_the_speed_of_the_link() {
        let flow = Flow::new(Duration::from_secs(30));
        for rate in [1e9, 20e3, 250e3, 1e9] {
            let longest = transfer(&flow, rate, 1 << 30, 200 << 20);
            assert!(longest < Duration::from_secs(8), "{rate}: {longest:?}");
            // At least what the link carries in half of `fast`.
            let limit = flow.state.lock().unwrap().limit as f64;
            assert!(limit >= (rate / 2.0).min(MAX as f64), "{rate}: {limit}");
        }
        assert_eq!(flow.piece_len(4 << 20), 4 << 20);
        assert_eq!(flow.piece_len(1 << 20), 1 << 20);
    }

    #[test]
    fn lost_connection_counts_once() {
        let flow = Flow::new(Duration::from_secs(30));
        let pieces: Vec<_> = (0..4).map(|_| flow.try_start(START / 4).unwrap()).collect();
        assert!(flow.try_start(1).is_none());
        pieces.into_iter().for_each(Piece::lost);
        assert_eq!(flow.state.lock().unwrap().limit, START / 2);
        assert_eq!(flow.state.lock().unwrap().used, 0);
        // Larger than allowed by now, but the only one.
        let p = flow.wait_start(START);
        std::thread::scope(|s| {
            let next = s.spawn(|| flow.wait_start(1).len);
            std::thread::sleep(Duration::from_millis(50));
            assert!(!next.is_finished());
            drop(p);
            assert_eq!(next.join().unwrap(), 1);
        });
    }
}
