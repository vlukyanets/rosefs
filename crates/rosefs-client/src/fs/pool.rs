//! Threads serving FUSE requests.

use std::{collections::VecDeque, time::Duration, sync::{Arc, Condvar, Mutex}};

type Job = Box<dyn FnOnce() + Send>;

/// Threads serving FUSE requests. If all of them wait (for the server, for an
/// upload, for a file others have locked), more are started for a while, so that
/// requests that need not wait are answered.
pub(super) struct Pool {
    queue: Arc<JobQueue>,
    /// This many threads are always there.
    threads: usize,
}

struct JobQueue {
    jobs: Mutex<Jobs>,
    cv: Condvar,
}

#[derive(Default)]
struct Jobs {
    waiting: VecDeque<Job>,
    idle: usize,
    threads: usize,
    closed: bool,
}

/// Not more threads than this: every request that waits takes one.
const MAX_THREADS: usize = 512;

/// How long an additional thread waits for another request.
const IDLE_THREAD: Duration = Duration::from_secs(10);

impl Pool {
    pub(super) fn new(threads: usize) -> Self {
        Pool { queue: Arc::new(JobQueue { jobs: Mutex::default(), cv: Condvar::new() }), threads }
    }

    pub(super) fn run(&self, job: Job) {
        let mut jobs = self.queue.jobs.lock().unwrap();
        jobs.waiting.push_back(job);
        if jobs.waiting.len() > jobs.idle && jobs.threads < MAX_THREADS {
            let (queue, threads) = (self.queue.clone(), self.threads);
            match std::thread::Builder::new().name("rosefs-fuse".into()).spawn(move || queue.work(threads)) {
                Ok(_) => jobs.threads += 1,
                Err(e) if jobs.threads == 0 => panic!("starting a thread for requests: {e}"),
                Err(e) => tracing::warn!("starting another thread for requests: {e}"),
            }
        }
        drop(jobs);
        self.queue.cv.notify_one();
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.queue.jobs.lock().unwrap().closed = true;
        self.queue.cv.notify_all();
    }
}

impl JobQueue {
    /// Serve requests. More than `keep` threads end when there is nothing to do.
    fn work(&self, keep: usize) {
        let mut jobs = self.jobs.lock().unwrap();
        loop {
            if let Some(job) = jobs.waiting.pop_front() {
                drop(jobs);
                // The request fails, the thread is still needed.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                jobs = self.jobs.lock().unwrap();
                continue;
            }
            jobs.idle += 1;
            let (guard, wait) = self.cv.wait_timeout(jobs, IDLE_THREAD).unwrap();
            jobs = guard;
            jobs.idle -= 1;
            if jobs.waiting.is_empty() && (jobs.closed || wait.timed_out() && jobs.threads > keep) {
                jobs.threads -= 1;
                return;
            }
        }
    }
}
