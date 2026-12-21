//! Worker threads that stay around between connections.
//!
//! Starting a thread costs more than serving a small request, and under a burst
//! of new connections it slows the accept loop enough for the kernel's queue to
//! overflow (clients then retry after a second). Finished workers wait a few
//! seconds for the next connection, then exit, so an attack that needed
//! thousands of threads gives its memory back right after.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

type Job = Box<dyn FnOnce() + Send + 'static>;

const IDLE: Duration = Duration::from_secs(10);

#[derive(Default)]
pub struct Pool {
    /// queued jobs, and how many workers are waiting for one
    q: Mutex<(VecDeque<Job>, usize)>,
    cv: Condvar,
    pub threads: AtomicUsize,
}

impl Pool {
    /// Run `job` on a waiting worker, or on a new one. Err if no thread could be started.
    pub fn run(self: &Arc<Self>, job: Job) -> Result<(), ()> {
        {
            let mut g = self.q.lock().unwrap();
            if g.1 > g.0.len() {
                g.0.push_back(job);
                self.cv.notify_one();
                return Ok(());
            }
        }
        let pool = self.clone();
        self.threads.fetch_add(1, Relaxed);
        let r = std::thread::Builder::new().stack_size(256 * 1024).spawn(move || {
            job();
            pool.serve();
        });
        if r.is_err() {
            self.threads.fetch_sub(1, Relaxed);
        }
        r.map(|_| ()).map_err(|_| ())
    }

    fn serve(&self) {
        let mut g = self.q.lock().unwrap();
        g.1 += 1;
        loop {
            if let Some(job) = g.0.pop_front() {
                g.1 -= 1;
                drop(g);
                job();
                g = self.q.lock().unwrap();
                g.1 += 1;
                continue;
            }
            let (ng, t) = self.cv.wait_timeout(g, IDLE).unwrap();
            g = ng;
            if t.timed_out() && g.0.is_empty() {
                g.1 -= 1;
                self.threads.fetch_sub(1, Relaxed);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn reuses_threads_and_runs_every_job() {
        let pool = Arc::new(Pool::default());
        let (tx, rx) = mpsc::channel();
        for i in 0..200 {
            let tx = tx.clone();
            pool.run(Box::new(move || tx.send(i).unwrap())).unwrap();
            if i % 20 == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let mut got: Vec<i32> = (0..200).map(|_| rx.recv_timeout(Duration::from_secs(5)).unwrap()).collect();
        got.sort();
        assert_eq!(got, (0..200).collect::<Vec<_>>());
        assert!(pool.threads.load(Relaxed) < 200, "threads were reused");
    }

    #[test]
    fn blocked_jobs_do_not_starve_new_ones() {
        let pool = Arc::new(Pool::default());
        let (hold_tx, hold_rx) = mpsc::channel::<()>();
        let hold = Arc::new(Mutex::new(hold_rx));
        for _ in 0..4 {
            let h = hold.clone();
            pool.run(Box::new(move || { let _ = h.lock().unwrap().recv_timeout(Duration::from_secs(2)); })).unwrap();
        }
        let (tx, rx) = mpsc::channel();
        pool.run(Box::new(move || tx.send(1).unwrap())).unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_millis(500)), Ok(1));
        drop(hold_tx);
    }
}
