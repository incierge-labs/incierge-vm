// SPDX-License-Identifier: Apache-2.0
//! Workers that have booted before anybody needs them.
//!
//! A worker is used once. What a guest has left in it is gone with the process, so
//! there is nothing to clean up, and a machine from the pool is as good as new.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::Serialize;

use crate::worker::{Launcher, Worker, WorkerError};

/// After how many failures in a row nobody waits for the pool any more.
const MAX_FAILURES: u32 = 10;
/// An idle process can exit without signalling the condition variable.
const IDLE_CHECK: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
struct Shelf {
    ready: VecDeque<Worker>,
    target: usize,
    /// Whether [`WarmPool::replenish`] starts one just now.
    is_starting: bool,
    /// How many have not started since the last one that has.
    failures: u32,
    closed: bool,
}

impl Shelf {
    fn remove_dead(&mut self) -> Vec<Worker> {
        let mut dead = Vec::new();
        for index in (0..self.ready.len()).rev() {
            if !self.ready[index].process().is_alive() {
                dead.extend(self.ready.remove(index));
            }
        }
        dead
    }

    fn has_enough(&self) -> bool {
        self.closed || self.ready.len() >= self.target
    }
}

/// Machines of one size.
#[derive(Debug)]
pub struct WarmPool {
    launcher: Launcher,
    heap: u64,
    shelf: Mutex<Shelf>,
    changed: Condvar,
    hits: AtomicU64,
    misses: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PoolStats {
    pub ready: usize,
    pub target: usize,
    pub hits: u64,
    pub misses: u64,
}

/// A worker, and whether it had to be started first.
pub struct Taken {
    pub worker: Worker,
    pub was_warm: bool,
}

impl WarmPool {
    pub fn new(launcher: Launcher, heap: u64) -> Self {
        Self {
            launcher,
            heap,
            shelf: Mutex::default(),
            changed: Condvar::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Shelf> {
        self.shelf.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reap outside the lock, then check again in case the shelf changed meanwhile.
    fn live_shelf(&self) -> MutexGuard<'_, Shelf> {
        loop {
            let mut shelf = self.lock();
            let dead = shelf.remove_dead();
            if dead.is_empty() {
                return shelf;
            }
            drop(shelf);
            self.changed.notify_all();
            drop(dead);
        }
    }

    /// A machine with a heap of `heap` bytes, or of any size if that is `None`,
    /// because the machine is going to be replaced.
    pub fn take(&self, heap: Option<u64>) -> Result<Taken, WorkerError> {
        if heap.is_none_or(|heap| heap == self.heap) {
            loop {
                let worker = self.lock().ready.pop_front();
                self.changed.notify_all();
                let Some(worker) = worker else { break };
                // One that was killed since is of no use.
                if worker.process().is_alive() {
                    self.hits.fetch_add(1, Relaxed);
                    return Ok(Taken {
                        worker,
                        was_warm: true,
                    });
                }
            }
        }
        self.misses.fetch_add(1, Relaxed);
        Ok(Taken {
            worker: self.fresh(heap.unwrap_or(0))?,
            was_warm: false,
        })
    }

    /// A worker whose machine is going to be replaced, for a job that has reserved RAM for a
    /// heap of `most` bytes. It has its own machine until then, so a larger one stays here:
    /// it would not be covered by what is reserved, while another takes its place.
    pub fn take_within(&self, most: u64) -> Result<Taken, WorkerError> {
        self.take((self.heap > most).then_some(0))
    }

    /// A machine that was started just now. Closing the pool ends the attempt.
    pub fn fresh(&self, heap: u64) -> Result<Worker, WorkerError> {
        Worker::spawn_unless(&self.launcher, heap, || self.lock().closed)
    }

    /// The heap of its machines.
    pub fn heap(&self) -> u64 {
        self.heap
    }

    /// How many there are, with the one that is being started.
    pub(crate) fn held(&self) -> usize {
        let shelf = self.live_shelf();
        shelf.ready.len() + usize::from(shelf.is_starting)
    }

    /// Keep that many ready. When this returns, there are no more, not even one that
    /// is still being started.
    pub fn set_target(&self, target: usize) {
        let mut shelf = self.live_shelf();
        shelf.target = target;
        let extra = shelf.ready.len().saturating_sub(target);
        let extra: Vec<_> = shelf.ready.drain(..extra).collect();
        drop(shelf);
        drop(extra);
        self.changed.notify_all();
        loop {
            let shelf = self.live_shelf();
            if !shelf.is_starting || !shelf.has_enough() {
                return;
            }
            drop(self.changed.wait(shelf));
        }
    }

    /// Start workers whenever there are too few, until the pool is closed. This is
    /// for a thread of its own. Fails if a worker does not start.
    pub fn replenish(&self) -> Result<(), WorkerError> {
        loop {
            let mut shelf = self.live_shelf();
            if shelf.closed {
                return Ok(());
            }
            if shelf.has_enough() {
                if shelf.ready.is_empty() {
                    drop(self.changed.wait(shelf));
                } else {
                    drop(self.changed.wait_timeout(shelf, IDLE_CHECK));
                }
                continue;
            }
            shelf.is_starting = true;
            drop(shelf);
            let started =
                Worker::spawn_unless(&self.launcher, self.heap, || self.live_shelf().has_enough());
            shelf = self.live_shelf();
            if started.is_ok() {
                shelf.failures = 0;
            }
            // The target may be another one by now.
            let (kept, extra) = match started {
                Ok(worker) if !shelf.has_enough() => {
                    shelf.ready.push_back(worker);
                    (Ok(()), None)
                }
                Ok(worker) => (Ok(()), Some(worker)),
                Err(_) if shelf.has_enough() => (Ok(()), None),
                Err(e) => {
                    shelf.failures = shelf.failures.saturating_add(1);
                    (Err(e), None)
                }
            };
            if extra.is_some() {
                drop(shelf);
                drop(extra);
                shelf = self.lock();
            }
            shelf.is_starting = false;
            self.changed.notify_all();
            kept?;
        }
    }

    /// Wait until as many are ready as should be, or until starting them has failed so often
    /// that this is not to be expected. [`Self::stats`] tells which.
    pub fn wait_until_full(&self) {
        loop {
            let shelf = self.live_shelf();
            if shelf.has_enough() || shelf.failures >= MAX_FAILURES {
                return;
            }
            drop(self.changed.wait(shelf));
        }
    }

    pub fn close(&self) {
        let mut shelf = self.lock();
        shelf.closed = true;
        let ready = std::mem::take(&mut shelf.ready);
        drop(shelf);
        drop(ready);
        self.changed.notify_all();
    }

    pub fn stats(&self) -> PoolStats {
        let shelf = self.live_shelf();
        PoolStats {
            ready: shelf.ready.len(),
            target: shelf.target,
            hits: self.hits.load(Relaxed),
            misses: self.misses.load(Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::Instant;

    use super::*;
    use crate::worker::{Response, write_frame};

    fn ready_launcher(dir: &tempfile::TempDir) -> Launcher {
        let mut ready = Vec::new();
        write_frame(&mut ready, b"IVMS", &Response::Ready { boot_us: 1 }).unwrap();
        std::fs::write(dir.path().join("ready"), ready).unwrap();
        // After the script come the kernel, the heap and the registry.
        let script = "/bin/cat \"$2/ready\"; exec sleep 60";
        Launcher {
            command: ["/bin/sh", "-c", script].map(Into::into).into(),
            kernel: dir.path().join("kernel"),
            registry: dir.path().into(),
        }
    }

    #[test]
    fn a_quick_ready_does_not_override_cancellation() {
        let dir = tempfile::tempdir().unwrap();
        let pool = WarmPool::new(ready_launcher(&dir), 0);
        let worker = pool.fresh(0).unwrap();
        assert!(worker.process().is_alive());
        drop(worker);

        // Permit both checks before spawn, then cancel even if Ready beats the first poll.
        let checks = std::cell::Cell::new(0);
        let started = Worker::spawn_unless(&pool.launcher, 0, move || {
            checks.set(checks.get() + 1);
            checks.get() > 2
        });
        assert!(started.is_err());
        pool.close();
        assert!(pool.fresh(0).is_err());
    }

    #[test]
    fn dead_workers_do_not_count_as_ready_or_held() {
        let dir = tempfile::tempdir().unwrap();
        let pool = WarmPool::new(ready_launcher(&dir), 0);
        pool.set_target(1);
        for check_held_first in [false, true] {
            let worker = pool.fresh(0).unwrap();
            let process = worker.process().clone();
            pool.lock().ready.push_back(worker);
            assert_eq!((pool.stats().ready, pool.held()), (1, 1));
            assert!(process.kill());
            let deadline = Instant::now() + Duration::from_secs(10);
            while process.is_alive() {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(1));
            }
            if check_held_first {
                assert_eq!(pool.held(), 0);
            } else {
                assert_eq!(pool.stats().ready, 0);
            }
            assert!(pool.lock().ready.is_empty());
        }
    }

    #[test]
    fn the_pool_replaces_an_idle_worker_without_a_take() {
        let dir = tempfile::tempdir().unwrap();
        let pool = WarmPool::new(ready_launcher(&dir), 0);
        pool.set_target(1);
        // Observe without pruning the shelf or waking the replenisher.
        let front = || pool.lock().ready.front().map(|w| w.process().clone());
        thread::scope(|scope| {
            let replenisher = scope.spawn(|| while pool.replenish().is_err() {});
            struct Close<'a>(&'a WarmPool);
            impl Drop for Close<'_> {
                fn drop(&mut self) {
                    self.0.close();
                }
            }
            let close = Close(&pool);
            pool.wait_until_full();
            let first = front().unwrap();
            thread::sleep(IDLE_CHECK + Duration::from_millis(100));
            assert_eq!(front().as_ref(), Some(&first));
            assert!(first.kill());
            let deadline = Instant::now() + Duration::from_secs(10);
            let replacement = loop {
                if let Some(next) = front()
                    && next.pid != first.pid
                    && next.is_alive()
                {
                    break next;
                }
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(10));
            };
            assert!(!first.is_alive());
            assert_eq!(pool.stats().ready, 1);
            drop(close);
            replenisher.join().unwrap();
            assert!(!replacement.is_alive());
            assert_eq!(pool.stats().ready, 0);
        });
    }

    #[test]
    fn a_job_gets_no_warm_worker_that_is_larger_than_what_it_has_reserved() {
        const HEAP: u64 = 64 << 20;
        let dir = tempfile::tempdir().unwrap();
        let pool = WarmPool::new(ready_launcher(&dir), HEAP);
        pool.set_target(1);
        let (small, left, large) = thread::scope(|scope| {
            scope.spawn(|| while pool.replenish().is_err() {});
            pool.wait_until_full();
            let small = pool.take_within(HEAP / 2);
            let left = pool.stats().ready;
            let large = pool.take_within(HEAP);
            pool.close();
            (small, left, large)
        });
        let small = small.unwrap();
        assert_eq!((small.was_warm, small.worker.heap()), (false, 0));
        assert_eq!(left, 1, "it is still there");
        // Control: one that is not larger is taken.
        let large = large.unwrap();
        assert_eq!((large.was_warm, large.worker.heap()), (true, HEAP));
    }

    #[test]
    fn nobody_waits_forever_for_workers_that_do_not_start() {
        let launcher = Launcher {
            command: Vec::new(),
            kernel: "kernel".into(),
            registry: "workers".into(),
        };
        let pool = WarmPool::new(launcher, 0);
        pool.set_target(1);
        thread::scope(|scope| {
            let waits = scope.spawn(|| pool.wait_until_full());
            for _ in 1..MAX_FAILURES {
                assert!(pool.replenish().is_err());
            }
            thread::sleep(Duration::from_millis(50));
            assert!(!waits.is_finished(), "it may still get better");
            assert!(pool.replenish().is_err());
            waits.join().unwrap();
        });
        let stats = pool.stats();
        assert_eq!((stats.ready, stats.target), (0, 1));
    }

    /// Workers that never say that they are ready.
    #[test]
    fn a_worker_that_stalls_while_it_starts_holds_up_neither_the_target_nor_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let launcher = Launcher {
            command: ["/bin/sh", "-c", "exec sleep 60"].map(Into::into).into(),
            kernel: dir.path().join("kernel"),
            registry: dir.path().into(),
        };
        let pool = WarmPool::new(launcher, 0);
        let is_starting = || pool.lock().is_starting;
        let until_it_starts = || {
            while !is_starting() {
                thread::sleep(Duration::from_millis(1));
            }
        };
        let start = Instant::now();
        thread::scope(|scope| {
            let replenisher = scope.spawn(|| pool.replenish());
            pool.set_target(1);
            until_it_starts();
            pool.set_target(0);
            assert!(!is_starting());
            assert_eq!(pool.stats().ready, 0);
            pool.set_target(1);
            until_it_starts();
            let job = scope.spawn(|| pool.fresh(0));
            thread::sleep(Duration::from_millis(50));
            pool.close();
            assert!(job.join().unwrap().is_err());
            replenisher.join().unwrap().unwrap();
        });
        assert!(start.elapsed() < Duration::from_secs(20));
    }
}
