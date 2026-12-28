// SPDX-License-Identifier: Apache-2.0
//! Group commit: many threads that each need something on the disk share one flush.
//!
//! A flush takes milliseconds, whatever its size. So while one is under way, what
//! others want to write is collected, and whoever comes first when it ends writes
//! all of it at once. Nobody waits for others to arrive: without concurrency, each
//! item is a batch of its own.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};

use serde::Serialize;

/// How well it works.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct GroupStats {
    pub items: u64,
    pub batches: u64,
    pub largest_batch: u64,
}

/// Items whose tickets were dropped before their own group has seen them again.
type GivenUp = Mutex<Vec<u64>>;

/// An item in the queue. It has to be [waited](GroupCommit::wait) for. If it is dropped
/// instead, the item is still written with those that are waited for, and the group drops
/// the result when it is used next.
#[must_use = "it is only written once somebody waits for it"]
pub struct Ticket {
    group: u64,
    item: u64,
    /// Where its group learns that nobody will ask for the result. None once it was used.
    given_up: Option<Arc<GivenUp>>,
}

impl Ticket {
    /// Its group takes care of the item from here on.
    fn redeem(mut self) -> u64 {
        self.given_up = None;
        self.item
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if let Some(given_up) = self.given_up.take() {
            let mut items = given_up.lock().unwrap_or_else(PoisonError::into_inner);
            items.push(self.item);
        }
    }
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("group", &self.group)
            .field("item", &self.item)
            .finish()
    }
}

impl PartialEq for Ticket {
    fn eq(&self, other: &Self) -> bool {
        (self.group, self.item) == (other.group, other.item)
    }
}

impl Eq for Ticket {}

impl Hash for Ticket {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self.group, self.item).hash(state);
    }
}

struct State<T, R> {
    next: u64,
    queue: Vec<(u64, T)>,
    /// Batches that were taken out of the queue and not finished because of a panic.
    lost: HashSet<u64>,
    /// Items in the queue or the current batch whose tickets are gone, so nobody can ask for
    /// the results.
    abandoned: HashSet<u64>,
    done: HashMap<u64, R>,
    /// The thread that is in a `write`, if there is one.
    writer: Option<ThreadId>,
    stats: GroupStats,
}

/// Collects items of type `T`, and has a result of type `R` for each.
pub struct GroupCommit<T, R> {
    /// Different for each in this process, so that tickets are not mixed up.
    id: u64,
    state: Mutex<State<T, R>>,
    finished: Condvar,
    /// Only ever locked for a moment, also by those who have the state.
    given_up: Arc<GivenUp>,
}

impl<T, R> fmt::Debug for GroupCommit<T, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Both payload formatters and the output writer can call back into this group.
        // Take only counts and statistics, releasing the guard before any formatting.
        let snapshot = self
            .state
            .try_lock()
            .ok()
            .map(|state| (state.queue.len(), state.done.len(), state.stats));
        let mut debug = f.debug_struct("GroupCommit");
        debug.field("id", &self.id);
        if let Some((queued, completed, stats)) = snapshot {
            debug
                .field("queued", &queued)
                .field("completed", &completed)
                .field("stats", &stats);
        }
        debug.finish_non_exhaustive()
    }
}

impl<T, R> Default for GroupCommit<T, R> {
    fn default() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            state: Mutex::new(State {
                next: 0,
                queue: Vec::new(),
                lost: HashSet::new(),
                abandoned: HashSet::new(),
                done: HashMap::new(),
                writer: None,
                stats: GroupStats::default(),
            }),
            finished: Condvar::new(),
            given_up: Arc::default(),
        }
    }
}

impl<T, R> GroupCommit<T, R> {
    fn lock(&self) -> MutexGuard<'_, State<T, R>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forget the items whose tickets were dropped, with their results.
    fn forget_given_up(&self) {
        let mut given_up = self.given_up.lock().unwrap_or_else(PoisonError::into_inner);
        let items = std::mem::take(&mut *given_up);
        drop(given_up);
        if items.is_empty() {
            return;
        }
        let mut unclaimed = Vec::new();
        let mut state = self.lock();
        for item in items {
            if let Some(result) = state.done.remove(&item) {
                unclaimed.push(result);
            } else if !state.lost.remove(&item) {
                // It still has to be written, or is being written.
                state.abandoned.insert(item);
            }
        }
        // Dropping the results runs code of the caller, which may use this group.
        drop(state);
        drop(unclaimed);
    }

    /// Items are written in the order of these calls.
    pub fn enqueue(&self, item: T) -> Ticket {
        self.forget_given_up();
        let mut state = self.lock();
        let id = state.next;
        state.next += 1;
        state.queue.push((id, item));
        Ticket {
            group: self.id,
            item: id,
            given_up: Some(Arc::clone(&self.given_up)),
        }
    }

    /// Wait until the item was written, by this thread or by another. `write` has to
    /// return one result for each item, in order, and no result before the items are
    /// on the disk. Every caller has to pass one that does the same.
    ///
    /// # Panics
    /// If the `write` that got the item has panicked, since nobody knows what has
    /// become of it. Also if the ticket is from another group, which is a mistake of the
    /// caller that must neither take the result of somebody else nor wait forever. The
    /// ticket is dropped then, and its own group does not keep the result for it.
    ///
    /// Also if a `write` of this group waits for an item that is not written yet: that cannot
    /// happen before the `write` has returned. If the item was still in the queue, then it is
    /// not written at all. If it is in the batch that is being written, then its result is
    /// dropped. A `write` must not wait for another thread that does this either,
    /// which is not noticed.
    pub fn wait(&self, ticket: Ticket, write: impl Fn(Vec<T>) -> Vec<R>) -> R {
        assert_eq!(ticket.group, self.id, "the ticket is from another group");
        self.forget_given_up();
        let item = ticket.redeem();
        let mut state = self.lock();
        loop {
            if let Some(result) = state.done.remove(&item) {
                return result;
            }
            if state.lost.remove(&item) {
                // A panic hook may ask this group for statistics.
                drop(state);
                panic!("a group commit has panicked");
            }
            if let Some(writer) = state.writer {
                if writer == thread::current().id() {
                    let at = state.queue.iter().position(|(id, _)| *id == item);
                    let unwritten = at.map(|at| state.queue.remove(at));
                    if unwritten.is_none() {
                        // It is in the batch of this `write`, and its ticket ends here.
                        state.abandoned.insert(item);
                    }
                    // Dropping the item runs code of the caller, which may use this group.
                    drop(state);
                    drop(unwritten);
                    panic!("a write of a group commit waits for its own group");
                }
                let woken = self.finished.wait(state);
                state = woken.unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            // Nobody is writing, so the item is still in the queue.
            state.writer = Some(thread::current().id());
            let (ids, items): (Vec<_>, Vec<_>) = state.queue.drain(..).unzip();
            let count = ids.len() as u64;
            state.stats.items += count;
            state.stats.batches += 1;
            state.stats.largest_batch = state.stats.largest_batch.max(count);
            drop(state);
            let results = catch_unwind(AssertUnwindSafe(|| write(items)));
            state = self.lock();
            state.writer = None;
            let mut unclaimed = Vec::new();
            let unusable = match results {
                Ok(results) if results.len() == ids.len() => {
                    for (id, result) in ids.into_iter().zip(results) {
                        if state.abandoned.remove(&id) {
                            unclaimed.push(result);
                        } else {
                            state.done.insert(id, result);
                        }
                    }
                    None
                }
                results => {
                    // This writer consumes its ticket even if a destructor below panics.
                    for id in ids {
                        if !state.abandoned.remove(&id) && id != item {
                            state.lost.insert(id);
                        }
                    }
                    Some(results)
                }
            };
            self.finished.notify_all();
            if unusable.is_some() {
                // What the panic has left behind, or the wrong number of results. Dropping it
                // runs code of the caller, which may use this group, or panic again. So that
                // comes after everybody can go on, and without the lock.
                drop(state);
                drop(unusable);
                panic!("a group commit has panicked");
            } else if !unclaimed.is_empty() {
                // Likewise. The own result is taken first, so that it is not left behind if
                // this panics.
                let own = state.done.remove(&item);
                drop(state);
                drop(unclaimed);
                return own.expect("the batch had the item of this ticket");
            }
        }
    }

    pub fn stats(&self) -> GroupStats {
        self.lock().stats
    }

    /// Items that no `write` has got yet.
    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.lock().queue.len()
    }
}

#[cfg(test)]
mod tests {
    use std::panic::panic_any;
    use std::sync::{Weak, mpsc};
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn debug_never_formats_queued_items_or_completed_results_under_the_lock() {
        use std::fmt::Write;

        struct Probe(Weak<GroupCommit<Probe, Probe>>);

        impl fmt::Debug for Probe {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let stats = self.0.upgrade().unwrap().stats();
                write!(f, "probe({})", stats.items)
            }
        }

        struct Output<'a>(&'a GroupCommit<Probe, Probe>, String);

        impl Write for Output<'_> {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                assert_eq!(self.0.stats().items, 0);
                self.1.push_str(s);
                Ok(())
            }
        }

        let (finished, result) = mpsc::channel();
        // Bound the test even if a formatter recursively takes the mutex.
        thread::spawn(move || {
            let group = Arc::new(GroupCommit::<Probe, Probe>::default());
            let probe = || Probe(Arc::downgrade(&group));
            let first = group.enqueue(probe());
            let second = group.enqueue(probe());
            assert_eq!(format!("{:?}", probe()), "probe(0)");
            let mut output = Output(&group, String::new());
            write!(output, "{group:?}").unwrap();
            assert!(output.1.contains("queued: 2") && !output.1.contains("probe("));
            let written = group.wait(first, |items| items);
            assert_eq!(format!("{written:?}"), "probe(2)");
            let completed = format!("{group:?}");
            assert!(completed.contains("completed: 1") && !completed.contains("probe("));
            let other = group.wait(second, |_| panic!("already written"));
            assert_eq!(format!("{other:?}"), "probe(2)");
            let guard = group.lock();
            assert!(format!("{group:?}").contains("GroupCommit"));
            drop(guard);
            finished.send(group.stats().batches).unwrap();
        });
        assert_eq!(result.recv_timeout(Duration::from_secs(30)), Ok(1));
    }

    #[test]
    fn concurrent_items_share_batches_and_get_their_own_results_in_order() {
        const THREADS: u64 = 16;
        let group = GroupCommit::<u64, u64>::default();
        let written = Mutex::new(Vec::new());
        // By the number of the ticket, which is the order of the calls.
        let enqueued = Mutex::new(std::collections::BTreeMap::new());
        for k in 0..10 {
            // Whatever the scheduler does, all of a round are there before its first `write`
            // ends. If one never comes, this goes on, and there are too many batches.
            let all = THREADS * (k + 1);
            let wait_for_all = || {
                let end = Instant::now() + Duration::from_secs(10);
                while group.stats().items + (group.queued() as u64) < all && Instant::now() < end {
                    thread::sleep(Duration::from_micros(100));
                }
            };
            thread::scope(|scope| {
                for n in 0..THREADS {
                    let (group, written, enqueued) = (&group, &written, &enqueued);
                    scope.spawn(move || {
                        let item = n * 100 + k;
                        let ticket = group.enqueue(item);
                        enqueued.lock().unwrap().insert(ticket.item, item);
                        let result = group.wait(ticket, |items| {
                            wait_for_all();
                            written.lock().unwrap().extend(&items);
                            items.iter().map(|i| i * 2).collect()
                        });
                        assert_eq!(result, item * 2);
                        assert!(written.lock().unwrap().contains(&item));
                    });
                }
            });
        }
        let written = written.into_inner().unwrap();
        assert_eq!(written.len(), 160);
        // Across all threads, and so within each batch too.
        let enqueued: Vec<_> = enqueued.into_inner().unwrap().into_values().collect();
        assert_eq!(written, enqueued);
        let stats = group.stats();
        assert_eq!(stats.items, 160);
        // In each round, what the first `write` has got, and all others.
        assert!(stats.batches <= 20, "{stats:?}");
        assert!(stats.largest_batch >= THREADS / 2, "{stats:?}");

        // Alone, nothing is waited for.
        let alone = GroupCommit::<u8, u8>::default();
        for n in 0..3 {
            let ticket = alone.enqueue(n);
            assert_eq!(alone.wait(ticket, |items| items), n);
        }
        assert_eq!(alone.stats().batches, 3);
    }

    #[test]
    fn a_batch_is_written_in_the_order_of_the_calls_whoever_writes_it() {
        let group = GroupCommit::<u8, u8>::default();
        let [a, b, c] = [3, 1, 2].map(|item| group.enqueue(item));
        let written = Mutex::new(Vec::new());
        let write = |items: Vec<u8>| -> Vec<u8> {
            written.lock().unwrap().push(items.clone());
            items.iter().map(|i| i * 10).collect()
        };
        // The last to come is the one that writes.
        assert_eq!(group.wait(c, write), 20);
        assert_eq!(group.wait(a, write), 30);
        assert_eq!(group.wait(b, write), 10);
        assert_eq!(*written.lock().unwrap(), [[3, 1, 2]]);
    }

    #[test]
    fn a_panic_is_reported_to_all_and_does_not_block_those_after_it() {
        let group = GroupCommit::<u8, u8>::default();
        let (a, b) = (group.enqueue(1), group.enqueue(2));
        let wait = |ticket, fail: bool| {
            let write = move |items| if fail { panic!("disk") } else { items };
            catch_unwind(AssertUnwindSafe(|| group.wait(ticket, write)))
        };
        assert!(wait(a, true).is_err());
        assert!(
            wait(b, false).is_err(),
            "nobody knows whether it was written"
        );
        assert_eq!(wait(group.enqueue(3), false).unwrap(), 3);
    }

    #[test]
    fn a_panic_hook_can_read_stats_for_writer_and_waiter() {
        use std::process::{Command, Stdio};

        const CHILD: &str = "IVM_GROUP_STATS_HOOK";
        if std::env::var_os(CHILD).is_none() {
            // Hooks are process-wide. A regression would wedge the test thread itself.
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "group::tests::a_panic_hook_can_read_stats_for_writer_and_waiter",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let end = Instant::now() + Duration::from_secs(30);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    // A filter matching no test would exit with zero.
                    assert_eq!(status.code(), Some(42));
                    return;
                }
                if Instant::now() >= end {
                    let _ = child.kill();
                    child.wait().unwrap();
                    panic!("panic hook blocked while reading statistics");
                }
                thread::sleep(Duration::from_millis(10));
            }
        }

        let group = Arc::new(GroupCommit::<u8, u8>::default());
        let (writer, waiter) = (group.enqueue(1), group.enqueue(2));
        let observed = Arc::clone(&group);
        let (tx, rx) = mpsc::channel();
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |_| {
            let _ = tx.send(observed.stats());
        }));
        let failed = catch_unwind(|| group.wait(writer, |_| panic!("write")));
        let lost = catch_unwind(|| group.wait(waiter, |items| items));
        std::panic::set_hook(previous);
        assert!(failed.is_err() && lost.is_err());
        // The callback, the writer reporting failure, and the other waiter.
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), [group.stats(); 3]);
        assert_eq!(group.wait(group.enqueue(3), |items| items), 3);
        std::process::exit(42);
    }

    #[test]
    fn a_panicking_payload_cannot_leave_a_consumed_ticket_behind() {
        struct Payload;
        impl Drop for Payload {
            fn drop(&mut self) {
                panic!("dropping payload");
            }
        }

        let group = GroupCommit::<u8, u8>::default();
        for _ in 0..32 {
            let (other, writer) = (group.enqueue(1), group.enqueue(2));
            let expected = HashSet::from([other.item]);
            let failure = catch_unwind(|| group.wait(writer, |_| panic_any(Payload)));
            let panic = failure.unwrap_err();
            assert_eq!(panic.downcast_ref::<&str>(), Some(&"dropping payload"));
            assert_eq!(group.lock().lost, expected);
            assert!(catch_unwind(|| group.wait(other, |items| items)).is_err());
            assert!(group.lock().lost.is_empty());
            assert_eq!(group.wait(group.enqueue(3), |items| items), 3);
        }
    }

    /// Uses the group when it is dropped, and then says so.
    struct Nosy {
        group: Arc<GroupCommit<u8, Nosy>>,
        dropped: mpsc::Sender<GroupStats>,
    }

    impl Drop for Nosy {
        fn drop(&mut self) {
            let _ = self.dropped.send(self.group.stats());
        }
    }

    #[test]
    fn what_a_failed_write_leaves_behind_is_dropped_without_the_lock() {
        const LONG: Duration = Duration::from_secs(30);
        for panics in [true, false] {
            let group = Arc::new(GroupCommit::<u8, Nosy>::default());
            let (dropped, drops) = mpsc::channel();
            let nosy = {
                let group = Arc::clone(&group);
                move || Nosy {
                    group: Arc::clone(&group),
                    dropped: dropped.clone(),
                }
            };
            let (a, b) = (group.enqueue(1), group.enqueue(2));
            let (ended, ends) = mpsc::channel();
            // Not joined: if it is stuck, this has to fail, and not to wait as well.
            thread::spawn(move || {
                let fail = |_: Vec<u8>| {
                    if panics {
                        panic_any(nosy());
                    }
                    // One result for two items.
                    vec![nosy()]
                };
                let good = |items: Vec<u8>| -> Vec<Nosy> { items.iter().map(|_| nosy()).collect() };
                let is_lost = |ticket| {
                    catch_unwind(AssertUnwindSafe(|| drop(group.wait(ticket, fail)))).is_err()
                };
                let lost = [is_lost(a), is_lost(b)];
                // Control: the group still works.
                drop(group.wait(group.enqueue(3), good));
                ended.send(lost).unwrap();
            });
            let stats = drops.recv_timeout(LONG).expect("the drop is stuck");
            assert_eq!((stats.items, stats.batches), (2, 1));
            assert_eq!(ends.recv_timeout(LONG), Ok([true, true]), "{panics}");
        }
    }

    #[test]
    fn a_write_that_waits_for_its_own_group_panics_instead_of_waiting_forever() {
        let (ended, ends) = mpsc::channel();
        // Not joined: if it is stuck, this has to fail, and not to wait as well.
        thread::spawn(move || {
            let group = GroupCommit::<u8, u8>::default();
            let written = Mutex::new(Vec::<u8>::new());
            let persist = |items: Vec<u8>| {
                written.lock().unwrap().extend(&items);
                items
            };
            let nested = || group.wait(group.enqueue(2), persist);
            // One that gets over it still has its own result.
            let first = group.wait(group.enqueue(1), |items| {
                let items = persist(items);
                assert!(catch_unwind(AssertUnwindSafe(nested)).is_err());
                items
            });
            // One that does not is a write that has panicked.
            let second = catch_unwind(AssertUnwindSafe(|| {
                group.wait(group.enqueue(3), |items| {
                    let items = persist(items);
                    nested();
                    items
                })
            }));
            // Control: all others go on, and so does this thread.
            let elsewhere = thread::scope(|scope| {
                let other = scope.spawn(|| group.wait(group.enqueue(4), persist));
                other.join().unwrap()
            });
            let last = group.wait(group.enqueue(5), persist);
            let written = written.into_inner().unwrap();
            let results = (first, second.is_err(), elsewhere, last);
            ended.send((results, written)).unwrap();
        });
        let (results, written) = ends
            .recv_timeout(Duration::from_secs(30))
            .expect("the nested wait is stuck");
        assert_eq!(results, (1, true, 4, 5));
        assert_eq!(written, [1, 3, 4, 5], "what was refused is not written");
    }

    #[test]
    fn a_result_whose_ticket_a_nested_wait_has_used_up_is_not_kept() {
        for fails in [false, true] {
            let group = GroupCommit::<u8, Arc<u8>>::default();
            let (a, b) = (group.enqueue(1), group.enqueue(2));
            let b = Mutex::new(Some(b));
            let made = Mutex::new(Vec::new());
            let first = catch_unwind(AssertUnwindSafe(|| {
                group.wait(a, |items| {
                    let ticket = b.lock().unwrap().take().unwrap();
                    let nested = || group.wait(ticket, |_| Vec::new());
                    assert!(catch_unwind(AssertUnwindSafe(nested)).is_err());
                    let mut results: Vec<_> = items.into_iter().map(Arc::new).collect();
                    let weak = results.iter().map(Arc::downgrade);
                    made.lock().unwrap().extend(weak);
                    if fails {
                        results.pop();
                    }
                    results
                })
            }));
            // Control: the other ticket still gets what it is due.
            assert_eq!(first.ok().as_deref(), (!fails).then_some(&1));
            let made = made.into_inner().unwrap();
            assert_eq!(made.len(), 2);
            assert!(made.iter().all(|result| result.upgrade().is_none()));
            let state = group.lock();
            assert!(state.done.is_empty() && state.lost.is_empty());
            assert!(state.abandoned.is_empty());
        }
    }

    #[test]
    fn a_ticket_from_another_group_gets_nothing() {
        let (a, b) = (GroupCommit::<u8, u8>::default(), GroupCommit::default());
        let (of_a, of_b) = (a.enqueue(1), b.enqueue(2));
        let wait = |ticket| catch_unwind(AssertUnwindSafe(|| b.wait(ticket, |items| items)));
        assert!(wait(of_a).is_err());
        assert_eq!(b.stats().batches, 0, "nothing was written for it");
        assert_eq!(wait(of_b).unwrap(), 2);
    }

    #[test]
    fn a_result_whose_ticket_another_group_has_used_up_is_not_kept() {
        let group = GroupCommit::<u8, Arc<u8>>::default();
        let other = GroupCommit::<u8, Arc<u8>>::default();
        let made = Mutex::new(Vec::<Weak<u8>>::new());
        let write = |items: Vec<u8>| -> Vec<Arc<u8>> {
            let results: Vec<_> = items.into_iter().map(Arc::new).collect();
            let weak = results.iter().map(Arc::downgrade);
            made.lock().unwrap().extend(weak);
            results
        };
        let kept = || made.lock().unwrap().iter().any(|r| r.strong_count() > 0);
        for _ in 0..32 {
            let (first, second) = (group.enqueue(1), group.enqueue(2));
            assert_eq!(*group.wait(first, write), 1);
            // Control: as long as there is a ticket, the result is there for it.
            group.forget_given_up();
            assert!(kept());
            let misled = catch_unwind(AssertUnwindSafe(|| other.wait(second, write)));
            assert!(misled.is_err());
            let third = group.enqueue(3);
            assert!(!kept(), "the result of the second is still there");
            assert!(group.lock().done.is_empty());
            assert_eq!(*group.wait(third, write), 3);
        }
        assert_eq!(other.stats(), GroupStats::default());
        // The mistake costs the group that made the ticket none of its writes.
        assert_eq!((group.stats().items, group.stats().batches), (96, 64));
    }

    #[test]
    fn a_ticket_can_be_given_up_at_any_time_and_its_item_is_still_written() {
        let group = GroupCommit::<u8, u8>::default();
        let written = Mutex::new(Vec::new());
        let write = |items: Vec<u8>| -> Vec<u8> {
            written.lock().unwrap().push(items.clone());
            items
        };
        let assert_nothing_is_kept = || {
            group.forget_given_up();
            let state = group.lock();
            assert!(state.queue.is_empty() && state.done.is_empty());
            assert!(state.lost.is_empty() && state.abandoned.is_empty());
        };

        // In the queue.
        drop(group.enqueue(1));
        let (second, third) = (group.enqueue(2), group.enqueue(3));
        assert_eq!(group.wait(second, write), 2);
        // Control: only the one that was given up is gone.
        assert_eq!(group.wait(third, |_| panic!("already written")), 3);
        assert_nothing_is_kept();

        // While it is written, and in the queue meanwhile, which is for the next batch.
        let (writer, current) = (group.enqueue(4), group.enqueue(5));
        let current = Mutex::new(Some(current));
        let next = Mutex::new(None);
        let result = group.wait(writer, |items| {
            drop(current.lock().unwrap().take());
            drop(group.enqueue(6));
            *next.lock().unwrap() = Some(group.enqueue(7));
            write(items)
        });
        assert_eq!(result, 4);
        assert!(group.lock().done.is_empty());
        let next = next.into_inner().unwrap().unwrap();
        assert_eq!(group.wait(next, write), 7);
        assert_nothing_is_kept();
        let batches = [vec![1, 2, 3], vec![4, 5], vec![6, 7]];
        assert_eq!(*written.lock().unwrap(), batches);

        // After its batch was lost.
        let (writer, lost) = (group.enqueue(8), group.enqueue(9));
        let fail = |_: Vec<u8>| -> Vec<u8> { panic!("disk") };
        assert!(catch_unwind(AssertUnwindSafe(|| group.wait(writer, fail))).is_err());
        assert_eq!(group.lock().lost.len(), 1);
        drop(lost);
        assert_nothing_is_kept();
    }
}
