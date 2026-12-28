// SPDX-License-Identifier: Apache-2.0
//! Waiting for something, but not for longer than one wants to.

/// Make `attempt`s until one returns something. `elapsed` says how long this has taken so far,
/// which can be more than nothing at the beginning, and `sleep` lets time go by, which is done
/// for `tick` between two attempts, or for what is left if that is less.
///
/// Returns `None` once `limit` has passed. What is only there after that is dropped, so whoever
/// has a deadline never gets something later. That is so for the first attempt, too: whatever
/// was done before it, and the attempt itself, take time. None begins after the deadline.
///
/// With a `limit` of 0, there is no deadline, but nobody waits, either: there is one attempt,
/// and its result counts, however long it has taken.
pub fn retry<T, E>(
    (limit, tick): (u64, u64),
    elapsed: impl Fn() -> u64,
    sleep: impl Fn(u64),
    mut attempt: impl FnMut() -> Result<Option<T>, E>,
) -> Result<Option<T>, E> {
    if limit == 0 {
        return attempt();
    }
    while elapsed() < limit {
        if let Some(found) = attempt()? {
            // It was in time before the attempt, but others can have had the CPU since.
            return Ok((elapsed() < limit).then_some(found));
        }
        let left = limit.saturating_sub(elapsed());
        if left > 0 {
            sleep(left.min(tick));
        }
    }
    Ok(None)
}
