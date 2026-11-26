//! Where the work of opening the data partition has got to. Each call into
//! the secure world, and each slow step around them, says what it is before
//! it starts. A call that never answers then holds up only the thread it
//! was made on: the screen asks here what it waits on and for how long,
//! and says so rather than waiting with it.

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long one call into the secure world, or one short step around
/// them, may take before it is taken as stuck. The phone's own answer in
/// well under a second; a credential is stretched in a few.
pub const CALL: Duration = Duration::from_secs(60);

/// How long checking the data partition before it is mounted may take: a
/// filesystem marked as needing repair, after the phone was cut off, can
/// take minutes to go through.
pub const CHECK: Duration = Duration::from_secs(30 * 60);

/// One step: what it is, when it began, and how long it may take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub what: String,
    pub since: Instant,
    pub limit: Duration,
}

static AT: Mutex<Option<Step>> = Mutex::new(None);
static SINK: OnceLock<fn(&str)> = OnceLock::new();

fn at() -> std::sync::MutexGuard<'static, Option<Step>> {
    AT.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Have each step said to `sink` as well, such as the kernel log, which
/// is kept when the phone has to be restarted. Only the first is kept.
pub fn tell_to(sink: fn(&str)) {
    let _ = SINK.set(sink);
}

/// The work is about to do `what`, which may take up to `limit`.
pub fn step(what: impl Into<String>, limit: Duration) {
    let what = what.into();
    if let Some(sink) = SINK.get() {
        sink(&format!("decrypt: {what}"));
    }
    *at() = Some(Step { what, since: Instant::now(), limit });
}

/// The work has ended, however it went.
pub fn done() {
    *at() = None;
}

/// The step under way, where it has taken longer than it may.
pub fn overdue() -> Option<Step> {
    at().clone().filter(|s| s.since.elapsed() > s.limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_step_is_overdue_only_past_its_limit_and_until_the_work_ends() {
        step("weaver: read slot 3", Duration::from_secs(3600));
        assert_eq!(overdue(), None);
        step("weaver: read slot 3", Duration::ZERO);
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(overdue().map(|s| s.what), Some("weaver: read slot 3".to_string()));
        done();
        assert_eq!(overdue(), None);
    }
}
