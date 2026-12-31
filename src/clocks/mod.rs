//! Whose clock is wrong? Reading logs, and putting every line on one clock.
pub mod cli;
pub mod evidence;
pub mod matching;
pub mod read;
pub mod solve;
pub mod witness;

use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};

/// For numbers that are already well mixed or small: one multiplication instead of a slow general hash.
#[derive(Default)]
pub struct QuickHasher(u64);
impl Hasher for QuickHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|b| self.write_u64(*b as u64));
    }
    fn write_u32(&mut self, v: u32) {
        self.write_u64(v as u64);
    }
    fn write_u64(&mut self, v: u64) {
        let m = ((self.0 ^ v) as u128).wrapping_mul(0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835);
        self.0 = (m as u64) ^ ((m >> 64) as u64);
    }
}
pub type Quick = BuildHasherDefault<QuickHasher>;

/// Runs `job` on every item using a few threads, and returns the answers in order.
pub fn parallel<T: Sync, R: Send>(items: &[T], threads: usize, job: impl Fn(&T) -> R + Sync) -> Vec<R> {
    if threads < 2 || items.len() < 2 {
        return items.iter().map(job).collect();
    }
    let next = AtomicUsize::new(0);
    let mut all: Vec<(usize, R)> = std::thread::scope(|s| {
        let work = || {
            let mut mine = Vec::new();
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(x) = items.get(i) else { return mine };
                mine.push((i, job(x)));
            }
        };
        let hands: Vec<_> = (1..threads.min(items.len())).map(|_| s.spawn(work)).collect();
        let mut out = work();
        hands.into_iter().for_each(|h| out.extend(h.join().expect("a worker stopped")));
        out
    });
    all.sort_unstable_by_key(|x| x.0);
    all.into_iter().map(|x| x.1).collect()
}

/// Year, month and day of a day count since 1970.
pub fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, doy - (153 * mp + 2) / 5 + 1)
}

/// "2026-06-01 09:30:00", in UTC.
pub fn when(t: f64) -> String {
    let s = ((t * 1e6).round_ties_even() as i64).div_euclid(1_000_000);
    let ((y, m, d), r) = (civil(s.div_euclid(86_400)), s.rem_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", r / 3600, r / 60 % 60, r % 60)
}

/// "3 min 20 s", without a sign.
pub fn amount(s: f64) -> String {
    let s = s.abs();
    if s < 60.0 {
        return format!("{s:.1} s");
    }
    let n = s.round_ties_even() as i64;
    let parts = [(n / 86_400, "d"), (n / 3600 % 24, "h"), (n / 60 % 60, "min"), (n % 60, "s")];
    parts.iter().filter(|p| p.0 > 0).map(|p| format!("{} {}", p.0, p.1)).collect::<Vec<_>>().join(" ")
}
