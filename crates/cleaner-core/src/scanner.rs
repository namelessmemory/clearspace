//! High-performance read-only concurrent scanner and unified Dry-Run / Execute traversal.
//!
//! Scanning and execution share `tree_operation` so reported bytes match deleted bytes
//! (Safety Invariant #6). Symlinks and Windows ReparsePoints are never followed.

use crate::rules::{expand_rule_targets, ExpandedTarget, LoadedRuleSet, TokenContext};
use crate::safety::{is_kernel_protected, is_metadata_reparse, is_path_guard_safe};
use crate::types::{CleanAction, CleanTier, ScanEngine, ScanItem, TargetOs};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Options controlling `tree_operation` for both Dry-Run scanning and execution.
#[derive(Debug, Clone, Default)]
pub struct TreeOpOptions {
    pub cutoff: Option<SystemTime>,
    pub filter: Option<String>,
    pub top_only: bool,
    pub delete: bool,
    pub keep_root: bool,
    pub remove_dirs: bool,
}

/// Result returned by `tree_operation`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TreeOpResult {
    pub found: bool,
    pub files: u64,
    pub bytes: u64,
    pub deleted: u64,
    pub freed: u64,
    pub failed: u64,
    pub links_skipped: u64,
    pub links_removed: u64,
    pub root_was_link: bool,
    pub root_left: bool,
    pub newest_mtime_ticks: i64,
}

/// Progress update emitted during `scan_targets_parallel`.
#[derive(Debug, Clone)]
pub struct ScanProgress {
    pub completed: usize,
    pub total: usize,
    pub current_path: String,
}

/// Converts a `SystemTime` into UTC Unix epoch milliseconds (`0` if unavailable).
pub fn system_time_to_utc_ticks(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Case-insensitive wildcard matcher supporting `*` (any sequence) and `?` (single char).
/// Iterative O(n*m) worst-case DP algorithm with zero regex dependency or backtracking blowup.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().flat_map(|c| c.to_lowercase()).collect();
    let t: Vec<char> = text.chars().flat_map(|c| c.to_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

fn remove_file_safe(path: &Path) -> bool {
    if fs::remove_file(path).is_ok() {
        return true;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
            return fs::remove_file(path).is_ok();
        }
    }
    false
}

/// Removes ONLY the link/junction entry itself — never calls `remove_dir_all`.
fn remove_link_only(path: &Path, is_dir_link: bool) -> bool {
    #[cfg(windows)]
    {
        if is_dir_link {
            fs::remove_dir(path).is_ok() || fs::remove_file(path).is_ok()
        } else {
            fs::remove_file(path).is_ok() || fs::remove_dir(path).is_ok()
        }
    }
    #[cfg(not(windows))]
    {
        let _ = is_dir_link;
        fs::remove_file(path).is_ok()
    }
}

fn file_matches(
    name: &str,
    meta: &fs::Metadata,
    filter: Option<&str>,
    cutoff: Option<SystemTime>,
) -> bool {
    if let Some(pat) = filter {
        if !pat.is_empty() && !wildcard_match(pat, name) {
            return false;
        }
    }
    if let Some(cut) = cutoff {
        match meta.modified() {
            Ok(mtime) if mtime < cut => {}
            _ => return false,
        }
    }
    true
}

/// Unified Dry-Run / Execute tree traversal enforcing Layers 2 & 3 safety invariants.
pub fn tree_operation(
    path: &Path,
    opts: &TreeOpOptions,
    safety_ctx: Option<&TokenContext>,
) -> TreeOpResult {
    let mut res = TreeOpResult::default();

    // Layer 3: hardcoded kernel denylist blocks both scan and delete.
    if is_kernel_protected(path) {
        if opts.delete {
            res.failed = 1;
            res.root_left = path.symlink_metadata().is_ok();
        }
        return res;
    }

    // Layer 3: extra path guard required for any delete operation.
    if opts.delete && !is_path_guard_safe(path, safety_ctx) {
        res.failed = 1;
        res.root_left = path.symlink_metadata().is_ok();
        return res;
    }

    let root_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return res,
        Err(_) => {
            res.failed = 1;
            return res;
        }
    };

    res.found = true;
    let touch_links = opts.delete && (opts.remove_dirs || !opts.keep_root);

    // Layer 2: root itself is a symlink / junction / reparse point — never enter!
    if is_metadata_reparse(&root_meta) {
        res.root_was_link = true;
        if touch_links {
            if remove_link_only(path, root_meta.is_dir()) {
                res.links_removed += 1;
            } else {
                res.failed += 1;
            }
        } else {
            res.links_skipped += 1;
        }
        if opts.delete && path.symlink_metadata().is_ok() {
            res.root_left = true;
        }
        return res;
    }

    let filter = opts.filter.as_deref();

    // Single-file target (e.g. MEMORY.DMP)
    if root_meta.is_file() {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if file_matches(&name, &root_meta, filter, opts.cutoff) {
            let len = root_meta.len();
            res.files = 1;
            res.bytes = len;
            if let Ok(mtime) = root_meta.modified() {
                res.newest_mtime_ticks = system_time_to_utc_ticks(mtime);
            }
            if opts.delete {
                if remove_file_safe(path) {
                    res.deleted = 1;
                    res.freed = len;
                } else {
                    res.failed = 1;
                    res.root_left = true;
                }
            }
        }
        return res;
    }

    if !root_meta.is_dir() {
        return res;
    }

    let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];
    let mut dirs_to_remove: Vec<PathBuf> = Vec::new();

    while let Some(current) = stack.pop() {
        let rd = match fs::read_dir(&current) {
            Ok(rd) => rd,
            Err(_) => {
                res.failed += 1;
                continue;
            }
        };

        for entry_res in rd {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => {
                    res.failed += 1;
                    continue;
                }
            };
            let entry_path = entry.path();
            // `DirEntry::metadata()` never follows symlinks on Windows or Unix
            // and avoids an extra NTFS metadata syscall per child entry.
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => {
                    res.failed += 1;
                    continue;
                }
            };

            // Layer 2: never follow child symlinks / junctions.
            if is_metadata_reparse(&meta) {
                if meta.is_dir() && opts.top_only {
                    res.links_skipped += 1;
                    continue;
                }
                if touch_links {
                    if remove_link_only(&entry_path, meta.is_dir()) {
                        res.links_removed += 1;
                    } else {
                        res.failed += 1;
                    }
                } else {
                    res.links_skipped += 1;
                }
                continue;
            }

            if meta.is_dir() {
                if opts.top_only {
                    continue;
                }
                stack.push(entry_path.clone());
                if touch_links {
                    dirs_to_remove.push(entry_path);
                }
                continue;
            }

            let name = entry.file_name().to_string_lossy().to_string();
            if !file_matches(&name, &meta, filter, opts.cutoff) {
                continue;
            }

            let len = meta.len();
            res.files += 1;
            res.bytes += len;
            if let Ok(mtime) = meta.modified() {
                let ticks = system_time_to_utc_ticks(mtime);
                if ticks > res.newest_mtime_ticks {
                    res.newest_mtime_ticks = ticks;
                }
            }

            if opts.delete {
                if remove_file_safe(&entry_path) {
                    res.deleted += 1;
                    res.freed += len;
                } else {
                    res.failed += 1;
                }
            }
        }
    }

    // Remove empty subdirectories bottom-up (non-recursively)
    if touch_links {
        for dir in dirs_to_remove.iter().rev() {
            let _ = fs::remove_dir(dir);
        }
        if !opts.keep_root {
            let _ = fs::remove_dir(path);
        }
    }

    if opts.delete && path.symlink_metadata().is_ok() {
        res.root_left = true;
    }

    res
}

struct TargetAccum {
    found: AtomicBool,
    files: AtomicU64,
    bytes: AtomicU64,
    failed: AtomicU64,
    newest_mtime_ticks: AtomicI64,
    pending_dirs: AtomicUsize,
}

impl TargetAccum {
    fn new() -> Self {
        Self {
            found: AtomicBool::new(false),
            files: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            newest_mtime_ticks: AtomicI64::new(0),
            pending_dirs: AtomicUsize::new(0),
        }
    }

    fn update_newest(&self, ticks: i64) {
        let mut cur = self.newest_mtime_ticks.load(Ordering::Relaxed);
        while ticks > cur {
            match self.newest_mtime_ticks.compare_exchange_weak(
                cur,
                ticks,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Scans expanded targets concurrently (read-only) using a work-stealing directory queue
/// across `std::thread::scope`.
///
/// Subdirectories of large trees (e.g. `pnpm\store`) are distributed across workers in
/// parallel while keeping traversal semantics identical to `tree_operation`.
/// Results are sorted deterministically by target input order.
pub fn scan_targets_parallel(
    targets: &[ExpandedTarget],
    ctx: &TokenContext,
    max_threads: Option<usize>,
    on_progress: Option<&(dyn Fn(ScanProgress) + Send + Sync)>,
) -> Vec<ScanItem> {
    if targets.is_empty() {
        return Vec::new();
    }

    let total = targets.len();
    let workers = max_threads
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .clamp(2, 16)
        })
        .clamp(1, 16);

    let now = SystemTime::now();
    let cutoffs: Vec<Option<SystemTime>> = targets
        .iter()
        .map(|t| {
            if t.old_days > 0 {
                now.checked_sub(std::time::Duration::from_secs(t.old_days as u64 * 86_400))
            } else {
                None
            }
        })
        .collect();

    let accums: Vec<TargetAccum> = (0..total).map(|_| TargetAccum::new()).collect();
    let next_target = AtomicUsize::new(0);
    let completed = AtomicUsize::new(0);
    let pending_jobs = AtomicUsize::new(0);
    let done_all = AtomicBool::new(false);
    let queue_pair = (Mutex::new(Vec::<(usize, PathBuf)>::new()), Condvar::new());

    let mark_target_done = |idx: usize| {
        let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(cb) = on_progress {
            cb(ScanProgress {
                completed: done,
                total,
                current_path: targets[idx].path.to_string_lossy().to_string(),
            });
        }
        if done >= total {
            let (lock, cv) = &queue_pair;
            let _guard = lock.lock().unwrap();
            done_all.store(true, Ordering::Release);
            cv.notify_all();
        }
    };

    // Inspect target roots up front so single files, missing paths, and links finish immediately.
    let init_target = |idx: usize| -> Option<PathBuf> {
        let target = &targets[idx];
        let acc = &accums[idx];

        if is_kernel_protected(&target.path) {
            mark_target_done(idx);
            return None;
        }
        let root_meta = match fs::symlink_metadata(&target.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                mark_target_done(idx);
                return None;
            }
            Err(_) => {
                acc.failed.fetch_add(1, Ordering::Relaxed);
                mark_target_done(idx);
                return None;
            }
        };

        acc.found.store(true, Ordering::Relaxed);

        // Layer 2: never enter root symlink / junction / reparse point.
        if is_metadata_reparse(&root_meta) {
            mark_target_done(idx);
            return None;
        }

        if root_meta.is_file() {
            let name = target
                .path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if file_matches(&name, &root_meta, target.filter.as_deref(), cutoffs[idx]) {
                acc.files.fetch_add(1, Ordering::Relaxed);
                acc.bytes.fetch_add(root_meta.len(), Ordering::Relaxed);
                if let Ok(mtime) = root_meta.modified() {
                    acc.update_newest(system_time_to_utc_ticks(mtime));
                }
            }
            mark_target_done(idx);
            return None;
        }

        if !root_meta.is_dir() {
            mark_target_done(idx);
            return None;
        }

        acc.pending_dirs.store(1, Ordering::Release);
        Some(target.path.clone())
    };

    let _ = ctx; // Root safety already validated at expansion and via `is_kernel_protected`.

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                // Fast path: claim an uninitialized target root before contending on the dir queue.
                let job = {
                    let idx = next_target.fetch_add(1, Ordering::Relaxed);
                    if idx < total {
                        if let Some(root_dir) = init_target(idx) {
                            pending_jobs.fetch_add(1, Ordering::Relaxed);
                            Some((idx, root_dir))
                        } else {
                            continue;
                        }
                    } else {
                        let (lock, cv) = &queue_pair;
                        let mut q = lock.lock().unwrap();
                        loop {
                            if let Some(item) = q.pop() {
                                break Some(item);
                            }
                            if done_all.load(Ordering::Acquire)
                                || (next_target.load(Ordering::Relaxed) >= total
                                    && pending_jobs.load(Ordering::Acquire) == 0)
                            {
                                break None;
                            }
                            q = cv.wait(q).unwrap();
                        }
                    }
                };

                let Some((idx, current_dir)) = job else {
                    break;
                };

                let target = &targets[idx];
                let acc = &accums[idx];
                let filter = target.filter.as_deref();
                let cutoff = cutoffs[idx];
                let mut local_files: u64 = 0;
                let mut local_bytes: u64 = 0;
                let mut local_failed: u64 = 0;
                let mut local_newest: i64 = 0;
                let mut child_dirs: Vec<PathBuf> = Vec::new();

                match fs::read_dir(&current_dir) {
                    Ok(rd) => {
                        for entry_res in rd {
                            let entry = match entry_res {
                                Ok(e) => e,
                                Err(_) => {
                                    local_failed += 1;
                                    continue;
                                }
                            };
                            let meta = match entry.metadata() {
                                Ok(m) => m,
                                Err(_) => {
                                    local_failed += 1;
                                    continue;
                                }
                            };
                            // Layer 2: never follow child symlinks / junctions.
                            if is_metadata_reparse(&meta) {
                                continue;
                            }
                            if meta.is_dir() {
                                if !target.top_only {
                                    child_dirs.push(entry.path());
                                }
                                continue;
                            }
                            let name = entry.file_name().to_string_lossy().to_string();
                            if !file_matches(&name, &meta, filter, cutoff) {
                                continue;
                            }
                            local_files += 1;
                            local_bytes += meta.len();
                            if let Ok(mtime) = meta.modified() {
                                let ticks = system_time_to_utc_ticks(mtime);
                                if ticks > local_newest {
                                    local_newest = ticks;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        local_failed += 1;
                    }
                }

                if local_files > 0 {
                    acc.files.fetch_add(local_files, Ordering::Relaxed);
                    acc.bytes.fetch_add(local_bytes, Ordering::Relaxed);
                    if local_newest > 0 {
                        acc.update_newest(local_newest);
                    }
                }
                if local_failed > 0 {
                    acc.failed.fetch_add(local_failed, Ordering::Relaxed);
                }

                if !child_dirs.is_empty() {
                    let count = child_dirs.len();
                    acc.pending_dirs.fetch_add(count, Ordering::Relaxed);
                    pending_jobs.fetch_add(count, Ordering::Relaxed);
                    let (lock, cv) = &queue_pair;
                    let mut q = lock.lock().unwrap();
                    for d in child_dirs {
                        q.push((idx, d));
                    }
                    if count == 1 {
                        cv.notify_one();
                    } else {
                        cv.notify_all();
                    }
                }

                let prev_target_pending = acc.pending_dirs.fetch_sub(1, Ordering::AcqRel);
                let prev_total_pending = pending_jobs.fetch_sub(1, Ordering::AcqRel);
                if prev_target_pending == 1 {
                    mark_target_done(idx);
                } else if prev_total_pending == 1 && next_target.load(Ordering::Relaxed) >= total {
                    let (lock, cv) = &queue_pair;
                    let _guard = lock.lock().unwrap();
                    cv.notify_all();
                }
            });
        }
    });

    let mut items = Vec::new();
    for (idx, target) in targets.iter().enumerate() {
        let acc = &accums[idx];
        if !acc.found.load(Ordering::Relaxed) {
            continue;
        }
        let files = acc.files.load(Ordering::Relaxed);
        let bytes = acc.bytes.load(Ordering::Relaxed);
        if files == 0 && bytes == 0 {
            continue;
        }
        let action = if target.filter.is_some() {
            CleanAction::Filtered
        } else if target.old_days > 0 {
            CleanAction::Aged
        } else if target.whole {
            CleanAction::WholeDir
        } else {
            CleanAction::Clear
        };
        items.push(ScanItem {
            id: format!("{}:{}", target.rule_key, idx),
            app: target.app.clone(),
            category: "Cache".to_string(),
            group_key: target.rule_key.clone(),
            desc: target.desc.clone(),
            path: target.path.to_string_lossy().to_string(),
            bytes,
            files,
            age_days: -1,
            last_write_ticks: acc.newest_mtime_ticks.load(Ordering::Relaxed),
            needs_admin: target.needs_admin,
            evidence_kind: target.evidence_kind,
            evidence: format!("{} files", files),
            impact: target.impact.clone(),
            action,
            tier: CleanTier::PromptCard,
            engine: ScanEngine::Junk,
            filter: target.filter.clone(),
            old_days: target.old_days,
            top_only: target.top_only,
            whole_dir: target.whole,
            ..ScanItem::default()
        });
    }

    items
}

/// Expands all rules in `rule_set` and scans them concurrently (read-only).
pub fn scan_rule_packs(
    rule_set: &LoadedRuleSet,
    ctx: &TokenContext,
    target_os: TargetOs,
    max_threads: Option<usize>,
) -> Vec<ScanItem> {
    let targets = expand_rule_targets(&rule_set.rules, ctx, target_os);
    scan_targets_parallel(&targets, ctx, max_threads, None)
}
