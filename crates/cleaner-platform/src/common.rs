//! Cross-platform filesystem, formatting, and naming utilities shared by Windows & macOS adapters.
//!
//! Strictly 100% offline. Every directory traversal uses `symlink_metadata` and
//! `is_metadata_reparse` so symlinks and Windows junctions are never followed.

use cleaner_core::{is_metadata_reparse, system_time_to_utc_ticks};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Returns the current UTC timestamp formatted as RFC 3339 / ISO 8601 (`YYYY-MM-DDTHH:MM:SSZ`).
/// Implemented using pure integer arithmetic (Howard Hinnant's civil-from-days algorithm).
pub fn utc_now_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    unix_secs_to_iso8601(secs)
}

/// Converts Unix epoch seconds to an ISO 8601 UTC string (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn unix_secs_to_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, min, sec
    )
}

/// Sanitizes an arbitrary label or registry path into a safe backup file stem.
/// Replaces path separators, wildcards, quotes, colons, and whitespace with `_`,
/// and truncates safely on a UTF-8 char boundary.
pub fn sanitize_backup_filename(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        let mapped = match ch {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0' => '_',
            c if c.is_whitespace() => '_',
            c => c,
        };
        if out.len() + mapped.len_utf8() > max_len {
            break;
        }
        out.push(mapped);
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "backup".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Returns a non-colliding backup path inside `session_dir` (`stem.ext`, `stem_1.ext`, ...).
pub fn unique_backup_path(session_dir: &Path, stem: &str, ext: &str) -> PathBuf {
    let clean_stem = sanitize_backup_filename(stem, 90);
    let clean_ext = ext.trim_start_matches('.');
    let first = session_dir.join(format!("{}.{}", clean_stem, clean_ext));
    if !first.exists() {
        return first;
    }
    for i in 1..10_000u32 {
        let candidate = session_dir.join(format!("{}_{}.{}", clean_stem, i, clean_ext));
        if !candidate.exists() {
            return candidate;
        }
    }
    session_dir.join(format!("{}_{}.{}", clean_stem, "overflow", clean_ext))
}

/// Normalizes a software or folder name for fuzzy installed-app matching.
/// Keeps ASCII alphanumeric characters (lowercased) and CJK Unified Ideographs (`U+4E00..=U+9FFF`).
pub fn normalize_match_name(name: &str) -> String {
    name.chars()
        .filter_map(|c| {
            if c.is_ascii_alphanumeric() {
                Some(c.to_ascii_lowercase())
            } else if ('\u{4E00}'..='\u{9FFF}').contains(&c) {
                Some(c)
            } else {
                None
            }
        })
        .collect()
}

/// Dedicated read-only, non-reparse directory byte counter.
///
/// Used specifically for `$Recycle.Bin` and `~/.Trash` size reporting because
/// `cleaner_core::tree_operation` intentionally blocks those paths via the kernel denylist.
/// Never follows symlinks or Windows junctions and never deletes anything.
pub fn measure_dir_bytes_readonly(path: &Path) -> u64 {
    let root_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return 0,
    };
    if is_metadata_reparse(&root_meta) {
        return 0;
    }
    if root_meta.is_file() {
        return root_meta.len();
    }
    if !root_meta.is_dir() {
        return 0;
    }

    let mut total: u64 = 0;
    let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let meta = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if is_metadata_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }

    total
}

/// Computes `(age_days, newest_mtime_ticks)` by inspecting the directory itself and its
/// immediate (non-reparse) children. Returns `(-1, 0)` if metadata is unreadable.
pub fn dir_age_days_top_level(path: &Path) -> (i32, i64) {
    let root_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return (-1, 0),
    };
    if is_metadata_reparse(&root_meta) {
        return (-1, 0);
    }

    let mut newest: Option<SystemTime> = root_meta.modified().ok();
    if root_meta.is_dir() {
        if let Ok(rd) = fs::read_dir(path) {
            for entry in rd.flatten() {
                let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                    continue;
                };
                if let Ok(mtime) = meta.modified() {
                    if newest.map(|n| mtime > n).unwrap_or(true) {
                        newest = Some(mtime);
                    }
                }
            }
        }
    }

    let Some(t) = newest else {
        return (-1, 0);
    };
    let ticks = system_time_to_utc_ticks(t);
    let age_days = match SystemTime::now().duration_since(t) {
        Ok(d) => (d.as_secs() / 86_400) as i32,
        Err(_) => 0,
    };
    (age_days, ticks)
}

/// Lists immediate non-reparse subdirectories of `base`, sorted by directory name.
pub fn list_top_non_reparse_dirs(base: &Path) -> Vec<(String, PathBuf)> {
    let Ok(root_meta) = fs::symlink_metadata(base) else {
        return Vec::new();
    };
    if is_metadata_reparse(&root_meta) || !root_meta.is_dir() {
        return Vec::new();
    }
    let Ok(rd) = fs::read_dir(base) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if is_metadata_reparse(&meta) || !meta.is_dir() {
            continue;
        }
        out.push((entry.file_name().to_string_lossy().to_string(), p));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Removes a link/junction entry itself without ever following it.
fn remove_link_entry_only(path: &Path, is_dir_link: bool) -> bool {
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

fn remove_file_clearing_readonly(path: &Path) -> bool {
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

/// Safely empties the contents of a directory (used specifically for macOS `~/.Trash`)
/// without removing `dir` itself and without ever following symlinks or junctions.
///
/// Returns `(deleted_count, freed_bytes, failed_count)`.
pub fn clear_dir_contents_non_reparse(dir: &Path) -> (u64, u64, u64) {
    let root_meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(_) => return (0, 0, 0),
    };
    if is_metadata_reparse(&root_meta) || !root_meta.is_dir() {
        return (0, 0, 1);
    }

    let mut deleted: u64 = 0;
    let mut freed: u64 = 0;
    let mut failed: u64 = 0;
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
    let mut subdirs: Vec<PathBuf> = Vec::new();

    while let Some(current) = stack.pop() {
        let rd = match fs::read_dir(&current) {
            Ok(rd) => rd,
            Err(_) => {
                failed += 1;
                continue;
            }
        };
        for entry_res in rd {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => {
                    failed += 1;
                    continue;
                }
            };
            let p = entry.path();
            let meta = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => {
                    failed += 1;
                    continue;
                }
            };
            if is_metadata_reparse(&meta) {
                if remove_link_entry_only(&p, meta.is_dir()) {
                    deleted += 1;
                } else {
                    failed += 1;
                }
                continue;
            }
            if meta.is_dir() {
                stack.push(p.clone());
                subdirs.push(p);
                continue;
            }
            let len = meta.len();
            if remove_file_clearing_readonly(&p) {
                deleted += 1;
                freed = freed.saturating_add(len);
            } else {
                failed += 1;
            }
        }
    }

    for sub in subdirs.into_iter().rev() {
        if fs::remove_dir(&sub).is_err() {
            failed += 1;
        }
    }

    (deleted, freed, failed)
}
