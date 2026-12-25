//! Layer 4: Content-Aware Sampling Guard.
//!
//! Samples up to 200 files (non-reparse iterative walk) before any `PathLinked` or orphan
//! residue folder is allowed to be auto-cleaned. If sensitive user data is found, the planner
//! force-demotes it to a warning `DecisionCard`.

use crate::safety::{is_metadata_reparse, is_symlink_or_reparse};
use crate::types::ContentProfile;
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum files sampled by the content-aware guard before auto-cleaning an orphan folder.
pub const DEFAULT_CONTENT_SAMPLE_LIMIT: usize = 200;

/// File extensions treated as personal documents, source code, photos/media,
/// archives, databases, keys/secrets, or game saves.
pub const USER_DATA_EXTENSIONS: &[&str] = &[
    // Documents
    ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt", ".pdf", ".md", ".rtf", ".odt", ".ods",
    ".csv",
    // Source code
    ".rs", ".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".java", ".c", ".cpp", ".h", ".hpp", ".cs",
    ".swift", ".kt", ".vue", ".sql", ".ipynb",
    // Photos / Media / Design
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".raw", ".cr2", ".nef", ".svg",
    ".mp4", ".mkv", ".avi", ".mov", ".mp3", ".wav", ".flac", ".psd", ".ai", ".dwg", ".fig",
    ".sketch",
    // Game saves
    ".sav", ".save", ".slot", ".world", ".mcworld",
    // Databases / Keys / Secrets
    ".sqlite", ".sqlite3", ".db", ".kdbx", ".pfx", ".pem", ".key", ".p12", ".env",
    // Archives
    ".zip", ".rar", ".7z", ".tar", ".gz",
    // Virtual machine disks (e.g. WSL2, Hyper-V, VMware, VirtualBox)
    ".vhdx", ".vhd", ".vmdk", ".qcow2", ".vdi", ".ova",
];

/// Directory names that strongly indicate game saves or user save slots even when files inside are extensionless.
pub const USER_DATA_DIR_NAMES: &[&str] = &[
    "saves",
    "savegames",
    "save_games",
    "savedata",
    "save_data",
    "savegame",
];

/// Specific filenames that strongly indicate game saves / cloud sync metadata.
pub const USER_DATA_FILE_NAMES: &[&str] = &["savegameinfo", "steam_autocloud.vdf"];

/// File extensions commonly associated with disposable logs, temps, and crash dumps.
pub const JUNK_EXTENSIONS: &[&str] = &[
    ".log", ".tmp", ".temp", ".bak", ".old", ".cache", ".dmp", ".etl",
];

fn normalize_ext(ext: &str) -> String {
    let trimmed = ext.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('.') {
        trimmed
    } else {
        format!(".{}", trimmed)
    }
}

/// Checks whether a filename extension indicates personal documents, code, media, keys, archives, or game saves.
pub fn is_user_data_extension(ext: &str) -> bool {
    let norm = normalize_ext(ext);
    !norm.is_empty() && USER_DATA_EXTENSIONS.contains(&norm.as_str())
}

/// Checks whether a filename extension indicates disposable junk/cache/log data.
pub fn is_junk_extension(ext: &str) -> bool {
    let norm = normalize_ext(ext);
    !norm.is_empty() && JUNK_EXTENSIONS.contains(&norm.as_str())
}

/// Samples up to `max_sample` files inside `path` without ever following symlinks or junctions.
pub fn inspect_folder_content(path: &Path, max_sample: usize) -> ContentProfile {
    let mut profile = ContentProfile::default();
    if max_sample == 0 {
        return profile;
    }

    // Layer 2: check root itself without following links.
    let root_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return profile,
    };
    if is_metadata_reparse(&root_meta) || !root_meta.is_dir() {
        return profile;
    }
    if !matches!(is_symlink_or_reparse(path), Ok(false)) {
        return profile;
    }

    let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if profile.sampled_files >= max_sample {
            break;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };

        for entry_res in entries {
            if profile.sampled_files >= max_sample {
                break;
            }
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => continue,
            };
            let entry_path = entry.path();
            // `DirEntry::metadata()` never follows symlinks and saves an extra syscall on Windows.
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };

            // Layer 2: never traverse or inspect symlink/junction children.
            if is_metadata_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                let dir_name = entry.file_name().to_string_lossy().to_string();
                let dir_lower = dir_name.to_ascii_lowercase();
                if USER_DATA_DIR_NAMES.contains(&dir_lower.as_str()) {
                    profile.user_data_files += 1;
                    if profile.first_user_ext.is_empty() {
                        profile.first_user_ext = format!("{}/", dir_name);
                    }
                }
                stack.push(entry_path);
                continue;
            }

            profile.sampled_files += 1;

            let file_name = entry.file_name().to_string_lossy().to_string();
            let file_lower = file_name.to_ascii_lowercase();
            let mut matched_user_data = false;
            // Handle dotfiles like `.env` as well as standard extensions via `Path::extension`.
            let ext_opt = if file_name.starts_with('.') && file_name[1..].find('.').is_none() {
                Some(file_lower.clone())
            } else {
                Path::new(&file_name)
                    .extension()
                    .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
            };

            if let Some(ext) = ext_opt {
                if is_user_data_extension(&ext) {
                    profile.user_data_files += 1;
                    matched_user_data = true;
                    if profile.first_user_ext.is_empty() {
                        profile.first_user_ext = ext;
                    }
                } else if is_junk_extension(&ext) {
                    profile.junk_files += 1;
                }
            }

            if !matched_user_data && USER_DATA_FILE_NAMES.contains(&file_lower.as_str()) {
                profile.user_data_files += 1;
                if profile.first_user_ext.is_empty() {
                    profile.first_user_ext = file_name;
                }
            }
        }
    }

    profile.has_user_data = profile.user_data_files > 0;
    profile
}
