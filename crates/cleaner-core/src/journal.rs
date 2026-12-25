//! Layer 5: Traceable Undo Journal persisted as atomic `manifest.json` sessions.

use crate::safety::is_symlink_or_reparse;
use crate::scanner::{tree_operation, TreeOpOptions};
use crate::types::UndoEntry;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Serializable record of a single cleanup session and its undoable entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoSession {
    pub session_id: String,
    pub created_at_utc: String,
    pub app_version: String,
    pub undone: bool,
    pub entries: Vec<UndoEntry>,
}

/// Manages writing and updating an active undo session directory (`undo_<session_id>/manifest.json`).
#[derive(Debug, Clone)]
pub struct UndoJournal {
    session_dir: PathBuf,
    session: UndoSession,
}

fn write_manifest_atomic(session_dir: &Path, session: &UndoSession) -> io::Result<()> {
    let manifest_path = session_dir.join("manifest.json");
    let tmp_path = session_dir.join("manifest.json.tmp");
    let json = serde_json::to_string_pretty(session)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    fs::write(&tmp_path, json)?;
    fs::rename(&tmp_path, &manifest_path)
}

impl UndoJournal {
    /// Creates a new undo session directory and writes its initial `manifest.json`.
    pub fn start_session(
        base_dir: &Path,
        session_id: &str,
        app_version: &str,
        created_at_utc: &str,
    ) -> io::Result<Self> {
        let session_dir = base_dir.join(format!("undo_{}", session_id));
        fs::create_dir_all(&session_dir)?;
        let session = UndoSession {
            session_id: session_id.to_string(),
            created_at_utc: created_at_utc.to_string(),
            app_version: app_version.to_string(),
            undone: false,
            entries: Vec::new(),
        };
        write_manifest_atomic(&session_dir, &session)?;
        Ok(Self {
            session_dir,
            session,
        })
    }

    /// Appends an entry and atomically persists `manifest.json`.
    pub fn record_entry(&mut self, entry: UndoEntry) -> io::Result<()> {
        self.session.entries.push(entry);
        write_manifest_atomic(&self.session_dir, &self.session)
    }

    /// Marks the session as undone and atomically persists `manifest.json`.
    pub fn mark_undone(&mut self) -> io::Result<()> {
        self.session.undone = true;
        write_manifest_atomic(&self.session_dir, &self.session)
    }

    pub fn session(&self) -> &UndoSession {
        &self.session
    }

    pub fn session_dir(&self) -> &Path {
        &self.session_dir
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.session_dir.join("manifest.json")
    }

    /// Loads an `UndoSession` from `<session_dir>/manifest.json`.
    pub fn load_session(session_dir: &Path) -> io::Result<UndoSession> {
        let manifest_path = session_dir.join("manifest.json");
        let raw = fs::read_to_string(&manifest_path)?;
        serde_json::from_str(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Lists all valid `undo_*` sessions inside `base_dir`, sorted newest-first by `session_id`.
    /// Never follows symlinks or reparse points.
    pub fn list_sessions(base_dir: &Path) -> io::Result<Vec<UndoSession>> {
        if !base_dir.exists() {
            return Ok(Vec::new());
        }
        let mut sessions = Vec::new();
        for entry in fs::read_dir(base_dir)? {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("undo_") {
                continue;
            }
            let path = entry.path();
            if !matches!(is_symlink_or_reparse(&path), Ok(false)) || !path.is_dir() {
                continue;
            }
            if let Ok(session) = Self::load_session(&path) {
                sessions.push(session);
            }
        }
        sessions.sort_by(|a, b| b.session_id.cmp(&a.session_id));
        Ok(sessions)
    }

    /// Removes the oldest `undo_*` directories beyond `keep` (using safe non-reparse deletion).
    /// Returns the number of pruned session directories.
    pub fn prune_old_sessions(base_dir: &Path, keep: usize) -> io::Result<usize> {
        if !base_dir.exists() {
            return Ok(0);
        }
        let mut dirs: Vec<(String, PathBuf)> = Vec::new();
        for entry in fs::read_dir(base_dir)? {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("undo_") {
                continue;
            }
            let path = entry.path();
            if !matches!(is_symlink_or_reparse(&path), Ok(false)) || !path.is_dir() {
                continue;
            }
            dirs.push((name, path));
        }
        dirs.sort_by(|a, b| b.0.cmp(&a.0));

        if dirs.len() <= keep {
            return Ok(0);
        }

        let mut pruned = 0usize;
        for (_, dir) in dirs.into_iter().skip(keep) {
            let opts = TreeOpOptions {
                delete: true,
                keep_root: false,
                remove_dirs: true,
                ..TreeOpOptions::default()
            };
            let res = tree_operation(&dir, &opts, None);
            if !res.root_left {
                pruned += 1;
            }
        }
        Ok(pruned)
    }
}
