//! ClearSpace shared cross-platform cleanup engine & safety kernel.
//!
//! Strictly 100% offline with zero network dependencies.
//! See `docs/SAFETY_MODEL.md` for the 5-layer anti-data-loss invariants.

pub mod content_guard;
pub mod journal;
pub mod planner;
pub mod rules;
pub mod safety;
pub mod scanner;
pub mod types;

pub use content_guard::{
    inspect_folder_content, is_junk_extension, is_user_data_extension,
    DEFAULT_CONTENT_SAMPLE_LIMIT, JUNK_EXTENSIONS, USER_DATA_EXTENSIONS,
};
pub use journal::{UndoJournal, UndoSession};
pub use planner::{
    apply_policy, build_smart_plan, is_group_rememberable, resolve_base_tier, FolderFingerprint,
    PlannerCapabilities, PolicySettings, HEAVY_CACHE_PROMPT_MIN_BYTES,
    RECYCLE_BIN_PROMPT_MIN_BYTES, RESIDUE_FOLDER_PROMPT_MIN_BYTES, SENSITIVE_APP_CACHE_MIN_BYTES,
};
pub use rules::{
    expand_rule_targets, expand_tokens, load_rule_pack_from_file, load_rule_pack_from_str,
    load_rule_packs_from_dir, validate_rule_pack, ExpandedTarget, LoadedRuleSet, RuleError,
    TokenContext, SUPPORTED_RULE_SCHEMA_VERSION,
};
pub use safety::{
    is_abs_posix_path, is_abs_windows_path, is_kernel_protected, is_kernel_protected_str,
    is_metadata_reparse, is_path_guard_safe, is_path_guard_safe_str, is_reg_key_guard_safe,
    is_reg_value_guard_safe, is_registry_key_string, is_symlink_or_reparse, is_unc_path,
    normalize_lexical_path, BROWSER_PROTECTED_SEGMENTS, CHAT_APP_DIR_NAMES,
    KERNEL_PROTECTED_SEGMENTS, REG_TRUNK_KEYS,
};
pub use scanner::{
    scan_rule_packs, scan_targets_parallel, system_time_to_utc_ticks, tree_operation,
    wildcard_match, ScanProgress, TreeOpOptions, TreeOpResult,
};
pub use types::{
    AppArtifactScanResult, BundledAppMatch, CleanAction, CleanTier, ContentProfile, DecisionCard,
    DriveInfo, EvidenceKind, InstalledApp, PermissionStatus, PlatformAdapter, ResidueScanOptions,
    RuleEntry, RuleItem, RulePack, ScanEngine, ScanItem, SmartCleanPlan, StopAppProcessesReport,
    SystemActionKind, SystemActionResult, TargetOs, UndoEntry, UndoReport,
};
