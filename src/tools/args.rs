use schemars::JsonSchema;
use serde::Deserialize;

use crate::shell::Shell;
use crate::task_bus::ReportStatus;
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSnapshotArgs {
    pub subpath: Option<String>,
    pub depth: Option<u8>,
    pub max_entries: Option<usize>,
    /// Include a bounded read-only Git, manifest, and CI preflight summary.
    pub include_preflight: Option<bool>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindFileType {
    #[default]
    File,
    Dir,
    Any,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindSortBy {
    #[default]
    Path,
    Mtime,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FindFilesArgs {
    /// Glob pattern matched against subpath-relative paths (e.g. '**/*Rabbit*.java', '**/pom.xml'). Defaults to '**/*'.
    pub glob: Option<String>,
    /// Workspace-relative directory or @extra_read_root subpath.
    pub subpath: Option<String>,
    /// Filter by entry type. Default: 'file'.
    pub file_type: Option<FindFileType>,
    /// Include .gitignore-d entries (still skips .git and .mcp-trash). Default: false.
    pub include_ignored: Option<bool>,
    pub max_depth: Option<u8>,
    /// Maximum matched paths to return (1..=5000). Default: 200.
    pub max_results: Option<usize>,
    /// Sort order: 'path' (default) or 'mtime' (newest first).
    pub sort_by: Option<FindSortBy>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListPresetsArgs {}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListSnapshotsArgs {
    /// Maximum snapshots to return (1..=100). Default: 20.
    pub limit: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutlineLanguage {
    Rust,
    Ts,
    Tsx,
    Java,
    Go,
    Python,
}

impl OutlineLanguage {
    pub fn matches_extension(self, ext: &str) -> bool {
        match self {
            Self::Rust => ext == "rs",
            Self::Ts => ext == "ts",
            Self::Tsx => ext == "tsx",
            Self::Java => ext == "java",
            Self::Go => ext == "go",
            Self::Python => ext == "py",
        }
    }
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodeOutlineArgs {
    pub subpath: Option<String>,
    pub max_files: Option<usize>,
    /// Optional language filter; defaults to all supported languages (rust, ts, tsx, java, go, python).
    pub languages: Option<Vec<OutlineLanguage>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodeSearchArgs {
    pub pattern: String,
    pub subpath: Option<String>,
    pub glob: Option<String>,
    pub context: Option<u8>,
    pub max_hits: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadItem {
    pub path: String,
    pub start_line: Option<usize>,
    pub end_line: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchReadArgs {
    pub items: Vec<ReadItem>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadImageArgs {
    pub path: String,
    /// Maximum image bytes to read (default 2 MiB, hard cap 8 MiB).
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchEdit {
    pub path: String,
    #[serde(default)]
    pub old_str: String,
    pub new_str: String,
    pub expect: Option<usize>,
    /// SHA-256 of the original on-disk bytes, as an 8–64 digit hexadecimal prefix.
    pub expected_sha256: Option<String>,
    /// Set to true to create a brand-new file (requires empty `old_str`, omitted `expect`, and a non-existent target path).
    #[serde(default)]
    pub create: bool,
    /// Set to true to append `new_str` to the end of an existing file (mutually exclusive with `create`; requires empty/omitted `old_str` and omitted `expect`).
    #[serde(default)]
    pub append: bool,
    /// When `append=true`, ensures a separating `\n` if the existing non-empty file does not end with `\n` and `new_str` does not start with `\n`. Default: true.
    pub ensure_newline: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SafePatchArgs {
    pub edits: Vec<PatchEdit>,
    pub verify: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FileOpKind {
    Move,
    Delete,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileOp {
    /// Operation type: 'move' (single regular file rename/move) or 'delete' (single regular file delete).
    pub op: FileOpKind,
    /// Source regular file path for 'move'.
    pub from: Option<String>,
    /// Destination regular file path for 'move'.
    pub to: Option<String>,
    /// Allow overwriting an existing regular file at 'to' for 'move'. Default: false.
    pub overwrite: Option<bool>,
    /// Target regular file path for 'delete'.
    pub path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileOpsArgs {
    /// Non-empty batch of single-file operations (1..=100; paths must not overlap within one batch).
    pub ops: Vec<FileOp>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScopedExecArgs {
    pub preset: String,
    pub args: Option<Vec<String>>,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShellExecArgs {
    /// Unrestricted shell code, not confined to the workspace by the OS.
    pub command: String,
    /// Relative working directory, default workspace root.
    pub subpath: Option<String>,
    #[cfg_attr(windows, doc = "powershell (default), cmd, or sh.")]
    #[cfg_attr(not(windows), doc = "sh (default) or powershell (requires pwsh).")]
    pub shell: Option<Shell>,
    /// Default 60000; values above 300000 are capped; zero is rejected.
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RollbackLastArgs {
    /// Snapshot ID to restore. Omitting snapshot_id always targets the newest snapshot idempotently (even if already restored); use list_snapshots to select an earlier snapshot.
    pub snapshot_id: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetPendingTaskArgs {
    /// Optional task ID; for example `task_id="task_20261215_000001_aabbcc"`. Omit to retrieve the active pending task.
    pub task_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportTaskDoneArgs {
    /// Delegated task ID, for example `task_id="task_20261215_000001_aabbcc"`.
    pub task_id: String,
    /// One-based acceptance attempt. Repeat the same number to retrieve its result. Defaults to 1.
    pub acceptance_attempt: Option<u32>,
    /// "completed" | "failed" | "needs_input"
    pub status: ReportStatus,
    /// Concise summary of results (truncated safely at 8 KiB).
    pub summary: String,
    #[serde(default)]
    pub changed_files: Vec<String>,
    /// Verification commands/results performed (e.g. cargo check / cargo test).
    pub verification: Option<String>,
    #[serde(default)]
    pub blockers: Vec<String>,
    #[serde(default)]
    pub questions: Vec<String>,
    #[serde(default)]
    pub risk_points: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchSubmitArgs {
    /// Inline batch manifest object. Supply task prompts directly; task_file and
    /// non-@ attachments are rejected by this MCP submission path.
    pub manifest: serde_json::Value,
    /// Override manifest.max_parallel (1..=8).
    pub max_parallel: Option<usize>,
    /// Override the manifest base_ref used to pin isolated task worktrees.
    pub base_ref: Option<String>,
    /// Stop launching independent work after a non-blocking task failure.
    pub stop_on_error: Option<bool>,
    /// Local Chrome DevTools Protocol port for the background scheduler (default 9222).
    pub cdp_port: Option<u16>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchStatusArgs {
    /// Batch ID returned by batch_submit.
    pub batch_id: String,
    /// Include bounded summaries and artifact paths for finished tasks (default true).
    pub include_results: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchWaitArgs {
    /// Batch ID returned by batch_submit.
    pub batch_id: String,
    /// Omit on the first call. Pass the returned token on later calls to wait for the next state change.
    pub after_token: Option<String>,
    /// Maximum long-poll duration, capped at 14000 ms so result collection stays below the MCP tool deadline.
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchCancelArgs {
    /// Batch ID to cancel.
    pub batch_id: String,
    /// Also cancel in-flight MCP tool executions belonging to the batch.
    pub abort_inflight: Option<bool>,
}
