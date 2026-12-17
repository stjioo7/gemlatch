use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use gemlatch::exec::{AllowlistExecutor, ExecStatus};
use gemlatch::state::{CheckStatus, WorkspaceLedger};
use gemlatch::tools::*;
use tempfile::{TempDir, tempdir};
use tokio_util::sync::CancellationToken;

/// TempDir whose `path()` is the sandboxed workspace root, so existing tests keep
/// writing fixtures "inside the workspace" while the allowlist sits outside it.
struct Workspace {
    _temp: TempDir,
    root: PathBuf,
}

impl Workspace {
    fn new() -> Self {
        let temp = tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        Self { _temp: temp, root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl std::ops::Deref for Workspace {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.root
    }
}

fn workspace() -> (Workspace, AgentTools) {
    let temp = Workspace::new();
    let allowlist = temp._temp.path().join("allowlist.toml");
    fs::write(&allowlist, include_str!("../allowlist.toml")).unwrap();
    let tools = AgentTools::new(temp.path(), allowlist).unwrap();
    (temp, tools)
}

fn allowlist_path(temp: &Workspace) -> PathBuf {
    temp._temp.path().join("allowlist.toml")
}

#[test]
fn tool_manifest_is_safe_by_default_eight_tools() {
    let (_temp, tools) = workspace();
    assert!(!tools.allow_shell_exec());
    let definitions = tool_definitions(false);
    assert_eq!(definitions.len(), 15);
    assert!(definitions.iter().all(|tool| tool.name != "shell_exec"));
    assert_eq!(tool_definitions(true).len(), 16);
    assert!(
        tool_definitions(true)
            .iter()
            .any(|tool| tool.name == "shell_exec")
    );
}

#[tokio::test]
async fn shell_exec_disabled_by_default_returns_error_without_executing() {
    let (_temp, tools) = workspace();
    let output = tools
        .shell_exec(
            ShellExecArgs {
                command: "echo should-not-run".into(),
                subpath: None,
                shell: None,
                timeout_ms: Some(1_000),
            },
            CancellationToken::new(),
        )
        .await;
    assert!(output.contains("disabled"), "{output}");
}

#[tokio::test]
async fn shell_exec_opted_in_via_allowlist_config() {
    let temp = Workspace::new();
    let allowlist = temp._temp.path().join("allowlist.toml");
    let source = include_str!("../allowlist.toml")
        .replace("allow_shell_exec = false", "allow_shell_exec = true");
    fs::write(&allowlist, source).unwrap();
    let tools = AgentTools::new(temp.path(), allowlist).unwrap();
    assert!(tools.allow_shell_exec());
    assert_eq!(tool_definitions(tools.allow_shell_exec()).len(), 16);
}

fn patch(path: &str, old_str: &str, new_str: &str) -> PatchEdit {
    PatchEdit {
        path: path.into(),
        old_str: old_str.into(),
        new_str: new_str.into(),
        ..Default::default()
    }
}

fn create_patch(path: &str, new_str: &str) -> PatchEdit {
    PatchEdit {
        path: path.into(),
        new_str: new_str.into(),
        create: true,
        ..Default::default()
    }
}

fn crate_fixture(temp: &Workspace, source: &[u8]) {
    static NEXT_PACKAGE: AtomicUsize = AtomicUsize::new(0);
    let package_name = format!("demo_{}", NEXT_PACKAGE.fetch_add(1, Ordering::Relaxed));
    fs::create_dir_all(temp.path().join("src")).unwrap();
    fs::write(
        temp.path().join("Cargo.toml"),
        format!("[package]\nname='{package_name}'\nversion='0.0.0'\nedition='2024'\n[workspace]\n"),
    )
    .unwrap();
    fs::write(temp.path().join("src/lib.rs"), source).unwrap();
}

#[tokio::test]
async fn snapshot_ignores_generated_and_gitignored_paths_and_reserves_ledger_tail() {
    let (temp, tools) = workspace();
    for dir in [
        "target",
        "node_modules",
        ".mcp-trash",
        "nested/target",
        "src",
    ] {
        fs::create_dir_all(temp.path().join(dir)).unwrap();
        fs::write(
            temp.path().join(dir).join("excluded-or-source.rs"),
            "fn hello() {}\n",
        )
        .unwrap();
    }
    fs::write(temp.path().join(".gitignore"), "ignored.rs\n!target/\n").unwrap();
    fs::write(temp.path().join("ignored.rs"), "fn hidden() {}\n").unwrap();
    let result = tools
        .workspace_snapshot(WorkspaceSnapshotArgs::default())
        .await;
    assert!(result.contains("src/"), "{result}");
    for excluded in ["target/", "node_modules/", ".mcp-trash/", "ignored.rs"] {
        assert!(!result.contains(excluded), "{result}");
    }
    assert!(result.ends_with("recent_edits (newest first):\n(none)\n"));
    assert!(!result.contains("git status"));
    for index in 0..500 {
        fs::write(
            temp.path()
                .join(format!("long_name_{index:03}_{}.rs", "x".repeat(90))),
            "",
        )
        .unwrap();
    }
    let result = tools
        .workspace_snapshot(WorkspaceSnapshotArgs::default())
        .await;
    assert!(result.contains("folded"));
    assert!(result.contains("[WORKSPACE LEDGER]"));
    assert!(result.len() <= TOOL_RESPONSE_BYTES);
    let tiny = tools
        .workspace_snapshot(WorkspaceSnapshotArgs {
            max_entries: Some(1),
            ..Default::default()
        })
        .await;
    assert!(tiny.contains("entries folded"));
    assert!(tiny.contains("[WORKSPACE LEDGER]"));
    let zero = tools
        .workspace_snapshot(WorkspaceSnapshotArgs {
            depth: Some(0),
            ..Default::default()
        })
        .await;
    assert!(!zero.starts_with("[ERROR]"));
    assert!(zero.contains("folded"));
}

#[tokio::test]
async fn snapshot_appends_real_readonly_git_status_and_diff_stat() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("tracked.rs"), "old\n").unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(temp.path())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["add", "tracked.rs"])
            .current_dir(temp.path())
            .status()
            .unwrap()
            .success()
    );
    fs::write(temp.path().join("tracked.rs"), "new\n").unwrap();
    let result = tools
        .workspace_snapshot(WorkspaceSnapshotArgs::default())
        .await;
    assert!(result.contains("[git status --short]"), "{result}");
    assert!(result.contains("[git diff --stat]"), "{result}");
    assert!(result.contains("file changed"), "{result}");
    assert!(!result.contains("git unavailable"), "{result}");
    assert!(result.contains("[WORKSPACE LEDGER]"));
    assert!(!result.contains(".git/"));
}

#[test]
fn outline_extracts_ast_signatures_lines_nested_items_but_not_bodies() {
    let (temp, tools) = workspace();
    fs::create_dir(temp.path().join("src")).unwrap();
    fs::write(
        temp.path().join("src/good.rs"),
        concat!(
            "pub mod nested {\n",
            "    pub struct App<T> { body_field: T }\n",
            "    pub enum State { Ready }\n",
            "    pub trait Run { fn run(&self); }\n",
            "    impl<T> App<T> { pub async fn start(&self) { let SECRET_BODY = 123; } }\n",
            "}\n",
            "pub async fn launch(x: u8) -> u8 { x + 42 }\n",
        ),
    )
    .unwrap();
    let result = tools.code_outline(CodeOutlineArgs {
        subpath: Some("src/good.rs".into()),
        ..Default::default()
    });
    for expected in [
        "src/good.rs: L1-L6 pub mod nested",
        "L2 pub struct App",
        "L3 pub enum State",
        "L4 pub trait Run",
        "L4 fn run",
        "L5 impl",
        "pub async fn start",
        "L7 pub async fn launch",
    ] {
        assert!(result.contains(expected), "missing {expected}: {result}");
    }
    assert!(!result.contains("syntax-fallback"), "{result}");
    assert!(!result.contains("SECRET_BODY"));
    assert!(!result.contains("body_field"));
    assert!(!result.contains("x + 42"));
}

#[test]
fn outline_falls_back_on_broken_rust_and_continues_to_next_file() {
    let (temp, tools) = workspace();
    fs::write(
        temp.path().join("a_broken.rs"),
        "pub struct Salvage;\nasync fn broken( {\n",
    )
    .unwrap();
    fs::write(temp.path().join("z_valid.rs"), "fn intact() {}\n").unwrap();
    let result = tools.code_outline(CodeOutlineArgs::default());
    for expected in [
        "[syntax-fallback]",
        "L1 pub struct Salvage",
        "L2 async fn broken(",
        "z_valid.rs: L1 fn intact",
    ] {
        assert!(result.contains(expected), "{result}");
    }
    let limited = tools.code_outline(CodeOutlineArgs {
        max_files: Some(1),
        ..Default::default()
    });
    assert!(limited.contains("files folded"));
}

fn search_args(pattern: &str) -> CodeSearchArgs {
    CodeSearchArgs {
        pattern: pattern.into(),
        subpath: None,
        glob: None,
        context: None,
        max_hits: None,
    }
}

#[test]
fn search_handles_chinese_english_context_glob_binary_and_gitignore() {
    let (temp, tools) = workspace();
    fs::write(
        temp.path().join("资料.rs"),
        "before\n你好 hello\nafter\nlast\n",
    )
    .unwrap();
    fs::write(temp.path().join("notes.txt"), "hello notes\n").unwrap();
    fs::write(temp.path().join("binary.bin"), b"hello\0\xFF").unwrap();
    fs::write(temp.path().join(".gitignore"), "ignored.rs\n").unwrap();
    fs::write(temp.path().join("ignored.rs"), "hello ignored\n").unwrap();
    fs::create_dir(temp.path().join("target")).unwrap();
    fs::write(temp.path().join("target/build.rs"), "hello build\n").unwrap();
    let result = tools.code_search(search_args("你好|hello"));
    for expected in [
        "资料.rs:1: before",
        "资料.rs:2: 你好 hello",
        "资料.rs:3: after",
        "资料.rs:4: last",
        "notes.txt:1: hello notes",
    ] {
        assert!(result.contains(expected), "{result}");
    }
    for absent in ["binary.bin:", "ignored.rs:", "target/build.rs:"] {
        assert!(!result.contains(absent), "{result}");
    }
    let result = tools.code_search(CodeSearchArgs {
        glob: Some("*.rs".into()),
        ..search_args("hello")
    });
    assert!(result.contains("资料.rs:2:"), "{result}");
    assert!(!result.contains("notes.txt:"));
    assert!(!result.contains("ignored.rs:"));
    assert!(tools.code_search(search_args("[")).starts_with("[ERROR]"));
}

#[test]
fn search_limits_hits_and_truncates_each_line_to_200_unicode_characters() {
    let (temp, tools) = workspace();
    fs::write(
        temp.path().join("many.txt"),
        format!(
            "hello{}\nafter one\nafter two\nhello again\n",
            "中".repeat(300)
        ),
    )
    .unwrap();
    let result = tools.code_search(CodeSearchArgs {
        max_hits: Some(1),
        ..search_args("hello")
    });
    assert!(result.contains("many.txt:1: hello"), "{result}");
    assert!(result.contains("many.txt:2: after one"), "{result}");
    assert!(result.contains("many.txt:3: after two"), "{result}");
    assert!(!result.contains("many.txt:4:"), "{result}");
    assert!(result.contains("limited"));
    let first = result
        .lines()
        .find(|line| line.starts_with("many.txt:1:"))
        .unwrap();
    assert_eq!(first.split_once(":1: ").unwrap().1.chars().count(), 200);
}

#[test]
fn long_search_hit_and_overlapping_reverse_slices_preserve_unicode_positions() {
    let (temp, tools) = workspace();
    fs::write(
        temp.path().join("text.txt"),
        format!("one\r\ntwo\r\nthree\r\n{}needle\n", "中".repeat(500)),
    )
    .unwrap();
    let result = tools.code_search(search_args("needle"));
    assert!(
        result.contains("[col 501]") && result.contains("needle"),
        "{result}"
    );
    let items = [(2, 3), (1, 2), (2, 3)]
        .into_iter()
        .map(|(start, end)| ReadItem {
            path: "text.txt".into(),
            start_line: Some(start),
            end_line: Some(end),
        })
        .collect();
    let result = tools.batch_read(BatchReadArgs { items });
    let lines: Vec<_> = result.lines().filter(|s| s.starts_with('L')).collect();
    assert_eq!(
        lines,
        [
            "L2: two",
            "L3: three",
            "L1: one",
            "L2: two",
            "L2: two",
            "L3: three"
        ]
    );
    let hashes: Vec<_> = result
        .lines()
        .filter_map(|s| s.split_once("sha256:").map(|(_, hash)| hash))
        .collect();
    assert_eq!(hashes.len(), 3);
    assert!(hashes.iter().all(|hash| *hash == hashes[0]));
}

#[test]
fn batch_read_slices_one_based_lines_and_caps_multibyte_output_at_96kib() {
    let (temp, tools) = workspace();
    fs::write(
        temp.path().join("资料.txt"),
        "第一行\r\nsecond\r\nthird\r\nfourth\r\n",
    )
    .unwrap();
    let result = tools.batch_read(BatchReadArgs {
        items: vec![ReadItem {
            path: "资料.txt".into(),
            start_line: Some(2),
            end_line: Some(3),
        }],
    });
    assert!(result.starts_with("=== 资料.txt [Lines 2-3 / 4, sha256:"));
    assert!(result.ends_with("] ===\nL2: second\nL3: third\n"));
    fs::write(temp.path().join("large.txt"), "中文".repeat(20_000)).unwrap();
    let result = tools.batch_read(BatchReadArgs {
        items: vec![ReadItem {
            path: "large.txt".into(),
            start_line: None,
            end_line: None,
        }],
    });
    assert!(result.len() <= TOOL_RESPONSE_BYTES);
    assert!(result.is_char_boundary(result.len()));
    assert!(result.starts_with("[ERROR]"));
    assert!(result.contains("large.txt line 1 requires at least"));
    let too_many = (0..9)
        .map(|_| ReadItem {
            path: "资料.txt".into(),
            start_line: None,
            end_line: None,
        })
        .collect();
    assert!(
        tools
            .batch_read(BatchReadArgs { items: too_many })
            .contains("at most 8")
    );
    assert!(
        tools
            .batch_read(BatchReadArgs {
                items: vec![ReadItem {
                    path: "资料.txt".into(),
                    start_line: Some(0),
                    end_line: None
                }]
            })
            .contains("1-based")
    );
}

#[tokio::test]
async fn patch_preflight_refuses_duplicate_matches_and_invalid_paths_without_any_disk_write() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("a.rs"), "unique\n").unwrap();
    fs::write(temp.path().join("b.rs"), "same\nother\nsame\n").unwrap();
    let result = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![
                    patch("a.rs", "unique", "changed"),
                    patch("b.rs", "same", "changed"),
                ],
                verify: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        result.contains("expected 1 matches, actual 2; lines: [1, 3]"),
        "{result}"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("a.rs")).unwrap(),
        "unique\n"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("b.rs")).unwrap(),
        "same\nother\nsame\n"
    );
    assert!(!temp.path().join(".mcp-trash").exists());
    for bad_path in ["../outside.rs", ".mcp-trash/state.json", ".git/config"] {
        let result = tools
            .safe_patch(
                SafePatchArgs {
                    edits: vec![
                        patch("a.rs", "unique", "changed"),
                        patch(bad_path, "x", "y"),
                    ],
                    verify: None,
                },
                CancellationToken::new(),
            )
            .await;
        assert!(result.starts_with("[ERROR]"), "{result}");
        assert_eq!(
            fs::read_to_string(temp.path().join("a.rs")).unwrap(),
            "unique\n"
        );
        assert!(!temp.path().join(".mcp-trash").exists());
    }
}

#[tokio::test]
async fn patch_runs_real_cargo_check_persists_diff_and_rollback_restores_exact_original_bytes() {
    let (temp, tools) = workspace();
    let original = b"pub fn answer() -> u8 { 1 }\r\n";
    crate_fixture(&temp, original);
    let result = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![patch("src/lib.rs", "{ 1 }", "{ 2 }")],
                verify: Some("cargo_check".into()),
            },
            CancellationToken::new(),
        )
        .await;
    assert!(result.contains("[SNAPSHOT]"), "{result}");
    assert!(result.contains("--- a/src/lib.rs"), "{result}");
    assert!(result.contains("+++ b/src/lib.rs"), "{result}");
    assert!(
        result.contains("[VERIFY RESULT] cargo_check\nstatus: Pass"),
        "{result}"
    );
    assert_eq!(
        fs::read(temp.path().join("src/lib.rs")).unwrap(),
        b"pub fn answer() -> u8 { 2 }\r\n"
    );
    let ledger = WorkspaceLedger::load(temp.path()).unwrap();
    assert_eq!(ledger.data().recent_edits.len(), 1);
    assert!(
        ledger.data().recent_edits[0]
            .diff
            .contains("+pub fn answer()")
    );
    assert_eq!(
        ledger.data().last_check.as_ref().unwrap().status,
        CheckStatus::Pass
    );
    assert!(!ledger.data().last_check.as_ref().unwrap().stale);
    let id = ledger.data().recent_edits[0].snapshot_id.clone();
    // Reloading the context proves this is not merely in-memory rollback state.
    drop(tools);
    let tools = AgentTools::new(temp.path(), allowlist_path(&temp)).unwrap();
    let restored = tools.rollback_last(RollbackLastArgs::default()).await;
    assert!(restored.contains(&format!("[RESTORED] {id}")), "{restored}");
    assert_eq!(fs::read(temp.path().join("src/lib.rs")).unwrap(), original);
    let ledger = WorkspaceLedger::load(temp.path()).unwrap();
    assert_eq!(
        ledger.data().last_rollback.as_ref().unwrap().snapshot_id,
        id
    );
    assert!(ledger.data().last_check.as_ref().unwrap().stale);
}

#[tokio::test]
async fn verify_failure_is_returned_and_ledgered_without_silent_rollback() {
    let (temp, tools) = workspace();
    crate_fixture(&temp, b"pub fn answer() -> u8 { 1 }\n");
    let result = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![patch("src/lib.rs", "{ 1 }", "{ missing_symbol }")],
                verify: Some("cargo_check".into()),
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        result.contains("[VERIFY RESULT] cargo_check\nstatus: Fail"),
        "{result}"
    );
    assert!(result.contains("missing_symbol"), "{result}");
    assert!(result.contains("files kept"));
    assert!(
        fs::read_to_string(temp.path().join("src/lib.rs"))
            .unwrap()
            .contains("missing_symbol")
    );
    let ledger = WorkspaceLedger::load(temp.path()).unwrap();
    let check = ledger.data().last_check.as_ref().unwrap();
    assert_eq!(check.status, CheckStatus::Fail);
    assert!(check.summary.chars().count() <= 500);
    let id = ledger.data().recent_edits[0].snapshot_id.clone();
    let result = tools
        .rollback_last(RollbackLastArgs {
            snapshot_id: Some(id),
        })
        .await;
    assert!(result.starts_with("[RESTORED]"), "{result}");
    assert_eq!(
        fs::read_to_string(temp.path().join("src/lib.rs")).unwrap(),
        "pub fn answer() -> u8 { 1 }\n"
    );
}

#[tokio::test]
async fn git_readonly_verify_returns_diff_snapshot_ledger_and_rollback() {
    let (temp, tools) = workspace();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(temp.path())
            .status()
            .unwrap()
            .success()
    );
    fs::write(temp.path().join(".gitignore"), ".mcp-trash/\n").unwrap();
    let original = "DUP\r\nDUP\r\nUNIQUE\r\n";
    let file = temp.path().join("dup_fixture.txt");
    fs::write(&file, original).unwrap();
    let before = Command::new("git")
        .args(["status", "--short"])
        .current_dir(temp.path())
        .output()
        .unwrap();
    assert!(before.status.success());

    let rejected = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![patch("dup_fixture.txt", "DUP", "REPLACED")],
                verify: Some("git_readonly".into()),
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        rejected.contains("expected 1 matches, actual 2"),
        "{rejected}"
    );
    assert_eq!(fs::read(&file).unwrap(), original.as_bytes());
    assert!(!temp.path().join(".mcp-trash").exists());

    let result = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![patch("dup_fixture.txt", "UNIQUE", "PATCHED")],
                verify: Some("git_readonly".into()),
            },
            CancellationToken::new(),
        )
        .await;
    assert!(result.starts_with("[SNAPSHOT] "), "{result}");
    assert!(result.contains("--- a/dup_fixture.txt"), "{result}");
    assert!(result.contains("-UNIQUE"), "{result}");
    assert!(result.contains("+PATCHED"), "{result}");
    assert!(
        result.contains("[VERIFY RESULT] git_readonly\nstatus: Pass; exit_code: Some(0)"),
        "{result}"
    );
    assert_eq!(
        fs::read(&file).unwrap(),
        original.replace("UNIQUE", "PATCHED").as_bytes()
    );
    let ledger = WorkspaceLedger::load(temp.path()).unwrap();
    assert!(ledger.data().last_check.is_none());
    let verification = ledger.data().last_verification.as_ref().unwrap();
    assert_eq!(verification.preset, "git_readonly");
    assert_eq!(verification.result.status, CheckStatus::Pass);
    assert!(!verification.result.stale);
    let snapshot_id = result
        .lines()
        .next()
        .unwrap()
        .trim_start_matches("[SNAPSHOT] ");
    let restored = tools
        .rollback_last(RollbackLastArgs {
            snapshot_id: Some(snapshot_id.into()),
        })
        .await;
    assert!(restored.starts_with("[RESTORED] "), "{restored}");
    assert_eq!(fs::read(&file).unwrap(), original.as_bytes());
    let after = Command::new("git")
        .args(["status", "--short"])
        .current_dir(temp.path())
        .output()
        .unwrap();
    assert!(after.status.success());
    assert_eq!(after.stdout, before.stdout);
}

#[tokio::test]
async fn custom_readonly_verify_and_large_diff_keep_verification_footer_visible() {
    let (temp, _) = workspace();
    let path = allowlist_path(&temp);
    let mut source = fs::read_to_string(&path).unwrap();
    source.push_str(
        "\n[presets.rust_version]\nprogram='rustc'\nfixed_args=['--version']\nread_only=true\n",
    );
    fs::write(&path, source).unwrap();
    let tools = AgentTools::new(temp.path(), path).unwrap();
    let original = "old\n".repeat(6000);
    let updated = "新内容\n".repeat(6000);
    fs::write(temp.path().join("large.txt"), &original).unwrap();
    let result = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![patch("large.txt", &original, &updated)],
                verify: Some("rust_version".into()),
            },
            CancellationToken::new(),
        )
        .await;
    assert!(result.len() <= TOOL_RESPONSE_BYTES);
    assert!(result.contains("diff truncated"), "{}", result.len());
    assert!(result.contains("[VERIFY RESULT] rust_version\nstatus: Pass"));
    assert_eq!(
        fs::read_to_string(temp.path().join("large.txt")).unwrap(),
        updated
    );
    let ledger = WorkspaceLedger::load(temp.path()).unwrap();
    assert!(
        ledger.data().last_check.is_none(),
        "rustc --version is not cargo_check"
    );
    assert_eq!(
        ledger.data().last_verification.as_ref().unwrap().preset,
        "rust_version"
    );
}

#[tokio::test]
async fn verify_authorization_is_checked_before_writing_and_cancel_before_patch_is_clean() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("file.rs"), "old\n").unwrap();
    for preset in ["cargo_test", "not-a-preset"] {
        let result = tools
            .safe_patch(
                SafePatchArgs {
                    edits: vec![patch("file.rs", "old", "new")],
                    verify: Some(preset.into()),
                },
                CancellationToken::new(),
            )
            .await;
        assert!(result.starts_with("[ERROR]"), "{result}");
        assert_eq!(
            fs::read_to_string(temp.path().join("file.rs")).unwrap(),
            "old\n"
        );
        assert!(!temp.path().join(".mcp-trash").exists());
    }
    let cancel = CancellationToken::new();
    cancel.cancel();
    let result = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![patch("file.rs", "old", "new")],
                verify: None,
            },
            cancel,
        )
        .await;
    assert!(result.contains("cancelled"));
    assert!(!temp.path().join(".mcp-trash").exists());
}

#[tokio::test]
async fn failed_ledger_commit_compensates_every_written_file() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("a.rs"), "a-old\n").unwrap();
    fs::write(temp.path().join("b.rs"), "b-old\n").unwrap();
    // Deliberately make atomic state-file persist fail AFTER both file renames.
    fs::create_dir_all(temp.path().join(".mcp-trash/state.json")).unwrap();
    let result = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![patch("a.rs", "old", "new"), patch("b.rs", "old", "new")],
                verify: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(result.contains("all applied writes restored"), "{result}");
    assert_eq!(
        fs::read_to_string(temp.path().join("a.rs")).unwrap(),
        "a-old\n"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("b.rs")).unwrap(),
        "b-old\n"
    );
    assert!(temp.path().join(".mcp-trash/state.json").is_dir());
}

#[tokio::test]
async fn same_file_edits_are_sequential_and_multi_file_rollback_is_exact() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("a.txt"), "same same\r\n").unwrap();
    fs::write(temp.path().join("b.txt"), "原始\n").unwrap();
    let result = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![
                    PatchEdit {
                        expect: Some(2),
                        ..patch("a.txt", "same", "next")
                    },
                    patch("a.txt", "next next", "final"),
                    patch("b.txt", "原始", "修改"),
                ],
                verify: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(result.starts_with("[SNAPSHOT]"), "{result}");
    assert_eq!(
        fs::read_to_string(temp.path().join("a.txt")).unwrap(),
        "final\r\n"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("b.txt")).unwrap(),
        "修改\n"
    );
    let result = tools.rollback_last(RollbackLastArgs::default()).await;
    assert!(result.starts_with("[RESTORED]"), "{result}");
    assert_eq!(
        fs::read(temp.path().join("a.txt")).unwrap(),
        b"same same\r\n"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("b.txt")).unwrap(),
        "原始\n"
    );
}

#[tokio::test]
async fn concurrent_patches_are_serialized_and_only_one_can_match_the_original() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("a.rs"), "old\n").unwrap();
    let first = tools.safe_patch(
        SafePatchArgs {
            edits: vec![patch("a.rs", "old", "first")],
            verify: None,
        },
        CancellationToken::new(),
    );
    let second = tools.safe_patch(
        SafePatchArgs {
            edits: vec![patch("a.rs", "old", "second")],
            verify: None,
        },
        CancellationToken::new(),
    );
    let (first, second) = tokio::join!(first, second);
    assert_eq!(
        [&first, &second]
            .into_iter()
            .filter(|text| text.starts_with("[SNAPSHOT]"))
            .count(),
        1,
        "{first}\n{second}"
    );
    assert_eq!(
        WorkspaceLedger::load(temp.path())
            .unwrap()
            .data()
            .recent_edits
            .len(),
        1
    );
}

#[tokio::test]
async fn scoped_exec_rejects_unknown_commands_injection_and_updates_real_cargo_check_ledger() {
    let (temp, tools) = workspace();
    crate_fixture(&temp, b"pub fn answer() -> u8 { 42 }\n");
    for (preset, args) in [
        ("cmd", vec!["/c", "dir"]),
        ("cargo_test", vec!["--help;whoami"]),
        ("cargo_test", vec!["$HOME"]),
        ("git_readonly", vec!["branch", "-D", "main"]),
    ] {
        let result = tools
            .scoped_exec(
                ScopedExecArgs {
                    preset: preset.into(),
                    args: Some(args.into_iter().map(str::to_owned).collect()),
                    timeout_ms: None,
                },
                CancellationToken::new(),
            )
            .await;
        assert!(result.starts_with("[ERROR]"), "{result}");
    }
    assert!(!temp.path().join(".mcp-trash").exists());
    let result = tools
        .scoped_exec(
            ScopedExecArgs {
                preset: "cargo_check".into(),
                args: None,
                timeout_ms: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(result.contains("status: Pass"), "{result}");
    assert_eq!(
        WorkspaceLedger::load(temp.path())
            .unwrap()
            .data()
            .last_check
            .as_ref()
            .unwrap()
            .status,
        CheckStatus::Pass
    );
}

#[test]
fn binary_startup_fails_closed_for_missing_malformed_or_in_root_allowlist() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    let binary = env!("CARGO_BIN_EXE_gemlatch");
    let run = |allowlist: &Path| {
        Command::new(binary)
            .arg("--root")
            .arg(&root)
            .arg("--allowlist")
            .arg(allowlist)
            .output()
            .unwrap()
    };

    // No allowlist anywhere near the executable: fail closed.
    let missing = run(&temp.path().join("missing.toml"));
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("os error 2"));

    // A malformed allowlist outside the root is a real parse error, not a missing file.
    let malformed_path = temp.path().join("malformed.toml");
    fs::write(&malformed_path, "bad = [").unwrap();
    let malformed = run(&malformed_path);
    assert!(!malformed.status.success());
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("invalid allowlist"));

    // A valid allowlist inside --root is rejected so the model cannot edit it.
    let inside_path = root.join("allowlist.toml");
    fs::write(&inside_path, include_str!("../allowlist.toml")).unwrap();
    let inside = run(&inside_path);
    assert!(!inside.status.success());
    assert!(String::from_utf8_lossy(&inside.stderr).contains("inside --root"));
    assert!(!root.join(".mcp-trash").exists());
}

#[tokio::test]
async fn nested_git_workspace_does_not_leak_sibling_status() {
    let repo = tempdir().unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(repo.path())
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        repo.path().join("outside-secret.txt"),
        "not part of workspace",
    )
    .unwrap();
    let root = repo.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let config = repo.path().join("allowlist.toml");
    fs::write(&config, include_str!("../allowlist.toml")).unwrap();
    let tools = AgentTools::new(&root, config).unwrap();
    let result = tools
        .workspace_snapshot(WorkspaceSnapshotArgs::default())
        .await;
    assert!(result.contains("[git status --short]"), "{result}");
    assert!(!result.contains("outside-secret"), "{result}");
}

struct NativeFixture {
    _build: TempDir,
    program: PathBuf,
}

impl NativeFixture {
    fn compile() -> Self {
        let build = tempdir().unwrap();
        let program = build.path().join(if cfg!(windows) {
            "process-fixture.exe"
        } else {
            "process-fixture"
        });
        let result = Command::new("rustc")
            .arg("--edition=2024")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/support/process_fixture.rs"))
            .arg("-o")
            .arg(&program)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        Self {
            _build: build,
            program,
        }
    }

    fn executor(&self, temp: &Workspace, mode: &str) -> AllowlistExecutor {
        let source = format!(
            "max_timeout_ms=60000\n[presets.native]\nprogram={}\nfixed_args=['{}']\n",
            serde_json::to_string(&self.program.to_string_lossy()).unwrap(),
            mode
        );
        let path = temp._temp.path().join("allowlist.toml");
        fs::write(&path, source).unwrap();
        AllowlistExecutor::load(temp.path(), path).unwrap()
    }
}

#[tokio::test]
async fn executor_merges_real_stdout_stderr_bounds_live_output_and_preserves_exit_code() {
    let fixture = NativeFixture::compile();
    let temp = Workspace::new();
    let executor = fixture.executor(&temp, "output");
    let result = executor
        .execute("native", &[], None, CancellationToken::new())
        .await
        .unwrap();
    assert!(result.passed());
    assert!(result.output.contains("stdout-marker"));
    assert!(result.output.contains("stderr-marker"));
    let executor = fixture.executor(&temp, "flood");
    let result = executor
        .execute("native", &[], None, CancellationToken::new())
        .await
        .unwrap();
    assert!(result.passed());
    assert!(result.output.starts_with("HEAD-MARKER"));
    assert!(result.output.contains("output truncated"));
    assert!(result.output.ends_with("TAIL-MARKER\n"));
    assert!(result.output.len() < 17000);
    let executor = fixture.executor(&temp, "fail");
    let result = executor
        .execute("native", &[], None, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(result.status, ExecStatus::Fail);
    assert_eq!(result.exit_code, Some(7));
}

#[tokio::test]
async fn executor_timeout_cancellation_and_future_drop_kill_real_children() {
    let fixture = NativeFixture::compile();
    let timeout_dir = Workspace::new();
    let executor = fixture.executor(&timeout_dir, "slow");
    let started = Instant::now();
    let result = executor
        .execute("native", &[], Some(100), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(result.status, ExecStatus::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(2));
    let cancel_dir = Workspace::new();
    let executor = fixture.executor(&cancel_dir, "slow");
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let task = tokio::spawn(async move { executor.execute("native", &[], None, token).await });
    wait_started(&cancel_dir).await;
    cancel.cancel();
    assert_eq!(task.await.unwrap().unwrap().status, ExecStatus::Cancelled);
    let drop_dir = Workspace::new();
    let executor = Arc::new(fixture.executor(&drop_dir, "slow"));
    let task = tokio::spawn(async move {
        executor
            .execute("native", &[], None, CancellationToken::new())
            .await
    });
    wait_started(&drop_dir).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    tokio::time::sleep(Duration::from_millis(1400)).await;
    for temp in [&timeout_dir, &cancel_dir, &drop_dir] {
        assert!(
            !temp.path().join("survived").exists(),
            "child survived in {}",
            temp.path().display()
        );
    }
}

async fn wait_started(temp: &Workspace) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !temp.path().join("started").exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("native child did not start");
}

#[tokio::test]
async fn safe_patch_creates_nested_and_empty_files_with_verify_and_rollback() {
    let (temp, tools) = workspace();
    let original = b"pub fn answer() -> u8 {\n    1\n}\n";
    crate_fixture(&temp, original);

    let result = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![
                    create_patch("src/nested/extra.rs", "pub fn bonus() -> u8 {\n    2\n}\n"),
                    patch("src/nested/extra.rs", "2", "41"),
                    create_patch("docs/empty/placeholder.txt", ""),
                    patch(
                        "src/lib.rs",
                        "pub fn answer() -> u8 {\n    1\n}",
                        "#[path = \"nested/extra.rs\"]\npub mod extra;\npub fn answer() -> u8 {\n    extra::bonus() + 1\n}",
                    ),
                ],
                verify: Some("cargo_check".into()),
            },
            CancellationToken::new(),
        )
        .await;

    assert!(result.starts_with("[SNAPSHOT]"), "{result}");
    assert!(result.contains("--- /dev/null"), "{result}");
    assert!(result.contains("+++ b/src/nested/extra.rs"), "{result}");
    assert!(result.contains("--- a/src/lib.rs"), "{result}");
    assert!(result.contains("[VERIFY RESULT] cargo_check"), "{result}");
    assert!(result.contains("status: Pass;"), "{result}");

    assert_eq!(
        fs::read_to_string(temp.path().join("src/nested/extra.rs")).unwrap(),
        "pub fn bonus() -> u8 {\n    41\n}\n"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("docs/empty/placeholder.txt")).unwrap(),
        ""
    );

    let snapshot_id = result
        .lines()
        .next()
        .unwrap()
        .trim_start_matches("[SNAPSHOT] ");
    let manifest = fs::read_to_string(
        temp.path()
            .join(format!(".mcp-trash/{snapshot_id}/manifest.json")),
    )
    .unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    let files = manifest["files"].as_array().unwrap();
    assert_eq!(files.len(), 3, "{manifest}");
    for (relative_path, existed) in [
        ("src/nested/extra.rs", false),
        ("docs/empty/placeholder.txt", false),
        ("src/lib.rs", true),
    ] {
        let entry = files
            .iter()
            .find(|entry| {
                entry["original_relative_path"]
                    .as_str()
                    .is_some_and(|path| Path::new(path) == Path::new(relative_path))
            })
            .unwrap_or_else(|| panic!("missing {relative_path} in {manifest}"));
        assert_eq!(entry["existed"].as_bool(), Some(existed), "{entry}");
    }

    let restored = tools.rollback_last(RollbackLastArgs::default()).await;
    assert!(
        restored.contains(&format!("[RESTORED] {snapshot_id}")),
        "{restored}"
    );
    assert!(!temp.path().join("src/nested/extra.rs").exists());
    assert!(!temp.path().join("docs/empty/placeholder.txt").exists());
    assert_eq!(fs::read(temp.path().join("src/lib.rs")).unwrap(), original);
}

#[tokio::test]
async fn safe_patch_create_rejects_existing_invalid_and_protected_paths() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("existing.txt"), "keep\n").unwrap();
    fs::create_dir_all(temp.path().join("existing_dir")).unwrap();

    // Existing file must be rejected without modifying it.
    let err = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![create_patch("existing.txt", "overwrite\n")],
                verify: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(err.starts_with("[ERROR]"), "{err}");
    assert_eq!(
        fs::read_to_string(temp.path().join("existing.txt")).unwrap(),
        "keep\n"
    );

    // Existing directory must be rejected.
    let err = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![create_patch("existing_dir", "nope\n")],
                verify: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(err.starts_with("[ERROR]"), "{err}");
    assert!(temp.path().join("existing_dir").is_dir());

    // Non-empty old_str and Some(expect) must be rejected.
    let err = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![PatchEdit {
                    path: "brand_new.txt".into(),
                    old_str: "non-empty".into(),
                    new_str: "hi\n".into(),
                    create: true,
                    ..Default::default()
                }],
                verify: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(err.starts_with("[ERROR]"), "{err}");
    assert!(!temp.path().join("brand_new.txt").exists());

    let err = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![PatchEdit {
                    path: "brand_new.txt".into(),
                    new_str: "hi\n".into(),
                    expect: Some(1),
                    create: true,
                    ..Default::default()
                }],
                verify: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(err.starts_with("[ERROR]"), "{err}");
    assert!(!temp.path().join("brand_new.txt").exists());

    // Duplicate create=true in the same batch must be rejected.
    let err = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![
                    create_patch("dup_create.txt", "first\n"),
                    create_patch("dup_create.txt", "second\n"),
                ],
                verify: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(err.contains("file already staged for creation"), "{err}");
    assert!(!temp.path().join("dup_create.txt").exists());

    // Reserved/outside/protected paths must be rejected.
    let allowlist = allowlist_path(&temp).display().to_string();
    let secret = temp._temp.path().join("secret.key");
    fs::write(&secret, "top-secret").unwrap();
    let secret_str = secret.display().to_string();
    for bad_path in [
        ".git/new_file",
        ".mcp-trash/new_file",
        "target/new_file",
        "node_modules/new_file",
        "../outside_new.rs",
        &allowlist,
        &secret_str,
    ] {
        let err = tools
            .safe_patch(
                SafePatchArgs {
                    edits: vec![create_patch(bad_path, "nope\n")],
                    verify: None,
                },
                CancellationToken::new(),
            )
            .await;
        assert!(err.starts_with("[ERROR]"), "{bad_path}: {err}");
    }
    assert!(!temp._temp.path().join("outside_new.rs").exists());
    assert_eq!(fs::read_to_string(&secret).unwrap(), "top-secret");
}

#[tokio::test]
async fn failed_ledger_commit_compensates_created_and_modified_files() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("a.rs"), "a-old\n").unwrap();
    // Deliberately make atomic state-file persist fail AFTER both file writes.
    fs::create_dir_all(temp.path().join(".mcp-trash/state.json")).unwrap();
    let result = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![
                    create_patch("nested/created.rs", "pub fn created() {}\n"),
                    patch("a.rs", "old", "new"),
                ],
                verify: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(result.contains("all applied writes restored"), "{result}");
    assert!(!temp.path().join("nested/created.rs").exists());
    assert_eq!(
        fs::read_to_string(temp.path().join("a.rs")).unwrap(),
        "a-old\n"
    );
}

#[test]
fn find_files_supports_glob_ignored_mtime_and_security_boundaries() {
    let temp = Workspace::new();
    let docs_dir = temp._temp.path().join("docs");
    fs::create_dir_all(&docs_dir).unwrap();
    fs::write(docs_dir.join("guide.md"), "# Guide\n").unwrap();
    let allowlist = allowlist_path(&temp);
    fs::write(&allowlist, include_str!("../allowlist.toml")).unwrap();

    let tools = AgentTools::new_with_read_options(
        temp.path(),
        &allowlist,
        false,
        vec![allowlist.clone()],
        vec![gemlatch::sandbox::ReadRootSpec {
            alias: Some("docs".into()),
            path: docs_dir.clone(),
        }],
        false,
    )
    .unwrap();

    fs::create_dir_all(temp.path().join("src/nested")).unwrap();
    fs::create_dir_all(temp.path().join("ignored_dir")).unwrap();
    fs::create_dir_all(temp.path().join(".git")).unwrap();
    fs::create_dir_all(temp.path().join(".mcp-trash")).unwrap();
    fs::write(temp.path().join(".gitignore"), "ignored_dir/\n").unwrap();
    fs::write(temp.path().join("src/a_old.rs"), "fn old() {}\n").unwrap();
    std::thread::sleep(Duration::from_millis(25));
    fs::write(temp.path().join("src/nested/z_new.rs"), "fn new() {}\n").unwrap();
    fs::write(temp.path().join("ignored_dir/hidden.rs"), "fn ign() {}\n").unwrap();
    fs::write(temp.path().join(".env"), "SECRET=abc\n").unwrap();
    fs::write(temp.path().join(".git/config"), "git\n").unwrap();
    fs::write(temp.path().join(".mcp-trash/state.json"), "{}\n").unwrap();

    // Default glob & .gitignore respect, sensitive & reserved exclusions.
    let rs_out = tools.find_files(FindFilesArgs {
        glob: Some("**/*.rs".into()),
        ..Default::default()
    });
    assert!(rs_out.contains("src/a_old.rs"), "{rs_out}");
    assert!(rs_out.contains("src/nested/z_new.rs"), "{rs_out}");
    assert!(!rs_out.contains("ignored_dir/hidden.rs"), "{rs_out}");
    assert!(!rs_out.contains(".env"), "{rs_out}");

    // include_ignored = true includes gitignored files, still excludes .git/.mcp-trash/.env.
    let ignored_out = tools.find_files(FindFilesArgs {
        glob: Some("**/*".into()),
        include_ignored: Some(true),
        ..Default::default()
    });
    assert!(
        ignored_out.contains("ignored_dir/hidden.rs"),
        "{ignored_out}"
    );
    assert!(!ignored_out.contains(".git/config"), "{ignored_out}");
    assert!(!ignored_out.contains(".mcp-trash"), "{ignored_out}");
    assert!(!ignored_out.contains(".env"), "{ignored_out}");

    // sort_by = mtime puts z_new.rs before a_old.rs.
    let mtime_out = tools.find_files(FindFilesArgs {
        glob: Some("**/*.rs".into()),
        subpath: Some("src".into()),
        sort_by: Some(FindSortBy::Mtime),
        ..Default::default()
    });
    let new_pos = mtime_out.find("nested/z_new.rs").unwrap();
    let old_pos = mtime_out.find("a_old.rs").unwrap();
    assert!(new_pos < old_pos, "expected newest first:\n{mtime_out}");

    // file_type = dir + max_depth = 1.
    let dir_out = tools.find_files(FindFilesArgs {
        file_type: Some(FindFileType::Dir),
        max_depth: Some(1),
        ..Default::default()
    });
    assert!(dir_out.contains("src/"), "{dir_out}");
    assert!(!dir_out.contains("nested/"), "{dir_out}");

    // @alias extra_read_root works without leaking raw host path.
    let alias_out = tools.find_files(FindFilesArgs {
        subpath: Some("@docs".into()),
        glob: Some("*.md".into()),
        ..Default::default()
    });
    assert!(alias_out.contains("guide.md"), "{alias_out}");
    assert!(
        !alias_out.contains(&docs_dir.to_string_lossy().to_string()),
        "{alias_out}"
    );

    // Path traversal and invalid glob rejected.
    let traversal = tools.find_files(FindFilesArgs {
        subpath: Some("../".into()),
        ..Default::default()
    });
    assert!(traversal.starts_with("[ERROR]"), "{traversal}");
    let bad_glob = tools.find_files(FindFilesArgs {
        glob: Some("!*.rs".into()),
        ..Default::default()
    });
    assert!(bad_glob.starts_with("[ERROR]"), "{bad_glob}");
}

#[test]
fn list_presets_reports_capabilities_fences_and_presets_without_host_paths() {
    let temp = Workspace::new();
    let docs_dir = temp._temp.path().join("private_docs");
    fs::create_dir_all(&docs_dir).unwrap();
    let allowlist = allowlist_path(&temp);
    let config = include_str!("../allowlist.toml")
        .replace(
            "allowed_write_globs = []",
            "allowed_write_globs = [\"src/**\"]",
        )
        .replace(
            "forbidden_paths = []",
            "forbidden_paths = [\"src/secret/**\"]",
        );
    fs::write(&allowlist, config).unwrap();

    let tools = AgentTools::new_with_read_options(
        temp.path(),
        &allowlist,
        false,
        vec![allowlist.clone()],
        vec![gemlatch::sandbox::ReadRootSpec {
            alias: Some("docs".into()),
            path: docs_dir.clone(),
        }],
        false,
    )
    .unwrap();

    let out = tools.list_presets(ListPresetsArgs::default());
    assert!(out.contains("[WORKSPACE CAPABILITIES]"), "{out}");
    assert!(out.contains("- @docs (read-only)"), "{out}");
    assert!(
        !out.contains(&docs_dir.to_string_lossy().to_string()),
        "list_presets leaked host path: {out}"
    );
    assert!(out.contains("src/**"), "{out}");
    assert!(out.contains("src/secret/**"), "{out}");
    assert!(out.contains("- cargo_check:"), "{out}");
    assert!(out.contains("- cargo_test:"), "{out}");
    assert!(out.contains("- git_readonly:"), "{out}");
    let git_line = out
        .lines()
        .find(|line| line.starts_with("- git_readonly:"))
        .unwrap();
    assert!(git_line.contains("allow_extra_args=true"), "{git_line}");
    let check_line = out
        .lines()
        .find(|line| line.starts_with("- cargo_check:"))
        .unwrap();
    assert!(
        check_line.contains("allow_extra_args=false"),
        "{check_line}"
    );

    let (_, verify_section) = out.split_once("[SAFE_PATCH VERIFY PRESETS]").unwrap();
    assert!(verify_section.contains("- cargo_check"), "{verify_section}");
    assert!(
        verify_section.contains("- git_readonly"),
        "{verify_section}"
    );
    assert!(!verify_section.contains("cargo_test"), "{verify_section}");
}

#[tokio::test]
async fn safe_patch_append_and_list_snapshots_round_trip() {
    let temp = Workspace::new();
    let allowlist = allowlist_path(&temp);
    let config = include_str!("../allowlist.toml")
        .replace("forbidden_paths = []", "forbidden_paths = [\"locked.md\"]");
    fs::write(&allowlist, config).unwrap();
    let tools = AgentTools::new(temp.path(), &allowlist).unwrap();

    let empty_snaps = tools.list_snapshots(ListSnapshotsArgs::default());
    assert!(empty_snaps.contains("(no snapshots)"), "{empty_snaps}");

    fs::write(temp.path().join("notes.md"), "# Title").unwrap();
    fs::write(temp.path().join("raw.txt"), "abc").unwrap();
    fs::write(temp.path().join("empty.txt"), "").unwrap();
    fs::write(temp.path().join("locked.md"), "locked").unwrap();

    // Validation failures leave files unchanged.
    for bad in [
        PatchEdit {
            path: "notes.md".into(),
            new_str: "x".into(),
            create: true,
            append: true,
            ..Default::default()
        },
        PatchEdit {
            path: "notes.md".into(),
            old_str: "Title".into(),
            new_str: "x".into(),
            append: true,
            ..Default::default()
        },
        PatchEdit {
            path: "notes.md".into(),
            new_str: "x".into(),
            expect: Some(1),
            append: true,
            ..Default::default()
        },
        PatchEdit {
            path: "missing.md".into(),
            new_str: "x".into(),
            append: true,
            ..Default::default()
        },
        PatchEdit {
            path: "locked.md".into(),
            new_str: "x".into(),
            append: true,
            ..Default::default()
        },
        PatchEdit {
            path: "notes.md".into(),
            new_str: "[REDACTED]".into(),
            append: true,
            ..Default::default()
        },
    ] {
        let err = tools
            .safe_patch(
                SafePatchArgs {
                    edits: vec![bad],
                    verify: None,
                },
                CancellationToken::new(),
            )
            .await;
        assert!(err.starts_with("[ERROR]"), "{err}");
    }

    // Successful append across ensure_newline=true (default), false, and empty file.
    let res = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![
                    PatchEdit {
                        path: "notes.md".into(),
                        new_str: "line1\n".into(),
                        append: true,
                        ..Default::default()
                    },
                    PatchEdit {
                        path: "raw.txt".into(),
                        new_str: "def".into(),
                        append: true,
                        ensure_newline: Some(false),
                        ..Default::default()
                    },
                    PatchEdit {
                        path: "empty.txt".into(),
                        new_str: "first\n".into(),
                        append: true,
                        ..Default::default()
                    },
                ],
                verify: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(res.starts_with("[SNAPSHOT]"), "{res}");
    assert_eq!(
        fs::read_to_string(temp.path().join("notes.md")).unwrap(),
        "# Title\nline1\n"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("raw.txt")).unwrap(),
        "abcdef"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("empty.txt")).unwrap(),
        "first\n"
    );

    let listed = tools.list_snapshots(ListSnapshotsArgs::default());
    assert!(listed.contains("[ready]"), "{listed}");
    assert!(listed.contains("3 file(s)"), "{listed}");
    assert!(listed.contains("notes.md"), "{listed}");

    let rolled = tools.rollback_last(RollbackLastArgs::default()).await;
    assert!(rolled.contains("[RESTORED]"), "{rolled}");
    assert_eq!(
        fs::read_to_string(temp.path().join("notes.md")).unwrap(),
        "# Title"
    );

    let after_rollback = tools.list_snapshots(ListSnapshotsArgs::default());
    assert!(after_rollback.contains("[restored]"), "{after_rollback}");
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .env("GIT_AUTHOR_NAME", "Alice Test")
        .env("GIT_AUTHOR_EMAIL", "alice@example.com")
        .env("GIT_COMMITTER_NAME", "Alice Test")
        .env("GIT_COMMITTER_EMAIL", "alice@example.com")
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[tokio::test]
async fn git_history_tools_enforce_security_redaction_and_bounds() {
    let temp = Workspace::new();
    let review_dir = temp._temp.path().join("review_repo");
    fs::create_dir_all(&review_dir).unwrap();
    let allowlist = allowlist_path(&temp);
    fs::write(&allowlist, include_str!("../allowlist.toml")).unwrap();

    let tools = AgentTools::new_with_read_options(
        temp.path(),
        &allowlist,
        false,
        vec![allowlist.clone()],
        vec![gemlatch::sandbox::ReadRootSpec {
            alias: Some("review".into()),
            path: review_dir.clone(),
        }],
        false,
    )
    .unwrap();

    // Workspace git repo with unborn HEAD first.
    run_git(temp.path(), &["init", "-q"]);
    let empty_log = tools
        .git_log(GitLogArgs::default(), CancellationToken::new())
        .await;
    assert!(empty_log.contains("no commits yet"), "{empty_log}");

    fs::create_dir_all(temp.path().join("src")).unwrap();
    fs::write(
        temp.path().join("src/app.rs"),
        "fn first() {}\nfn second() {}\n",
    )
    .unwrap();
    run_git(temp.path(), &["add", "src/app.rs"]);
    run_git(temp.path(), &["commit", "-q", "-m", "feat: initial app"]);
    let c1 = run_git(temp.path(), &["rev-parse", "HEAD"])
        .trim()
        .to_owned();

    // Commit 2 touches src/app.rs (with secret pattern) and .env (sensitive file).
    let fake_token = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    fs::write(
        temp.path().join("src/app.rs"),
        format!("fn first() {{}}\nfn second() {{ let k = \"{fake_token}\"; }}\nfn third() {{}}\n"),
    )
    .unwrap();
    fs::write(temp.path().join(".env"), "DB_PASS=supersecret\n").unwrap();
    run_git(temp.path(), &["add", "src/app.rs", ".env"]);
    run_git(
        temp.path(),
        &["commit", "-q", "-m", "fix: add third function"],
    );
    let c2 = run_git(temp.path(), &["rev-parse", "HEAD"])
        .trim()
        .to_owned();

    // External @review git repo.
    run_git(&review_dir, &["init", "-q"]);
    fs::write(review_dir.join("lib.rs"), "pub fn ext() -> u8 { 1 }\n").unwrap();
    run_git(&review_dir, &["add", "lib.rs"]);
    run_git(&review_dir, &["commit", "-q", "-m", "review init"]);

    let cancel = CancellationToken::new();

    // git_log basic, rev_range, grep, include_stat.
    let log_out = tools
        .git_log(
            GitLogArgs {
                rev_range: Some(format!("{c1}..{c2}")),
                grep: Some("third".into()),
                include_stat: Some(true),
                ..Default::default()
            },
            cancel.clone(),
        )
        .await;
    assert!(log_out.contains("fix: add third function"), "{log_out}");
    assert!(!log_out.contains("feat: initial app"), "{log_out}");
    assert!(log_out.contains("src/app.rs"), "{log_out}");

    // git_show hides .env diff and redacts secrets in source diff.
    let show_out = tools
        .git_show(
            GitShowArgs {
                commit: c2.clone(),
                paths: None,
                subpath: None,
                stat_only: None,
                context_lines: None,
                max_bytes: None,
            },
            cancel.clone(),
        )
        .await;
    assert!(show_out.contains("fix: add third function"), "{show_out}");
    assert!(
        show_out.contains("[sensitive file diff omitted]"),
        "{show_out}"
    );
    assert!(!show_out.contains("DB_PASS=supersecret"), "{show_out}");
    assert!(!show_out.contains(&fake_token), "{show_out}");
    assert!(show_out.contains("[REDACTED"), "{show_out}");

    // git_show stat_only=true omits diff hunks.
    let stat_out = tools
        .git_show(
            GitShowArgs {
                commit: "HEAD".into(),
                paths: Some(vec!["src/app.rs".into()]),
                subpath: None,
                stat_only: Some(true),
                context_lines: None,
                max_bytes: None,
            },
            cancel.clone(),
        )
        .await;
    assert!(!stat_out.contains("@@ "), "{stat_out}");
    assert!(stat_out.contains("src/app.rs"), "{stat_out}");

    // git_blame formats short SHA, date, author, L<num>, and redacts secrets.
    let blame_out = tools
        .git_blame(
            GitBlameArgs {
                path: "src/app.rs".into(),
                start_line: 1,
                end_line: 3,
                rev: None,
            },
            cancel.clone(),
        )
        .await;
    assert!(
        blame_out.contains("Alice Test L1: fn first() {}"),
        "{blame_out}"
    );
    assert!(blame_out.contains("Alice Test L2:"), "{blame_out}");
    assert!(!blame_out.contains(&fake_token), "{blame_out}");
    assert!(blame_out.contains("[REDACTED"), "{blame_out}");

    // @review extra_read_root works for git_log and git_blame without leaking host path.
    let ext_log = tools
        .git_log(
            GitLogArgs {
                subpath: Some("@review".into()),
                ..Default::default()
            },
            cancel.clone(),
        )
        .await;
    assert!(ext_log.contains("review init"), "{ext_log}");
    assert!(
        !ext_log.contains(&review_dir.to_string_lossy().to_string()),
        "{ext_log}"
    );
    let ext_blame = tools
        .git_blame(
            GitBlameArgs {
                path: "@review/lib.rs".into(),
                start_line: 1,
                end_line: 1,
                rev: None,
            },
            cancel.clone(),
        )
        .await;
    assert!(
        ext_blame.contains("Alice Test L1: pub fn ext()"),
        "{ext_blame}"
    );
    assert!(
        !ext_blame.contains(&review_dir.to_string_lossy().to_string()),
        "{ext_blame}"
    );

    // Flag injection, traversal, sensitive files, and invalid blame ranges rejected.
    for bad_ref in ["-n", "--exec=whoami", "$(whoami)", "bad ref"] {
        let log_err = tools
            .git_log(
                GitLogArgs {
                    rev_range: Some(bad_ref.into()),
                    ..Default::default()
                },
                cancel.clone(),
            )
            .await;
        assert!(log_err.starts_with("[ERROR]"), "{bad_ref}: {log_err}");
        let show_err = tools
            .git_show(
                GitShowArgs {
                    commit: bad_ref.into(),
                    paths: None,
                    subpath: None,
                    stat_only: None,
                    context_lines: None,
                    max_bytes: None,
                },
                cancel.clone(),
            )
            .await;
        assert!(show_err.starts_with("[ERROR]"), "{bad_ref}: {show_err}");
    }

    for (path, start, end) in [
        (".env", 1, 1),
        ("../escape.rs", 1, 1),
        ("src/app.rs", 0, 1),
        ("src/app.rs", 5, 3),
        ("src/app.rs", 1, 201),
    ] {
        let blame_err = tools
            .git_blame(
                GitBlameArgs {
                    path: path.into(),
                    start_line: start,
                    end_line: end,
                    rev: None,
                },
                cancel.clone(),
            )
            .await;
        assert!(
            blame_err.starts_with("[ERROR]"),
            "{path} {start}..{end}: {blame_err}"
        );
    }
}

#[tokio::test]
async fn minimalist_file_ops_move_delete_guards_and_rollback() {
    let temp = Workspace::new();
    let docs_dir = temp._temp.path().join("docs");
    fs::create_dir_all(&docs_dir).unwrap();
    fs::write(docs_dir.join("ref.md"), "ref\n").unwrap();
    let allowlist = allowlist_path(&temp);
    let config = include_str!("../allowlist.toml").replace(
        "forbidden_paths = []",
        "forbidden_paths = [\"protected/**\"]",
    );
    fs::write(&allowlist, config).unwrap();

    let tools = AgentTools::new_with_read_options(
        temp.path(),
        &allowlist,
        false,
        vec![allowlist.clone()],
        vec![gemlatch::sandbox::ReadRootSpec {
            alias: Some("docs".into()),
            path: docs_dir,
        }],
        false,
    )
    .unwrap();

    fs::create_dir_all(temp.path().join("src")).unwrap();
    fs::create_dir_all(temp.path().join("protected")).unwrap();
    fs::write(temp.path().join("src/old.rs"), "pub fn old() {}\n").unwrap();
    fs::write(temp.path().join("src/unused.bin"), [0u8, 1, 2, 255]).unwrap();
    fs::write(temp.path().join("src/existing.rs"), "original dest\n").unwrap();
    fs::write(temp.path().join("protected/keep.rs"), "keep\n").unwrap();
    fs::write(temp.path().join(".env"), "SECRET=123\n").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(
        temp.path().join("src/old.rs"),
        temp.path().join("src/link.rs"),
    )
    .unwrap();

    let cancel = CancellationToken::new();

    // Reject directory ops, symlink ops, write fence, sensitive files, traversal, @alias, overwrite=false, overlaps.
    let mut bad_batches: Vec<Vec<FileOp>> = vec![
        vec![FileOp {
            op: FileOpKind::Delete,
            from: None,
            to: None,
            overwrite: None,
            path: Some("src".into()),
        }],
        vec![FileOp {
            op: FileOpKind::Move,
            from: Some("src".into()),
            to: Some("src_moved".into()),
            overwrite: None,
            path: None,
        }],
        vec![FileOp {
            op: FileOpKind::Delete,
            from: None,
            to: None,
            overwrite: None,
            path: Some("protected/keep.rs".into()),
        }],
        vec![FileOp {
            op: FileOpKind::Move,
            from: Some("src/old.rs".into()),
            to: Some("protected/moved.rs".into()),
            overwrite: None,
            path: None,
        }],
        vec![FileOp {
            op: FileOpKind::Move,
            from: Some(".env".into()),
            to: Some("src/leaked.txt".into()),
            overwrite: None,
            path: None,
        }],
        vec![FileOp {
            op: FileOpKind::Delete,
            from: None,
            to: None,
            overwrite: None,
            path: Some("@docs/ref.md".into()),
        }],
        vec![FileOp {
            op: FileOpKind::Delete,
            from: None,
            to: None,
            overwrite: None,
            path: Some("../outside.txt".into()),
        }],
        vec![FileOp {
            op: FileOpKind::Move,
            from: Some("src/old.rs".into()),
            to: Some("src/existing.rs".into()),
            overwrite: Some(false),
            path: None,
        }],
        vec![
            FileOp {
                op: FileOpKind::Move,
                from: Some("src/old.rs".into()),
                to: Some("src/step1.rs".into()),
                overwrite: None,
                path: None,
            },
            FileOp {
                op: FileOpKind::Delete,
                from: None,
                to: None,
                overwrite: None,
                path: Some("src/step1.rs".into()),
            },
        ],
    ];
    #[cfg(unix)]
    bad_batches.push(vec![FileOp {
        op: FileOpKind::Delete,
        from: None,
        to: None,
        overwrite: None,
        path: Some("src/link.rs".into()),
    }]);

    for ops in bad_batches {
        let err = tools.file_ops(FileOpsArgs { ops }, cancel.clone()).await;
        assert!(err.starts_with("[ERROR]"), "{err}");
    }
    let readonly_err = tools
        .file_ops(
            FileOpsArgs {
                ops: vec![FileOp {
                    op: FileOpKind::Delete,
                    from: None,
                    to: None,
                    overwrite: None,
                    path: Some("@docs/ref.md".into()),
                }],
            },
            cancel.clone(),
        )
        .await;
    assert!(
        readonly_err.contains("extra_read_roots (read-only)"),
        "{readonly_err}"
    );
    assert!(temp.path().join("src/old.rs").exists());
    assert!(temp.path().join("protected/keep.rs").exists());
    assert!(temp.path().join(".env").exists());

    // Batch 1: move old.rs -> domain/new.rs (creates parent dir) + delete unused.bin.
    let res1 = tools
        .file_ops(
            FileOpsArgs {
                ops: vec![
                    FileOp {
                        op: FileOpKind::Move,
                        from: Some("src/old.rs".into()),
                        to: Some("src/domain/new.rs".into()),
                        overwrite: None,
                        path: None,
                    },
                    FileOp {
                        op: FileOpKind::Delete,
                        from: None,
                        to: None,
                        overwrite: None,
                        path: Some("src/unused.bin".into()),
                    },
                ],
            },
            cancel.clone(),
        )
        .await;
    assert!(res1.starts_with("[SNAPSHOT]"), "{res1}");
    assert!(!temp.path().join("src/old.rs").exists());
    assert!(!temp.path().join("src/unused.bin").exists());
    assert_eq!(
        fs::read_to_string(temp.path().join("src/domain/new.rs")).unwrap(),
        "pub fn old() {}\n"
    );

    // Rollback Batch 1 restores old.rs, unused.bin (exact binary bytes), and deletes domain/new.rs.
    let rb1 = tools.rollback_last(RollbackLastArgs::default()).await;
    assert!(rb1.contains("[RESTORED]"), "{rb1}");
    assert_eq!(
        fs::read_to_string(temp.path().join("src/old.rs")).unwrap(),
        "pub fn old() {}\n"
    );
    assert_eq!(
        fs::read(temp.path().join("src/unused.bin")).unwrap(),
        vec![0u8, 1, 2, 255]
    );
    assert!(!temp.path().join("src/domain/new.rs").exists());

    // Batch 2: move with overwrite=true replaces existing.rs, and rollback restores both files!
    let res2 = tools
        .file_ops(
            FileOpsArgs {
                ops: vec![FileOp {
                    op: FileOpKind::Move,
                    from: Some("src/old.rs".into()),
                    to: Some("src/existing.rs".into()),
                    overwrite: Some(true),
                    path: None,
                }],
            },
            cancel,
        )
        .await;
    assert!(res2.starts_with("[SNAPSHOT]"), "{res2}");
    assert!(!temp.path().join("src/old.rs").exists());
    assert_eq!(
        fs::read_to_string(temp.path().join("src/existing.rs")).unwrap(),
        "pub fn old() {}\n"
    );

    let rb2 = tools.rollback_last(RollbackLastArgs::default()).await;
    assert!(rb2.contains("[RESTORED]"), "{rb2}");
    assert_eq!(
        fs::read_to_string(temp.path().join("src/old.rs")).unwrap(),
        "pub fn old() {}\n"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("src/existing.rs")).unwrap(),
        "original dest\n"
    );
}

#[test]
fn code_outline_supports_java_go_python_and_language_filter() {
    let (temp, tools) = workspace();
    fs::create_dir_all(temp.path().join("src")).unwrap();
    fs::create_dir_all(temp.path().join("__pycache__")).unwrap();

    fs::write(temp.path().join("src/main.rs"), "pub fn rs_fn() {}\n").unwrap();
    fs::write(
        temp.path().join("src/OrderService.java"),
        concat!(
            "package com.example;\n",
            "import java.util.List;\n",
            "\n",
            "@Service\n",
            "public class OrderService extends BaseService {\n",
            "    private final int secretField = 42;\n",
            "    public OrderService(int count) {\n",
            "        int bodyVar = count;\n",
            "    }\n",
            "    @Override\n",
            "    public <T> List<T> listOrders(String userId) throws Exception {\n",
            "        return List.of();\n",
            "    }\n",
            "    public enum Status {\n",
            "        OPEN, CLOSED;\n",
            "        public boolean isFinal() { return this == CLOSED; }\n",
            "    }\n",
            "    public record Summary(String id, int total) {}\n",
            "}\n",
            "interface OrderPort {\n",
            "    void publish(String id);\n",
            "}\n",
        ),
    )
    .unwrap();

    fs::write(
        temp.path().join("src/server.go"),
        concat!(
            "package server\n",
            "import \"context\"\n",
            "type (\n",
            "    Config struct {\n",
            "        Addr string `json:\"{ignored}\"`\n",
            "    }\n",
            "    Handler interface {\n",
            "        Handle(ctx context.Context) error\n",
            "    }\n",
            "    UserID string\n",
            ")\n",
            "type Server[T any] struct {\n",
            "    cfg Config\n",
            "}\n",
            "func (s *Server[T]) Start(ctx context.Context) error {\n",
            "    localVar := 1\n",
            "    return nil\n",
            "}\n",
            "func helper(x int) int {\n",
            "    return x + 1\n",
            "}\n",
        ),
    )
    .unwrap();

    fs::write(
        temp.path().join("src/worker.py"),
        concat!(
            "\"\"\"Module docstring\n",
            "def not_a_real_func(): pass\n",
            "\"\"\"\n",
            "\n",
            "@dataclass\n",
            "class JobRunner:\n",
            "    @classmethod\n",
            "    async def run(\n",
            "        cls,\n",
            "        job_id: str,\n",
            "    ) -> bool:\n",
            "        def inner_helper():\n",
            "            return True\n",
            "        return inner_helper()\n",
            "\n",
            "def _private_setup() -> None:\n",
            "    x = 1\n",
        ),
    )
    .unwrap();

    // Empty-declaration / export-only files should not consume max_files quota.
    fs::write(
        temp.path().join("src/__init__.py"),
        "from .worker import JobRunner\n__all__ = [\"JobRunner\"]\n",
    )
    .unwrap();
    fs::write(
        temp.path().join("src/consts.go"),
        "package server\n\nconst Version = \"1.0.0\"\n",
    )
    .unwrap();

    // Cached bytecode/helper should be skipped.
    fs::write(
        temp.path().join("__pycache__/cached.py"),
        "def cached(): pass\n",
    )
    .unwrap();

    let all_out = tools.code_outline(CodeOutlineArgs {
        max_files: Some(4),
        ..Default::default()
    });
    for expected in [
        "src/main.rs: L1 pub fn rs_fn",
        "src/OrderService.java:",
        "L4-L19 public class OrderService extends BaseService",
        "L7-L9 public OrderService(int count)",
        "L10-L13 public <T> List<T> listOrders(String userId) throws Exception",
        "L14-L17 public enum Status",
        "L16 public boolean isFinal()",
        "L18 public record Summary(String id, int total)",
        "L20-L22 interface OrderPort",
        "L21 void publish(String id)",
        "src/server.go:",
        "L4-L6 type Config struct",
        "L7-L9 type Handler interface",
        "L10 type UserID string",
        "L12-L14 type Server[T any] struct",
        "L15-L18 func (s *Server[T]) Start(ctx context.Context) error",
        "L19-L21 func helper(x int) int",
        "src/worker.py:",
        "L5-L14 class JobRunner",
        "L7-L14 async def run(cls, job_id: str,) -> bool",
        "L16-L17 def _private_setup() -> None",
        "[omitted 2 file(s) with no matching declarations]",
    ] {
        assert!(all_out.contains(expected), "missing {expected}:\n{all_out}");
    }
    for forbidden in [
        "secretField",
        "bodyVar",
        "localVar",
        "not_a_real_func",
        "inner_helper",
        "__pycache__",
        "cached",
        "__init__.py",
        "consts.go",
        "[files folded;",
    ] {
        assert!(
            !all_out.contains(forbidden),
            "unexpected {forbidden} leaked:\n{all_out}"
        );
    }

    // Filter languages = [java, python]
    let filtered = tools.code_outline(CodeOutlineArgs {
        languages: Some(vec![OutlineLanguage::Java, OutlineLanguage::Python]),
        ..Default::default()
    });
    assert!(filtered.contains("OrderService.java"), "{filtered}");
    assert!(filtered.contains("worker.py"), "{filtered}");
    assert!(!filtered.contains("server.go"), "{filtered}");
    assert!(!filtered.contains("main.rs"), "{filtered}");
}
