//! Read-only Git history inspection (`git_log`, `git_show`, `git_blame`).
use std::io;
use std::path::{Component, Path, PathBuf};

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::git_diff::{git, hide_sensitive_diffs};
use crate::guard::truncate_utf8;
use crate::process::{CaptureMode, run_with_capture};
use crate::redact::{Redactor, TextKind};
use crate::sandbox::{ReadablePath, SandboxPath, strip_verbatim_prefix};

const MAX_LOG_LIMIT: usize = 200;
const DEFAULT_LOG_LIMIT: usize = 20;
const MAX_BLAME_LINES: usize = 200;
const MAX_COMMIT_BYTES: usize = 16 * 1024 * 1024;
const MIN_MAX_BYTES: usize = 1024;

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GitLogArgs {
    /// Workspace-relative literal files/directories (or paths under the target subpath); omitted means the target scope.
    pub paths: Option<Vec<String>>,
    /// Optional workspace-relative directory/file or @extra_read_root subpath.
    pub subpath: Option<String>,
    /// Single commit/ref or range like 'HEAD~10..HEAD', 'main..HEAD', or 'main...HEAD'.
    pub rev_range: Option<String>,
    /// Optional author filter (--author=<val>).
    pub author: Option<String>,
    /// Optional commit message pattern filter (--grep=<val>).
    pub grep: Option<String>,
    /// Maximum commits to return (1..=200). Default: 20.
    pub limit: Option<usize>,
    /// Include --stat file summary per commit. Default: false.
    pub include_stat: Option<bool>,
    /// Response byte budget (1024..=16777216), defaults to configured max_response_bytes (96 KiB).
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GitShowArgs {
    /// Commit hash or ref (resolved via rev-parse ^{commit}, never an option).
    pub commit: String,
    /// Optional literal files/directories to filter the commit diff.
    pub paths: Option<Vec<String>>,
    /// Optional workspace-relative directory/file or @extra_read_root subpath.
    pub subpath: Option<String>,
    /// Only show commit metadata and diffstat without patch hunks. Default: false.
    pub stat_only: Option<bool>,
    /// Unified context lines per hunk (0..=100). Default: 3.
    pub context_lines: Option<u32>,
    /// Response byte budget (1024..=16777216), defaults to configured max_response_bytes (96 KiB).
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GitBlameArgs {
    /// Workspace-relative file path or @extra_read_root file path.
    pub path: String,
    /// 1-based inclusive start line.
    pub start_line: usize,
    /// 1-based inclusive end line (span capped at 200 lines per call).
    pub end_line: usize,
    /// Optional commit ref; defaults to HEAD.
    pub rev: Option<String>,
}

struct GitScope {
    cwd: PathBuf,
    display_scope: String,
    owning_root: PathBuf,
    in_extra_read_root: bool,
    scope_file: Option<PathBuf>,
}

fn validate_max_bytes(max_bytes: usize, tool: &str) -> io::Result<()> {
    if !(MIN_MAX_BYTES..=MAX_COMMIT_BYTES).contains(&max_bytes) {
        return Err(io::Error::other(format!(
            "{tool} max_bytes must be between {MIN_MAX_BYTES} and {MAX_COMMIT_BYTES}"
        )));
    }
    Ok(())
}

fn sanitize_host_paths(text: &str, scope: &GitScope, sandbox: &SandboxPath) -> String {
    let mut out = text.to_owned();
    for raw in [
        strip_verbatim_prefix(&scope.cwd).display().to_string(),
        scope.cwd.display().to_string(),
        strip_verbatim_prefix(&scope.owning_root)
            .display()
            .to_string(),
        scope.owning_root.display().to_string(),
        strip_verbatim_prefix(sandbox.root()).display().to_string(),
        sandbox.root().display().to_string(),
    ] {
        if !raw.is_empty() && out.contains(&raw) {
            out = out.replace(&raw, &scope.display_scope);
        }
    }
    out
}

fn resolve_git_scope(
    sandbox: &SandboxPath,
    subpath: Option<&str>,
    redactor: &Redactor,
    tool: &str,
) -> io::Result<GitScope> {
    let raw = subpath.unwrap_or(".");
    if !sandbox.is_unrestricted() {
        let p = Path::new(raw);
        if raw.is_empty() {
            return Err(io::Error::other(format!(
                "{tool} subpath must not be empty"
            )));
        }
        if !raw.starts_with('@') {
            if p.is_absolute()
                || p.components()
                    .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
            {
                return Err(io::Error::other(format!(
                    "{tool} subpath must be workspace-relative or @alias, without '..'"
                )));
            }
            super::tools::reject_reserved(p).map_err(|e| io::Error::other(e.to_string()))?;
        }
    } else {
        super::tools::reject_reserved_with_mode(Path::new(raw), true)
            .map_err(|e| io::Error::other(e.to_string()))?;
    }

    let resolved: ReadablePath = sandbox
        .resolve_existing_readable(raw)
        .map_err(io::Error::other)?;
    let owning_root = sandbox
        .read_root_for(&resolved.path)
        .map_or_else(|| sandbox.root().to_path_buf(), |rr| rr.root.clone());

    if resolved.in_extra_read_root
        && let Some((_, rel)) = resolved.display_path.split_once('/')
    {
        super::tools::reject_reserved_with_mode(Path::new(rel), sandbox.is_unrestricted())
            .map_err(|e| io::Error::other(e.to_string()))?;
    } else if let Ok(rel) = resolved.path.strip_prefix(sandbox.root()) {
        super::tools::reject_reserved_with_mode(rel, sandbox.is_unrestricted())
            .map_err(|e| io::Error::other(e.to_string()))?;
    }

    if resolved.path.is_file() {
        if redactor.is_sensitive_read(Path::new(raw), &resolved.path) {
            return Err(io::Error::other(format!("{tool} refused a sensitive file")));
        }
        let cwd = resolved
            .path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| owning_root.clone());
        Ok(GitScope {
            cwd,
            display_scope: resolved.display_path,
            owning_root,
            in_extra_read_root: resolved.in_extra_read_root,
            scope_file: Some(resolved.path),
        })
    } else {
        Ok(GitScope {
            cwd: resolved.path,
            display_scope: resolved.display_path,
            owning_root,
            in_extra_read_root: resolved.in_extra_read_root,
            scope_file: None,
        })
    }
}

fn build_pathspecs(
    sandbox: &SandboxPath,
    scope: &GitScope,
    raw_paths: Option<&[String]>,
    redactor: &Redactor,
    tool: &str,
) -> io::Result<(Vec<String>, bool)> {
    let raw_paths = raw_paths.unwrap_or_default();
    let filtered = !raw_paths.is_empty();
    let scope_target = scope.scope_file.as_deref().unwrap_or(&scope.cwd);
    let mut pathspecs = Vec::new();
    let unrestricted = sandbox.is_unrestricted();

    for input in raw_paths {
        if input.is_empty() {
            return Err(io::Error::other(format!("{tool} paths must not be empty")));
        }
        let rel_input = if scope.in_extra_read_root {
            if let Some(rest) = input.strip_prefix('@') {
                let Some((alias, sub)) = rest.split_once('/') else {
                    return Err(io::Error::other(format!(
                        "{tool} @alias path must match the subpath read root"
                    )));
                };
                let expected_alias = sandbox
                    .read_root_for(&scope.owning_root)
                    .map(|rr| rr.alias.as_str())
                    .unwrap_or("");
                if alias != expected_alias {
                    return Err(io::Error::other(format!(
                        "{tool} cannot mix multiple @extra_read_roots in one call"
                    )));
                }
                sub
            } else {
                input.as_str()
            }
        } else {
            input.as_str()
        };

        let path = Path::new(rel_input);
        if !unrestricted {
            if path.is_absolute()
                || path
                    .components()
                    .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
            {
                return Err(io::Error::other(format!(
                    "{tool} paths must be workspace-relative, without '..'"
                )));
            }
            super::tools::reject_reserved(path).map_err(|e| io::Error::other(e.to_string()))?;

            let lexical = path
                .components()
                .filter(|part| matches!(part, Component::Normal(_)))
                .collect::<PathBuf>();
            let candidate = if scope.in_extra_read_root {
                scope.cwd.join(&lexical)
            } else {
                sandbox.root().join(&lexical)
            };
            // Validate parent containment for existing or deleted tracked paths.
            if let Ok(resolved) = sandbox.resolve_existing_readable(input) {
                if redactor.is_sensitive_read(path, &resolved.path) {
                    return Err(io::Error::other(format!("{tool} refused a sensitive file")));
                }
                if !resolved.path.starts_with(&scope.owning_root) {
                    return Err(io::Error::other(format!("{tool} path escaped target root")));
                }
            } else if redactor.is_sensitive_read(path, &candidate) {
                return Err(io::Error::other(format!("{tool} refused a sensitive file")));
            } else if !scope.in_extra_read_root {
                let resolved = sandbox.resolve_for_write(path).map_err(io::Error::other)?;
                if redactor.is_sensitive_read(path, &resolved) {
                    return Err(io::Error::other(format!("{tool} refused a sensitive file")));
                }
            }

            let selected = if candidate.starts_with(scope_target) {
                candidate.as_path()
            } else if scope_target.starts_with(&candidate) {
                scope_target
            } else {
                continue;
            };
            let relative = selected
                .strip_prefix(&scope.cwd)
                .map_err(io::Error::other)?
                .to_string_lossy()
                .replace('\\', "/");
            pathspecs.push(format!(
                ":(literal){}",
                if relative.is_empty() { "." } else { &relative }
            ));
        } else {
            super::tools::reject_reserved_with_mode(path, true)
                .map_err(|e| io::Error::other(e.to_string()))?;
            let resolved = sandbox.resolve_for_write(path).map_err(io::Error::other)?;
            if redactor.is_sensitive_read(path, &resolved) {
                return Err(io::Error::other(format!("{tool} refused a sensitive file")));
            }
            let selected = if resolved.starts_with(scope_target) {
                resolved.as_path()
            } else if scope_target.starts_with(&resolved) {
                scope_target
            } else {
                continue;
            };
            let spec = selected
                .strip_prefix(&scope.cwd)
                .map(Path::to_path_buf)
                .unwrap_or_else(|_| strip_verbatim_prefix(selected).to_path_buf());
            let spec = spec.to_string_lossy().replace('\\', "/");
            pathspecs.push(format!(
                ":(literal){}",
                if spec.is_empty() { "." } else { &spec }
            ));
        }
    }

    if pathspecs.is_empty() {
        if filtered {
            return Ok((Vec::new(), true));
        }
        let spec = scope_target
            .strip_prefix(&scope.cwd)
            .map_err(io::Error::other)?
            .to_string_lossy()
            .replace('\\', "/");
        pathspecs.push(format!(
            ":(literal){}",
            if spec.is_empty() { "." } else { &spec }
        ));
    }

    for name in [".git", ".mcp-trash", "target", "node_modules"] {
        pathspecs.push(format!(":(exclude,glob)**/{name}/**"));
        pathspecs.push(format!(":(exclude,glob){name}/**"));
    }

    Ok((pathspecs, false))
}

fn validate_ref_token(raw: &str, label: &str) -> io::Result<()> {
    if raw.is_empty()
        || raw.starts_with('-')
        || raw.len() > 1024
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(io::Error::other(format!(
            "{label} must be a nonempty commit/ref without leading '-' or whitespace"
        )));
    }
    Ok(())
}

async fn resolve_commit_ref(
    scope: &GitScope,
    sandbox: &SandboxPath,
    raw: &str,
    label: &str,
    cancel: CancellationToken,
) -> io::Result<String> {
    validate_ref_token(raw, label)?;
    let mut command = git(&scope.cwd);
    command.args([
        "rev-parse",
        "--verify",
        "--end-of-options",
        &format!("{raw}^{{commit}}"),
    ]);
    let result = run_with_capture(command, 5000, 4096, CaptureMode::Prefix, cancel).await?;
    if result.exit_code != Some(0) || result.timed_out || result.cancelled {
        return Err(io::Error::other(format!(
            "cannot resolve {label}: {}",
            sanitize_host_paths(result.stderr.trim(), scope, sandbox)
        )));
    }
    let oid = result.stdout.trim();
    if !matches!(oid.len(), 40 | 64) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::other("git returned an invalid commit id"));
    }
    Ok(oid.to_owned())
}

async fn resolve_rev_range(
    scope: &GitScope,
    sandbox: &SandboxPath,
    raw: &str,
    cancel: CancellationToken,
) -> io::Result<String> {
    if raw.is_empty()
        || raw.starts_with('-')
        || raw.len() > 2048
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(io::Error::other(
            "rev_range must be a nonempty commit or range (e.g. 'main..HEAD'), without leading '-'",
        ));
    }
    if let Some((left, right)) = raw.split_once("...") {
        if left.is_empty() || right.is_empty() {
            return Err(io::Error::other(
                "rev_range endpoints around '...' must not be empty",
            ));
        }
        let l = resolve_commit_ref(scope, sandbox, left, "rev_range start", cancel.clone()).await?;
        let r = resolve_commit_ref(scope, sandbox, right, "rev_range end", cancel).await?;
        return Ok(format!("{l}...{r}"));
    }
    if let Some((left, right)) = raw.split_once("..") {
        if left.is_empty() || right.is_empty() {
            return Err(io::Error::other(
                "rev_range endpoints around '..' must not be empty",
            ));
        }
        let l = resolve_commit_ref(scope, sandbox, left, "rev_range start", cancel.clone()).await?;
        let r = resolve_commit_ref(scope, sandbox, right, "rev_range end", cancel).await?;
        return Ok(format!("{l}..{r}"));
    }
    resolve_commit_ref(scope, sandbox, raw, "rev_range", cancel).await
}

fn validate_filter_text(raw: &str, label: &str) -> io::Result<()> {
    if raw.is_empty() || raw.len() > 1024 || raw.chars().any(char::is_control) {
        return Err(io::Error::other(format!(
            "{label} must be nonempty, <= 1024 chars, and contain no control characters"
        )));
    }
    Ok(())
}

fn clip_complete_lines(text: &str, budget: usize) -> (&str, bool) {
    if text.len() <= budget {
        return (text, false);
    }
    let mut end = budget;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let clipped = text[..end].rfind('\n').map_or(0, |at| at + 1);
    (&text[..clipped], true)
}

pub async fn log(
    sandbox: &SandboxPath,
    args: GitLogArgs,
    default_bytes: usize,
    redactor: &Redactor,
    cancel: CancellationToken,
) -> io::Result<(String, usize)> {
    let max_bytes = args.max_bytes.unwrap_or(default_bytes);
    validate_max_bytes(max_bytes, "git_log")?;
    let limit = args.limit.unwrap_or(DEFAULT_LOG_LIMIT);
    if !(1..=MAX_LOG_LIMIT).contains(&limit) {
        return Err(io::Error::other(format!(
            "git_log limit must be between 1 and {MAX_LOG_LIMIT}"
        )));
    }
    if let Some(author) = &args.author {
        validate_filter_text(author, "author")?;
    }
    if let Some(grep) = &args.grep {
        validate_filter_text(grep, "grep")?;
    }

    let scope = resolve_git_scope(sandbox, args.subpath.as_deref(), redactor, "git_log")?;
    let (pathspecs, no_scope_matches) =
        build_pathspecs(sandbox, &scope, args.paths.as_deref(), redactor, "git_log")?;
    if no_scope_matches {
        return Ok(("(no matching commits)\n".into(), 0));
    }

    let rev = match args.rev_range.as_deref() {
        Some(range) => Some(resolve_rev_range(&scope, sandbox, range, cancel.clone()).await?),
        None => None,
    };

    let mut command = git(&scope.cwd);
    command.args([
        "-c",
        "diff.external=",
        "log",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--date=short",
        "--pretty=format:%h %ad %an | %s",
    ]);
    command.arg(format!("--max-count={limit}"));
    if args.include_stat.unwrap_or(false) {
        command.args(["--stat", "--stat-width=120"]);
    }
    if let Some(author) = &args.author {
        command.arg(format!("--author={author}"));
    }
    if let Some(grep) = &args.grep {
        command.arg(format!("--grep={grep}"));
    }
    if let Some(rev) = &rev {
        command.arg(rev);
    }
    command.arg("--").args(&pathspecs);

    let result = run_with_capture(
        command,
        15_000,
        max_bytes.saturating_add(65_536),
        CaptureMode::Prefix,
        cancel,
    )
    .await?;

    if result.exit_code != Some(0) || result.timed_out || result.cancelled {
        if rev.is_none()
            && result.exit_code == Some(128)
            && crate::git_diff::resolve_git_head(&scope.cwd)
                .await
                .is_none()
        {
            let mut wt_cmd = git(&scope.cwd);
            wt_cmd.args(["rev-parse", "--is-inside-work-tree"]);
            if let Ok(wt) = run_with_capture(
                wt_cmd,
                3000,
                1024,
                CaptureMode::Prefix,
                CancellationToken::new(),
            )
            .await
                && wt.exit_code == Some(0)
                && wt.stdout.trim() == "true"
            {
                return Ok(("(no commits yet)\n".into(), 0));
            }
        }
        return Err(io::Error::other(format!(
            "git_log failed (exit={:?}, timed_out={}, cancelled={}): {}",
            result.exit_code,
            result.timed_out,
            result.cancelled,
            sanitize_host_paths(result.stderr.trim(), &scope, sandbox)
        )));
    }

    let raw = if result.stdout_truncated {
        result.stdout.rsplit_once('\n').map_or("", |(head, _)| head)
    } else {
        result.stdout.as_str()
    };
    let (body, redacted) = redactor.redact_counted(TextKind::Source, raw);
    let header = format!(
        "[GIT LOG] scope={} limit={} include_stat={}\n",
        scope.display_scope,
        limit,
        args.include_stat.unwrap_or(false)
    );
    if !result.stdout_truncated && header.len() + body.len() < max_bytes {
        if body.trim().is_empty() {
            return Ok((format!("{header}(no matching commits)\n"), redacted));
        }
        let trailing = if body.ends_with('\n') { "" } else { "\n" };
        return Ok((format!("{header}{body}{trailing}"), redacted));
    }

    let footer = format!(
        "\n[GIT_LOG_TRUNCATION]\n{}\n",
        json!({
            "truncated": true,
            "max_bytes": max_bytes,
            "hint": "narrow paths/subpath, reduce limit, or omit include_stat",
        })
    );
    let budget = max_bytes.saturating_sub(header.len() + footer.len());
    let (clipped, _) = clip_complete_lines(&body, budget);
    Ok((format!("{header}{clipped}{footer}"), redacted))
}

pub async fn show(
    sandbox: &SandboxPath,
    args: GitShowArgs,
    default_bytes: usize,
    redactor: &Redactor,
    cancel: CancellationToken,
) -> io::Result<(String, usize)> {
    let max_bytes = args.max_bytes.unwrap_or(default_bytes);
    validate_max_bytes(max_bytes, "git_show")?;
    let context = args.context_lines.unwrap_or(3);
    if context > 100 {
        return Err(io::Error::other(
            "git_show context_lines must not exceed 100",
        ));
    }

    let scope = resolve_git_scope(sandbox, args.subpath.as_deref(), redactor, "git_show")?;
    let (pathspecs, no_scope_matches) =
        build_pathspecs(sandbox, &scope, args.paths.as_deref(), redactor, "git_show")?;
    if no_scope_matches {
        return Ok(("(no matching paths in commit)\n".into(), 0));
    }

    let commit_sha =
        resolve_commit_ref(&scope, sandbox, &args.commit, "commit", cancel.clone()).await?;
    let stat_only = args.stat_only.unwrap_or(false);

    let mut command = git(&scope.cwd);
    command.args([
        "-c",
        "diff.external=",
        "show",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--no-renames",
        "--date=iso-strict",
        "--format=commit %H%nAuthor: %an <%ae>%nDate:   %ad%n%n%B",
    ]);
    if stat_only {
        command.args(["--stat", "--summary"]);
    } else {
        command.args(["--patch-with-stat", &format!("--unified={context}")]);
    }
    command.arg(&commit_sha).arg("--").args(&pathspecs);

    let result = run_with_capture(
        command,
        15_000,
        max_bytes.saturating_add(65_536),
        CaptureMode::Prefix,
        cancel,
    )
    .await?;

    if result.exit_code != Some(0) || result.timed_out || result.cancelled {
        return Err(io::Error::other(format!(
            "git_show failed (exit={:?}, timed_out={}, cancelled={}): {}",
            result.exit_code,
            result.timed_out,
            result.cancelled,
            sanitize_host_paths(result.stderr.trim(), &scope, sandbox)
        )));
    }

    let raw = if result.stdout_truncated {
        result.stdout.rsplit_once('\n').map_or("", |(head, _)| head)
    } else {
        result.stdout.as_str()
    };
    let visible = hide_sensitive_diffs(raw, &scope.cwd, redactor);
    let (body, redacted) = redactor.redact_diff(&visible);
    let header = format!(
        "[GIT SHOW] {} scope={} stat_only={stat_only}\n",
        &commit_sha[..12.min(commit_sha.len())],
        scope.display_scope
    );

    if !result.stdout_truncated && header.len() + body.len() < max_bytes {
        let trailing = if body.ends_with('\n') { "" } else { "\n" };
        return Ok((format!("{header}{body}{trailing}"), redacted));
    }

    let footer = format!(
        "\n[GIT_SHOW_TRUNCATION]\n{}\n",
        json!({
            "truncated": true,
            "commit": commit_sha,
            "max_bytes": max_bytes,
            "hint": "use stat_only=true or filter with paths/subpath",
        })
    );
    let budget = max_bytes.saturating_sub(header.len() + footer.len());
    let (clipped, _) = clip_complete_lines(&body, budget);
    Ok((format!("{header}{clipped}{footer}"), redacted))
}

fn parse_tz_offset(raw: &str) -> jiff::tz::Offset {
    let bytes = raw.as_bytes();
    if bytes.len() == 5
        && (bytes[0] == b'+' || bytes[0] == b'-')
        && let (Ok(hours), Ok(mins)) = (raw[1..3].parse::<i32>(), raw[3..5].parse::<i32>())
    {
        let sign = if bytes[0] == b'-' { -1 } else { 1 };
        let secs = sign * (hours * 3600 + mins * 60);
        if let Ok(offset) = jiff::tz::Offset::from_seconds(secs) {
            return offset;
        }
    }
    jiff::tz::Offset::UTC
}

fn format_blame_date(epoch: Option<i64>, tz: Option<&str>) -> String {
    let Some(secs) = epoch else {
        return "0000-00-00".to_owned();
    };
    let Ok(ts) = jiff::Timestamp::from_second(secs) else {
        return "0000-00-00".to_owned();
    };
    let offset = tz.map(parse_tz_offset).unwrap_or(jiff::tz::Offset::UTC);
    offset.to_datetime(ts).date().to_string()
}

fn parse_line_porcelain(raw: &str) -> Vec<String> {
    let mut rows = Vec::new();
    let mut sha = String::new();
    let mut final_line = String::new();
    let mut author = String::new();
    let mut author_time: Option<i64> = None;
    let mut author_tz: Option<String> = None;

    for line in raw.lines() {
        if let Some(content) = line.strip_prefix('\t') {
            let short = &sha[..8.min(sha.len())];
            let date = format_blame_date(author_time, author_tz.as_deref());
            let who = if author.is_empty() {
                "unknown"
            } else {
                &author
            };
            rows.push(format!("{short} {date} {who} L{final_line}: {content}"));
            sha.clear();
            final_line.clear();
            author.clear();
            author_time = None;
            author_tz = None;
            continue;
        }
        if sha.is_empty() {
            let mut parts = line.split_whitespace();
            if let (Some(h), Some(_orig), Some(fin)) = (parts.next(), parts.next(), parts.next()) {
                sha = h.to_owned();
                final_line = fin.to_owned();
            }
            continue;
        }
        if let Some(val) = line.strip_prefix("author ") {
            author = val.to_owned();
        } else if let Some(val) = line.strip_prefix("author-time ") {
            author_time = val.trim().parse::<i64>().ok();
        } else if let Some(val) = line.strip_prefix("author-tz ") {
            author_tz = Some(val.trim().to_owned());
        }
    }
    rows
}

pub async fn blame(
    sandbox: &SandboxPath,
    args: GitBlameArgs,
    default_bytes: usize,
    redactor: &Redactor,
    cancel: CancellationToken,
) -> io::Result<(String, usize)> {
    if args.start_line == 0 || args.end_line < args.start_line {
        return Err(io::Error::other(
            "git_blame requires 1-based start_line <= end_line",
        ));
    }
    let span = args.end_line - args.start_line + 1;
    if span > MAX_BLAME_LINES {
        return Err(io::Error::other(format!(
            "git_blame span ({span} lines) exceeds maximum of {MAX_BLAME_LINES} lines per call"
        )));
    }

    let scope = resolve_git_scope(sandbox, Some(&args.path), redactor, "git_blame")?;
    let Some(file_path) = scope.scope_file.as_deref() else {
        return Err(io::Error::other("git_blame target must be a regular file"));
    };
    let rel = file_path
        .strip_prefix(&scope.cwd)
        .map_err(io::Error::other)?
        .to_string_lossy()
        .replace('\\', "/");

    let rev_input = args.rev.as_deref().unwrap_or("HEAD");
    let commit_sha = resolve_commit_ref(&scope, sandbox, rev_input, "rev", cancel.clone()).await?;

    let mut command = git(&scope.cwd);
    command.args([
        "-c",
        "diff.external=",
        "blame",
        "--line-porcelain",
        "-L",
        &format!("{},{}", args.start_line, args.end_line),
        &commit_sha,
        "--",
        &rel,
    ]);

    let result = run_with_capture(
        command,
        15_000,
        default_bytes.saturating_add(65_536),
        CaptureMode::Prefix,
        cancel,
    )
    .await?;

    if result.exit_code != Some(0) || result.timed_out || result.cancelled {
        return Err(io::Error::other(format!(
            "git_blame failed (exit={:?}, timed_out={}, cancelled={}): {}",
            result.exit_code,
            result.timed_out,
            result.cancelled,
            sanitize_host_paths(result.stderr.trim(), &scope, sandbox)
        )));
    }

    let rows = parse_line_porcelain(&result.stdout);
    let header = format!(
        "[GIT BLAME] {} @ {} (L{}-L{})\n",
        scope.display_scope,
        &commit_sha[..12.min(commit_sha.len())],
        args.start_line,
        args.end_line
    );
    let body = if rows.is_empty() {
        "(no blame lines)\n".to_owned()
    } else {
        format!("{}\n", rows.join("\n"))
    };
    let (redacted_body, redacted) = redactor.redact_counted(TextKind::Source, &body);
    let text = truncate_utf8(
        &format!("{header}{redacted_body}"),
        default_bytes,
        "\n[TRUNCATED: git_blame exceeded response budget]",
    );
    Ok((text, redacted))
}
