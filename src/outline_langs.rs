//! Dependency-free, pure-Rust lexical outliners for Java, Go, and Python.
//!
//! Each extractor emits `crate::symbols::Symbol` entries with 1-based inclusive
//! line ranges (`lines: (start, end)`), omitted bodies, and stable signature/full
//! hashes so both `code_outline` and `git_diff` `[SYMBOL SUMMARY]` work uniformly.

use crate::symbols::{Symbol, hash};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokKind {
    Word,
    Sym(char),
    Other,
}

#[derive(Clone, Debug)]
struct Tok {
    kind: TokKind,
    start: usize,
    end: usize,
    line: usize,
    end_line: usize,
}

fn line_starts(source: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (idx, byte) in source.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn line_of(starts: &[usize], offset: usize) -> usize {
    starts.partition_point(|&start| start <= offset).max(1)
}

fn collapse_ws(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut pending_space = false;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            if !matches!(ch, ',' | ';' | ')' | ']') && !out.ends_with(['(', '[', '.', '@']) {
                out.push(' ');
            }
            pending_space = false;
        }
        out.push(ch);
    }
    out.trim().to_owned()
}

fn make_symbol(
    name: String,
    public: bool,
    lines: (usize, usize),
    display: String,
    overload: Option<[u8; 32]>,
    full_slice: &str,
) -> Symbol {
    Symbol {
        name,
        public,
        signature_hash: hash(&display),
        full_hash: hash(full_slice),
        display,
        lines,
        overload,
    }
}

fn lex_c_like(
    source: &str,
    starts: &[usize],
    go_backticks: bool,
    java_text_blocks: bool,
) -> Vec<Tok> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::new();
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        // Java """...""" text block
        if java_text_blocks
            && b == b'"'
            && i + 2 < len
            && bytes[i + 1] == b'"'
            && bytes[i + 2] == b'"'
        {
            let start = i;
            i += 3;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == b'"'
                    && i + 2 < len
                    && bytes[i + 1] == b'"'
                    && bytes[i + 2] == b'"'
                {
                    i += 3;
                    break;
                } else {
                    i += 1;
                }
            }
            tokens.push(Tok {
                kind: TokKind::Other,
                start,
                end: i,
                line: line_of(starts, start),
                end_line: line_of(starts, i.saturating_sub(1)),
            });
            continue;
        }
        // Go raw `...` string
        if go_backticks && b == b'`' {
            let start = i;
            i += 1;
            while i < len && bytes[i] != b'`' {
                i += 1;
            }
            if i < len {
                i += 1;
            }
            tokens.push(Tok {
                kind: TokKind::Other,
                start,
                end: i,
                line: line_of(starts, start),
                end_line: line_of(starts, i.saturating_sub(1)),
            });
            continue;
        }
        // Single/double quoted literal
        if b == b'"' || b == b'\'' {
            let quote = b;
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == quote {
                    i += 1;
                    break;
                } else if bytes[i] == b'\n' {
                    break;
                } else {
                    i += 1;
                }
            }
            tokens.push(Tok {
                kind: TokKind::Other,
                start,
                end: i,
                line: line_of(starts, start),
                end_line: line_of(starts, i.saturating_sub(1)),
            });
            continue;
        }
        // Identifier / keyword
        let rest = &source[i..];
        if let Some(ch) = rest.chars().next() {
            if ch == '_' || ch == '$' || ch.is_alphabetic() {
                let start = i;
                i += ch.len_utf8();
                while i < len {
                    let Some(next_ch) = source[i..].chars().next() else {
                        break;
                    };
                    if next_ch == '_' || next_ch == '$' || next_ch.is_alphanumeric() {
                        i += next_ch.len_utf8();
                    } else {
                        break;
                    }
                }
                tokens.push(Tok {
                    kind: TokKind::Word,
                    start,
                    end: i,
                    line: line_of(starts, start),
                    end_line: line_of(starts, i.saturating_sub(1)),
                });
                continue;
            }
            if ch.is_ascii_digit() {
                let start = i;
                i += 1;
                while i < len
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.'))
                {
                    i += 1;
                }
                tokens.push(Tok {
                    kind: TokKind::Other,
                    start,
                    end: i,
                    line: line_of(starts, start),
                    end_line: line_of(starts, i.saturating_sub(1)),
                });
                continue;
            }
            let start = i;
            i += ch.len_utf8();
            tokens.push(Tok {
                kind: TokKind::Sym(ch),
                start,
                end: i,
                line: line_of(starts, start),
                end_line: line_of(starts, i.saturating_sub(1)),
            });
            continue;
        }
        i += 1;
    }

    tokens
}

fn tok_text<'a>(source: &'a str, tok: &Tok) -> &'a str {
    &source[tok.start..tok.end]
}

fn find_matching(
    tokens: &[Tok],
    open_idx: usize,
    limit: usize,
    open: char,
    close: char,
) -> Option<usize> {
    if open_idx >= limit || tokens[open_idx].kind != TokKind::Sym(open) {
        return None;
    }
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().take(limit).skip(open_idx) {
        if tok.kind == TokKind::Sym(open) {
            depth += 1;
        } else if tok.kind == TokKind::Sym(close) {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn skip_balanced(tokens: &[Tok], idx: usize, limit: usize) -> usize {
    if idx >= limit {
        return idx;
    }
    match tokens[idx].kind {
        TokKind::Sym('(') => find_matching(tokens, idx, limit, '(', ')').map_or(idx + 1, |e| e + 1),
        TokKind::Sym('[') => find_matching(tokens, idx, limit, '[', ']').map_or(idx + 1, |e| e + 1),
        TokKind::Sym('{') => find_matching(tokens, idx, limit, '{', '}').map_or(idx + 1, |e| e + 1),
        TokKind::Sym('<') => find_matching(tokens, idx, limit, '<', '>').map_or(idx + 1, |e| e + 1),
        _ => idx + 1,
    }
}

fn is_java_modifier(word: &str) -> bool {
    matches!(
        word,
        "public"
            | "protected"
            | "private"
            | "static"
            | "final"
            | "abstract"
            | "default"
            | "sealed"
            | "non-sealed"
            | "synchronized"
            | "native"
            | "strictfp"
            | "transient"
            | "volatile"
    )
}

fn is_java_control_keyword(word: &str) -> bool {
    matches!(
        word,
        "if" | "for"
            | "while"
            | "switch"
            | "catch"
            | "try"
            | "synchronized"
            | "return"
            | "throw"
            | "new"
            | "else"
            | "do"
            | "assert"
    )
}

fn skip_java_annotations(source: &str, tokens: &[Tok], mut idx: usize, limit: usize) -> usize {
    while idx < limit {
        if tokens[idx].kind != TokKind::Sym('@') {
            break;
        }
        // `@interface` is an annotation type declaration, not an applied annotation.
        if idx + 1 < limit
            && tokens[idx + 1].kind == TokKind::Word
            && tok_text(source, &tokens[idx + 1]) == "interface"
        {
            break;
        }
        idx += 1;
        while idx < limit && tokens[idx].kind == TokKind::Word {
            idx += 1;
            if idx < limit && tokens[idx].kind == TokKind::Sym('.') {
                idx += 1;
            } else {
                break;
            }
        }
        if idx < limit && tokens[idx].kind == TokKind::Sym('(') {
            idx = skip_balanced(tokens, idx, limit);
        }
    }
    idx
}

fn skip_java_enum_constants(tokens: &[Tok], mut idx: usize, limit: usize) -> usize {
    while idx < limit {
        match tokens[idx].kind {
            TokKind::Sym(';') => return idx + 1,
            TokKind::Sym('(') | TokKind::Sym('{') | TokKind::Sym('[') => {
                idx = skip_balanced(tokens, idx, limit);
            }
            _ => idx += 1,
        }
    }
    limit
}

struct JavaScope<'a> {
    prefix: &'a str,
    in_interface: bool,
    is_enum: bool,
}

fn java_walk(
    source: &str,
    tokens: &[Tok],
    range: std::ops::Range<usize>,
    scope: JavaScope<'_>,
    out: &mut Vec<Symbol>,
) {
    let limit = range.end;
    let mut i = if scope.is_enum {
        skip_java_enum_constants(tokens, range.start, limit)
    } else {
        range.start
    };

    while i < limit {
        if tokens[i].kind == TokKind::Sym(';') {
            i += 1;
            continue;
        }
        let ann_start = i;
        i = skip_java_annotations(source, tokens, i, limit);
        if i >= limit {
            break;
        }

        // Top-level package/import statements
        if scope.prefix.is_empty()
            && tokens[i].kind == TokKind::Word
            && matches!(tok_text(source, &tokens[i]), "package" | "import")
        {
            while i < limit && tokens[i].kind != TokKind::Sym(';') {
                i += 1;
            }
            i = (i + 1).min(limit);
            continue;
        }

        // Collect modifiers
        let mod_start = i;
        let mut is_public = scope.in_interface;
        while i < limit && tokens[i].kind == TokKind::Word {
            let word = tok_text(source, &tokens[i]);
            if word == "non"
                && i + 2 < limit
                && tokens[i + 1].kind == TokKind::Sym('-')
                && tokens[i + 2].kind == TokKind::Word
                && tok_text(source, &tokens[i + 2]) == "sealed"
            {
                i += 3;
                continue;
            }
            if !is_java_modifier(word) {
                break;
            }
            if word == "public" {
                is_public = true;
            }
            i += 1;
        }
        if i >= limit {
            break;
        }

        // Initializer block (`static { ... }` or `{ ... }`)
        if tokens[i].kind == TokKind::Sym('{') {
            i = skip_balanced(tokens, i, limit);
            continue;
        }

        // Type declaration (`class` / `interface` / `enum` / `record` / `@interface`)
        let is_at_interface = tokens[i].kind == TokKind::Sym('@')
            && i + 1 < limit
            && tokens[i + 1].kind == TokKind::Word
            && tok_text(source, &tokens[i + 1]) == "interface";
        let type_kw = if is_at_interface {
            Some((i, i + 1))
        } else if tokens[i].kind == TokKind::Word
            && matches!(
                tok_text(source, &tokens[i]),
                "class" | "interface" | "enum" | "record"
            )
        {
            Some((i, i))
        } else {
            None
        };

        if let Some((kw_tok, name_base)) = type_kw {
            let kind_word = if is_at_interface {
                "@interface"
            } else {
                tok_text(source, &tokens[kw_tok])
            };
            let name_idx = name_base + 1;
            if name_idx < limit && tokens[name_idx].kind == TokKind::Word {
                let type_name = tok_text(source, &tokens[name_idx]).to_owned();
                let mut scan = name_idx + 1;
                while scan < limit
                    && !matches!(tokens[scan].kind, TokKind::Sym('{') | TokKind::Sym(';'))
                {
                    scan = skip_balanced(tokens, scan, limit);
                }
                if scan < limit && tokens[scan].kind == TokKind::Sym('{') {
                    let close_brace =
                        find_matching(tokens, scan, limit, '{', '}').unwrap_or(limit - 1);
                    let header_start_byte = tokens[mod_start].start;
                    let header_end_byte = tokens[scan].start;
                    let display = collapse_ws(&source[header_start_byte..header_end_byte]);
                    let slice_start_byte = if ann_start < mod_start {
                        tokens[ann_start].start
                    } else {
                        header_start_byte
                    };
                    let full_slice = &source[slice_start_byte..tokens[close_brace].end];
                    let qualified = if scope.prefix.is_empty() {
                        type_name
                    } else {
                        format!("{}.{type_name}", scope.prefix)
                    };
                    let start_line = if ann_start < mod_start {
                        tokens[ann_start].line
                    } else {
                        tokens[kw_tok].line
                    };
                    let end_line = tokens[close_brace].end_line;
                    out.push(make_symbol(
                        qualified.clone(),
                        is_public,
                        (start_line, end_line),
                        display,
                        None,
                        full_slice,
                    ));
                    java_walk(
                        source,
                        tokens,
                        (scan + 1)..close_brace,
                        JavaScope {
                            prefix: &qualified,
                            in_interface: kind_word == "interface" || kind_word == "@interface",
                            is_enum: kind_word == "enum",
                        },
                        out,
                    );
                    i = close_brace + 1;
                    continue;
                }
            }
        }

        // Method, constructor, or field declaration
        let header_start_idx = mod_start;
        let mut scan = i;
        let mut paren_pair: Option<(usize, usize)> = None;
        let mut saw_assign = false;
        let mut body_brace: Option<usize> = None;
        let mut semi_idx: Option<usize> = None;

        while scan < limit {
            match tokens[scan].kind {
                TokKind::Sym('=') => {
                    saw_assign = true;
                    scan += 1;
                }
                TokKind::Sym('(') if !saw_assign && paren_pair.is_none() => {
                    if let Some(close_p) = find_matching(tokens, scan, limit, '(', ')') {
                        paren_pair = Some((scan, close_p));
                        scan = close_p + 1;
                    } else {
                        scan += 1;
                    }
                }
                TokKind::Sym('{') => {
                    body_brace = Some(scan);
                    break;
                }
                TokKind::Sym(';') => {
                    semi_idx = Some(scan);
                    break;
                }
                TokKind::Sym('<') | TokKind::Sym('[') => {
                    scan = skip_balanced(tokens, scan, limit);
                }
                _ => scan += 1,
            }
        }

        if let Some((open_p, close_p)) = paren_pair
            && !saw_assign
            && open_p > header_start_idx
            && tokens[open_p - 1].kind == TokKind::Word
        {
            let method_name = tok_text(source, &tokens[open_p - 1]);
            if !is_java_control_keyword(method_name) {
                let name_tok = &tokens[open_p - 1];
                let qualified = if scope.prefix.is_empty() {
                    method_name.to_owned()
                } else {
                    format!("{}.{method_name}", scope.prefix)
                };
                let overload_sig = collapse_ws(&source[tokens[open_p].start..tokens[close_p].end]);
                let overload = Some(hash(overload_sig));
                let start_line = if ann_start < mod_start {
                    tokens[ann_start].line
                } else {
                    name_tok.line
                };
                let slice_start_byte = if ann_start < mod_start {
                    tokens[ann_start].start
                } else {
                    tokens[header_start_idx].start
                };

                if let Some(brace_idx) = body_brace {
                    let close_brace =
                        find_matching(tokens, brace_idx, limit, '{', '}').unwrap_or(limit - 1);
                    let display = collapse_ws(
                        &source[tokens[header_start_idx].start..tokens[brace_idx].start],
                    );
                    let full_slice = &source[slice_start_byte..tokens[close_brace].end];
                    out.push(make_symbol(
                        qualified,
                        is_public,
                        (start_line, tokens[close_brace].end_line),
                        display,
                        overload,
                        full_slice,
                    ));
                    i = close_brace + 1;
                    continue;
                } else if let Some(s_idx) = semi_idx {
                    let display =
                        collapse_ws(&source[tokens[header_start_idx].start..tokens[s_idx].start]);
                    let full_slice = &source[slice_start_byte..tokens[s_idx].end];
                    out.push(make_symbol(
                        qualified,
                        is_public,
                        (start_line, tokens[s_idx].end_line),
                        display,
                        overload,
                        full_slice,
                    ));
                    i = s_idx + 1;
                    continue;
                }
            }
        }

        // Advance past field or incomplete statement
        if let Some(brace_idx) = body_brace {
            i = skip_balanced(tokens, brace_idx, limit);
        } else if let Some(s_idx) = semi_idx {
            i = s_idx + 1;
        } else {
            i = (scan + 1).min(limit);
        }
    }
}

/// Extract top-level and nested Java class/interface/enum/record/method declarations.
#[must_use]
pub(crate) fn java_symbols(source: &str) -> Vec<Symbol> {
    let starts = line_starts(source);
    let tokens = lex_c_like(source, &starts, false, true);
    let mut out = Vec::new();
    java_walk(
        source,
        &tokens,
        0..tokens.len(),
        JavaScope {
            prefix: "",
            in_interface: false,
            is_enum: false,
        },
        &mut out,
    );
    out
}

fn go_is_exported(name: &str) -> bool {
    name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
}

fn go_receiver_type(source: &str, tokens: &[Tok], open_p: usize, close_p: usize) -> String {
    let mut last_word = None;
    for tok in &tokens[(open_p + 1)..close_p] {
        if tok.kind == TokKind::Word {
            last_word = Some(tok_text(source, tok));
        }
    }
    last_word.unwrap_or("").to_owned()
}

fn go_spec_end(tokens: &[Tok], start: usize, limit: usize) -> usize {
    let mut i = start;
    while i < limit {
        if tokens[i].kind == TokKind::Sym(';') {
            return i;
        }
        if i > start && tokens[i].line > tokens[i - 1].end_line {
            return i;
        }
        match tokens[i].kind {
            TokKind::Sym('(') | TokKind::Sym('[') | TokKind::Sym('{') => {
                i = skip_balanced(tokens, i, limit);
            }
            _ => i += 1,
        }
    }
    limit
}

fn go_parse_type_spec(
    source: &str,
    tokens: &[Tok],
    type_kw_start: usize,
    spec_start: usize,
    limit: usize,
    out: &mut Vec<Symbol>,
) -> usize {
    if spec_start >= limit || tokens[spec_start].kind != TokKind::Word {
        return (spec_start + 1).min(limit);
    }
    let in_type_group = type_kw_start == spec_start;
    let name = tok_text(source, &tokens[spec_start]).to_owned();
    let start_line = tokens[spec_start].line;
    let mut scan = spec_start + 1;
    // Skip Go generics `[T any]`
    if scan < limit && tokens[scan].kind == TokKind::Sym('[') {
        scan = skip_balanced(tokens, scan, limit);
    }
    // Skip optional `=` for type aliases
    if scan < limit && tokens[scan].kind == TokKind::Sym('=') {
        scan += 1;
    }

    if scan < limit
        && tokens[scan].kind == TokKind::Word
        && matches!(tok_text(source, &tokens[scan]), "struct" | "interface")
        && scan + 1 < limit
        && tokens[scan + 1].kind == TokKind::Sym('{')
    {
        let brace_idx = scan + 1;
        let close_brace = find_matching(tokens, brace_idx, limit, '{', '}').unwrap_or(limit - 1);
        let display = collapse_ws(&source[tokens[type_kw_start].start..tokens[brace_idx].start]);
        let display = if in_type_group && !display.starts_with("type ") {
            format!("type {display}")
        } else {
            display
        };
        let full_slice = &source[tokens[type_kw_start].start..tokens[close_brace].end];
        out.push(make_symbol(
            name.clone(),
            go_is_exported(&name),
            (start_line, tokens[close_brace].end_line),
            display,
            None,
            full_slice,
        ));
        let next = close_brace + 1;
        return if next < limit && tokens[next].kind == TokKind::Sym(';') {
            next + 1
        } else {
            next
        };
    }

    let end_idx = go_spec_end(tokens, scan, limit);
    let end_tok_idx = end_idx.saturating_sub(1).max(spec_start);
    let raw_display = collapse_ws(&source[tokens[type_kw_start].start..tokens[end_tok_idx].end]);
    let display = if in_type_group && !raw_display.starts_with("type ") {
        format!("type {raw_display}")
    } else {
        raw_display
    };
    let full_slice = &source[tokens[type_kw_start].start..tokens[end_tok_idx].end];
    out.push(make_symbol(
        name.clone(),
        go_is_exported(&name),
        (start_line, tokens[end_tok_idx].end_line),
        display,
        None,
        full_slice,
    ));
    if end_idx < limit && tokens[end_idx].kind == TokKind::Sym(';') {
        end_idx + 1
    } else {
        end_idx
    }
}

/// Extract top-level Go `type`, `func`, and method declarations.
#[must_use]
pub(crate) fn go_symbols(source: &str) -> Vec<Symbol> {
    let starts = line_starts(source);
    let tokens = lex_c_like(source, &starts, true, false);
    let limit = tokens.len();
    let mut out = Vec::new();
    let mut i = 0;

    while i < limit {
        if tokens[i].kind != TokKind::Word {
            i = skip_balanced(&tokens, i, limit);
            continue;
        }
        let word = tok_text(source, &tokens[i]);
        match word {
            "func" => {
                let func_start = i;
                let start_line = tokens[i].line;
                let mut scan = i + 1;
                let mut receiver = None;
                if scan < limit && tokens[scan].kind == TokKind::Sym('(') {
                    if let Some(close_p) = find_matching(&tokens, scan, limit, '(', ')') {
                        receiver = Some(go_receiver_type(source, &tokens, scan, close_p));
                        scan = close_p + 1;
                    } else {
                        i += 1;
                        continue;
                    }
                }
                if scan >= limit || tokens[scan].kind != TokKind::Word {
                    i += 1;
                    continue;
                }
                let fn_name = tok_text(source, &tokens[scan]).to_owned();
                let symbol_name = match receiver {
                    Some(recv) if !recv.is_empty() => format!("{recv}.{fn_name}"),
                    _ => fn_name.clone(),
                };
                scan += 1;
                let mut body_brace: Option<usize> = None;
                while scan < limit {
                    match tokens[scan].kind {
                        TokKind::Sym('{') => {
                            body_brace = Some(scan);
                            break;
                        }
                        TokKind::Sym('(') | TokKind::Sym('[') => {
                            scan = skip_balanced(&tokens, scan, limit);
                        }
                        TokKind::Sym(';') => break,
                        TokKind::Word
                            if scan > i
                                && tokens[scan].line > tokens[scan - 1].end_line
                                && matches!(
                                    tok_text(source, &tokens[scan]),
                                    "func" | "type" | "var" | "const" | "import"
                                ) =>
                        {
                            break;
                        }
                        _ => scan += 1,
                    }
                }
                if let Some(brace_idx) = body_brace {
                    let close_brace =
                        find_matching(&tokens, brace_idx, limit, '{', '}').unwrap_or(limit - 1);
                    let display =
                        collapse_ws(&source[tokens[func_start].start..tokens[brace_idx].start]);
                    let full_slice = &source[tokens[func_start].start..tokens[close_brace].end];
                    out.push(make_symbol(
                        symbol_name,
                        go_is_exported(&fn_name),
                        (start_line, tokens[close_brace].end_line),
                        display,
                        None,
                        full_slice,
                    ));
                    i = close_brace + 1;
                } else {
                    let end_tok = scan.saturating_sub(1).max(func_start);
                    let display =
                        collapse_ws(&source[tokens[func_start].start..tokens[end_tok].end]);
                    let full_slice = &source[tokens[func_start].start..tokens[end_tok].end];
                    out.push(make_symbol(
                        symbol_name,
                        go_is_exported(&fn_name),
                        (start_line, tokens[end_tok].end_line),
                        display,
                        None,
                        full_slice,
                    ));
                    i = if scan < limit && tokens[scan].kind == TokKind::Sym(';') {
                        scan + 1
                    } else {
                        scan
                    };
                }
            }
            "type" => {
                if i + 1 < limit && tokens[i + 1].kind == TokKind::Sym('(') {
                    let open_p = i + 1;
                    let close_p =
                        find_matching(&tokens, open_p, limit, '(', ')').unwrap_or(limit - 1);
                    let mut cur = open_p + 1;
                    while cur < close_p {
                        if tokens[cur].kind == TokKind::Sym(';') {
                            cur += 1;
                            continue;
                        }
                        cur = go_parse_type_spec(source, &tokens, cur, cur, close_p, &mut out);
                    }
                    i = close_p + 1;
                } else {
                    i = go_parse_type_spec(source, &tokens, i, i + 1, limit, &mut out);
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PyKind {
    Class,
    Func,
}

struct PyBlock {
    indent: usize,
    kind: PyKind,
    symbol_idx: Option<usize>,
    header_start_line: usize,
    last_code_line: usize,
}

fn py_leading_indent(line: &str) -> usize {
    let mut indent = 0usize;
    for ch in line.chars() {
        match ch {
            ' ' => indent += 1,
            '\t' => indent += 4,
            _ => break,
        }
    }
    indent
}

fn py_scan_line(
    line: &str,
    in_triple: &mut Option<&'static str>,
    bracket_depth: &mut usize,
) -> (String, bool) {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut code = String::new();
    let mut i = 0;

    while i < len {
        if let Some(delim) = *in_triple {
            if line[i..].starts_with(delim) {
                code.push_str(delim);
                i += 3;
                *in_triple = None;
            } else if bytes[i] == b'\\' && i + 1 < len {
                let ch_len = line[i + 1..].chars().next().map_or(1, char::len_utf8);
                code.push_str(&line[i..i + 1 + ch_len]);
                i += 1 + ch_len;
            } else {
                let ch = line[i..].chars().next().unwrap();
                code.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }

        if bytes[i] == b'#' {
            break;
        }
        if line[i..].starts_with("\"\"\"") {
            *in_triple = Some("\"\"\"");
            code.push_str("\"\"\"");
            i += 3;
            continue;
        }
        if line[i..].starts_with("'''") {
            *in_triple = Some("'''");
            code.push_str("'''");
            i += 3;
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    let ch_len = line[i + 1..].chars().next().map_or(1, char::len_utf8);
                    i += 1 + ch_len;
                } else if bytes[i] == quote {
                    i += 1;
                    break;
                } else {
                    i += line[i..].chars().next().map_or(1, char::len_utf8);
                }
            }
            code.push_str(&line[start..i]);
            continue;
        }
        let ch = line[i..].chars().next().unwrap();
        match ch {
            '(' | '[' | '{' => *bracket_depth += 1,
            ')' | ']' | '}' => *bracket_depth = bracket_depth.saturating_sub(1),
            _ => {}
        }
        code.push(ch);
        i += ch.len_utf8();
    }

    let trimmed = code.trim().to_owned();
    (trimmed, in_triple.is_some())
}

fn py_extract_ident(rest: &str) -> Option<&str> {
    let mut end = 0;
    for (idx, ch) in rest.char_indices() {
        if idx == 0 {
            if !(ch == '_' || ch.is_alphabetic()) {
                return None;
            }
        } else if !(ch == '_' || ch.is_alphanumeric()) {
            break;
        }
        end = idx + ch.len_utf8();
    }
    (end > 0).then(|| &rest[..end])
}

fn py_header_signature(raw: &str) -> String {
    // Strip trailing `:` (or `: body` on single-line definitions) at top bracket depth.
    let bytes = raw.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = 0;
    let mut cut = raw.len();
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b':' if depth == 0 => {
                cut = i;
                break;
            }
            _ => {}
        }
        i += 1;
    }
    collapse_ws(&raw[..cut])
}

fn py_close_blocks(
    stack: &mut Vec<PyBlock>,
    up_to_indent: usize,
    symbols: &mut [Symbol],
    line_slices: &[&str],
) {
    while let Some(top) = stack.last() {
        if top.indent < up_to_indent {
            break;
        }
        let block = stack.pop().unwrap();
        if let Some(idx) = block.symbol_idx {
            let start = block.header_start_line.max(1);
            let end = block.last_code_line.max(start);
            symbols[idx].lines.1 = end;
            let slice_start = start.saturating_sub(1);
            let slice_end = end.min(line_slices.len());
            if slice_start < slice_end {
                let full_text = line_slices[slice_start..slice_end].join("\n");
                symbols[idx].full_hash = hash(full_text);
            }
        }
    }
}

/// Extract Python `class`, `def`, and `async def` outlines (preserving decorator start lines).
#[must_use]
pub(crate) fn python_symbols(source: &str) -> Vec<Symbol> {
    let raw_lines: Vec<&str> = source.lines().collect();
    if raw_lines.is_empty() {
        return Vec::new();
    }

    let mut symbols = Vec::new();
    let mut stack: Vec<PyBlock> = Vec::new();
    let mut in_triple: Option<&'static str> = None;
    let mut bracket_depth = 0usize;
    let mut pending_decorators: Vec<(usize, usize)> = Vec::new(); // (line_num, indent)
    let mut idx = 0usize;

    while idx < raw_lines.len() {
        let line_num = idx + 1;
        let line = raw_lines[idx];
        let was_in_triple = in_triple.is_some();
        let was_bracketed = bracket_depth > 0;
        let (code, _) = py_scan_line(line, &mut in_triple, &mut bracket_depth);

        if was_in_triple || was_bracketed {
            for block in &mut stack {
                if !code.is_empty() {
                    block.last_code_line = line_num;
                }
            }
            idx += 1;
            continue;
        }

        if code.is_empty() {
            idx += 1;
            continue;
        }

        let indent = py_leading_indent(line);

        // Close blocks that have ended before updating last_code_line for remaining parents.
        py_close_blocks(&mut stack, indent, &mut symbols, &raw_lines);
        for block in &mut stack {
            block.last_code_line = line_num;
        }

        // Decorator line
        if code.starts_with('@') {
            if let Some((_, dec_indent)) = pending_decorators.first().copied()
                && dec_indent != indent
            {
                pending_decorators.clear();
            }
            pending_decorators.push((line_num, indent));
            while bracket_depth > 0 && idx + 1 < raw_lines.len() {
                idx += 1;
                let (cont, _) = py_scan_line(raw_lines[idx], &mut in_triple, &mut bracket_depth);
                for block in &mut stack {
                    if !cont.is_empty() {
                        block.last_code_line = idx + 1;
                    }
                }
            }
            idx += 1;
            continue;
        }

        let decl = if let Some(rest) = code.strip_prefix("class ") {
            py_extract_ident(rest.trim_start()).map(|name| (PyKind::Class, name.to_owned()))
        } else if let Some(rest) = code.strip_prefix("def ") {
            py_extract_ident(rest.trim_start()).map(|name| (PyKind::Func, name.to_owned()))
        } else if let Some(rest) = code.strip_prefix("async ") {
            rest.trim_start()
                .strip_prefix("def ")
                .and_then(|after| py_extract_ident(after.trim_start()))
                .map(|name| (PyKind::Func, name.to_owned()))
        } else {
            None
        };

        let Some((kind, raw_name)) = decl else {
            pending_decorators.clear();
            idx += 1;
            continue;
        };

        // Gather multi-line signature if `(...)` is still open
        let mut header_raw = code.clone();
        let mut header_end_line = line_num;
        while bracket_depth > 0 && idx + 1 < raw_lines.len() {
            idx += 1;
            header_end_line = idx + 1;
            let (cont, _) = py_scan_line(raw_lines[idx], &mut in_triple, &mut bracket_depth);
            if !cont.is_empty() {
                header_raw.push(' ');
                header_raw.push_str(&cont);
                for block in &mut stack {
                    block.last_code_line = header_end_line;
                }
            }
        }

        let dec_start = pending_decorators
            .first()
            .filter(|(_, d_indent)| *d_indent == indent)
            .map(|(d_line, _)| *d_line);
        pending_decorators.clear();
        let start_line = dec_start.unwrap_or(line_num);

        // Skip nested definitions inside function bodies.
        let inside_func = stack.iter().any(|b| b.kind == PyKind::Func);
        let symbol_idx = if inside_func {
            None
        } else {
            let class_prefix = stack
                .iter()
                .rev()
                .find(|b| b.kind == PyKind::Class)
                .and_then(|b| b.symbol_idx)
                .map(|s_idx| symbols[s_idx].name.clone());
            let qualified = match class_prefix {
                Some(prefix) => format!("{prefix}.{raw_name}"),
                None => raw_name.clone(),
            };
            let display = py_header_signature(&header_raw);
            let public = !raw_name.starts_with('_');
            let new_idx = symbols.len();
            symbols.push(make_symbol(
                qualified,
                public,
                (start_line, header_end_line),
                display,
                None,
                &header_raw,
            ));
            Some(new_idx)
        };

        stack.push(PyBlock {
            indent,
            kind,
            symbol_idx,
            header_start_line: start_line,
            last_code_line: header_end_line,
        });
        idx += 1;
    }

    py_close_blocks(&mut stack, 0, &mut symbols, &raw_lines);
    symbols
}
