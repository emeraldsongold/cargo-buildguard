//! Inline source suppression directives.
use crate::model::Finding;
use std::collections::HashMap;

#[derive(Debug)]
struct Directive<'a> {
    line: usize,
    next_line: bool,
    ids: Vec<&'a str>,
    reason: Option<&'a str>,
}

/// Apply source directives without rereading the source file.
pub fn apply_source(source: &str, findings: &mut [Finding]) {
    let mut directives = HashMap::<usize, Vec<Directive<'_>>>::new();
    for (line, comment) in line_comments(source) {
        if let Some(directive) = parse_comment(comment, line) {
            let target = if directive.next_line {
                directive.line + 1
            } else {
                directive.line
            };
            directives.entry(target).or_default().push(directive);
        }
    }
    for finding in findings {
        if let Some(directive) = directives
            .get(&finding.location.line)
            .and_then(|directives| {
                directives.iter().find(|directive| {
                    directive
                        .ids
                        .iter()
                        .any(|id| *id == "*" || id.eq_ignore_ascii_case(&finding.rule_id))
                })
            })
        {
            finding.suppressed = true;
            finding.suppression_reason = Some(directive.reason.map_or_else(
                || "inline suppression".into(),
                |reason| format!("inline: {reason}"),
            ));
        }
    }
}

fn parse_comment(comment: &str, line_number: usize) -> Option<Directive<'_>> {
    let body = comment.trim_start().strip_prefix("//")?.trim();
    let (next_line, rest) = if let Some(rest) = body.strip_prefix("buildguard:ignore-next-line") {
        (true, rest)
    } else {
        (false, body.strip_prefix("buildguard:ignore")?)
    };
    if !rest.is_empty() && !rest.chars().next().is_some_and(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim_start();
    if !rest.is_empty() && !rest.starts_with(['*', 'B', 'b']) {
        return None;
    }
    let (ids, reason) = rest.split_once("--").map_or((rest, None), |(ids, reason)| {
        (ids.trim(), Some(reason.trim()))
    });
    let ids = ids
        .split(',')
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .collect::<Vec<_>>();
    if ids.is_empty() || ids.iter().any(|id| *id != "*" && !valid_rule_id(id)) {
        return None;
    }
    Some(Directive {
        line: line_number,
        next_line,
        ids,
        reason: reason.filter(|reason| !reason.is_empty()),
    })
}

fn valid_rule_id(value: &str) -> bool {
    let value = value.to_ascii_uppercase();
    value.len() == 5
        && value.starts_with("BG")
        && value[2..].bytes().all(|byte| byte.is_ascii_digit())
}

/// Find actual line comments while skipping strings and nested block comments.
fn line_comments(source: &str) -> Vec<(usize, &str)> {
    let bytes = source.as_bytes();
    let mut comments = Vec::new();
    let mut i = 0;
    let mut line = 1;
    let mut block_depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    let mut raw_hashes: Option<usize> = None;
    while i < bytes.len() {
        if let Some(hashes) = raw_hashes {
            if bytes[i] == b'"'
                && bytes
                    .get(i + 1..i + 1 + hashes)
                    .is_some_and(|tail| tail.iter().all(|b| *b == b'#'))
            {
                raw_hashes = None;
                i += hashes + 1;
            } else {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            continue;
        }
        if block_depth > 0 {
            if bytes.get(i..i + 2) == Some(b"/*") {
                block_depth += 1;
                i += 2;
            } else if bytes.get(i..i + 2) == Some(b"*/") {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            continue;
        }
        if quoted {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                quoted = false;
            }
            if bytes[i] == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        if bytes.get(i..i + 2) == Some(b"//") {
            let start = i;
            let comment_line = line;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            comments.push((comment_line, &source[start..i]));
            continue;
        }
        if bytes.get(i..i + 2) == Some(b"/*") {
            block_depth = 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'r' {
            let mut cursor = i + 1;
            while bytes.get(cursor) == Some(&b'#') {
                cursor += 1;
            }
            if bytes.get(cursor) == Some(&b'"') {
                raw_hashes = Some(cursor - i - 1);
                i = cursor + 1;
                continue;
            }
        }
        if bytes[i] == b'"' {
            quoted = true;
        }
        if bytes[i] == b'\n' {
            line += 1;
        }
        i += 1;
    }
    comments
}
