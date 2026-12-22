//! Embedded shell/script commands declared by Unix execution-host formats:
//! crontabs, systemd unit files (`Exec*`), and Freedesktop Desktop Entries
//! (`Exec=`). Each extracted command is emitted as an [`Origin::Script`] unit
//! so downstream analyzers parse it with its real interpreter grammar while
//! pooling its findings into the host file.

use super::{EmbeddedSource, Origin, ScriptScope};
use crate::FileType;
use crate::fileid::heuristics::{is_cron_field, is_crontab_env_line, looks_like_crontab};
use crate::formats::systemd::{normalize_systemd_key, split_systemd_items};
use std::borrow::Cow;

const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_UNITS: usize = 64;

/// Common system-crontab usernames that are unambiguous in `/etc/crontab` and
/// `/etc/cron.d/*` drop-ins even when followed by an unfamiliar command name.
const SYSTEM_CRON_USERS: &[&str] = &[
    "root",
    "nobody",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "gnats",
    "syslog",
    "systemd-network",
    "systemd-resolve",
    "messagebus",
    "sshd",
    "postgres",
    "mysql",
    "redis",
    "nginx",
    "apache",
    "httpd",
    "ubuntu",
    "ec2-user",
    "admin",
    "alpine",
    "centos",
    "debian",
    "fedora",
    "docker",
    "git",
    "ftp",
    "postfix",
    "dovecot",
    "cron",
    "operator",
    "adm",
    "wheel",
    "staff",
    "nogroup",
    "tomcat",
    "jenkins",
    "gitlab-runner",
    "runner",
    "node",
    "app",
    "user",
    "deploy",
    "service",
];

/// Common shell commands / wrappers that should never be mistaken for a
/// system-crontab username field.
const SHELL_COMMANDS: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "ksh",
    "ash",
    "csh",
    "tcsh",
    "fish",
    "env",
    "nice",
    "ionice",
    "timeout",
    "nohup",
    "setsid",
    "flock",
    "sudo",
    "su",
    "exec",
    "eval",
    "cd",
    "echo",
    "printf",
    "test",
    "mkdir",
    "rm",
    "cp",
    "mv",
    "chmod",
    "chown",
    "cat",
    "tee",
    "curl",
    "wget",
    "fetch",
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "php",
    "node",
    "nodejs",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "ssh",
    "scp",
    "rsync",
    "find",
    "tar",
    "gzip",
    "dd",
    "kill",
    "pkill",
    "killall",
    "pgrep",
    "id",
    "whoami",
    "uname",
    "hostname",
    "run-parts",
    "true",
    "false",
    "if",
    "for",
    "while",
    "export",
    "unset",
    "sleep",
    "touch",
    "ln",
    "grep",
    "awk",
    "sed",
    "base64",
    "openssl",
    "systemctl",
    "service",
    "iptables",
    "ufw",
    "crontab",
    "logrotate",
    "certbot",
    "docker",
    "podman",
    "kubectl",
    "git",
    "make",
];

/// Extract the shell command column from each schedule line of a standalone
/// Unix crontab file (`/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/*`).
pub(crate) fn crontab(bytes: &[u8]) -> Vec<EmbeddedSource<'_>> {
    if bytes.len() > MAX_BYTES || !looks_like_crontab(bytes) {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut offset = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line_start = offset;
        offset += raw_line.len();
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || is_crontab_env_line(trimmed) {
            continue;
        }
        let leading_ws = line.len() - trimmed.len();
        if let Some((cmd_rel, cmd)) = crontab_command_part(trimmed) {
            let cmd = cmd.trim_end();
            if cmd.is_empty() {
                continue;
            }
            let idx = out.len();
            out.push(EmbeddedSource {
                pointer: format!("/crontab/jobs/{idx}/command"),
                source: Cow::Borrowed(cmd),
                file_type: Some(FileType::Shell),
                origin: Origin::Script {
                    offset: line_start + leading_ws + cmd_rel,
                    scope: ScriptScope::Classic,
                    aligned: true,
                },
            });
            if out.len() >= MAX_UNITS {
                break;
            }
        }
    }
    out
}

/// Given a trimmed crontab schedule line, return `(byte_offset, command_slice)`
/// past the schedule (5 fields or `@macro`) and optional system-crontab user
/// column.
fn crontab_command_part(line: &str) -> Option<(usize, &str)> {
    let mut pos = 0usize;
    let first = next_ws_token(line, &mut pos)?;
    if let Some(macro_name) = first.strip_prefix('@') {
        let is_macro = matches!(
            macro_name.to_ascii_lowercase().as_str(),
            "reboot"
                | "yearly"
                | "annually"
                | "monthly"
                | "weekly"
                | "daily"
                | "midnight"
                | "hourly"
        );
        if !is_macro {
            return None;
        }
    } else {
        if !is_cron_field(first) {
            return None;
        }
        for _ in 0..4 {
            let field = next_ws_token(line, &mut pos)?;
            if !is_cron_field(field) {
                return None;
            }
        }
    }
    skip_ws(line, &mut pos);
    if pos >= line.len() {
        return None;
    }
    let rest_start = pos;
    let rest = &line[rest_start..];
    // Reject markdown star dividers (`* * * * * *`) and pure numeric tables.
    let mut after_first = rest_start;
    let first_tok = next_ws_token(line, &mut after_first)?;
    if first_tok.starts_with('*')
        || first_tok
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b','))
    {
        return None;
    }
    skip_ws(line, &mut after_first);
    if after_first < line.len() {
        let after_tok = &line[after_first..];
        if looks_like_system_cron_user(first_tok, after_tok) {
            return Some((after_first, after_tok));
        }
    }
    Some((rest_start, rest))
}

fn looks_like_system_cron_user(tok: &str, after_tok: &str) -> bool {
    if tok.len() > 32
        || tok.is_empty()
        || !tok
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        || !tok
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return false;
    }
    if SHELL_COMMANDS.contains(&tok) {
        return false;
    }
    if SYSTEM_CRON_USERS.contains(&tok) {
        return true;
    }
    // For an unfamiliar valid POSIX username, require the next token to be an
    // unmistakable command start (path, subshell, or known shell command).
    let next_tok = after_tok.split_whitespace().next().unwrap_or("");
    next_tok.starts_with('/')
        || next_tok.starts_with("./")
        || next_tok.starts_with('(')
        || next_tok == "["
        || SHELL_COMMANDS.contains(&next_tok)
}

fn next_ws_token<'a>(s: &'a str, pos: &mut usize) -> Option<&'a str> {
    skip_ws(s, pos);
    let start = *pos;
    if start >= s.len() {
        return None;
    }
    while s
        .as_bytes()
        .get(*pos)
        .is_some_and(|b| !b.is_ascii_whitespace())
    {
        *pos += 1;
    }
    s.get(start..*pos)
}

fn skip_ws(s: &str, pos: &mut usize) {
    while s.as_bytes().get(*pos).is_some_and(u8::is_ascii_whitespace) {
        *pos += 1;
    }
}

fn is_systemd_exec_key(key: &str) -> bool {
    matches!(
        key,
        "exec_start"
            | "exec_start_pre"
            | "exec_start_post"
            | "exec_reload"
            | "exec_stop"
            | "exec_stop_post"
            | "exec_condition"
    )
}

/// Extract command lines from systemd unit `Exec*=` directives, respecting
/// line continuations and empty-value resets (`ExecStart=`).
pub(crate) fn systemd(bytes: &[u8]) -> Vec<EmbeddedSource<'_>> {
    if bytes.len() > MAX_BYTES {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    let mut current_section: Option<String> = None;
    // Track `(section, key, pointer_idx, value, value_offset, aligned)` so an
    // empty `ExecStart=` reset clears earlier occurrences of that same key.
    let mut entries: Vec<(String, String, String, usize, bool)> = Vec::new();

    for (line, line_start, continued) in collect_systemd_logical_lines_with_offsets(text) {
        let trimmed = line.trim();
        if let Some(inner) = trimmed
            .strip_prefix('[')
            .and_then(|l| l.strip_suffix(']'))
            .map(str::trim)
            && !inner.is_empty()
        {
            current_section = Some(normalize_systemd_key(inner));
            continue;
        }
        let Some(section) = current_section.as_deref() else {
            continue;
        };
        let Some(eq_pos) = line.find('=') else {
            continue;
        };
        let raw_key = line[..eq_pos].trim();
        if raw_key.is_empty() {
            continue;
        }
        let key = normalize_systemd_key(raw_key);
        if !is_systemd_exec_key(&key) {
            continue;
        }
        let after_eq = &line[eq_pos + 1..];
        let trimmed_val = after_eq.trim();
        if trimmed_val.is_empty() {
            entries.retain(|(sec, k, _, _, _)| !(sec == section && k == &key));
            continue;
        }
        let leading_ws = after_eq.len() - after_eq.trim_start().len();
        let val_offset = line_start + eq_pos + 1 + leading_ws;
        entries.push((
            section.to_owned(),
            key,
            trimmed_val.to_owned(),
            val_offset,
            !continued,
        ));
    }

    let mut out = Vec::new();
    for (idx, (section, key, raw_val, val_offset, aligned)) in entries.into_iter().enumerate() {
        if out.len() >= MAX_UNITS {
            break;
        }
        if let Some(unit) = exec_value_to_embedded(
            bytes,
            format!("/{section}/{key}/{idx}"),
            &raw_val,
            val_offset,
            aligned,
            true,
        ) {
            out.push(unit);
        }
    }
    out
}

/// Extract command lines from Freedesktop Desktop Entry `Exec=` directives
/// (both `[Desktop Entry]` and `[Desktop Action *]`).
pub(crate) fn desktop_entry(bytes: &[u8]) -> Vec<EmbeddedSource<'_>> {
    if bytes.len() > MAX_BYTES {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    let mut current_section: Option<String> = None;
    let mut out = Vec::new();
    let mut offset = 0usize;

    for raw_line in text.split_inclusive('\n') {
        let line_start = offset;
        offset += raw_line.len();
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let sec = normalize_systemd_key(inner);
            if !sec.is_empty() {
                current_section = Some(sec);
            }
            continue;
        }
        let Some(section) = current_section.as_deref() else {
            continue;
        };
        let Some(eq_pos) = line.find('=') else {
            continue;
        };
        let raw_key = line[..eq_pos].trim();
        if raw_key.contains('[') {
            continue;
        }
        let key = normalize_systemd_key(raw_key);
        if key != "exec" {
            continue;
        }
        let after_eq = &line[eq_pos + 1..];
        let trimmed_val = after_eq.trim();
        if trimmed_val.is_empty() {
            continue;
        }
        let leading_ws = after_eq.len() - after_eq.trim_start().len();
        let val_offset = line_start + eq_pos + 1 + leading_ws;
        let idx = out.len();
        if let Some(unit) = exec_value_to_embedded(
            bytes,
            format!("/{section}/exec/{idx}"),
            trimmed_val,
            val_offset,
            true,
            false,
        ) {
            out.push(unit);
            if out.len() >= MAX_UNITS {
                break;
            }
        }
    }
    out
}

/// Collect logical systemd lines along with the byte offset of each logical
/// line's first non-whitespace byte and whether backslash continuation joined
/// multiple physical lines.
fn collect_systemd_logical_lines_with_offsets(text: &str) -> Vec<(String, usize, bool)> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut start_offset: Option<usize> = None;
    let mut continuing = false;
    let mut was_continued = false;
    let mut offset = 0usize;

    for raw_line in text.split_inclusive('\n') {
        let line_start = offset;
        offset += raw_line.len();
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed_start = line.trim_start();

        if trimmed_start.is_empty()
            || trimmed_start.starts_with('#')
            || trimmed_start.starts_with(';')
        {
            continue;
        }

        let leading_ws = line.len() - trimmed_start.len();
        if start_offset.is_none() {
            start_offset = Some(line_start + leading_ws);
        }
        let segment = trimmed_start.trim_end();
        let has_continuation = segment.chars().rev().take_while(|&c| c == '\\').count() % 2 == 1;
        let piece = if has_continuation {
            segment[..segment.len().saturating_sub(1)].trim_end()
        } else {
            segment
        };

        if continuing {
            was_continued = true;
        }
        current.push_str(piece);

        if has_continuation {
            current.push(' ');
            continuing = true;
        } else {
            let logical = current.trim();
            if !logical.is_empty() {
                lines.push((
                    logical.to_owned(),
                    start_offset.unwrap_or(line_start),
                    was_continued,
                ));
            }
            current.clear();
            start_offset = None;
            continuing = false;
            was_continued = false;
        }
    }

    let trailing = current.trim();
    if !trailing.is_empty() {
        lines.push((
            trailing.to_owned(),
            start_offset.unwrap_or(0),
            was_continued,
        ));
    }

    lines
}

/// Convert a systemd `Exec*=` or desktop-entry `Exec=` value into an
/// [`EmbeddedSource`]. When the command invokes an inline interpreter
/// (`sh -c`, `python3 -c`, `perl -e`, `node -e`, `ruby -e`, `php -r`,
/// optionally via `env`), unwrap the script body with its real [`FileType`];
/// otherwise emit the command line itself as [`FileType::Shell`].
fn exec_value_to_embedded<'a>(
    host_bytes: &'a [u8],
    pointer: String,
    raw_val: &str,
    val_offset: usize,
    raw_aligned: bool,
    strip_systemd_prefixes: bool,
) -> Option<EmbeddedSource<'a>> {
    let trimmed = raw_val.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (cleaned, prefix_len) = if strip_systemd_prefixes {
        strip_systemd_exec_prefix(trimmed)
    } else {
        (trimmed, 0)
    };
    if cleaned.is_empty() {
        return None;
    }

    let argv = split_systemd_items(cleaned);
    if let Some((ft, body)) = unwrap_inline_interpreter(&argv) {
        let body = body.trim();
        if !body.is_empty() {
            // Try to locate the unwrapped body verbatim inside the host slice
            // starting at `val_offset` so offsets stay byte-aligned when no
            // escape decoding altered the text.
            if raw_aligned
                && let Some(tail) = host_bytes.get(val_offset..)
                && let Some(rel) = memchr::memmem::find(tail, body.as_bytes())
                && rel <= raw_val.len()
            {
                let start = val_offset + rel;
                if let Some(slice) = host_bytes
                    .get(start..start + body.len())
                    .and_then(|b| std::str::from_utf8(b).ok())
                {
                    return Some(EmbeddedSource {
                        pointer,
                        source: Cow::Borrowed(slice),
                        file_type: Some(ft),
                        origin: Origin::Script {
                            offset: start,
                            scope: ScriptScope::Classic,
                            aligned: true,
                        },
                    });
                }
            }
            return Some(EmbeddedSource {
                pointer,
                source: Cow::Owned(body.to_owned()),
                file_type: Some(ft),
                origin: Origin::Script {
                    offset: val_offset + prefix_len,
                    scope: ScriptScope::Classic,
                    aligned: false,
                },
            });
        }
    }

    // Direct command invocation: emit the cleaned command line as Shell so
    // shell call/argument rules (curl, nc, ssh, chmod, etc.) see real calls.
    let cmd_offset = val_offset + prefix_len;
    if raw_aligned
        && let Some(slice) = host_bytes
            .get(cmd_offset..cmd_offset + cleaned.len())
            .and_then(|b| std::str::from_utf8(b).ok())
        && slice == cleaned
    {
        return Some(EmbeddedSource {
            pointer,
            source: Cow::Borrowed(slice),
            file_type: Some(FileType::Shell),
            origin: Origin::Script {
                offset: cmd_offset,
                scope: ScriptScope::Classic,
                aligned: true,
            },
        });
    }
    Some(EmbeddedSource {
        pointer,
        source: Cow::Owned(cleaned.to_owned()),
        file_type: Some(FileType::Shell),
        origin: Origin::Script {
            offset: cmd_offset,
            scope: ScriptScope::Classic,
            aligned: false,
        },
    })
}

/// Strip systemd's special `ExecStart=` prefix flags (`-`, `@`, `+`, `!`, `:`)
/// from the start of a command value.
fn strip_systemd_exec_prefix(s: &str) -> (&str, usize) {
    let mut idx = 0usize;
    let bytes = s.as_bytes();
    while bytes
        .get(idx)
        .is_some_and(|b| matches!(b, b'-' | b'@' | b'+' | b'!' | b':'))
    {
        idx += 1;
    }
    (s.get(idx..).unwrap_or_default(), idx)
}

/// If `argv` invokes a known inline-code interpreter (e.g. `sh -c '...'`,
/// `bash -lc '...'`, `env python3 -c '...'`, `perl -e '...'`, `node -e '...'`),
/// return `(FileType, inline_body)`.
fn unwrap_inline_interpreter(argv: &[String]) -> Option<(FileType, &str)> {
    let mut i = 0usize;
    let first = argv.first()?.as_str();
    if matches!(first.rsplit('/').next()?, "env") {
        i += 1;
        // Skip env options (e.g. -S, -i) and KEY=VAL assignments.
        while let Some(tok) = argv.get(i) {
            if tok.starts_with('-') || tok.contains('=') {
                i += 1;
            } else {
                break;
            }
        }
    }
    let interp = argv.get(i)?.rsplit('/').next()?;
    let tail = argv.get(i + 1..)?;

    match interp {
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" => find_flag_body(tail, |f| {
            f == "-c"
                || (f.starts_with('-')
                    && !f.starts_with("--")
                    && f.len() <= 5
                    && f.ends_with('c')
                    && f.get(1..f.len() - 1).is_some_and(|mid| {
                        mid.bytes()
                            .all(|b| matches!(b, b'e' | b'x' | b'l' | b'u' | b'f'))
                    }))
        })
        .map(|body| (FileType::Shell, body)),
        "python" | "python2" | "python3" => {
            find_flag_body(tail, |f| f == "-c").map(|body| (FileType::Python, body))
        }
        "perl" => {
            find_flag_body(tail, |f| f == "-e" || f == "-E").map(|body| (FileType::Perl, body))
        }
        "ruby" => find_flag_body(tail, |f| f == "-e").map(|body| (FileType::Ruby, body)),
        "node" | "nodejs" => find_flag_body(tail, |f| f == "-e" || f == "--eval")
            .map(|body| (FileType::JavaScript, body)),
        "php" => find_flag_body(tail, |f| f == "-r").map(|body| (FileType::Php, body)),
        _ => None,
    }
}

fn find_flag_body(args: &[String], is_flag: impl Fn(&str) -> bool) -> Option<&str> {
    for (idx, arg) in args.iter().enumerate() {
        if is_flag(arg) {
            return args.get(idx + 1).map(String::as_str);
        }
        // Stop scanning flags once a non-flag positional script path is reached.
        if !arg.starts_with('-') {
            break;
        }
    }
    None
}
