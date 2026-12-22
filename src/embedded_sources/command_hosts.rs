//! Embedded shell/script commands declared by Unix execution-host formats:
//! crontabs, systemd unit files (`Exec*`), and Freedesktop Desktop Entries
//! (`Exec=`). Each extracted command is emitted as an [`Origin::Script`] unit
//! so downstream analyzers parse it with its real interpreter grammar while
//! pooling its findings into the host file.

use super::html::one_for_one;
use super::{EmbeddedSource, Origin, ScriptScope};
use crate::FileType;
use crate::fileid::heuristics::{is_cron_field, is_crontab_env_line, looks_like_crontab};
use crate::formats::systemd::{normalize_systemd_key, split_systemd_items};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ops::Range;

/// Most commands of one host emitted as units of their own. Later ones are
/// joined, one to a line, into one more unit per language, so that a host
/// full of decoys costs its reader a bounded number of units and still
/// leaves no command out.
const MAX_UNITS: usize = 256;

/// The units found in one host.
#[derive(Default)]
struct Units<'a> {
    own: Vec<EmbeddedSource<'a>>,
    /// The commands past [`MAX_UNITS`], by language.
    joined: Vec<EmbeddedSource<'a>>,
}

impl<'a> Units<'a> {
    fn push(&mut self, unit: EmbeddedSource<'a>) {
        if self.own.len() < MAX_UNITS {
            self.own.push(unit);
        } else if let Some(joined) = self
            .joined
            .iter_mut()
            .find(|joined| joined.file_type == unit.file_type)
        {
            let source = joined.source.to_mut();
            source.push('\n');
            source.push_str(&unit.source);
            if let Origin::Script { aligned, .. } = &mut joined.origin {
                *aligned = false;
            }
        } else {
            self.joined.push(unit);
        }
    }

    fn into_vec(mut self) -> Vec<EmbeddedSource<'a>> {
        self.own.append(&mut self.joined);
        self.own
    }
}

/// The script at `range` of the host, whose text there is `text`: borrowed
/// from the host unless a byte of it is not UTF-8, which `text` holds as `?`.
fn host_script<'a>(
    host: &'a [u8],
    range: Range<usize>,
    text: &str,
    pointer: String,
    file_type: FileType,
) -> EmbeddedSource<'a> {
    let offset = range.start;
    EmbeddedSource {
        pointer,
        source: host
            .get(range)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .map_or_else(|| Cow::Owned(text.to_owned()), Cow::Borrowed),
        file_type: Some(file_type),
        origin: Origin::Script {
            offset,
            scope: ScriptScope::Classic,
            aligned: true,
        },
    }
}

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
    if !looks_like_crontab(bytes) {
        return Vec::new();
    }
    let text = one_for_one(bytes);
    let mut out = Units::default();
    let mut jobs = 0usize;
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
            let start = line_start + leading_ws + cmd_rel;
            out.push(host_script(
                bytes,
                start..start + cmd.len(),
                cmd,
                format!("/crontab/jobs/{jobs}/command"),
                FileType::Shell,
            ));
            jobs += 1;
        }
    }
    out.into_vec()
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
    let text = one_for_one(bytes);
    let mut current_section: Option<String> = None;
    // The values of each `(section, key)`, numbered in file order, so an
    // empty `ExecStart=` clears the earlier ones of that key alone.
    let mut entries: BTreeMap<(String, String), Vec<(usize, ExecValue)>> = BTreeMap::new();
    let mut count = 0usize;

    each_systemd_line(&text, |line, line_start, continued| {
        if let Some(inner) = line
            .strip_prefix('[')
            .and_then(|l| l.strip_suffix(']'))
            .map(str::trim)
            && !inner.is_empty()
        {
            current_section = Some(normalize_systemd_key(inner));
            return;
        }
        let Some(section) = &current_section else {
            return;
        };
        let Some((raw_key, after_eq)) = line.split_once('=') else {
            return;
        };
        let key = normalize_systemd_key(raw_key.trim());
        if !is_systemd_exec_key(&key) {
            return;
        }
        let entry = (section.clone(), key);
        let value = after_eq.trim();
        if value.is_empty() {
            entries.remove(&entry);
            return;
        }
        let leading_ws = after_eq.len() - after_eq.trim_start().len();
        entries.entry(entry).or_default().push((
            count,
            ExecValue {
                text: value.to_owned(),
                offset: line_start + raw_key.len() + 1 + leading_ws,
                aligned: !continued,
            },
        ));
        count += 1;
    });

    let mut kept: Vec<(usize, &(String, String), &ExecValue)> = entries
        .iter()
        .flat_map(|(entry, values)| values.iter().map(move |(at, value)| (*at, entry, value)))
        .collect();
    kept.sort_unstable_by_key(|&(at, ..)| at);
    let mut out = Units::default();
    for (idx, (_, (section, key), value)) in kept.into_iter().enumerate() {
        for (nth, range) in systemd_commands(&value.text).into_iter().enumerate() {
            let command = value.text.get(range.clone()).unwrap_or_default();
            let prefix = command
                .bytes()
                .take_while(|b| matches!(b, b'-' | b'@' | b'+' | b'!' | b':'))
                .count();
            let pointer = match nth {
                0 => format!("/{section}/{key}/{idx}"),
                _ => format!("/{section}/{key}/{idx}/{nth}"),
            };
            push_exec(
                &mut out,
                bytes,
                pointer,
                command.get(prefix..).unwrap_or_default(),
                value.offset + range.start + prefix,
                value.aligned,
            );
        }
    }
    out.into_vec()
}

/// The value of one `Exec*=` line.
struct ExecValue {
    text: String,
    /// Where it starts in the host.
    offset: usize,
    /// It is written there as `text` has it, not joined from several lines.
    aligned: bool,
}

/// The ranges of `value` that hold one command each: systemd runs those
/// between unquoted `;` arguments in turn.
fn systemd_commands(value: &str) -> Vec<Range<usize>> {
    let bytes = value.as_bytes();
    let blank = |at: usize| bytes.get(at).is_none_or(|b| matches!(b, b' ' | b'\t'));
    let mut commands = Vec::new();
    let mut start = 0;
    let mut quote = None;
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        let word_start = at == 0 || blank(at - 1);
        match (quote, b) {
            (_, b'\\') => at += 1,
            (Some(open), _) if open == b => quote = None,
            (None, b'\'' | b'"') if word_start => quote = Some(b),
            (None, b';') if word_start && blank(at + 1) => {
                commands.push(start..at);
                start = at + 1;
            }
            _ => {}
        }
        at += 1;
    }
    commands.push(start..value.len());
    for range in &mut commands {
        let text = value.get(range.clone()).unwrap_or_default();
        range.start += text.len() - text.trim_start().len();
        range.end = range.start + text.trim().len();
    }
    commands
}

/// Extract command lines from Freedesktop Desktop Entry `Exec=` directives
/// (both `[Desktop Entry]` and `[Desktop Action *]`).
pub(crate) fn desktop_entry(bytes: &[u8]) -> Vec<EmbeddedSource<'_>> {
    let text = one_for_one(bytes);
    let mut current_section: Option<String> = None;
    let mut out = Units::default();
    let mut commands = 0usize;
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
        push_exec(
            &mut out,
            bytes,
            format!("/{section}/exec/{commands}"),
            trimmed_val,
            val_offset,
            true,
        );
        commands += 1;
    }
    out.into_vec()
}

/// Hand `visit` each logical systemd line, with the byte offset of its first
/// non-whitespace byte and whether backslash continuation joined it from
/// several physical lines.
fn each_systemd_line(text: &str, mut visit: impl FnMut(&str, usize, bool)) {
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
                visit(logical, start_offset.unwrap_or(line_start), was_continued);
            }
            current.clear();
            start_offset = None;
            continuing = false;
            was_continued = false;
        }
    }

    let trailing = current.trim();
    if !trailing.is_empty() {
        visit(trailing, start_offset.unwrap_or(0), was_continued);
    }
}

/// Add the units of one systemd `Exec*=` or desktop-entry `Exec=` command,
/// which starts at `offset` of the host and is written there as is when
/// `aligned`. When the command invokes an inline interpreter (`sh -c`,
/// `python3 -c`, `perl -e`, `node -e`, `ruby -e`, `php -r`, optionally via
/// `env`), the unit is the script body with its real [`FileType`]; otherwise
/// it is the command line itself as [`FileType::Shell`]. Both are added when
/// arguments follow the body, as the body can run them (`sh -c '"$@"' …`).
fn push_exec<'a>(
    out: &mut Units<'a>,
    host: &'a [u8],
    pointer: String,
    command: &str,
    offset: usize,
    aligned: bool,
) {
    if command.is_empty() {
        return;
    }
    let mut unit = |text: &str, at: Option<usize>, pointer: String, file_type: FileType| {
        let start = offset + at.unwrap_or(0);
        let mut unit = host_script(host, start..start + text.len(), text, pointer, file_type);
        if !aligned || at.is_none() {
            // Decoding or a continuation changed the text: its offset is
            // where the command starts.
            unit.source = Cow::Owned(text.to_owned());
            unit.origin = Origin::Script {
                offset,
                scope: ScriptScope::Classic,
                aligned: false,
            };
        }
        out.push(unit);
    };
    let argv = split_systemd_items(command);
    let mut body_pointer = None;
    if let Some((file_type, body, arguments_follow)) = unwrap_inline_interpreter(&argv) {
        let body = body.trim();
        if !body.is_empty() {
            unit(body, command.find(body), pointer.clone(), file_type);
            if !arguments_follow {
                return;
            }
            body_pointer = Some(format!("{pointer}/command"));
        }
    }
    unit(
        command,
        Some(0),
        body_pointer.unwrap_or(pointer),
        FileType::Shell,
    );
}

/// If `argv` invokes a known inline-code interpreter (e.g. `sh -c '...'`,
/// `bash -lc '...'`, `env python3 -c '...'`, `perl -e '...'`, `node -e '...'`),
/// return its type, the body, and whether arguments follow the body.
fn unwrap_inline_interpreter(argv: &[String]) -> Option<(FileType, &str, bool)> {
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

    let (file_type, (body, arguments_follow)) = match interp {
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
    }?;
    Some((file_type, body, arguments_follow))
}

/// The argument after the first one `is_flag` accepts, and whether more
/// follow it.
fn find_flag_body(args: &[String], is_flag: impl Fn(&str) -> bool) -> Option<(&str, bool)> {
    for (idx, arg) in args.iter().enumerate() {
        if is_flag(arg) {
            let body = args.get(idx + 1)?;
            return Some((body, args.len() > idx + 2));
        }
        // Stop scanning flags once a non-flag positional script path is reached.
        if !arg.starts_with('-') {
            break;
        }
    }
    None
}
