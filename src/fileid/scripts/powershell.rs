//! PowerShell statements, read where a command can start.
//!
//! Other languages carry PowerShell in strings and launch it by name, so a
//! token is only read at the start of a statement, a pipeline stage or an
//! expression, and never inside quotes.

use super::{Grade, contains, contains_ci, is_identifier_start, split_verb, starts_ci};

/// Commands named often enough to be known in any casing: obfuscators write
/// `iNvOkE-eXpReSsIoN`, and lowercase `verb-noun` alone is also a Unix tool
/// (`update-grub`, `add-shell`).
const CMDLETS: &[&[u8]] = &[
    b"add-content",
    b"add-mppreference",
    b"add-type",
    b"clear-host",
    b"convertfrom-json",
    b"convertto-json",
    b"copy-item",
    b"expand-archive",
    b"export-modulemember",
    b"foreach-object",
    b"get-childitem",
    b"get-ciminstance",
    b"get-command",
    b"get-content",
    b"get-date",
    b"get-item",
    b"get-itemproperty",
    b"get-location",
    b"get-process",
    b"get-random",
    b"get-service",
    b"get-variable",
    b"get-wmiobject",
    b"import-module",
    b"invoke-command",
    b"invoke-expression",
    b"invoke-item",
    b"invoke-restmethod",
    b"invoke-webrequest",
    b"join-path",
    b"move-item",
    b"new-item",
    b"new-itemproperty",
    b"new-object",
    b"out-file",
    b"out-null",
    b"out-string",
    b"register-scheduledtask",
    b"remove-item",
    b"rename-item",
    b"select-object",
    b"select-string",
    b"set-content",
    b"set-executionpolicy",
    b"set-item",
    b"set-itemproperty",
    b"set-location",
    b"set-mppreference",
    b"set-strictmode",
    b"set-variable",
    b"sort-object",
    b"split-path",
    b"start-bitstransfer",
    b"start-job",
    b"start-process",
    b"start-service",
    b"start-sleep",
    b"stop-process",
    b"stop-service",
    b"test-connection",
    b"test-path",
    b"where-object",
    b"write-error",
    b"write-host",
    b"write-output",
    b"write-verbose",
    b"write-warning",
];

/// Verbs PowerShell approves for cmdlet names.
const VERBS: &[&[u8]] = &[
    b"add",
    b"clear",
    b"close",
    b"compress",
    b"connect",
    b"convert",
    b"convertfrom",
    b"convertto",
    b"copy",
    b"disable",
    b"disconnect",
    b"enable",
    b"expand",
    b"export",
    b"find",
    b"format",
    b"get",
    b"import",
    b"initialize",
    b"install",
    b"invoke",
    b"join",
    b"measure",
    b"move",
    b"new",
    b"open",
    b"out",
    b"publish",
    b"read",
    b"register",
    b"remove",
    b"rename",
    b"reset",
    b"resolve",
    b"restart",
    b"save",
    b"select",
    b"send",
    b"set",
    b"show",
    b"split",
    b"start",
    b"stop",
    b"test",
    b"uninstall",
    b"unregister",
    b"update",
    b"use",
    b"wait",
    b"write",
];

/// Variables the engine itself defines.
const ENGINE_VARIABLES: &[&[u8]] = &[
    b"erroractionpreference",
    b"executioncontext",
    b"myinvocation",
    b"progresspreference",
    b"psboundparameters",
    b"pshome",
    b"psscriptroot",
    b"psversiontable",
    b"verbosepreference",
    b"warningpreference",
];

/// Attributes that open an advanced function or its parameters.
const ATTRIBUTES: &[&[u8]] = &[
    b"[cmdletbinding(",
    b"[parameter(",
    b"[validateset(",
    b"[validatenotnullorempty(",
    b"[outputtype(",
];

/// Accelerators for .NET types, read as casts: `[char]65`, `[int]($x)`.
/// Other names before `(` are also a Markdown link.
const CAST_TYPES: &[&[u8]] = &[
    b"[byte]",
    b"[byte[]]",
    b"[char]",
    b"[char[]]",
    b"[int]",
    b"[string]",
    b"[string[]]",
    b"[void]",
    b"[scriptblock]",
];

/// Keys of a module manifest (`.psd1`), whose body is one hash literal.
const MANIFEST_KEYS: &[&[u8]] = &[
    b"aliasestoexport",
    b"cmdletstoexport",
    b"compatiblepseditions",
    b"functionstoexport",
    b"moduleversion",
    b"nestedmodules",
    b"powershellversion",
    b"requiredmodules",
    b"rootmodule",
    b"variablestoexport",
];

/// Comparison and logic operators, as they stand inside a condition.
const OPERATORS: &[&[u8]] = &[
    b" -eq ",
    b" -ne ",
    b" -gt ",
    b" -ge ",
    b" -lt ",
    b" -le ",
    b" -like ",
    b" -notlike ",
    b" -match ",
    b" -notmatch ",
    b" -contains ",
    b" -and ",
    b" -or ",
    b"-not ",
];

/// How a line reads as PowerShell.
pub(super) fn powershell_line(line: &[u8]) -> Grade {
    if line.starts_with(b"#") {
        let code = line.starts_with(b"#!")
            || line.get(1).is_some_and(u8::is_ascii_lowercase)
                && [&b"#include"[..], b"#define", b"#if", b"#endif", b"#import"]
                    .iter()
                    .any(|d| line.starts_with(d));
        return if code { Grade::None } else { Grade::Weak };
    }
    if [
        &b".synopsis"[..],
        b".description",
        b".parameter ",
        b"# sig # begin signature",
    ]
    .iter()
    .any(|help| starts_ci(line, help))
    {
        return Grade::Strong;
    }
    // A here-document of Perl, PHP, Ruby or the shell, whose text may be
    // PowerShell while the file is not.
    if contains(line, b"<<") {
        return Grade::None;
    }
    if can_open_statement(line) && statements(line).any(is_powershell_statement) {
        return Grade::Strong;
    }
    if launches_powershell(line)
        || line.starts_with(b"<#")
        || line.ends_with(b"#>")
        || starts_ci(line, b"param(")
        || starts_ci(line, b"param (")
        || [
            &b"@{"[..],
            b"&(",
            b"& (",
            b"& $",
            b"& {",
            b".(",
            b". (",
            b"('",
        ]
        .iter()
        .any(|opening| line.starts_with(opening))
        || assigned_variable(line).is_some()
        || variable_use(line)
    {
        return Grade::Weak;
    }
    Grade::None
}

/// Whether a PowerShell line can start this way. Rows of a table quote
/// commands after `*`, or after a first field that a comma ends.
fn can_open_statement(line: &[u8]) -> bool {
    let rest = match line.first() {
        Some(b'\'' | b'"') => line.get(quoted_len(line)..).unwrap_or_default(),
        Some(b'$' | b'[' | b'(' | b'&' | b'.' | b'{' | b'}' | b'@' | b'|' | b'<' | b'%' | b'?') => {
            return true;
        }
        Some(b) if b.is_ascii_alphabetic() || *b == b'_' => split_verb(line).1,
        _ => return false,
    };
    !matches!(rest.trim_ascii_start().first(), Some(b',' | b':'))
}

/// Whether the line only hands a command to `powershell` or `pwsh`: a command
/// line for whatever shell reads it, not PowerShell itself.
pub(super) fn launches_powershell(line: &[u8]) -> bool {
    let (word, rest) = split_verb(line);
    let rest = if starts_ci(rest, b".exe") {
        rest.get(4..).unwrap_or_default()
    } else {
        rest
    };
    (word.eq_ignore_ascii_case(b"powershell") || word.eq_ignore_ascii_case(b"pwsh"))
        && rest.first().is_some_and(u8::is_ascii_whitespace)
        && matches!(
            rest.trim_ascii_start().first(),
            Some(b'-' | b'/' | b'"' | b'\'' | b'&' | b'$' | b'(')
        )
}

/// Lines PowerShell does not contain: other languages' comments, declarations
/// and block closers, markup, and `key: value` data.
pub(super) fn foreign_to_powershell(line: &[u8]) -> bool {
    if [
        &b"//"[..],
        b"/*",
        b"*/",
        b"* ",
        b"--",
        b"```",
        b"<?",
        b"</",
        b"#!",
        b"#include",
        b"#define",
        b"- ",
        b"@echo",
    ]
    .iter()
    .any(|p| starts_ci(line, p))
        || contains(line, b"<<")
        || line.first() == Some(&b'<') && line.get(1).is_some_and(u8::is_ascii_alphabetic)
        || contains(line, b":=")
        || contains(line, b"->")
    {
        return true;
    }
    let (word, rest) = split_verb(line);
    if word.is_empty() {
        return false;
    }
    if rest.first() == Some(&b':') && rest.get(1).is_none_or(u8::is_ascii_whitespace) {
        return true;
    }
    let is = |w: &[u8]| word == w;
    if rest.trim_ascii().is_empty() {
        return is(b"fi") || is(b"done") || is(b"esac") || is(b"then") || is(b"end");
    }
    rest.first().is_some_and(u8::is_ascii_whitespace)
        && !starts_ci(line, b"using namespace ")
        && [
            &b"import"[..],
            b"from",
            b"package",
            b"using",
            b"namespace",
            b"def",
            b"elif",
            b"func",
            b"fn",
            b"let",
            b"const",
            b"var",
            b"my",
            b"our",
            b"use",
            b"sub",
            b"local",
            b"export",
            b"sudo",
            b"public",
            b"private",
            b"protected",
            b"static",
        ]
        .iter()
        .any(|w| is(w))
}

/// The places in `line` where a command or expression can start: the line
/// itself, and what follows `;`, `|`, `&`, `=`, `(` or a brace outside quotes.
fn statements(line: &[u8]) -> impl Iterator<Item = Statement<'_>> {
    let mut at = 0;
    let mut open = true;
    let mut piped = false;
    std::iter::from_fn(move || {
        while let Some(&b) = line.get(at) {
            let rest = line.get(at..).unwrap_or_default();
            match b {
                b'\'' | b'"' => {
                    at += quoted_len(rest);
                    open = false;
                }
                b'<' if rest.starts_with(b"<#") => {
                    at += memchr::memmem::find(rest, b"#>").map_or(rest.len(), |n| n + 2);
                }
                b';' | b'|' | b'&' | b'=' | b'(' | b'{' | b'}' => {
                    at += 1;
                    open = true;
                    piped = b == b'|';
                }
                b if b.is_ascii_whitespace() => at += 1,
                _ if open => {
                    at += 1;
                    open = false;
                    return Some(Statement { text: rest, piped });
                }
                _ => at += 1,
            }
        }
        None
    })
}

#[derive(Clone, Copy)]
struct Statement<'a> {
    text: &'a [u8],
    /// It receives a pipeline's output.
    piped: bool,
}

/// The length of the quoted string `s` opens with, to the end if unclosed.
/// A backtick escapes inside double quotes; a doubled quote reads as two
/// adjoining strings, which comes to the same.
fn quoted_len(s: &[u8]) -> usize {
    let Some((&quote, body)) = s.split_first() else {
        return 0;
    };
    let mut escaped = false;
    for (i, &b) in body.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if b == b'`' && quote == b'"' {
            escaped = true;
        } else if b == quote {
            return i + 2;
        }
    }
    s.len()
}

fn is_powershell_statement(statement: Statement<'_>) -> bool {
    let s = statement.text;
    match s.first() {
        Some(b'[') => {
            is_type_expression(s)
                || starts_ci(s, b"[ref].assembly.")
                || ATTRIBUTES.iter().any(|attribute| starts_ci(s, attribute))
        }
        Some(b'$') => is_powershell_variable(s),
        _ => is_powershell_command(statement),
    }
}

/// `[Type]::Member`, `[Type]$variable`, or a cast of a literal.
fn is_type_expression(s: &[u8]) -> bool {
    let name = s
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'[' | b']' | b'.' | b'_' | b','))
        .count();
    let (name, rest) = s.split_at(name);
    name.ends_with(b"]")
        && name.get(1).is_some_and(u8::is_ascii_alphabetic)
        && (rest.strip_prefix(b"::").is_some_and(is_identifier_start)
            || rest
                .trim_ascii_start()
                .strip_prefix(b"$")
                .is_some_and(is_identifier_start)
            || rest.starts_with(b"@(")
            || CAST_TYPES
                .iter()
                .any(|cast| name.eq_ignore_ascii_case(cast))
                && matches!(rest.first(), Some(b'(' | b'\'' | b'"' | b'0'..=b'9')))
}

/// `$env:`, a variable the engine defines, or an assignment of a value only
/// PowerShell writes: an array or hash literal, `$true`, a `-join`.
fn is_powershell_variable(s: &[u8]) -> bool {
    if starts_ci(s, b"$env:") || starts_ci(s, b"${env:") {
        return true;
    }
    let Some((name, value)) = assigned_variable(s) else {
        let (name, rest) = split_verb(s.get(1..).unwrap_or_default());
        return ENGINE_VARIABLES
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known))
            || name.eq_ignore_ascii_case(b"null") && rest.starts_with(b" -");
    };
    ENGINE_VARIABLES
        .iter()
        .chain(&[&b"null"[..]])
        .any(|known| name.eq_ignore_ascii_case(known))
        || [&b"@("[..], b"@{", b"@\"", b"@'"]
            .iter()
            .any(|literal| value.starts_with(literal))
        || [&b"$true"[..], b"$false", b"$null", b"$env:"]
            .iter()
            .any(|constant| starts_ci(value, constant))
        || [&b" -join "[..], b"-join(", b" -bxor ", b"-bxor$", b"-bxor["]
            .iter()
            .any(|operator| contains_ci(value, operator))
}

/// The variable `s` assigns to, and the value.
fn assigned_variable(s: &[u8]) -> Option<(&[u8], &[u8])> {
    let s = s.strip_prefix(b"$")?;
    let len = s
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':'))
        .count();
    let (name, rest) = s.split_at(len);
    let rest = rest.trim_ascii_start();
    let value = rest
        .strip_prefix(b"+")
        .unwrap_or(rest)
        .strip_prefix(b"=")
        .filter(|value| !matches!(value.first(), Some(b'=' | b'~' | b'>')))?;
    is_identifier_start(name).then(|| (name, value.trim_ascii_start()))
}

/// A line that acts on a variable without the `;` Perl and PHP end one with.
fn variable_use(line: &[u8]) -> bool {
    !line.ends_with(b";") && line.strip_prefix(b"$").is_some_and(is_identifier_start)
}

fn is_powershell_command(statement: Statement<'_>) -> bool {
    let s = statement.text;
    let (word, rest) = split_verb(s);
    let argument = rest.trim_ascii_start();
    let spaced = rest.first().is_some_and(u8::is_ascii_whitespace);
    let is = |w: &[u8]| word.eq_ignore_ascii_case(w);

    if is(b"iex") {
        // `iex -S mix` and `iex(1)>` are Elixir's shell.
        return match argument.first() {
            None => statement.piped,
            Some(b'(') => !argument.get(1).is_some_and(u8::is_ascii_digit),
            Some(b'$' | b'"' | b'\'' | b'[' | b'&' | b'@') => true,
            Some(b';' | b'}' | b')' | b'|') => statement.piped,
            Some(_) => false,
        };
    }
    if is(b"irm") || is(b"iwr") {
        let target = argument
            .split(u8::is_ascii_whitespace)
            .next()
            .unwrap_or_default();
        return match argument.first() {
            Some(b'"' | b'\'' | b'$' | b'(' | b'-') => true,
            Some(_) => spaced && (contains(target, b".") || contains(target, b"/")),
            None => false,
        };
    }
    if is(b"foreach") {
        return argument.starts_with(b"($") && contains_ci(argument, b" in ");
    }
    if MANIFEST_KEYS.iter().any(|key| is(key)) {
        return argument.starts_with(b"=");
    }
    if is(b"if") || is(b"elseif") || is(b"while") || is(b"for") {
        // `if [ $x -eq 1 ]` and `if ([ ... ])` are the shell's.
        return argument.starts_with(b"(")
            && !matches!(argument.get(1), Some(b'(' | b'['))
            && OPERATORS.iter().any(|op| contains_ci(argument, op));
    }
    if is(b"function") {
        let (name, _) = split_verb(argument);
        return spaced && cmdlet_parts(name).is_some_and(|(_, noun)| is_capitalized(noun));
    }

    // `Set-Cookie:` is a header, `add-apt-repository` a Unix tool.
    if !matches!(
        rest.first(),
        None | Some(b' ' | b'\t' | b';' | b'|' | b')' | b'}' | b'`' | b'(')
    ) {
        return false;
    }
    if CMDLETS.iter().any(|known| is(known)) {
        return true;
    }
    cmdlet_parts(word).is_some_and(|(verb, noun)| {
        is_capitalized(verb)
            && is_capitalized(noun)
            && match argument {
                [b'-', flag, ..] => flag.is_ascii_alphabetic(),
                [b'$' | b'@' | b'"' | b'\'', ..] => true,
                _ => false,
            }
    })
}

/// `Verb-Noun` with an approved verb and a single hyphen.
fn cmdlet_parts(word: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = memchr::memchr(b'-', word)?;
    let (verb, noun) = (word.get(..at)?, word.get(at + 1..)?);
    (noun.len() >= 3
        && noun.iter().all(u8::is_ascii_alphanumeric)
        && VERBS.iter().any(|known| verb.eq_ignore_ascii_case(known)))
    .then_some((verb, noun))
}

fn is_capitalized(word: &[u8]) -> bool {
    word.first().is_some_and(u8::is_ascii_uppercase)
}
