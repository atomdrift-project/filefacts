//! The language scorer: lightweight content heuristics for files where
//! neither a signature nor a name settled the type.
//!
//! One Aho-Corasick automaton over [`PATTERNS`], built once, scans a bounded
//! window in a single leftmost-longest pass, so a pattern inside a longer one
//! (`pairs(` in `ipairs(`, `let ` in `(let [`) is not counted twice. Hits are
//! bucketed by language and weighted: a conclusive token (weight 10) almost
//! never appears outside its language, a supporting one (weight 5) needs a
//! second hit to confirm, and a language needs [`THRESHOLD`] to be named.
//! Every language in the table has at least one conclusive token.

use std::{borrow::Cow, path::Path, sync::LazyLock};

use aho_corasick::{AhoCorasick, MatchKind};

use crate::bytes::{Endian, utf16_lossy};

use super::{
    FileType,
    magic::WSH_SCRIPT_WINDOW,
    php_tag::has_php_tag,
    scripts,
    sniff::Sniff,
    text::{self, Controls, contains, is_binary},
    text_shapes::{
        PROSE_GUARD_MIN_BYTES, looks_like_ini_config, looks_like_prose, looks_like_structured_data,
    },
};

/// Minimum bytes of non-whitespace content required before we trust heuristics.
const MIN_CONTENT_BYTES: usize = 16;

/// Maximum bytes to scan for heuristics.
pub(super) const SCAN_LIMIT: usize = 4096;

/// How many bytes from the end to check when the head is mostly whitespace.
const TAIL_SIZE: usize = 2048;

/// Minimum score to consider a language match.
const THRESHOLD: u16 = 10;

/// A head scoring this much is two conclusive tokens, or a handful of
/// supporting ones: it already looks like a real unit, so the window after it
/// may not replace it.
const SETTLED_HEAD_SCORE: u16 = 40;

/// How close, as a percentage of the best score, a runner-up may come before
/// the two are too close to call.
const AMBIGUOUS_PERCENT: u32 = 60;

/// How much of a UTF-16 file's head is narrowed for the scorers: the widest
/// window any of them reads from the top, the script-host document's.
const DECODE_HEAD: usize = WSH_SCRIPT_WINDOW;

/// How much of a UTF-16 file's tail is narrowed: the line grammars' tail
/// window, which is wider than the scorer's.
const DECODE_TAIL: usize = scripts::WINDOW;

/// Furthest a leading quoted assignment is followed to its closing quote.
const ASSIGNMENT_SCAN_LIMIT: usize = 4 << 20;

/// Declares [`Lang`], [`LANGS`] and [`Lang::to_file_type`] from one list, so
/// a language's score index, its place in `LANGS` and the [`FileType`] it
/// reports cannot drift apart. Each name is also the `FileType` it reports.
macro_rules! scored_languages {
    ($($lang:ident),+ $(,)?) => {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        enum Lang {
            $($lang),+
        }

        /// All languages in score-index order, which is also the order a tie
        /// for the best score is broken in.
        const LANGS: &[Lang] = &[$(Lang::$lang),+];

        impl Lang {
            fn to_file_type(self) -> FileType {
                match self {
                    $(Self::$lang => FileType::$lang),+
                }
            }
        }
    };
}

scored_languages! {
    Shell,
    Python,
    PowerShell,
    Perl,
    Php,
    Batch,
    Vbs,
    Lua,
    JavaScript,
    C,
    Kotlin,
    Dockerfile,
    Clojure,
    AppleScript,
    ObjectiveC,
    Go,
}

const LANG_COUNT: usize = LANGS.len();

impl Lang {
    /// Index into the scores array: the declaration order of [`LANGS`].
    const fn idx(self) -> usize {
        self as usize
    }

    /// This language's entry in a score table. Every `Lang` has one, since
    /// the table is [`LANG_COUNT`] long.
    fn score(self, scores: &Scores) -> u16 {
        scores.0.get(self.idx()).copied().unwrap_or(0)
    }

    /// The scored language a file type names, if the table scores it.
    fn from_file_type(ft: FileType) -> Option<Self> {
        LANGS.iter().copied().find(|l| l.to_file_type() == ft)
    }
}

/// Per-language scores, indexed by [`Lang`].
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Scores([u16; LANG_COUNT]);

impl Scores {
    /// The best score of any language.
    fn best(&self) -> u16 {
        self.0.iter().copied().max().unwrap_or(0)
    }
}

// High-signal patterns only. Each language needs >=10 points to match.
// Conclusive (10) = almost never appears outside this language.
// Strong (5)      = common idiom, needs a second hit to confirm.
const PATTERNS: &[(&[u8], Lang, u8)] = &[
    // ── Shell ──
    (b"export ", Lang::Shell, 5),
    (b"set -e", Lang::Shell, 5),
    (b"if [", Lang::Shell, 5),
    (b"case $", Lang::Shell, 5),
    (b"; then\n", Lang::Shell, 5),
    (b"; then\r", Lang::Shell, 5),
    (b"; do\n", Lang::Shell, 5),
    (b"; do\r", Lang::Shell, 5),
    // Compact one-line POSIX control terminators (`case ... ;; esac`,
    // `for ...; do ...; done`, `if ...; then ...; fi`). Token-boundary gated
    // in `scan_scores` so C labels (`; done:`) and minified identifiers
    // (`;finally`, `;filter`) never score.
    (b";esac", Lang::Shell, 5),
    (b"; esac", Lang::Shell, 5),
    (b";done", Lang::Shell, 5),
    (b"; done", Lang::Shell, 5),
    (b";fi", Lang::Shell, 5),
    (b"; fi", Lang::Shell, 5),
    (b"$(uname ", Lang::Shell, 5),
    (b" && curl ", Lang::Shell, 10),
    (b" && chmod +x ", Lang::Shell, 10),
    (b" && chmod ", Lang::Shell, 5),
    (b"&&chmod ", Lang::Shell, 5),
    (b";chmod ", Lang::Shell, 5),
    (b"; chmod ", Lang::Shell, 5),
    (b"&&curl ", Lang::Shell, 5),
    (b"||curl ", Lang::Shell, 5),
    (b"|| curl ", Lang::Shell, 5),
    (b";curl ", Lang::Shell, 5),
    (b"; curl ", Lang::Shell, 5),
    (b"|curl ", Lang::Shell, 5),
    (b"| curl ", Lang::Shell, 5),
    (b" && wget ", Lang::Shell, 5),
    (b"&&wget ", Lang::Shell, 5),
    (b"||wget ", Lang::Shell, 5),
    (b"|| wget ", Lang::Shell, 5),
    (b";wget ", Lang::Shell, 5),
    (b"; wget ", Lang::Shell, 5),
    (b"||busybox ", Lang::Shell, 5),
    (b"|| busybox ", Lang::Shell, 5),
    (b"busybox wget ", Lang::Shell, 5),
    (b"wget -qO ", Lang::Shell, 5),
    (b"wget -O ", Lang::Shell, 5),
    (b"curl -fsSL http", Lang::Shell, 10),
    (b"curl -sSL http", Lang::Shell, 10),
    (b"curl -sk http", Lang::Shell, 10),
    (b"wget -qO- http", Lang::Shell, 10),
    (b"curl -fsSL ", Lang::Shell, 5),
    (b"curl -fsS ", Lang::Shell, 5),
    (b"curl -sSL ", Lang::Shell, 5),
    (b"curl -sk ", Lang::Shell, 5),
    (b"curl -s ", Lang::Shell, 5),
    (b">/dev/null 2>&1", Lang::Shell, 5),
    (b"2>/dev/null || ", Lang::Shell, 5),
    (b"fetch -qo ", Lang::Shell, 5),
    (b"fetch -o ", Lang::Shell, 5),
    (b"|base64 -d", Lang::Shell, 5),
    (b"| base64 -d", Lang::Shell, 5),
    (b"|base64 --decode", Lang::Shell, 5),
    (b"|bash", Lang::Shell, 5),
    (b"|sh\n", Lang::Shell, 5),
    (b"|sh;", Lang::Shell, 5),
    (b"|sh|", Lang::Shell, 5),
    (b" && /", Lang::Shell, 5),
    (b"&&/", Lang::Shell, 5),
    (b"cd $", Lang::Shell, 5),
    (b"curl -O http", Lang::Shell, 5),
    // Shell's own control syntax and path idioms: supporting weight, so prose
    // that mentions one command does not type itself.
    (b"cd /", Lang::Shell, 5),
    (b" || /", Lang::Shell, 5),
    (b"wget http", Lang::Shell, 5),
    // Detaching a command and piping a download into an interpreter are
    // shell's own syntax, not words prose strings together.
    (b"nohup ", Lang::Shell, 5),
    (b"| bash", Lang::Shell, 5),
    (b"| sh\n", Lang::Shell, 5),
    // Shebang-less cleanup scripts are nothing but command lines: a run of
    // `rm -rf /path`, `pkill -f` and `chattr -i` read top to bottom by `sh`.
    // Anchored at a line start so prose and code strings quoting one command
    // do not score; each needs a second hit to name the file.
    (b"\nrm -rf /", Lang::Shell, 5),
    (b"\npkill -", Lang::Shell, 5),
    (b"\nchattr -", Lang::Shell, 5),
    // pacman/AUR `.install` scriptlet hook functions. These are shell function
    // definitions (`name() {`) with names reserved by pacman's install-scriptlet
    // convention, so the `() {` definition form keyed to a pacman hook name is
    // conclusive shell — it never appears in other languages. Detecting these by
    // content (not by the `.install` extension) avoids mis-typing Debian
    // `debian/*.install` files, which share the extension but are plain
    // newline-separated path lists with no scriptlet functions. Content-based
    // detection also recovers scriptlets shipped with a renamed or absent
    // extension.
    (b"post_install() {", Lang::Shell, 10),
    (b"pre_install() {", Lang::Shell, 10),
    (b"post_upgrade() {", Lang::Shell, 10),
    (b"pre_upgrade() {", Lang::Shell, 10),
    (b"post_remove() {", Lang::Shell, 10),
    (b"pre_remove() {", Lang::Shell, 10),
    // ── Python ──
    (b"if __name__", Lang::Python, 10),
    (b"import os", Lang::Python, 10),
    (b"base64.b64decode", Lang::Python, 10),
    (b"def ", Lang::Python, 5),
    (b"except ", Lang::Python, 5),
    (b"exec(", Lang::Python, 5),
    (b"subprocess.", Lang::Python, 5),
    (b"self.", Lang::Python, 5),
    // ── PowerShell ──
    (b"$ErrorActionPreference", Lang::PowerShell, 10),
    (b"[System.Convert]", Lang::PowerShell, 10),
    (b" -bxor ", Lang::PowerShell, 10),
    (b"Write-Host", Lang::PowerShell, 5),
    (b"Invoke-", Lang::PowerShell, 5),
    (b"New-Object", Lang::PowerShell, 5),
    // Advanced-function and assembly-loading syntax. Neither form exists
    // outside PowerShell: C# cmdlets declare `[Cmdlet(...)]`, and `$env:` is
    // the PowerShell environment drive (`%X%` in batch, `$X` in shell).
    (b"[CmdletBinding(", Lang::PowerShell, 10),
    (b"Add-Type -", Lang::PowerShell, 10),
    (b"$env:", Lang::PowerShell, 5),
    (b"[Byte[]]", Lang::PowerShell, 10),
    // ── Perl ──
    (b"use strict;", Lang::Perl, 10),
    (b"use warnings;", Lang::Perl, 10),
    (b"use strict\n", Lang::Perl, 10),
    (b"use strict\r", Lang::Perl, 10),
    (b"use warnings\n", Lang::Perl, 10),
    (b"use warnings\r", Lang::Perl, 10),
    (b"my $", Lang::Perl, 5),
    (b"chomp", Lang::Perl, 5),
    // ── PHP ──
    // PHP fragments and PHP+HTML hybrids may lack a leading `<?php` tag.
    // Score PHP-specific globals and WordPress hook idioms so `elseif ` in
    // those files does not win as Lua.
    (b"<?php", Lang::Php, 10),
    // A short open tag at a line break (`<?` then whitespace). `<?php` is
    // scored above, and this form does not match `<?xml`.
    (b"<?\n", Lang::Php, 10),
    (b"<?\r", Lang::Php, 10),
    (b"<? ", Lang::Php, 10),
    (b"$_SERVER", Lang::Php, 10),
    // PHP 4 class properties are `var $name`. The same `var ` prefix is a
    // JavaScript declaration; the longer match wins, so `var $pwd` scores for
    // PHP alone.
    (b"var $", Lang::Php, 10),
    // Posted-command webshells unescape with stripslashes(). No other
    // language spells that function.
    (b"stripslashes(", Lang::Php, 10),
    (b"$_POST", Lang::Php, 10),
    (b"$_GET", Lang::Php, 10),
    (b"add_filter(", Lang::Php, 10),
    (b"add_action(", Lang::Php, 10),
    (b"esc_html(", Lang::Php, 5),
    (b"preg_replace(", Lang::Php, 5),
    // ── Batch ──
    (b"@echo", Lang::Batch, 10),
    (b"@ECHO", Lang::Batch, 10),
    (b"%~dp0", Lang::Batch, 10),
    (b"SETLOCAL", Lang::Batch, 5),
    (b"GOTO ", Lang::Batch, 5),
    (b"IF EXIST", Lang::Batch, 5),
    // The three above are upper-case only, and batch is a case-insensitive
    // language that people write in lower case. Lower-case `goto`/`if exist`
    // would collide with C and Go; these four are spelled the same way
    // nowhere else.
    (b"errorlevel", Lang::Batch, 10),
    (b"ERRORLEVEL", Lang::Batch, 10),
    (b"ctty ", Lang::Batch, 10),
    (b"attrib +", Lang::Batch, 5),
    // `@` before a command suppresses its echo, and `if exist` is the batch
    // file test. Scripts that never say `@echo off` still write
    // `@if exist C:\x del C:\x` on every line. SCSS has `@if` but never
    // `@if exist`.
    (b"@if exist ", Lang::Batch, 10),
    // The doubled `%%` is how a batch file spells a loop variable.
    (b"for %%", Lang::Batch, 10),
    (b"@if not exist ", Lang::Batch, 10),
    (b"@deltree ", Lang::Batch, 10),
    (b"@del ", Lang::Batch, 5),
    (b"@copy ", Lang::Batch, 5),
    // ── VBScript ──
    (b"WScript.", Lang::Vbs, 10),
    (b"Option Explicit", Lang::Vbs, 10),
    (b"CreateObject(", Lang::Vbs, 5),
    (b"End Sub", Lang::Vbs, 5),
    (b"End Function", Lang::Vbs, 5),
    // ── Lua ──
    (b"setmetatable", Lang::Lua, 10),
    (b"getmetatable", Lang::Lua, 10),
    (b"getfenv", Lang::Lua, 10),
    (b"setfenv", Lang::Lua, 10),
    (b"ipairs(", Lang::Lua, 5),
    (b"pairs(", Lang::Lua, 5),
    (b"elseif ", Lang::Lua, 5),
    // Obfuscated Lua (Prometheus, Luraph and kin) ships as one minified line,
    // and the environment calls above sit at its far end, past every window.
    // A bare `...` parameter list is Lua's vararg -- JavaScript's rest
    // parameter needs a name -- and `local function` is spelled nowhere else.
    // Minifiers glue `end` to the preceding bracket; no other scored language
    // closes a block that way.
    (b"function(...)", Lang::Lua, 10),
    // The same vararg function wrapped in parentheses, as minifiers write
    // an immediately invoked one; longer than JavaScript's `(function(`, so
    // it is the one counted.
    (b"(function(...)", Lang::Lua, 10),
    (b"local function ", Lang::Lua, 10),
    // Not-equal is `~=` only in Lua (Perl binds `=~`, C-family `!=`). Scored
    // as support: Matlab and Octave spell it the same way.
    (b" ~= ", Lang::Lua, 5),
    // The rule an Nmap NSE script assigns to say when it runs. The names are
    // Nmap's own and a script has exactly one of them at the start of a line.
    (b"\nportrule = ", Lang::Lua, 10),
    (b"\nhostrule = ", Lang::Lua, 10),
    (b"\nprerule = ", Lang::Lua, 10),
    (b"\npostrule = ", Lang::Lua, 10),
    // A `local` declaration. It opens its line, assigns with a spaced `=`
    // and names a plain identifier; the checks are in `scan_scores`, which
    // keeps shell's `local x=1`, Perl's `local $x` and prose out. The longer
    // `local function ` above is matched first. Support only: one declaration
    // in front of prose says nothing, a file of them does.
    (b"local ", Lang::Lua, 5),
    (b"]end ", Lang::Lua, 5),
    (b")end ", Lang::Lua, 5),
    // ── JavaScript ──
    (b"module.exports", Lang::JavaScript, 10),
    // The strict-mode directive is a quoted string statement; Perl's pragma
    // is bare (`use strict;`), so the quoted forms are JavaScript's alone.
    // Dropped JScript stages often open with it and then one huge line.
    (b"'use strict';", Lang::JavaScript, 10),
    (b"\"use strict\";", Lang::JavaScript, 10),
    (b"(function(", Lang::JavaScript, 5),
    // The global a webpack chunk registers with; longer than Python's `self.`,
    // which `self.webpackChunk_N_E` otherwise scores twice on its first line.
    (b"self.webpackChunk", Lang::JavaScript, 10),
    (b"===", Lang::JavaScript, 5),
    // `console.log(` (the JS call), not bare `console.` — the latter matches
    // source filenames like `console.cpp` / `reporter_console.cpp` listed in
    // build files, mis-typing them as JavaScript.
    (b"console.log(", Lang::JavaScript, 5),
    (b"document.", Lang::JavaScript, 5),
    (b"window.", Lang::JavaScript, 5),
    (b"addEventListener", Lang::JavaScript, 5),
    // Forms that appear in modern JS with none of the tokens above: an arrow
    // function with a block body, JSON serialization, and CommonJS require.
    (b"=> {", Lang::JavaScript, 5),
    (b"JSON.stringify", Lang::JavaScript, 10),
    (b"getBuiltinModule", Lang::JavaScript, 10),
    (b"globalThis.process", Lang::JavaScript, 10),
    (b"process.env", Lang::JavaScript, 5),
    (b"require(\"", Lang::JavaScript, 10),
    (b"require('", Lang::JavaScript, 10),
    // `var `/`let `/`const ` are JS variable declarations. `var ` especially is
    // dense in obfuscated/minified JS (every renamed local), so it must score
    // for JS — not only Kotlin (which prefers `val`). Supporting weight: a
    // single decl word isn't conclusive on its own.
    (b"var ", Lang::JavaScript, 5),
    (b"let ", Lang::JavaScript, 5),
    (b"const ", Lang::JavaScript, 5),
    // ── C/C++/ASM ──
    // A pointer-to-char declaration: JavaScript has no `char *`, so it
    // outweighs the `const ` JS weight in headerless generated C tables.
    (b"const char *", Lang::C, 10),
    (b"#include <", Lang::C, 10),
    (b"#include \"", Lang::C, 10),
    (b"section .text", Lang::C, 10),
    (b"[BITS 32]", Lang::C, 10),
    // ── Kotlin ──
    // `package ` is NOT conclusive: it appears in English prose ("a package
    // for…"), Java, and package-manifest text, so it stays a supporting weight
    // and must be corroborated by a second Kotlin hit. The Kotlin-exclusive
    // tokens (`import kotlin`, `suspend fun `) carry the conclusive weight.
    (b"package ", Lang::Kotlin, 5),
    (b"import kotlin", Lang::Kotlin, 10),
    (b"fun main(", Lang::Kotlin, 5),
    // `val ` is Kotlin-characteristic (Kotlin prefers immutable `val`). `var `
    // is not scored for Kotlin: it is a core JavaScript keyword and dominates
    // obfuscated JS, which would otherwise score as Kotlin.
    (b"val ", Lang::Kotlin, 5),
    (b"suspend fun ", Lang::Kotlin, 10),
    // ── Dockerfile ──
    (b"\nFROM ", Lang::Dockerfile, 10),
    (b"FROM scratch", Lang::Dockerfile, 10),
    (b"\nRUN ", Lang::Dockerfile, 5),
    (b"\nCMD [", Lang::Dockerfile, 10),
    (b"\nENTRYPOINT", Lang::Dockerfile, 10),
    (b"\nWORKDIR ", Lang::Dockerfile, 5),
    (b"\nCOPY ", Lang::Dockerfile, 5),
    (b"\nEXPOSE ", Lang::Dockerfile, 5),
    (b"\nVOLUME ", Lang::Dockerfile, 5),
    (b"\nHEALTHCHECK", Lang::Dockerfile, 10),
    // ── Clojure / ClojureScript / EDN ──
    // Clojure source heavily shares tokens with the Python pattern list
    // (`def `, `exec(`, `self.`) so its conclusive patterns are weighted high
    // enough to win even when Python scores on incidental hits.
    (b"(defn ", Lang::Clojure, 10),
    (b"(defn- ", Lang::Clojure, 10),
    (b"(defmacro ", Lang::Clojure, 10),
    (b"(defprotocol ", Lang::Clojure, 10),
    (b"(defmethod ", Lang::Clojure, 10),
    (b"(defmulti ", Lang::Clojure, 10),
    (b"(defrecord ", Lang::Clojure, 10),
    (b"(deftype ", Lang::Clojure, 10),
    (b"(ns ", Lang::Clojure, 10),
    (b":require ", Lang::Clojure, 10),
    (b":require\n", Lang::Clojure, 10),
    (b":require\r", Lang::Clojure, 10),
    (b"#?(:clj", Lang::Clojure, 10),
    (b"#?(:cljs", Lang::Clojure, 10),
    (b"(let [", Lang::Clojure, 5),
    (b"(if-let [", Lang::Clojure, 5),
    (b"(when-let [", Lang::Clojure, 5),
    (b"(fn [", Lang::Clojure, 5),
    // ── AppleScript ──
    // AMOS/Shub-family stealers are routinely delivered as plaintext AppleScript
    // with a random or `.unknown` extension, so content sniffing matters. These
    // idioms are AppleScript-exclusive (no other scripting language uses them):
    // `do shell script`, `tell application "`, `quoted form of`, `POSIX path of`,
    // and the `on <handler>(` / `end <handler>` block form.
    (b"do shell script", Lang::AppleScript, 10),
    (b"tell application \"", Lang::AppleScript, 10),
    (b"quoted form of", Lang::AppleScript, 10),
    (b"POSIX path of", Lang::AppleScript, 10),
    (b"end tell", Lang::AppleScript, 5),
    (b"end repeat", Lang::AppleScript, 5),
    (b"on run", Lang::AppleScript, 5),
    (b"with hidden answer", Lang::AppleScript, 10),
    (b"use framework \"", Lang::AppleScript, 10),
    (b"use scripting additions", Lang::AppleScript, 10),
    (b"current application's ", Lang::AppleScript, 10),
    // ── Objective-C ──
    // The compiler directives no C, C++ or Swift file spells. Objective-C is
    // a superset of C, so a real `.m` also scores for C on every `#include`;
    // `scored_type` resolves that pairing toward Objective-C, which these
    // directives are needed for.
    // `@property` alone is a Python decorator, so only the attribute form.
    (b"@interface ", Lang::ObjectiveC, 10),
    (b"@implementation ", Lang::ObjectiveC, 10),
    (b"@autoreleasepool", Lang::ObjectiveC, 10),
    (b"@selector(", Lang::ObjectiveC, 10),
    (b"@synthesize ", Lang::ObjectiveC, 10),
    (b"@property (", Lang::ObjectiveC, 10),
    (b"@property(", Lang::ObjectiveC, 10),
    (b"#import <", Lang::ObjectiveC, 10),
    (b"#import \"", Lang::ObjectiveC, 10),
    (b"NSLog(@\"", Lang::ObjectiveC, 10),
    (b"alloc] init", Lang::ObjectiveC, 10),
    (b"@end\n", Lang::ObjectiveC, 5),
    (b"@end\r", Lang::ObjectiveC, 5),
    // ── Go ──
    // Extensionless Go files often declare locals with `var ` and open with
    // `package main`, which otherwise lets JavaScript (`var `) or Kotlin
    // (`package `) win. `package main\n` is longer than `package `, so the
    // leftmost-longest automaton attributes it to Go alone.
    (b"package main\n", Lang::Go, 10),
    (b"package main\r", Lang::Go, 10),
    (b"func main() {", Lang::Go, 10),
    (b"import (\n", Lang::Go, 10),
    (b"import (\r", Lang::Go, 10),
    (b"if err != nil", Lang::Go, 10),
    (b"go func(", Lang::Go, 10),
    (b"func ", Lang::Go, 5),
    (b" := ", Lang::Go, 5),
    (b"defer ", Lang::Go, 5),
];

/// The automaton over [`PATTERNS`]; a match's pattern id is its index there.
/// The patterns are fixed at compile time, so a build failure is a bug in this
/// file, not something an input can cause; it panics on first use rather than
/// quietly disabling every language.
static SCANNER: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostLongest)
        .build(PATTERNS.iter().map(|(pattern, _, _)| pattern))
        .expect("heuristic patterns are a valid Aho-Corasick set")
});

/// Whether the text after `package ` is a dotted name that ends its statement.
fn is_package_name_line(rest: &[u8]) -> bool {
    let line = rest
        .split(|&b| b == b'\n' || b == b'\r')
        .next()
        .unwrap_or_default()
        .trim_ascii();
    let name_len = line
        .iter()
        .position(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'`')))
        .unwrap_or(line.len());
    let after = line.get(name_len..).unwrap_or_default().trim_ascii_start();
    name_len > 0 && (after.is_empty() || after.starts_with(b";") || after.starts_with(b"/"))
}

/// Single-pass scan using Aho-Corasick. Returns per-language scores.
fn scan_scores(data: &[u8]) -> Scores {
    let mut scores = Scores::default();
    // `self.` is how Lua objects and Python methods both reach their fields.
    // Nineteen of them in an NSE brute-force script outscored Lua's own
    // tokens as Python; real Python also has `def`, `import` and the like,
    // so the first hits say all `self.` can say.
    let mut self_hits = 0u8;

    for mat in SCANNER.find_iter(data) {
        // The match, the byte before it and everything after it. The
        // automaton only reports spans inside `data`.
        let Some((before, from)) = data.split_at_checked(mat.start()) else {
            continue;
        };
        let Some((m, rest)) = from.split_at_checked(mat.len()) else {
            continue;
        };
        let prev = before.last().copied();
        // Compact POSIX shell terminators (`;esac`, `;done`, `;fi`) must end on
        // a shell delimiter or EOF, never a C/JS label (`; done:`) or identifier
        // prefix (`;finally`, `;filter`).
        if matches!(
            m,
            b";esac" | b"; esac" | b";done" | b"; done" | b";fi" | b"; fi"
        ) && !rest.first().is_none_or(|b| {
            matches!(
                b,
                b';' | b'\n' | b'\r' | b' ' | b'\t' | b'&' | b'|' | b'}' | b')'
            )
        }) {
            continue;
        }
        // `===` (JS strict-equality) must not score when it is part of a
        // longer run of '=' — e.g. "=========" separator lines or reST/
        // Markdown header rules.
        if m == b"===" && (prev == Some(b'=') || rest.first() == Some(&b'=')) {
            continue;
        }
        // A line holding nothing but `===` is a prose separator (a LICENSE
        // splitting its exceptions), not a strict-equality expression.
        if m == b"==="
            && before
                .rsplit(|&b| b == b'\n')
                .next()
                .is_some_and(|line| line.trim_ascii().is_empty())
            && rest
                .split(|&b| b == b'\n')
                .next()
                .is_some_and(|line| line.trim_ascii().is_empty())
        {
            continue;
        }
        // Hash-prefixed prose headings can use exactly three equals signs on
        // each side. They are not JavaScript strict-equality expressions.
        if m == b"==="
            && before
                .rsplit(|&b| b == b'\n')
                .next()
                .map(<[u8]>::trim_ascii_start)
                .is_some_and(|line| {
                    line.starts_with(b"#") && line.get(1).is_some_and(u8::is_ascii_whitespace)
                })
        {
            continue;
        }
        // `document.`/`window.` are JS DOM-global accesses only when a member
        // name follows (document.getElementById, window.location). English
        // prose ends sentences with "…this document." / "…the window.", where
        // the dot is followed by whitespace/EOL/an uppercase next sentence —
        // never a lowercase member. Require a lowercase member char so a
        // license, README, or changelog does not score as JavaScript.
        if (m == b"document." || m == b"window.")
            && !rest.first().is_some_and(u8::is_ascii_lowercase)
        {
            continue;
        }
        // `start WScript.exe x.vbs` is a batch file launching the host, not
        // VBScript calling it; the object model is `WScript.Echo`,
        // `WScript.CreateObject`, never `.exe`.
        if m == b"WScript."
            && rest
                .get(..3)
                .is_some_and(|x| x.eq_ignore_ascii_case(b"exe"))
        {
            continue;
        }
        // An AppleScript `on run` handler is a pair of whole tokens, not
        // the tail of prose such as "anacron runs" or "on running".
        if m == b"on run"
            && (prev.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
                || rest
                    .first()
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_'))
        {
            continue;
        }
        // "re-export to another country" and "xexport " are prose or names,
        // not the `export NAME=value` builtin, which follows a delimiter.
        if m == b"export "
            && prev.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            continue;
        }
        // "itself." contains `self.`, "Applet " contains `let `, and
        // "eval " contains `val `. A declaration sits on a token boundary;
        // `let ` followed by a function word is prose.
        if matches!(
            m,
            b"let " | b"var " | b"const " | b"def " | b"except " | b"self." | b"val "
        ) && prev.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            continue;
        }
        // A `val` binding names something: an identifier, a quoted one, a
        // destructuring list or a type parameter. "HEADER:name:val  - Match"
        // in a rule file's comments does not.
        if m == b"val "
            && !rest.trim_ascii_start().first().is_some_and(|&b| {
                b.is_ascii_alphabetic() || !b.is_ascii() || matches!(b, b'_' | b'`' | b'(' | b'<')
            })
        {
            continue;
        }
        // A Kotlin `package` header opens its line. Mid-sentence prose
        // ("installs the package inside…", "No package name") is not one,
        // and two such sentences in a README reached the Kotlin threshold.
        if m == b"package "
            && !before
                .rsplit(|&b| b == b'\n')
                .next()
                .unwrap_or_default()
                .iter()
                .all(|b| matches!(b, b' ' | b'\t'))
        {
            continue;
        }
        // The header names one dotted identifier. Wrapped prose also starts
        // lines with "package", followed by more words.
        if m == b"package " && !is_package_name_line(rest) {
            continue;
        }
        if m == b"let " {
            const PROSE: &[&[u8]] = &[
                b"the ", b"the\n", b"a ", b"an ", b"us ", b"me ", b"it ", b"you ", b"them ",
                b"this ", b"that ", b"your ", b"there ", b"him ", b"her ",
            ];
            if PROSE.iter().any(|word| rest.starts_with(word)) {
                continue;
            }
        }
        // PHP and Lua both spell `elseif`. Lua requires `then`, while PHP
        // follows the condition with a brace or colon. Repeated PHP browser/OS
        // branches must not outscore the file's own PHP opening tag as Lua.
        if m == b"elseif " {
            let line = rest
                .split(|&b| b == b'\n' || b == b'\r')
                .next()
                .unwrap_or(rest);
            if !line
                .split(u8::is_ascii_whitespace)
                .any(|word| word == b"then")
            {
                continue;
            }
        }
        if m == b"self." {
            self_hits = self_hits.saturating_add(1);
            if self_hits > 2 {
                continue;
            }
        }
        let line_before = before.rsplit(|&b| b == b'\n').next().unwrap_or_default();
        let opens_line = line_before.iter().all(|b| matches!(b, b' ' | b'\t'));
        let rest_of_line = rest
            .split(|&b| b == b'\n' || b == b'\r')
            .next()
            .unwrap_or(rest);
        if m == b"local " {
            let plain_name = rest
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_');
            let spaced_assignment = rest_of_line.windows(3).any(|w| w == b" = ");
            if !(opens_line && plain_name && spaced_assignment) {
                continue;
            }
        }
        // A line that is only `require("name")` -- no `;`, no assignment, no
        // call chained on it -- is how Lua loads a library for its side
        // effect (Nmap's NSE scripts open this way). JavaScript writes a
        // CommonJS require as an assignment or ends it with `;`. Several of
        // these once outscored a Lua file's own tokens as JavaScript.
        if matches!(m, b"require(\"" | b"require('")
            && opens_line
            && matches!(rest_of_line.trim_ascii_end(), [.., b'"' | b'\'', b')'])
            && !rest_of_line.contains(&b';')
        {
            if let Some(score) = scores.0.get_mut(Lang::Lua.idx()) {
                *score = score.saturating_add(5);
            }
            continue;
        }
        let Some(&(_, lang, weight)) = PATTERNS.get(mat.pattern().as_usize()) else {
            continue;
        };
        if let Some(score) = scores.0.get_mut(lang.idx()) {
            *score = score.saturating_add(u16::from(weight));
        }
    }

    scores
}

/// Recognize a leading PowerShell here-string assignment even when a large
/// literal hides all command tokens from the usual 4 KiB scoring window.
/// Only blank/comment lines may precede it; require the matching terminator
/// and conclusive PowerShell evidence in the following bounded source window.
fn leading_powershell_here_string(data: &[u8]) -> bool {
    let head = data.get(..SCAN_LIMIT).unwrap_or(data);
    let mut offset = 0;
    for line in head.split_inclusive(|&b| b == b'\n') {
        offset += line.len();
        let line = line.trim_ascii();
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let Some(rest) = line.strip_prefix(b"$") else {
            return false;
        };
        let name_len = rest
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
            .count();
        if name_len == 0 || rest.first().is_some_and(u8::is_ascii_digit) {
            return false;
        }
        let Some(value) = rest
            .get(name_len..)
            .unwrap_or_default()
            .trim_ascii_start()
            .strip_prefix(b"=")
        else {
            return false;
        };
        let value = value.trim_ascii();
        if !matches!(value, b"@'" | b"@\"") {
            return false;
        }
        let Some(&quote) = value.get(1) else {
            return false;
        };
        let body = data
            .get(offset..data.len().min(32 * 1024 * 1024))
            .unwrap_or_default();
        let mut consumed = offset;
        for literal_line in body.split_inclusive(|&b| b == b'\n') {
            consumed += literal_line.len();
            // PowerShell closing delimiters begin in column zero.
            if literal_line.trim_ascii_end() == [quote, b'@'] {
                let after = data
                    .get(consumed..data.len().min(consumed + SCAN_LIMIT))
                    .unwrap_or_default();
                return Lang::PowerShell.score(&scan_scores(after)) >= THRESHOLD;
            }
        }
        return false;
    }
    false
}

/// The language the scorer finds in `data`, read as [`Sniff::scored_type`]
/// reads it. A caller with a [`Sniff`] of its own asks it instead, so the
/// work is kept.
pub(super) fn detect_from_content(data: &[u8]) -> Option<FileType> {
    Sniff::new(Path::new(""), data).scored_type()
}

/// The scorer's head window of `body`, the text past its leading
/// whitespace.
pub(super) fn head_scores(body: &[u8]) -> Scores {
    scan_scores(body.get(..SCAN_LIMIT).unwrap_or(body))
}

/// Shell scripts can store nearly all syntax inside quoted assignments.
/// An eval whose operand is a long concatenation of simple shell variable
/// expansions supplies the executable-language evidence that the fragments lack.
fn looks_like_shell_fragment_eval(head: &[u8]) -> bool {
    if !contains(head, b"eval")
        || memchr::memchr_iter(b'=', head)
            .filter(|&offset| matches!(head.get(offset + 1), Some(b'\'' | b'"')))
            .take(8)
            .count()
            < 8
    {
        return false;
    }
    head.split(|&b| b == b'\n').any(|line| {
        let line = line.trim_ascii();
        let line = line.strip_suffix(b";").unwrap_or(line).trim_ascii_end();
        let Some(operand) = line
            .strip_prefix(b"eval")
            .filter(|rest| matches!(rest.first(), Some(b' ' | b'\t')))
            .and_then(|rest| rest.trim_ascii_start().strip_prefix(b"\"$"))
            .and_then(|rest| rest.strip_suffix(b"\""))
        else {
            return false;
        };
        let mut count = 0;
        for name in operand.split(|&b| b == b'$') {
            let name = name
                .strip_prefix(b"{")
                .and_then(|rest| rest.strip_suffix(b"}"))
                .unwrap_or(name);
            if !name
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
                || !name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                return false;
            }
            count += 1;
        }
        count >= 8
    })
}

/// Whether every non-blank line is a Common or Combined Log Format record:
/// `host ident user [02/Jan/2006:15:04:05 -0700] "request" status ...`.
///
/// A server under attack logs the attacker's commands inside the request, so
/// the log scores as shell. Every line has to match, not just a leading run:
/// records pasted above a script must not turn the script into a log.
fn looks_like_access_log(data: &[u8]) -> bool {
    let mut records = 0_usize;
    data.split(|&b| b == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|line| !line.is_empty())
        .all(|line| {
            records += 1;
            is_access_log_record(line)
        })
        && records >= 2
}

fn is_access_log_record(line: &[u8]) -> bool {
    let Some(open) = memchr::memmem::find(line, b" [") else {
        return false;
    };
    let (Some(head), Some(stamp)) = (line.get(..open), line.get(open + 2..)) else {
        return false;
    };
    // host, ident and user: three words free of shell syntax.
    let mut words = 0;
    for word in head.split(|&b| b == b' ') {
        if word.is_empty()
            || !word
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b".:-_@%".contains(b))
        {
            return false;
        }
        words += 1;
    }
    // `d` is a digit, `a` a letter, `s` a sign; anything else is literal.
    let shape = b"dd/aaa/dddd:dd:dd:dd sdddd] \"";
    if words != 3
        || stamp.len() < shape.len()
        || !shape.iter().zip(stamp).all(|(&want, &got)| match want {
            b'd' => got.is_ascii_digit(),
            b'a' => got.is_ascii_alphabetic(),
            b's' => matches!(got, b'+' | b'-'),
            _ => got == want,
        })
    {
        return false;
    }
    // The request closes with its quote, followed by a three-digit status.
    stamp.get(shape.len()..).is_some_and(|request| {
        request
            .windows(6)
            .any(|w| matches!(w, [b'"', b' ', x, y, z, b' '] if [x, y, z].iter().all(|b| b.is_ascii_digit())))
    })
}

/// The language the content scorer finds in [`Sniff::text`]: the bytes, or
/// their UTF-16 decode, since Windows scripts are routinely saved as UTF-16
/// and every scorer here reads bytes.
pub(super) fn scored_type(sniff: &Sniff<'_>) -> Option<FileType> {
    let data = sniff.text();
    if data.len() < 4 {
        return None;
    }

    // Sectioned key/value configs can quote source tokens in comments or
    // values. Treat their document shape as text before language scoring.
    if looks_like_ini_config(data) {
        return Some(FileType::Text);
    }

    // Detection rules, CI configuration, and package manifests quote the very
    // tokens this table scores: a rule pack hunting Python stagers contains
    // `import os`, one hunting macOS stealers contains `do shell script`. The
    // document is data about a language, not the language. Names normally
    // settle this, but a renamed, disabled, or extensionless copy reaches
    // content sniffing, so the document shape has to decide. Structured data
    // is never one of the scored languages.
    if looks_like_structured_data(data) {
        return None;
    }
    if looks_like_access_log(data) {
        return Some(FileType::Text);
    }

    // Take the scan window from the first byte that carries content. Padding
    // a one-line payload off the left margin with several hundred spaces
    // pushes enough scoring tokens out of a fixed-size head window to drop
    // the file below THRESHOLD; skipping the run makes the window measure
    // content rather than indentation.
    let body = data.trim_ascii_start();
    let head = body.get(..SCAN_LIMIT).unwrap_or(body);
    // WHOIS transcripts may contain `>>>` status banners that resemble
    // interpreter prompts. Multiple registry fields establish that these are
    // response data, not Python source.
    let mut whois_fields = [false; 3];
    for line in head.split(|&b| b == b'\n') {
        let line = line.trim_ascii();
        whois_fields[0] |= line.starts_with(b"Domain Name:");
        whois_fields[1] |= line.starts_with(b"Registry Domain ID:");
        whois_fields[2] |= line.starts_with(b"Registrar WHOIS Server:");
    }
    if whois_fields.into_iter().all(|field| field) {
        return Some(FileType::Text);
    }
    // Boo source resembles Python but uses .NET imports and typed `def`
    // declarations that are not Python syntax. Keep it searchable as text;
    // a Python program merely renamed .boo must still be identified by code.
    if sniff
        .path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("boo"))
        && head.split(|&b| b == b'\n').any(|line| {
            let line = line.trim_ascii();
            (line.starts_with(b"public def ") || line.starts_with(b"public static def "))
                && contains(line, b" as ")
        })
        && head.split(|&b| b == b'\n').any(|line| {
            let line = line.trim_ascii();
            line == b"import System" || line.starts_with(b"import System.")
        })
    {
        return Some(FileType::Text);
    }
    // Ring Qt programs can contain SQL `exec(...)` calls and otherwise score
    // as Python. Preserve them as searchable text until Ring has a language
    // parser; a Python string merely mentioning Ring is not a load statement.
    if head.split(|&b| b == b'\n').next().is_some_and(|line| {
        line.trim_ascii()
            .eq_ignore_ascii_case(b"load \"guilib.ring\"")
    }) && contains(head, b"new qApp")
    {
        return Some(FileType::Text);
    }
    // Pagefind static-site search indexes store each page as `pagefind_dcd`
    // followed by a JSON record of its text. The page prose quotes code often
    // enough to score as a language; the record is data either way.
    if body.starts_with(b"pagefind_dcd{") {
        return Some(FileType::Text);
    }
    // Go text/template documents (Helm NOTES.txt, chart templates) quote
    // shell commands inside `{{- if }}` / `{{ end }}` control actions that no
    // shell can run. Three such lines mark the template; a shebang keeps a
    // script that merely writes one through a heredoc.
    if !body.starts_with(b"#!") && go_template_actions(head) >= 3 {
        return Some(FileType::Text);
    }
    // Batch, VBScript, mIRC and ircII are read line by line, verb first. That
    // runs ahead of the binary and prose guards on purpose: batch files carry
    // ANSI escapes and `echo` whole paragraphs, and the line grammar is what
    // tells a script that talks from prose that mentions a command.
    let script = sniff.evidence();
    // A Dockerfile's `COPY src /dst` reads as a Windows `copy` with a switch;
    // one that opens with `FROM` or `ARG` is left to the token table.
    let verdict = script
        .verdict()
        .filter(|_| !starts_with_dockerfile_instruction(body));
    if let Some(ft) = verdict {
        return Some(ft);
    }

    // Every scored language is text. Object code is not, and two chance
    // occurrences of a two-byte token (`#'`) in a kilobyte of x86 reach
    // THRESHOLD on their own; an unparseable "source" file is worth less than
    // an unidentified one.
    if is_binary(head, Controls::Text) {
        return None;
    }

    if leading_powershell_here_string(body) {
        return Some(FileType::PowerShell);
    }
    if looks_like_shell_fragment_eval(head) {
        return Some(FileType::Shell);
    }
    if looks_like_crontab(head) || looks_like_authorized_keys_command(head) {
        return Some(FileType::Shell);
    }
    if let Some(udev_type) = detect_udev_rules_type(head) {
        return Some(udev_type);
    }

    // Natural-language prose is never one of the scored languages either, but
    // it does quote their keywords: a novel has `const`, `let `, `var ` and
    // `new ` in every chapter, and a megabyte of it typed as JavaScript sends
    // tree-sitter's error recovery on a long walk. Code carries punctuation
    // prose does not, and the head alone tells them apart.
    if data.len() >= PROSE_GUARD_MIN_BYTES && looks_like_prose(head) {
        return None;
    }

    // Whether the head window is padding, with content only further in. The
    // scorer and the JavaScript and PHP gates below all read `body`, so they
    // judge the same windows.
    let padded_head = body.len() > SCAN_LIMIT
        && body
            .iter()
            .take(SCAN_LIMIT)
            .filter(|b| !b.is_ascii_whitespace())
            .count()
            < MIN_CONTENT_BYTES;
    let tail = body
        .get(body.len().saturating_sub(TAIL_SIZE)..)
        .unwrap_or(body);
    let head_scores = *sniff.head_scores();
    // Whether the scores came from the tail, so the structure and tag gates
    // below read it too.
    let mut read_tail = padded_head;
    let mut scores = if padded_head {
        // The head is padding: also scan the tail.
        let mut merged = head_scores;
        for (score, tail_score) in merged.0.iter_mut().zip(scan_scores(tail).0) {
            *score = (*score).max(tail_score);
        }
        merged
    } else if body.len() > SCAN_LIMIT && head_scores.best() < SETTLED_HEAD_SCORE {
        // A preface can push the real language just past the first window: an
        // ASP one-liner list, or `var ` / `eval ` lines, then `<?php` shells a
        // few hundred bytes later. Only the next window may replace a head
        // that never became conclusive; a head that already looks like a real
        // unit stays as it is.
        let head_best = head_scores.best();
        let replaces_head = |best: u16| {
            best >= THRESHOLD && best > head_best && (head_best == 0 || !too_close(head_best, best))
        };
        let next = body
            .get(SCAN_LIMIT..body.len().min(SCAN_LIMIT * 2))
            .unwrap_or_default();
        let next_scores = scan_scores(next);
        if replaces_head(next_scores.best()) {
            next_scores
        } else {
            // An obfuscator's string table can fill both windows: the
            // javascript-obfuscator shape opens with a function returning one
            // array of encoded strings, and the program that decodes and runs
            // them follows it. The tail is that program, provided it is not
            // itself the inside of an unterminated literal.
            let tail_scores = code_from(body, body.len() - tail.len())
                .filter(|code| code.len() >= MIN_CONTENT_BYTES)
                .map(scan_scores);
            if let Some(tail_scores) = tail_scores.filter(|t| replaces_head(t.best())) {
                read_tail = true;
                tail_scores
            } else {
                head_scores
            }
        }
    } else {
        head_scores
    };

    // A long leading string assignment can cover both prefix windows. Read
    // the following source after its lexical closing quote, then use the same
    // language scorer; never infer a language from encoded payload contents.
    let after_assignment = after_leading_string_assignment(body);
    if scores.best() < SETTLED_HEAD_SCORE
        && let Some(rest) = after_assignment.filter(|rest| rest.len() >= MIN_CONTENT_BYTES)
    {
        let candidate = scan_scores(rest.get(..SCAN_LIMIT).unwrap_or(rest));
        if candidate.best() >= THRESHOLD {
            scores = candidate;
        }
    }

    // Batch's and VBScript's tokens are quoted by everything that drops or
    // launches them: a VBScript writing `@echo off` into a `.bat`, a makefile
    // recipe's `@echo`, JScript's `new ActiveXObject("WScript.Shell")`. Their
    // score only stands when some line is actually written in the language.
    for lang in [Lang::Batch, Lang::Vbs] {
        let ft = lang.to_file_type();
        if script.has_lines()
            && (!script.supports(ft) || script.rules_out(ft))
            && let Some(score) = scores.0.get_mut(lang.idx())
        {
            *score = 0;
        }
    }

    // PHP only runs between tags (see the tag gate below), so untagged bytes
    // cannot be PHP -- and must not make a real language look ambiguous
    // either: jQuery's `$this` / `$select` score as PHP variables and pushed
    // a plain plugin under the ambiguity margin.
    if !(has_php_tag(body) || (read_tail && has_php_tag(tail)))
        && let Some(score) = scores.0.get_mut(Lang::Php.idx())
    {
        *score = 0;
    }

    // Find the best and second-best scoring languages
    let mut best_lang: Option<Lang> = None;
    let mut best_score: u16 = 0;
    let mut second_score: u16 = 0;

    for (&lang, &score) in LANGS.iter().zip(&scores.0) {
        if score > best_score {
            second_score = best_score;
            best_score = score;
            best_lang = Some(lang);
        } else if score > second_score {
            second_score = score;
        }
    }

    let mut lang = best_lang?;

    // Must meet threshold
    if best_score < THRESHOLD {
        return None;
    }

    // Objective-C is C plus directives C never has, so every `#include` in a
    // `.m` scores for C and a large file drowns the handful of `@interface`
    // lines. Any conclusive Objective-C directive settles it.
    let objc = Lang::ObjectiveC.score(&scores);
    if lang == Lang::C && objc >= THRESHOLD {
        lang = Lang::ObjectiveC;
        best_score = objc;
        // Still ambiguous against any language other than its own C base.
        second_score = LANGS
            .iter()
            .filter(|l| !matches!(l, Lang::C | Lang::ObjectiveC))
            .map(|l| l.score(&scores))
            .max()
            .unwrap_or(0);
    }

    // Ambiguity: if the second-best is close, bail
    if second_score > 0 && too_close(second_score, best_score) {
        return None;
    }

    // JavaScript's supporting tokens (`var `/`let `/`const `/`document.`…) are
    // short and accumulate in English prose — a license that mentions "tablet"
    // and "outlet" hits `let ` twice (= THRESHOLD), and a README ending
    // sentences with "this document." scores too. Real JavaScript also carries
    // structural syntax: statement terminators and block braces. Require that
    // structure so keyword hits alone never type prose as JavaScript. (Only the
    // heuristic stage is gated — files with a real `.js` extension are resolved
    // earlier by extension and never reach here.)
    if lang == Lang::JavaScript {
        let has_structure = |b: &[u8]| b.iter().any(|&c| matches!(c, b';' | b'{' | b'}'));
        let short_return_call = body.len() <= 256
            && !body.contains(&b'\n')
            && best_score >= 15
            && body.trim_ascii_start().starts_with(b"return ")
            && body.contains(&b'(')
            && body.contains(&b')');
        let structured = has_structure(head)
            || (read_tail && has_structure(tail))
            || after_assignment
                .is_some_and(|rest| has_structure(rest.get(..SCAN_LIMIT).unwrap_or(rest)))
            || short_return_call;
        if !structured {
            return None;
        }
    }

    // A Dockerfile must begin with FROM (ARG may precede it). `\nFROM ` alone is
    // not enough: uppercase SQL puts `FROM` at the start of a line too, and a
    // `SELECT … FROM users` query would otherwise type as a Dockerfile.
    if lang == Lang::Dockerfile && !starts_with_dockerfile_instruction(body) {
        return None;
    }

    // A Dockerfile's `RUN` commands are shell syntax, so a short Dockerfile
    // running `curl -fsSL ... | sh` can outscore `Dockerfile` on `Shell`
    // tokens. Opening with `FROM`/`ARG` plus a Dockerfile instruction settles it.
    if lang == Lang::Shell
        && Lang::Dockerfile.score(&scores) >= 5
        && starts_with_dockerfile_instruction(body)
    {
        return Some(FileType::Dockerfile);
    }

    // PHP is tag-delimited: code only runs between `<?`/`<?php`/`<?=` and `?>`.
    // Without a tag there is no PHP, however many superglobals or WordPress hook
    // names the bytes contain — and those names are ordinary text elsewhere.
    // Detection rules, WAF patterns, changelogs, and log lines quote `$_POST`
    // without being PHP, and a YAML rule file whose regexes match PHP stagers
    // quotes little else. Requiring a delimiter keeps such references from
    // typing data as PHP, while still admitting the tagless fragments this table
    // targets: a fragment cut from a larger file loses its opening tag but keeps
    // the closing one.
    if lang == Lang::Php {
        let tagged = has_php_tag(body) || (read_tail && has_php_tag(tail));
        if !tagged {
            return None;
        }
    }

    Some(lang.to_file_type())
}

/// Whether `head` is a Unix crontab file (comments, blank lines, optional
/// `KEY=VALUE` cron environment assignments, and at least one 5-field or
/// `@macro` cron schedule line). Every cron entry executes through `/bin/sh`,
/// so standalone crontabs classify as [`FileType::Shell`].
///
/// Reads the first 64 lines that are not blank or a comment, so neither a
/// long header nor a stray byte in one hides the jobs after it.
pub(crate) fn looks_like_crontab(head: &[u8]) -> bool {
    let mut jobs = 0usize;
    let lines = head
        .split(|&b| b == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|line| !line.is_empty() && !line.starts_with(b"#"));
    for line in lines.take(64) {
        let line = String::from_utf8_lossy(line);
        if is_crontab_env_line(&line) {
            continue;
        }
        if is_crontab_schedule_line(&line) {
            jobs += 1;
            continue;
        }
        return false;
    }
    jobs > 0
}

pub(crate) fn is_crontab_env_line(line: &str) -> bool {
    let Some((lhs, _)) = line.split_once('=') else {
        return false;
    };
    let lhs = lhs.trim();
    !lhs.is_empty()
        && lhs
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_crontab_schedule_line(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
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
        return is_macro && parts.next().is_some();
    }
    if !is_cron_field(first) {
        return false;
    }
    for _ in 0..4 {
        let Some(field) = parts.next() else {
            return false;
        };
        if !is_cron_field(field) {
            return false;
        }
    }
    let Some(cmd_or_user) = parts.next() else {
        return false;
    };
    // Reject markdown star dividers (`* * * * * *`) and pure numeric tables (`1 2 3 4 5 6`).
    !cmd_or_user.starts_with('*')
        && !cmd_or_user
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b','))
}

pub(crate) fn is_cron_field(field: &str) -> bool {
    let bytes = field.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if bytes.len() > 20 || (!first.is_ascii_digit() && first != b'*') {
        return false;
    }
    let mut digit_run = 0usize;
    for &b in bytes {
        if b.is_ascii_digit() {
            digit_run += 1;
            if digit_run >= 3 {
                return false;
            }
        } else {
            digit_run = 0;
            if !matches!(b, b'*' | b'/' | b',' | b'-') {
                return false;
            }
        }
    }
    true
}

/// Classify a Linux udev `.rules` file: rules containing an external execution
/// directive (`RUN+=`, `RUN=`, `RUN{program}+=`, `PROGRAM=`, `IMPORT{program}=`)
/// classify as [`FileType::Shell`] so shell/script rules and URL extractors run
/// on them; permission/symlink-only udev rules classify as [`FileType::Text`].
fn detect_udev_rules_type(head: &[u8]) -> Option<FileType> {
    let text = std::str::from_utf8(head).ok()?;
    let mut has_exec_rule = false;
    let mut has_policy_rule = false;
    for raw_line in text.lines().take(64) {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let has_selector = line.contains("ACTION==")
            || line.contains("SUBSYSTEM==")
            || line.contains("KERNEL==")
            || line.contains("ATTR{")
            || line.contains("ATTRS{")
            || line.contains("ENV{")
            || line.contains("DRIVERS==");
        let has_exec = line.contains("RUN+=")
            || line.contains("RUN=")
            || line.contains("RUN{program}+=")
            || line.contains("RUN{program}=")
            || line.contains("PROGRAM=")
            || line.contains("IMPORT{program}=");
        let has_action = has_exec
            || line.contains("SYMLINK+=")
            || line.contains("MODE=")
            || line.contains("OWNER=")
            || line.contains("GROUP=")
            || line.contains("GOTO=")
            || line.contains("LABEL=");
        if !has_selector && !has_action {
            return None;
        }
        if has_selector && has_exec {
            has_exec_rule = true;
        } else if has_selector && has_action {
            has_policy_rule = true;
        }
    }
    if has_exec_rule {
        Some(FileType::Shell)
    } else if has_policy_rule {
        Some(FileType::Text)
    } else {
        None
    }
}

/// Whether `head` is an SSH `authorized_keys` file containing a forced
/// `command="..."` entry executed by `sshd` through the login shell.
fn looks_like_authorized_keys_command(head: &[u8]) -> bool {
    const KEY_TYPES: &[&str] = &[
        "ssh-rsa ",
        "ssh-ed25519 ",
        "ecdsa-sha2-",
        "sk-ssh-ed25519@",
        "sk-ecdsa-sha2-",
        "ssh-dss ",
    ];
    let Ok(text) = std::str::from_utf8(head) else {
        return false;
    };
    let mut has_forced_cmd = false;
    for raw_line in text.lines().take(64) {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(key_pos) = KEY_TYPES.iter().filter_map(|k| line.find(k)).min() else {
            return false;
        };
        if let Some(cmd_pos) = line.find("command=\"").or_else(|| line.find("command='"))
            && cmd_pos < key_pos
        {
            has_forced_cmd = true;
        }
    }
    has_forced_cmd
}

/// Whether `runner_up` scores within [`AMBIGUOUS_PERCENT`] of `best`, which
/// must be non-zero. Widened first: a saturated score times 100 overflows
/// `u16`.
fn too_close(runner_up: u16, best: u16) -> bool {
    u32::from(runner_up) * 100 / u32::from(best) > AMBIGUOUS_PERCENT
}

/// PowerShell droppers sometimes conceal commands in a decimal byte array:
/// `$name = @(83,116,97,114,116,...)`. The ordinary keyword scorer cannot see
/// any of the commands until that array is decoded. This shape is distinctive
/// enough to disambiguate an otherwise ambiguous `.ps` suffix when no PostScript
/// header is present.
pub(super) fn has_powershell_char_code_array(data: &[u8]) -> bool {
    let head = data.get(..SCAN_LIMIT).unwrap_or(data);
    let Some(start) = head.windows(2).position(|w| w == b"@(") else {
        return false;
    };
    // Require an assignment immediately before the array, allowing whitespace.
    let prefix = head.get(..start).unwrap_or_default();
    if prefix.iter().rev().find(|b| !b.is_ascii_whitespace()) != Some(&b'=') {
        return false;
    }

    let mut i = start + 2;
    let mut count = 0;
    loop {
        while head.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        let digits = i;
        let mut value = 0u16;
        while let Some(b @ b'0'..=b'9') = head.get(i).copied() {
            value = value * 10 + u16::from(b - b'0');
            if value > 255 {
                return false;
            }
            i += 1;
        }
        let width = i - digits;
        if width == 0 || width > 3 {
            return false;
        }
        count += 1;
        while head.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        match head.get(i) {
            Some(b',') => i += 1,
            Some(b')') => return count >= 8,
            _ => return false,
        }
    }
}

/// The part of `body` from `start` on that lies outside quoted literals:
/// `body[start..]` itself, or what follows the close of a `'`, `"` or
/// backtick string still open at `start`. Literals are read with backslash
/// escapes from the beginning of `body`. A quote inside a comment or regex
/// can only misplace the cut or yield `None`, never invent source. Bodies
/// longer than [`ASSIGNMENT_SCAN_LIMIT`] are not followed.
fn code_from(body: &[u8], start: usize) -> Option<&[u8]> {
    if body.len() > ASSIGNMENT_SCAN_LIMIT {
        return None;
    }
    let mut open: Option<u8> = None;
    let mut cursor = 0;
    while let Some(&b) = body.get(cursor) {
        if cursor >= start && open.is_none() {
            return body.get(cursor..);
        }
        match open {
            Some(_) if b == b'\\' => cursor += 1,
            Some(delimiter) if b == delimiter => open = None,
            None if matches!(b, b'\'' | b'"' | b'`') => open = Some(b),
            _ => {}
        }
        cursor += 1;
    }
    None
}

/// Return the source following a long, leading quoted assignment. The prefix
/// must be an identifier assignment, optionally introduced by a declaration.
/// Work is bounded and escaped quotes are skipped without decoding the string.
fn after_leading_string_assignment(body: &[u8]) -> Option<&[u8]> {
    let quote = body
        .iter()
        .take(256)
        .position(|b| matches!(b, b'\'' | b'"'))?;
    let prefix = std::str::from_utf8(body.get(..quote)?).ok()?.trim();
    let prefix = prefix.strip_suffix('=')?.trim_end();
    let fields: Vec<&str> = prefix.split_whitespace().collect();
    let name = match fields.as_slice() {
        [name] | ["local" | "const" | "let" | "var", name] => *name,
        _ => return None,
    };
    if !name
        .bytes()
        .enumerate()
        .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
        || name.is_empty()
    {
        return None;
    }
    let delimiter = *body.get(quote)?;
    let mut cursor = quote + 1;
    while cursor < body.len().min(ASSIGNMENT_SCAN_LIMIT) {
        match *body.get(cursor)? {
            b'\\' => cursor += 2,
            b if b == delimiter => {
                return (cursor > SCAN_LIMIT * 2)
                    .then(|| body.get(cursor + 1..))
                    .flatten();
            }
            _ => cursor += 1,
        }
    }
    None
}

/// The text the scorers should read instead of `data`, when that differs:
/// UTF-16 narrowed to UTF-8, or a UTF-16 byte-order mark dropped from the
/// 8-bit text behind it. The mark in front of plain ASCII is a batch trick --
/// editors render the script as CJK, and cmd.exe runs it anyway.
///
/// Only what a scorer reads is narrowed: the first [`DECODE_HEAD`] and last
/// [`DECODE_TAIL`] bytes of text, joined by a line break when the file is
/// longer than both.
pub(super) fn decoded_text(data: &[u8]) -> Option<Cow<'_, [u8]>> {
    // UTF-16 spells a line of ASCII with a NUL in every other byte; text
    // without a byte-order mark or an early NUL is not UTF-16.
    if !matches!(data, [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..])
        && memchr::memchr(0, data.get(..64).unwrap_or(data)).is_none()
    {
        return None;
    }
    let (bom, body) = match data {
        [0xFF, 0xFE, rest @ ..] => (Some(Endian::Little), rest),
        [0xFE, 0xFF, rest @ ..] => (Some(Endian::Big), rest),
        _ => (None, data),
    };
    let probe = body.get(..SCAN_LIMIT).unwrap_or(body);
    // UTF-16 spells ASCII with every other byte NUL. 8-bit text behind the
    // mark has next to none -- a stray one at the end is not an encoding.
    let nuls = probe.iter().filter(|&&b| b == 0).count();
    let endian = match (bom, text::utf16_lanes(probe)) {
        (_, Some(lanes)) => lanes,
        (Some(_), None) if nuls * 10 < probe.len() => return Some(Cow::Borrowed(body)),
        (Some(bom), None) => bom,
        (None, None) => return None,
    };
    let narrow = |units: &[u8]| utf16_lossy(units, endian);
    let (head_len, tail_len) = (2 * DECODE_HEAD, 2 * DECODE_TAIL);
    let text = match (body.get(..head_len), body.len().checked_sub(tail_len)) {
        (Some(head), Some(tail_start)) if tail_start > head_len => {
            // Code units start at even offsets.
            let tail = body.get(tail_start & !1..).unwrap_or_default();
            let mut text = narrow(head);
            text.push('\n');
            text.push_str(&narrow(tail));
            text
        }
        _ => narrow(body),
    };
    Some(Cow::Owned(text.into_bytes()))
}

/// Whether `ft` is a language the table scores and the head of the body
/// carries not one of its tokens. `false` for a language the table does not
/// score, which cannot be shown absent.
pub(super) fn lacks_language_evidence(ft: FileType, sniff: &Sniff<'_>) -> bool {
    Lang::from_file_type(ft).is_some_and(|lang| lang.score(sniff.head_scores()) == 0)
}

/// Whether the body carries any scored token of `ft`'s language. `false` for a
/// language the table does not score.
pub(super) fn has_language_evidence(ft: FileType, sniff: &Sniff<'_>) -> bool {
    Lang::from_file_type(ft).is_some_and(|lang| lang.score(sniff.head_scores()) > 0)
}

/// C statement structure: statements ended with `;` alongside braces, a C
/// comment, or a preprocessor line. Objective-C is a superset of C, so a `.m`
/// holding plain C (`int main(...) { GoFunc(); }`) is still what its name says;
/// a MATLAB script, a hosts file, or a batch file under the same letter is not.
pub(super) fn looks_like_c_family(data: &[u8]) -> bool {
    let head = data.get(..SCAN_LIMIT).unwrap_or(data);
    let statement_end = head
        .split(|&b| b == b'\n')
        .any(|line| line.trim_ascii_end().ends_with(b";"));
    statement_end
        && (head.contains(&b'{')
            || contains(head, b"/*")
            || contains(head, b"//")
            || head
                .split(|&b| b == b'\n')
                .any(|l| l.trim_ascii_start().first() == Some(&b'#')))
}

/// Content that contradicts a source-language extension, and what it is
/// instead. The extension is the last word, not the first: a batch file named
/// `.t` is batch whatever Perl's `.t` says, and a page named `.ko` is a page.
/// Four ways to be contradicted:
///
/// * the line grammars read batch, VBScript, mIRC or ircII plainly and find
///   no line of the claimed language -- a `.vbs` that is obfuscated batch, a
///   `.bat` that is VBScript, a `.mrc` holding an ircII script;
/// * the body opens as markup, which no source language (bar the template
///   ones, which stay with their extension) begins with;
/// * the scorer names batch or VBScript outright and finds not one token of
///   the claimed language. Their conclusive tokens (`@echo`, `WScript.`)
///   occur nowhere else, while a weaker win -- JavaScript over an nmap `.lua`
///   library, Kotlin over a venv's `Activate.ps1` -- is the token fight the
///   extension exists to settle. A claimed language the table does not score
///   cannot be judged this way, so its extension stands;
/// * the scorer names PowerShell on twice the usual evidence, finds not one
///   token of the claimed language, and the first statement is PowerShell's.
///   The opening matters because other languages carry PowerShell in strings:
///   a Python file that starts `SCRIPT = r"""` is still Python.
pub(super) fn contradicts_extension(ext: FileType, sniff: &Sniff<'_>) -> Option<FileType> {
    // Template languages open with markup by design, and Scala has XML
    // literals; their extensions stand.
    if matches!(
        ext,
        FileType::Asp | FileType::Jsp | FileType::Cfml | FileType::Html | FileType::Scala
    ) {
        return None;
    }
    let text = sniff.text();
    // PHP is a template language too, but only its `<?` tag runs anything. A
    // script saved from a `.php` URL has none.
    if ext == FileType::Php && contains(text, b"<?") {
        return None;
    }
    let body = text.trim_ascii_start();
    let scores = sniff.head_scores();
    let script = sniff.evidence();
    let reads_as_powershell = script.is_powershell_throughout();
    let powershell = reads_as_powershell
        || Lang::PowerShell.score(scores) >= THRESHOLD * 2 && opens_with_powershell_statement(body);
    if ext == FileType::Php && !powershell {
        return None;
    }
    // Ahead of the markup check: a batch file may open `<!-- :` to double as
    // the WSF or HTA it carries further down.
    if let Some(found) = script.verdict() {
        let claimed = Lang::from_file_type(ext);
        if found == FileType::PowerShell && ext != found {
            if !reads_as_powershell {
                return None;
            }
            // Tokens of the claimed language are quoted by a PowerShell script
            // that drops one, but many of them, or few lines against them,
            // leave the name standing.
            let own = claimed.map_or(0, |l| l.score(scores));
            let quoted = own >= THRESHOLD || own > 0 && !script.conclusive(found);
            return (!quoted).then_some(found);
        }
        if found == ext || script.supports(ext) || claimed.is_some_and(|l| l.score(scores) > 0) {
            return None;
        }
        // The name stands unless the body outweighs it. One command line does
        // not: `msiexec /i URL` is as much PowerShell as batch. A name whose
        // language nothing here reads (Elixir, Go) cannot be shown absent, so
        // only a run of lines overrides it -- `@echo off` alone is also an
        // Elixir module attribute.
        let tokens_agree = claimed.is_some()
            && Lang::from_file_type(found).is_some_and(|l| l.score(scores) >= THRESHOLD);
        return (script.conclusive(found) || tokens_agree).then_some(found);
    }
    if body.first() == Some(&b'<') && looks_like_html(text) {
        return Some(FileType::Html);
    }
    match Lang::from_file_type(ext) {
        Some(claimed) if claimed.score(scores) > 0 => return None,
        // Nothing here reads the claimed language, so its absence proves
        // nothing; only a PowerShell opening and body outweigh the name.
        None if !powershell => return None,
        _ => {}
    }
    // Only these three can contradict a name this way, and the scorer names
    // none without its tokens in the head. Most source files stop here
    // instead of being scored in full.
    if !powershell && Lang::Batch.score(scores) < THRESHOLD && Lang::Vbs.score(scores) < THRESHOLD {
        return None;
    }
    let found = sniff.scored_type()?;
    let contradicts = match found {
        FileType::Batch | FileType::Vbs => true,
        FileType::PowerShell => powershell,
        _ => false,
    };
    (contradicts && found != ext).then_some(found)
}

/// Whether the first line of `body` that is neither blank nor a `#` comment
/// is a statement only PowerShell opens with: a `<#` comment block, a
/// `[Type]` expression or attribute, a `param(` block, an assignment to a
/// `$variable`, or a `Verb-Noun` command. A `<<` on that line is a Perl or
/// PHP here-document, whose text may be PowerShell while the file is not.
fn opens_with_powershell_statement(body: &[u8]) -> bool {
    let head = body.get(..SCAN_LIMIT).unwrap_or(body);
    let Some(line) = head
        .split(|&b| b == b'\n')
        .map(<[u8]>::trim_ascii)
        .find(|line| !line.is_empty() && !line.starts_with(b"#"))
    else {
        return false;
    };
    if line.starts_with(b"<#") {
        return true;
    }
    if contains(line, b"<<") {
        return false;
    }
    let word_len = |text: &[u8]| {
        text.iter()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':'))
            .count()
    };
    match line {
        [b'[', rest @ ..] => rest.first().is_some_and(u8::is_ascii_alphabetic),
        [b'$', rest @ ..] => {
            let name = word_len(rest);
            name > 0
                && rest
                    .get(name..)
                    .is_some_and(|after| after.trim_ascii_start().starts_with(b"="))
        }
        _ => {
            let verb = word_len(line);
            let after = line.get(verb..).unwrap_or_default();
            let capitalized = |word: &[u8]| word.first().is_some_and(u8::is_ascii_uppercase);
            line.get(..verb)
                .is_some_and(|word| word.eq_ignore_ascii_case(b"param"))
                && after.trim_ascii_start().starts_with(b"(")
                || capitalized(line) && after.strip_prefix(b"-").is_some_and(capitalized)
        }
    }
}

/// `true` when the first instruction of the document is `FROM` or `ARG`, the
/// only two a Dockerfile may open with. Comments, blank lines, and a leading
/// parser directive are skipped, matching what the builder accepts.
fn starts_with_dockerfile_instruction(data: &[u8]) -> bool {
    for line in data
        .get(..SCAN_LIMIT)
        .unwrap_or(data)
        .split(|&b| b == b'\n')
    {
        let line = line.trim_ascii();
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let word = line.split(u8::is_ascii_whitespace).next().unwrap_or(line);
        return word.eq_ignore_ascii_case(b"FROM") || word.eq_ignore_ascii_case(b"ARG");
    }
    false
}

/// Tags that only markup carries. Static like [`SCANNER`]'s patterns, so a
/// build failure is a bug here: it panics rather than calling nothing HTML.
static HTML_AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build([
            "<!doctype html",
            "<html",
            "<head",
            "<body",
            "<script",
            "<div",
            "<span",
            "<p>",
            "<meta",
        ])
        .expect("HTML tags are a valid Aho-Corasick set")
});

/// Check if content looks like HTML (has actual markup tags).
/// Extension corroboration must inspect the entire body: HTML applications
/// can put arbitrarily long script or padding before their first markup tag.
/// The matcher stops at the first tag, so ordinary documents remain cheap.
pub(super) fn looks_like_html(data: &[u8]) -> bool {
    HTML_AC.is_match(data)
}

/// Lines that are a Go text/template control action such as `{{- if .X }}`,
/// `{{ end }}`, `{{- range ... }}` or `{{ include "x" . }}`.
fn go_template_actions(head: &[u8]) -> usize {
    const ACTIONS: [&[u8]; 8] = [
        b"if ",
        b"else",
        b"end",
        b"range ",
        b"with ",
        b"define ",
        b"template ",
        b"include ",
    ];
    head.split(|&b| b == b'\n')
        .filter(|line| {
            let Some(rest) = line.trim_ascii().strip_prefix(b"{{") else {
                return false;
            };
            let rest = rest.strip_prefix(b"-").unwrap_or(rest).trim_ascii_start();
            ACTIONS.iter().any(|a| rest.starts_with(a))
        })
        .count()
}

#[cfg(test)]
mod tests;
