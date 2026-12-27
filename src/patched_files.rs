//! The files a unified diff changes.
//!
//! A patch is a container: every file it touches has its own name and
//! language. With the original at hand, [`PatchedFile::apply`] yields the
//! whole file the patch makes. Without it, [`PatchedFile::source`] holds what the
//! diff proves of that file: the added and context lines of its hunks, in
//! order. The rest is not there, so nothing should be concluded from what
//! that text lacks.
use std::collections::{HashMap, HashSet};
use std::ops::Range;

/// Blank lines one diff may spend on keeping line numbers. A hunk header can
/// claim any line, so past this hunks are only kept apart.
const MAX_PADDING: usize = 1024 * 1024;

/// Bytes compared to place the hunks of one file. A hunk that is not at its
/// stated line is searched for, and a crafted diff could make each search
/// read the whole original.
const MAX_SEARCH: usize = 64 * 1024 * 1024;

/// One file a unified diff changes or adds. Its names are the diff's, without
/// the `b/` or `pkg-1.0/` that stands for the tree. They are untrusted: they
/// may be absolute or hold `..`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PatchedFile {
    /// The file's name after the patch.
    pub path: String,
    /// The name of the file the patch starts from, or `None` when the patch
    /// creates the file, whose `source` is then complete.
    pub original: Option<String>,
    /// The lines the diff shows of the patched file, or all of it once
    /// [applied](Self::apply). Unseen lines are blank where the diff's line
    /// numbers are plausible, so that a line keeps the number it has in the
    /// real file.
    pub source: Vec<u8>,
    /// The byte ranges of `source` that the diff adds, in order. All else is
    /// context that was there before.
    pub added: Vec<Range<usize>>,
    /// The file as it was: the context and removed lines the diff shows, or
    /// all of it once [applied](Self::apply). Empty for a file the patch
    /// creates. When one diff changes a file twice, only the first change
    /// counts, since the second shows lines the first one added as old.
    pub before: Vec<u8>,
    /// The hunks, by the pass that holds them: a series in one file can patch
    /// a file again, counting lines from its own earlier result.
    passes: Vec<Vec<Hunk>>,
}

/// One hunk: the lines it expects and those it adds among them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Hunk {
    /// The line (from 1) of the first old line, or of the line before the
    /// insertion when there is no old line.
    old_start: usize,
    /// The context and removed lines.
    old: Vec<u8>,
    new: Vec<u8>,
    /// Every line in order, with its length in `old` or, if added, in `new`.
    lines: Vec<(Line, usize)>,
}

impl PatchedFile {
    /// This file with the whole text the patch makes of `original` as its
    /// `source`, or `None` when that is not the file the patch was made for. Every old and context line must be there,
    /// byte for byte and in order. A hunk may sit at another line than it
    /// says, as in patch(1), but nothing is matched loosely.
    #[must_use]
    pub fn apply(&self, original: &[u8]) -> Option<Self> {
        // With no old line anywhere, nothing says this is the right file.
        if self.passes.iter().flatten().all(|hunk| hunk.old.is_empty()) {
            return None;
        }
        let mut budget = MAX_SEARCH;
        let mut made = Self::new(self.path.clone(), self.original.clone());
        let mut text = original;
        for hunks in &self.passes {
            (made.source, made.added) = apply_hunks(text, &made.added, hunks, &mut budget)?;
            text = &made.source;
        }
        made.before = original.to_vec();
        Some(made)
    }

    fn new(path: String, original: Option<String>) -> Self {
        Self {
            path,
            original,
            source: Vec::new(),
            added: Vec::new(),
            before: Vec::new(),
            passes: Vec::new(),
        }
    }

    /// Start a hunk at `new_start`, padding `source` up to that line, or with
    /// one blank line when it is out of reach. `lines` counts those written.
    fn begin(&mut self, head: &Header, lines: &mut usize, padding: &mut usize) {
        let blank = match head.new_start.checked_sub(*lines + 1) {
            Some(gap) if gap <= *padding => gap,
            _ => 1,
        };
        *padding = padding.saturating_sub(blank);
        self.source.resize(self.source.len() + blank, b'\n');
        *lines += blank;
        if self.passes.len() == 1 && !self.before.is_empty() {
            self.before.push(b'\n');
        }
        if let Some(pass) = self.passes.last_mut() {
            pass.push(Hunk {
                old_start: head.old_start,
                ..Hunk::default()
            });
        }
    }

    fn push(&mut self, text: &[u8], kind: Line) {
        if let Some(hunk) = self.passes.last_mut().and_then(|pass| pass.last_mut()) {
            hunk.side(kind).extend_from_slice(text);
            hunk.lines.push((kind, text.len()));
        }
        if kind != Line::Added && self.passes.len() == 1 {
            self.before.extend_from_slice(text);
        }
        if kind == Line::Removed {
            return;
        }
        let start = self.source.len();
        self.source.extend_from_slice(text);
        if kind == Line::Added {
            mark(&mut self.added, start..self.source.len());
        }
    }

    /// `\ No newline at end of file`: the last line has none. `source` keeps
    /// its own, so that a following hunk starts a line.
    fn chomp(&mut self) {
        if let Some(hunk) = self.passes.last_mut().and_then(|pass| pass.last_mut())
            && let Some((kind, len)) = hunk.lines.pop()
        {
            let ended = len > 0 && hunk.side(kind).pop_if(|&mut b| b == b'\n').is_some();
            hunk.lines.push((kind, len - usize::from(ended)));
        }
    }
}

impl Hunk {
    /// Where the text of a line of `kind` is kept.
    fn side(&mut self, kind: Line) -> &mut Vec<u8> {
        if kind == Line::Added {
            &mut self.new
        } else {
            &mut self.old
        }
    }
}

/// Add `range`, which starts at or after the end of `ranges`, joining the two
/// that touch.
fn mark(ranges: &mut Vec<Range<usize>>, range: Range<usize>) {
    match ranges.last_mut() {
        Some(last) if last.end == range.start => last.end = range.end,
        _ if range.is_empty() => {}
        _ => ranges.push(range),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Line {
    Added,
    Removed,
    Context,
}

/// `text` with every hunk applied and the ranges of it that were added, or
/// `None` when a hunk finds no place. What an earlier pass `added` to `text`
/// still counts where it is left alone or shown as context.
fn apply_hunks(
    text: &[u8],
    added: &[Range<usize>],
    hunks: &[Hunk],
    budget: &mut usize,
) -> Option<(Vec<u8>, Vec<Range<usize>>)> {
    // Where each line starts, and the end of the text.
    let mut starts: Vec<usize> = std::iter::once(0)
        .chain(memchr::memchr_iter(b'\n', text).map(|at| at + 1))
        .collect();
    if starts.last() != Some(&text.len()) {
        starts.push(text.len());
    }
    let mut out = Vec::with_capacity(text.len());
    let mut marks = Vec::new();
    let keep = |from: usize, to: usize, out: &mut Vec<u8>, marks: &mut Vec<Range<usize>>| {
        let base = out.len();
        out.extend_from_slice(text.get(from..to)?);
        let first = added.partition_point(|range| range.end <= from);
        for range in added.iter().skip(first).take_while(|r| r.start < to) {
            let (start, end) = (range.start.max(from), range.end.min(to));
            mark(marks, base + start - from..base + end - from);
        }
        Some(())
    };
    // The first line not yet written, and how far the last hunk had moved.
    let (mut line, mut drift) = (0_usize, 0_isize);
    for hunk in hunks {
        let stated = if hunk.old.is_empty() {
            hunk.old_start
        } else {
            hunk.old_start.checked_sub(1)?
        };
        let mut fits = |at: usize| {
            let Some(rest) = starts.get(at).and_then(|&start| text.get(start..)) else {
                return false;
            };
            *budget = budget.saturating_sub(hunk.old.len().min(rest.len()) + 1);
            // An old text without its final newline is the end of the file.
            rest.starts_with(&hunk.old)
                && (hunk.old.is_empty()
                    || hunk.old.ends_with(b"\n")
                    || rest.len() == hunk.old.len())
        };
        let expected = stated.checked_add_signed(drift)?;
        let at = if expected >= line && fits(expected) {
            expected
        } else if hunk.old.is_empty() {
            return None;
        } else {
            nearest(expected, line..starts.len(), fits)?
        };
        if *budget == 0 {
            return None;
        }
        let (from, to) = (*starts.get(line)?, *starts.get(at)?);
        keep(from, to, &mut out, &mut marks)?;
        let (mut end, mut new) = (to, hunk.new.as_slice());
        for &(kind, len) in &hunk.lines {
            match kind {
                Line::Context => keep(end, end + len, &mut out, &mut marks)?,
                Line::Removed => {}
                Line::Added => {
                    let (text, rest) = new.split_at_checked(len)?;
                    mark(&mut marks, out.len()..out.len() + len);
                    out.extend_from_slice(text);
                    new = rest;
                    continue;
                }
            }
            end += len;
        }
        line = starts.binary_search(&end).ok()?;
        drift = isize::try_from(at).ok()? - isize::try_from(stated).ok()?;
    }
    keep(*starts.get(line)?, text.len(), &mut out, &mut marks)?;
    Some((out, marks))
}

/// The line of `within` closest to `expected` that `fits`.
fn nearest(
    expected: usize,
    within: Range<usize>,
    mut fits: impl FnMut(usize) -> bool,
) -> Option<usize> {
    let expected = expected.clamp(within.start, within.end);
    (0..within.len().max(1)).find_map(|distance| {
        [
            expected.checked_add(distance),
            expected.checked_sub(distance),
        ]
        .into_iter()
        .flatten()
        .find(|line| within.contains(line) && fits(*line))
    })
}

/// The files `diff` changes, in order of first appearance. A deleted file has
/// no patched form and is left out, as is a binary patch.
pub(crate) fn patched_files(diff: &[u8]) -> Vec<PatchedFile> {
    if memchr::memmem::find(diff, b"\n@@ -").is_none() {
        return Vec::new();
    }
    let trees = tree_names(diff);
    // Each file, with the lines of `source` written so far.
    let mut files: Vec<(PatchedFile, usize)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut padding = MAX_PADDING;
    let mut old_name = None;
    // The file being patched: none for a deleted one, whose hunks are skipped.
    let mut target: Option<usize> = None;
    // Lines the current hunk still owes the old and the new file.
    let (mut old_left, mut new_left) = (0_usize, 0_usize);

    for line in diff.split_inclusive(|&b| b == b'\n') {
        let first = line.first();
        // This note follows the line it is about, which may end the hunk.
        if first == Some(&b'\\') {
            if let Some((file, _)) = target.and_then(|i| files.get_mut(i)) {
                file.chomp();
            }
            continue;
        }
        if old_left == 0 && new_left == 0 {
            if let Some(name) = line.strip_prefix(b"--- ") {
                old_name = Some(header_name(name));
                continue;
            }
            // `+++` is a header only right after `---`.
            if let Some(old) = old_name.take()
                && let Some(new) = line.strip_prefix(b"+++ ")
            {
                let new = header_name(new);
                target = (new != "/dev/null").then(|| {
                    let (original, path) = strip_trees(&old, &new, &trees);
                    let slot = *index.entry(path.to_owned()).or_insert_with(|| {
                        let file = PatchedFile::new(path.to_owned(), original.map(str::to_owned));
                        files.push((file, 0));
                        files.len() - 1
                    });
                    if let Some((file, _)) = files.get_mut(slot) {
                        file.passes.push(Vec::new());
                    }
                    slot
                });
            } else if let Some(head) = Header::parse(line) {
                (old_left, new_left) = (head.old_len, head.new_len);
                if let Some((file, lines)) = target.and_then(|i| files.get_mut(i)) {
                    file.begin(&head, lines, &mut padding);
                }
            }
            continue;
        }
        let (text, kind) = match first {
            Some(b'+') => (line.get(1..), Line::Added),
            Some(b'-') => (line.get(1..), Line::Removed),
            Some(b' ') => (line.get(1..), Line::Context),
            // patch(1) takes these for context whose leading space was lost.
            Some(b'\t' | b'\n' | b'\r') => (Some(line), Line::Context),
            // Not a hunk body: patch(1) rejects the rest of the hunk too.
            _ => {
                (old_left, new_left) = (0, 0);
                continue;
            }
        };
        if kind != Line::Added {
            old_left = old_left.saturating_sub(1);
        }
        if kind != Line::Removed {
            new_left = new_left.saturating_sub(1);
        }
        if let Some((file, lines)) = target.and_then(|i| files.get_mut(i)) {
            file.push(text.unwrap_or_default(), kind);
            *lines += usize::from(kind != Line::Removed);
        }
    }
    files
        .into_iter()
        .map(|(file, _)| file)
        .filter(|file| !file.added.is_empty())
        .collect()
}

/// `@@ -<start>[,<len>] +<start>[,<len>] @@`; a missing length is 1.
struct Header {
    old_start: usize,
    old_len: usize,
    new_start: usize,
    new_len: usize,
}

impl Header {
    fn parse(line: &[u8]) -> Option<Self> {
        // The section name after the second `@@` can be in any encoding.
        let end = memchr::memmem::find(line, b" @@")?;
        let ranges = std::str::from_utf8(line.get(..end)?).ok()?;
        let (old, new) = ranges.strip_prefix("@@ -")?.split_once(" +")?;
        let range = |field: &str| -> Option<(usize, usize)> {
            match field.split_once(',') {
                Some((start, len)) => Some((start.parse().ok()?, len.parse().ok()?)),
                None => Some((field.parse().ok()?, 1)),
            }
        };
        let ((old_start, old_len), (new_start, new_len)) = (range(old)?, range(new)?);
        Some(Self {
            old_start,
            old_len,
            new_start,
            new_len,
        })
    }
}

/// The file name of a `---` or `+++` line: up to the tab before a timestamp,
/// and without the quotes git puts around a name it had to escape.
fn header_name(field: &[u8]) -> String {
    let name = field.split(|&b| b == b'\t').next().unwrap_or(field);
    let name = String::from_utf8_lossy(name.trim_ascii_end());
    match name.strip_prefix('"').and_then(|n| n.strip_suffix('"')) {
        Some(quoted) => quoted.replace("\\\"", "\"").replace("\\\\", "\\"),
        None => name.into_owned(),
    }
}

/// The name split after its first directory.
fn split_tree(name: &str) -> Option<(&str, &str)> {
    name.split_once('/')
        .filter(|(tree, rest)| !tree.is_empty() && !rest.is_empty())
}

/// The directories that name the patched tree in `diff`: those a `+++` name
/// starts with where its `---` name starts with another.
fn tree_names(diff: &[u8]) -> HashSet<String> {
    let mut trees = HashSet::from(["b".to_owned()]);
    let mut old: Option<String> = None;
    for line in diff.split(|&b| b == b'\n') {
        if let Some(name) = line.strip_prefix(b"--- ") {
            old = Some(header_name(name));
        } else if let Some(old) = old.take()
            && let Some(new) = line.strip_prefix(b"+++ ").map(header_name)
            && let (Some((from, _)), Some((to, _))) = (split_tree(&old), split_tree(&new))
            && old != "/dev/null"
            && from != to
        {
            trees.insert(to.to_owned());
        }
    }
    trees
}

/// The two names without the directory that names each tree: git's `a/` and
/// `b/`, or `pkg-1.0.orig/` and `pkg-1.0/`. It is one when the names differ
/// in it. A new file has no old name; its tree is one of `trees`.
fn strip_trees<'a>(
    old: &'a str,
    new: &'a str,
    trees: &HashSet<String>,
) -> (Option<&'a str>, &'a str) {
    let to = split_tree(new);
    if old == "/dev/null" {
        let rest = to.filter(|(tree, _)| trees.contains(*tree));
        return (None, rest.map_or(new, |(_, rest)| rest));
    }
    match (split_tree(old), to) {
        (Some((from, old_rest)), Some((to, new_rest))) if from != to => (Some(old_rest), new_rest),
        _ => (Some(old), new),
    }
}

#[cfg(test)]
#[path = "patched_files/tests.rs"]
mod tests;
