#![allow(clippy::unwrap_used)]
use super::*;

fn text(file: &PatchedFile) -> &str {
    std::str::from_utf8(&file.source).unwrap()
}

fn one(diff: &str) -> PatchedFile {
    let mut files = patched_files(diff.as_bytes());
    assert_eq!(files.len(), 1, "{files:?}");
    files.remove(0)
}

fn added(file: &PatchedFile) -> Vec<&str> {
    file.added
        .iter()
        .map(|r| std::str::from_utf8(&file.source[r.clone()]).unwrap())
        .collect()
}

#[test]
fn keeps_added_and_context_lines_at_their_line_numbers() {
    let file = one("\
--- a/src/run.c
+++ b/src/run.c
@@ -3,3 +3,4 @@ int main(void)
 one
-two
+TWO
+2.5
 three
@@ -10 +11,2 @@
 ten
+eleven
");
    assert_eq!(file.path, "src/run.c");
    assert_eq!(
        text(&file),
        "\n\none\nTWO\n2.5\nthree\n\n\n\n\nten\neleven\n"
    );
    assert_eq!(added(&file), ["TWO\n2.5\n", "eleven\n"]);
    assert_eq!(text(&file).lines().nth(10), Some("ten"));
}

#[test]
fn each_file_is_named_without_its_tree() {
    for (old, new, path) in [
        ("a/x.py", "b/x.py", "x.py"),
        ("/dev/null", "b/new.sh", "new.sh"),
        ("/dev/null", "src/new.sh", "src/new.sh"),
        (
            "pkg-1.0.orig/m.c\t2026-01-01",
            "pkg-1.0/m.c\t2026-01-02",
            "m.c",
        ),
        ("src/m.c", "src/m.c", "src/m.c"),
        ("m.c.orig", "m.c", "m.c"),
        ("a/old.c", "b/new.c", "new.c"),
        ("\"a/q\\\"t.c\"", "\"b/q\\\"t.c\"", "q\"t.c"),
    ] {
        let diff = format!("--- {old}\n+++ {new}\n@@ -0,0 +1 @@\n+x\n");
        assert_eq!(one(&diff).path, path, "{old} -> {new}");
    }
}

#[test]
fn hunk_lines_that_look_like_headers_are_content() {
    let file = one("\
--- a/q.sql
+++ b/q.sql
@@ -1,2 +1,2 @@
--- old comment
+++ counter;
 @@ -1 +1 @@
");
    assert_eq!(text(&file), "++ counter;\n@@ -1 +1 @@\n");
}

#[test]
fn deleted_and_only_shortened_files_have_nothing_added() {
    let diff = "\
--- a/gone.c
+++ /dev/null
@@ -1 +0,0 @@
-x
--- a/less.c
+++ b/less.c
@@ -1,2 +1 @@
-x
 y
--- a/more.c
+++ b/more.c
@@ -1 +1,2 @@
 y
+z
";
    assert_eq!(one(diff).path, "more.c");
}

#[test]
fn a_series_that_patches_a_file_twice_yields_it_once() {
    let file = one("\
--- a/x.c
+++ b/x.c
@@ -5,0 +5 @@
+first
-- 
2.40.0

--- a/x.c
+++ b/x.c
@@ -1,0 +1 @@
+second
");
    assert_eq!(added(&file), ["first\n", "second\n"]);
}

#[test]
fn an_absurd_line_number_costs_one_blank_line() {
    let file = one(&format!(
        "--- a/x.c\n+++ b/x.c\n@@ -1 +{} @@\n-a\n+b\n",
        usize::MAX
    ));
    assert_eq!(text(&file), "\nb\n");
    let many: String = (0..64)
        .map(|n| format!("--- a/{n}.c\n+++ b/{n}.c\n@@ -1 +900000 @@\n-a\n+b\n"))
        .collect();
    let total: usize = patched_files(many.as_bytes())
        .iter()
        .map(|f| f.source.len())
        .sum();
    assert!(total < 2 * MAX_PADDING, "{total}");
}

#[test]
fn tolerates_what_patch_tolerates_and_stops_where_it_stops() {
    let file = one(
        "--- a/x.c\r\n+++ b/x.c\r\n@@ -1,4 +1,4 @@\r\n a\r\n\r\n\ttab\r\n+b\r\ngarbage\r\n+not a hunk line\r\n",
    );
    assert_eq!(file.path, "x.c");
    assert_eq!(text(&file), "a\r\n\r\n\ttab\r\nb\r\n");
}

#[test]
fn text_without_a_hunk_is_not_a_patch() {
    assert!(patched_files(b"--- a\n+++ b\nprose\n").is_empty());
    assert!(patched_files(b"").is_empty());
    assert!(patched_files(b"notes\n@@ -1 +1 @@\n+orphan hunk\n").is_empty());
}

const ORIGINAL: &[u8] = b"one\ntwo\nthree\nfour\nfive\nsix\n";

fn applied(diff: &str, original: &[u8]) -> Option<String> {
    let made = one(&format!("--- a/x.c\n+++ b/x.c\n{diff}")).apply(original)?;
    Some(String::from_utf8(made.source).unwrap())
}

#[test]
fn applies_to_its_original() {
    let diff = "@@ -1,2 +1,3 @@\n one\n+1.5\n two\n@@ -5,2 +6,2 @@\n-five\n+FIVE\n six\n";
    let want = "one\n1.5\ntwo\nthree\nfour\nFIVE\nsix\n";
    assert_eq!(applied(diff, ORIGINAL).as_deref(), Some(want));
}

#[test]
fn follows_lines_that_moved_but_matches_them_exactly() {
    let diff = "@@ -2,2 +2,3 @@\n two\n+2.5\n three\n@@ -6 +7,2 @@\n six\n+seven\n";
    let moved = [b"zero\nzero\n", ORIGINAL].concat();
    assert_eq!(
        applied(diff, &moved).as_deref(),
        Some("zero\nzero\none\ntwo\n2.5\nthree\nfour\nfive\nsix\nseven\n")
    );
    assert_eq!(applied(diff, b"one\nTWO\nthree\nfour\nfive\nsix\n"), None);
    assert_eq!(applied(diff, b""), None);
    let patched = applied(diff, ORIGINAL).unwrap();
    assert_eq!(applied(diff, patched.as_bytes()), None, "already applied");
}

#[test]
fn hunks_apply_in_order() {
    let diff = "@@ -5 +5 @@\n-five\n+5\n@@ -1 +1 @@\n-one\n+1\n";
    assert_eq!(applied(diff, ORIGINAL), None);
}

#[test]
fn insertions_need_some_line_to_prove_the_file() {
    assert_eq!(applied("@@ -2,0 +3 @@\n+2.5\n", ORIGINAL), None);
    assert_eq!(
        applied("@@ -2,0 +3 @@\n+2.5\n@@ -6 +7 @@\n-six\n+6\n", ORIGINAL).as_deref(),
        Some("one\ntwo\n2.5\nthree\nfour\nfive\n6\n")
    );
}

#[test]
fn honors_a_missing_final_newline() {
    let note = "\\ No newline at end of file\n";
    let diff = format!("@@ -1,2 +1,2 @@\n a\n-b\n{note}+c\n{note}");
    assert_eq!(applied(&diff, b"a\nb").as_deref(), Some("a\nc"));
    assert_eq!(applied(&diff, b"a\nb\n"), None);
    assert_eq!(applied(&diff, b"a\nbb"), None);
}

#[test]
fn a_series_in_one_file_builds_on_its_own_result() {
    let diff = "@@ -1 +1,2 @@\n one\n+new\n\n--- a/x.c\n+++ b/x.c\n@@ -2 +2 @@\n-new\n+newer\n";
    assert_eq!(applied(diff, b"one\n").as_deref(), Some("one\nnewer\n"));
}

/// The added lines of `original` once `diff` is applied to it.
fn added_to(diff: &str, original: &[u8]) -> Vec<String> {
    let made = one(&format!("--- a/x.c\n+++ b/x.c\n{diff}"));
    let made = made.apply(original).unwrap();
    added(&made).into_iter().map(str::to_owned).collect()
}

#[test]
fn an_applied_file_knows_its_added_lines() {
    let diff = "@@ -1,2 +1,3 @@\n one\n+1.5\n two\n@@ -5,2 +6,3 @@\n-five\n+FIVE\n+5.5\n six\n";
    assert_eq!(added_to(diff, ORIGINAL), ["1.5\n", "FIVE\n5.5\n"]);
    let moved = [b"zero\nzero\n", ORIGINAL].concat();
    assert_eq!(added_to(diff, &moved), ["1.5\n", "FIVE\n5.5\n"]);
    let note = "\\ No newline at end of file\n";
    let diff = format!("@@ -1,2 +1,2 @@\n a\n-b\n{note}+c\n{note}");
    assert_eq!(added_to(&diff, b"a\nb"), ["c"]);
}

/// Else a patch could add a line and have a second pass call it old.
#[test]
fn a_line_an_earlier_pass_added_stays_added() {
    let again = "\n--- a/x.c\n+++ b/x.c\n";
    let first = "@@ -2 +2,4 @@\n two\n+a\n+b\n+c\n";
    let context = format!("{first}{again}@@ -1,4 +1,5 @@\n+zero\n one\n two\n a\n b\n");
    assert_eq!(added_to(&context, ORIGINAL), ["zero\n", "a\nb\nc\n"]);
    let removed = format!("{first}{again}@@ -4 +3,0 @@\n-b\n");
    assert_eq!(added_to(&removed, ORIGINAL), ["a\nc\n"]);
}

/// Notes about a missing newline where none belongs: the lines no longer
/// match the original's, and nothing may be read past either.
#[test]
fn misplaced_newline_notes_are_harmless() {
    let note = "\\ No newline at end of file\n";
    let diff = format!("@@ -1,2 +1,3 @@\n o\n{note}{note} ne\n+x\n{note}{note}");
    assert_eq!(
        applied(&diff, ORIGINAL).as_deref(),
        Some("one\nxtwo\nthree\nfour\nfive\nsix\n")
    );
    assert_eq!(added_to(&diff, ORIGINAL), ["x"]);
}

#[test]
fn keeps_bytes_that_are_not_utf8() {
    let diff = b"--- a/x.c\n+++ b/x.c\n@@ -1 +1,2 @@ caf\xe9\n \xe9\n+\xe8\n";
    let file = patched_files(diff).remove(0);
    assert_eq!(file.source, b"\xe9\n\xe8\n");
    assert_eq!(file.apply(b"\xe9\n").unwrap().source, b"\xe9\n\xe8\n");
}

#[test]
fn a_new_file_has_no_original() {
    assert_eq!(
        one("--- /dev/null\n+++ b/n\n@@ -0,0 +1 @@\n+x\n").original,
        None
    );
    let renamed = one("--- a/old.c\n+++ b/new.c\n@@ -1 +1 @@\n-x\n+y\n");
    assert_eq!(renamed.original.as_deref(), Some("old.c"));
}

/// Every line of the original looks like the start of a hunk that is not there.
#[test]
fn a_hopeless_search_ends() {
    let original = b"a\n".repeat(200_000);
    let old = "-a\n".repeat(50_000);
    let diff = format!("--- a/x\n+++ b/x\n@@ -1,50001 +1 @@\n{old}-b\n+c\n");
    assert_eq!(one(&diff).apply(&original), None);
}

/// `dpkg-source` writes the package's directory where git writes `b/`, and
/// only the files it changes, not those it adds, say which part that is.
#[test]
fn a_new_file_loses_the_tree_the_other_files_name() {
    let files = patched_files(
        b"--- /dev/null\n+++ pkg-1.0/new.c\n@@ -0,0 +1 @@\n+x\n\
          --- pkg-1.0.orig/m.c\n+++ pkg-1.0/m.c\n@@ -1 +1 @@\n-a\n+b\n",
    );
    let paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, ["new.c", "m.c"]);
}

/// The old side is what the file held, and nothing the patch brings.
#[test]
fn the_old_side_is_the_file_as_it_was() {
    let before = |file: &PatchedFile| String::from_utf8(file.before.clone()).unwrap();
    let diff = "--- a/x.c\n+++ b/x.c\n@@ -1,2 +1,2 @@\n a\n-b\n+B\n@@ -9 +9,2 @@\n i\n+j\n";
    let file = one(diff);
    assert_eq!(before(&file), "a\nb\n\ni\n", "hunks are kept apart");
    let original = "a\nb\nc\nd\ne\nf\ng\nh\ni\n";
    let whole = file.apply(original.as_bytes()).unwrap();
    assert_eq!(before(&whole), original);

    let created = one("--- /dev/null\n+++ b/x.c\n@@ -0,0 +1 @@\n+a\n");
    assert_eq!(before(&created), "");

    // A second change shows as old what the first one added.
    let again = "--- a/x.c\n+++ b/x.c\n@@ -1 +1,2 @@\n a\n+new\n\
                 --- a/x.c\n+++ b/x.c\n@@ -1,2 +1,3 @@\n a\n new\n+more\n";
    assert_eq!(before(&one(again)), "a\n");
}
