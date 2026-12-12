use std::path::Path;

use super::*;
use crate::fileid::detect;

#[test]
fn asp_directives_inside_source_strings_are_not_page_marks() {
    let source = b"import requests\npayload = '''<%@ Page Language=\"C#\" %>\n<script runat=\"server\">\n</script>'''\nrequests.post(url, data=payload)\n";
    assert!(!looks_like_asp_directive(source));
    assert_eq!(
        detect(Path::new("exploit.py"), source).map(|d| d.file_type),
        Some(FileType::Python)
    );
    assert!(looks_like_asp_directive(
        b"\n  <%@ Page Language=\"C#\" %>\n"
    ));
    assert!(looks_like_asp_directive(b"<%@ Language=VBScript %>\n"));
}

#[test]
fn classic_asp_server_object_identifies_renamed_page() {
    let page = b"\r\n<OBJECT scope = 'page' RUNAT=server id=printer></object>\r\n<% Response.Write(\"preview\") %>";
    assert_eq!(
        detect(Path::new("renamed.a"), page).map(|d| d.file_type),
        Some(FileType::Asp)
    );
    assert!(!classic_asp_server_object(
        b"<object scope=\"page\" data=\"preview.svg\"></object><% preview %>"
    ));
    assert!(!classic_asp_server_object(
        b"template = '<object scope=page runat=server></object><% preview %>'"
    ));
}

/// A target in column zero is a target whatever ends its line: Windows
/// editors write CRLF, and trailing blanks are common.
#[test]
fn makefile_target_line_may_end_in_crlf_or_blanks() {
    let crlf = b"all: build\r\n\tcc -o app main.c\r\n";
    assert!(looks_like_makefile(crlf));
    let blanks = b"all: build  \n\tcc -o app main.c\n";
    assert!(looks_like_makefile(blanks));
    assert_eq!(
        detect(Path::new("build-fragment"), crlf).map(|d| d.file_type),
        Some(FileType::Makefile)
    );
    // An indented label is still not a target.
    assert!(!looks_like_makefile(
        b"  all: build\r\n\tcc -o app main.c\r\n"
    ));
}

/// A target and its recipe must be adjacent lines of text: a label in
/// markup, a folded mail header, an Objective-C method, or a target split
/// from its recipe by binary bytes is not a make rule.
#[test]
fn target_and_recipe_must_be_related_text() {
    assert!(looks_like_makefile(b"all:\n\tcc main.c\n"));
    assert!(looks_like_makefile(b"all:\n# comment\n\n\tcc main.c\n"));
    assert!(looks_like_makefile(
        b"OUT := out\nSOURCES := $(OUT)/a $(OUT)/b\nDATA := $(OUT)/c\n"
    ));
    assert!(!looks_like_makefile(
        b"<%@ Page Language=\"C#\"%>\nlabel:\n<script>\n\tcode();\n"
    ));
    assert!(!looks_like_makefile(
        b"Content-Type: text/html;\n\tcharset=\"utf-8\"\n"
    ));
    assert!(!looks_like_makefile(
        b"-(void)handle:(id)sender {\n\t[self process];\n}"
    ));
    assert!(!looks_like_makefile(
        b"title:\n\x00\x01\x02\x03\x04\x05\x06\x07\n\tcommand\n"
    ));
}

/// A MASM listing's `LABEL:` followed by a tab-indented instruction is not a
/// make target with a recipe.
#[test]
fn assembler_listing_is_not_a_makefile() {
    let listing = b"DATA_1E\t\tEQU\t4\nCODE_SEG\tSEGMENT\n\t\tASSUME\tCS:CODE_SEG\nSTART:\n\t\tJMP\tDECRYPT\n";
    assert!(!looks_like_makefile(listing));
    assert!(looks_like_makefile(b"all:\n\tcc main.c\n"));
}
