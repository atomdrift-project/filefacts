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
fn css_pseudo_class_rule_is_not_a_target() {
    assert!(!looks_like_makefile(
        b"<style>\na:link {\n\ttext-decoration: none;\n}\na:hover {\r\n\tcolor: #666;\r\n}\n</style>\n"
    ));
    assert!(looks_like_makefile(b"out/${NAME}: main.c\n\tcc main.c\n"));
}

#[test]
fn assembler_listing_is_not_a_makefile() {
    let listing = b"DATA_1E\t\tEQU\t4\nCODE_SEG\tSEGMENT\n\t\tASSUME\tCS:CODE_SEG\nSTART:\n\t\tJMP\tDECRYPT\n";
    assert!(!looks_like_makefile(listing));
    assert!(looks_like_makefile(b"all:\n\tcc main.c\n"));
}

#[test]
fn cpp_access_specifiers_are_not_make_targets() {
    let header = b"#pragma once\n#include <Windows.h>\nclass Vec3 final\n{\npublic:\n\tfloat x, y, z;\nprivate:\n\tchar pad[4];\n};\n";
    assert!(!looks_like_makefile(header));
    // A make target that happens to be called `public` still counts.
    assert!(looks_like_makefile(b"public:\n\tcp -r static public\n"));
}

#[test]
fn proxy_auto_config_without_a_js_name_is_javascript() {
    let pac = b"function FindProxyForURL(url, host) {\n var list = [\"a.example\"];\n return \"DIRECT\";\n}\n";
    for name in ["846954001eca43d1a90802192fadf318", "wpad.pac", "wpad.dat"] {
        assert_eq!(
            detect(Path::new(name), pac).map(|d| d.file_type),
            Some(FileType::JavaScript),
            "{name}"
        );
    }
}

#[test]
fn control_byte_padding_does_not_hide_a_wsh_script() {
    let mut script = b"'".to_vec();
    script.extend([3u8; 200]);
    script.extend(b"\r\nSet fso = CreateObject(\"Scripting.FileSystemObject\")\r\nfso.DeleteFile WScript.ScriptFullName\r\n");
    assert_eq!(
        detect(Path::new("worm.vbs"), &script).map(|d| d.file_type),
        Some(FileType::Vbs)
    );
}
