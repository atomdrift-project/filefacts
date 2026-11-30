use super::*;
use crate::{FileId, FileType};
use std::path::Path;

#[test]
fn sectioned_rst_with_examples_is_text_even_when_examples_score_as_kotlin() {
    let doc = br#"netifaces 0.10.6
================

.. image:: https://example.test/status.png

1. What is this?
----------------

This package reports network interface addresses.

2. How do I use it?
-------------------

Type::

>>> import kotlin.io.println
>>> println("interface")
"#;
    assert!(rst_document_structure(doc, false));
    let id = FileId::from_path_and_bytes(Path::new("README.rst"), doc);
    assert_eq!(id.file_type(), FileType::Text);
    assert!(!id.extension_mismatch());
}

#[test]
fn source_named_rst_without_document_structure_stays_source() {
    let source = br#"package com.example
import kotlin.io.println
fun main() { println("ok") }
"#;
    assert!(!rst_document_structure(source, false));
    let id = FileId::from_path_and_bytes(Path::new("source.rst"), source);
    assert_eq!(id.file_type(), FileType::Kotlin);
    assert!(id.extension_mismatch());
}

#[test]
fn ordinary_text_with_one_underlined_heading_is_not_enough() {
    let text = b"Title\n=====\n\nSome prose with a Python-like phrase: return value\n";
    assert!(!rst_document_structure(text, false));
}

/// The bitmask is exactly [`CODE_PUNCT`], over every byte value.
#[test]
fn code_punct_mask_matches_list() {
    for b in 0..=u8::MAX {
        assert_eq!(is_code_punct(b), CODE_PUNCT.contains(&b), "byte {b:#04x}");
    }
}

#[test]
fn recognizes_cms_exec_but_not_comment_examples_or_binary() {
    let good = b"/* REXX */\nsay 'hello'\npull name\n\"EXECIO * DISKR FILE NAMES A (FIFO\"\ndo while queued() > 0\n say name\nend\n";
    assert!(looks_like_cms_exec(good));
    assert!(!looks_like_cms_exec(
        b"/*\nsay x\npull y\n\"EXECIO * DISKR\"\ndo while x\nend\n*/\n"
    ));
    assert!(!looks_like_cms_exec(
        b"/* text */\nsay x\npull y\ndo while x\nend\n"
    ));
    let mut binary = good.to_vec();
    binary.extend_from_slice(&[0; 32]);
    assert!(!looks_like_cms_exec(&binary));
}

#[test]
fn recognizes_report_but_not_comment_only_or_binary() {
    let source = b"REPORT demo.\nREAD REPORT name INTO src.\nLOOP AT src INTO row.\nENDLOOP.\n";
    assert!(looks_like_abap_report(source));
    // ABAP keywords are case-insensitive.
    assert!(looks_like_abap_report(
        b"report demo.\nread report name into src.\nloop at src into row.\nendloop.\n"
    ));
    assert!(!looks_like_abap_report(
        b"*REPORT demo.\n*READ REPORT name INTO src.\n*LOOP AT src INTO row.\n*ENDLOOP.\n"
    ));
    assert!(!looks_like_abap_report(
        b"REPORT demo.\nLOOP AT src INTO row.\nENDLOOP.\n"
    ));
    let mut binary = source.to_vec();
    binary.extend_from_slice(&[0; 32]);
    assert!(!looks_like_abap_report(&binary));
}

#[test]
fn sectioned_doctest_file_is_text_not_a_language() {
    let doc = br#".. Copyright (C) 2001-2022 NLTK Project
.. For license information, see LICENSE.TXT

=========
Semantics
=========

    >>> from nltk.sem import Valuation, Model
    >>> v = [('adam', 'b1'), ('betty', 'g1'), ('fido', 'd1'),
    ... ('girl', set(['g1', 'g2'])), ('boy', set(['b1', 'b2']))]
    >>> val = Valuation(v)

Evaluation
----------

    >>> print(val['adam'])
    b1
"#;
    let id = FileId::from_path_and_bytes(Path::new("semantics.doctest"), doc);
    assert_eq!(id.file_type(), FileType::Text);
}

#[test]
fn doctest_named_source_without_headings_is_not_text() {
    let source = br#"function main() { const v = [('a', 'b'), ('c', 'd')]; return v; }
>>> main()
"#;
    assert!(!rst_document_structure(source, true));
}

#[test]
fn bare_chat_templates_are_text() {
    // Ollama's Go template blob, as stored under ~/.ollama/models/blobs.
    let go = b"{{- if .System }}<|im_start|>system\n{{ .System }}<|im_end|>\n{{ end }}\n{{- range .Messages }}<|im_start|>{{ .Role }}\n{{ .Content }}<|im_end|>\n{{ end }}<|im_start|>assistant\n";
    // A Jinja chat template saved without its .jinja name.
    let jinja = b"{%- for message in messages %}{{- '<|im_start|>' + message.role + '\\n' + message.content + '<|im_end|>\\n' }}{%- endfor %}\n{%- if add_generation_prompt %}{{- '<|im_start|>assistant\\n' }}{%- endif %}\n";
    for (name, data) in [
        ("sha256-6c0f1f0b", go.as_slice()),
        ("chat_template", jinja.as_slice()),
    ] {
        let id = FileId::from_path_and_bytes(Path::new(name), data);
        assert_eq!(id.file_type(), FileType::Text, "{name}");
    }
}

#[test]
fn chat_template_shape_leaves_named_source_alone() {
    // A Go program that builds such a template is still Go.
    let go = b"package main\n\nconst tmpl = `{{ .System }} {{ .Prompt }}`\n\nfunc main() {}\n";
    let id = FileId::from_path_and_bytes(Path::new("tmpl.go"), go);
    assert_eq!(id.file_type(), FileType::Go);
}

#[test]
fn ollama_text_blobs_are_text() {
    const HEX: &str = "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4";
    let system = b"[SYSTEM] You are a careful assistant. Answer briefly and never invent facts.\n";
    for name in [
        format!("blobs/sha256-{HEX}"),
        format!("https://registry.ollama.ai/v2/a/b/blobs/sha256:{HEX}"),
    ] {
        let id = FileId::from_path_and_bytes(Path::new(&name), system);
        assert_eq!(id.file_type(), FileType::Text, "{name}");
    }
    // The name gates it: the same prose under another name stays unidentified.
    let id = FileId::from_path_and_bytes(Path::new("notes"), system);
    assert_ne!(id.file_type(), FileType::Text);
    // JSON layers and GGUF weights keep their own types.
    let params = br#"{"num_ctx":16384,"temperature":0.6}"#;
    let id = FileId::from_path_and_bytes(Path::new(&format!("sha256-{HEX}")), params);
    assert_ne!(id.file_type(), FileType::Text);
    let mut gguf = b"GGUF\x03\x00\x00\x00".to_vec();
    gguf.extend_from_slice(&[0; 24]);
    let id = FileId::from_path_and_bytes(Path::new(&format!("sha256-{HEX}")), &gguf);
    assert_ne!(id.file_type(), FileType::Text);
}

#[test]
fn bare_prompt_files_are_text_by_name() {
    let prose = b"You are a careful assistant. Answer briefly and never invent facts.\n";
    for name in ["system_prompt", "SYSTEM_PROMPT", "chat-template"] {
        let id = FileId::from_path_and_bytes(Path::new(name), prose);
        assert_eq!(id.file_type(), FileType::Text, "{name}");
    }
    let id = FileId::from_path_and_bytes(Path::new("system"), prose);
    assert_ne!(id.file_type(), FileType::Text);
}
