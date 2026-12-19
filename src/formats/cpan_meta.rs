//! Dependencies declared by CPAN distribution metadata (`META.json`,
//! `META.yml` and the `MYMETA` copies a build writes).
//!
//! Version 2 of the CPAN::Meta spec nests them by phase and relationship
//! (`prereqs.runtime.requires`); version 1 has one flat map per phase
//! (`requires`, `build_requires`). A CPAN client installs both, so each module
//! named in either becomes an import, as an npm dependency does.

use serde_json::Value as JsonValue;

use crate::output::Values;

/// The spec 1 maps a client installs from.
const FLAT_SECTIONS: [&str; 5] = [
    "requires",
    "build_requires",
    "configure_requires",
    "test_requires",
    "recommends",
];

/// The spec 2 relationships a client installs from. `conflicts` names modules
/// it must not install.
const RELATIONSHIPS: [&str; 3] = ["requires", "recommends", "suggests"];

/// Each module CPAN metadata depends on, as an import symbol: the module name,
/// its version requirement in `library`, anchored where `bytes` declares it.
/// Any other document emits nothing.
pub(super) fn dependency_imports(bytes: &[u8], values: &Values, symbols: &mut crate::Symbols) {
    if !is_cpan_meta(values) {
        return;
    }
    let text = String::from_utf8_lossy(bytes);
    for section in FLAT_SECTIONS {
        emit(values.get(section), &text, symbols);
    }
    let Some(phases) = values.get("prereqs").and_then(JsonValue::as_object) else {
        return;
    };
    for phase in phases.values() {
        for relationship in RELATIONSHIPS {
            emit(phase.get(relationship), &text, symbols);
        }
    }
}

/// Whether the document is CPAN metadata. The spec requires `meta-spec`, and
/// tools from before it existed still signed `generated_by`.
fn is_cpan_meta(values: &Values) -> bool {
    let named = ["name", "version"]
        .iter()
        .all(|key| values.get(key).is_some());
    let spec = values.get("meta-spec").is_some_and(JsonValue::is_object);
    let generator = values
        .get("generated_by")
        .and_then(JsonValue::as_str)
        .is_some_and(|tool| {
            ["ExtUtils::MakeMaker", "Module::", "Dist::"]
                .iter()
                .any(|prefix| tool.starts_with(prefix))
        });
    named && (spec || generator)
}

fn emit(modules: Option<&JsonValue>, text: &str, symbols: &mut crate::Symbols) {
    let Some(modules) = modules.and_then(JsonValue::as_object) else {
        return;
    };
    for (name, requirement) in modules {
        // `perl` is the interpreter's own minimum version.
        if name == "perl" {
            continue;
        }
        let library = match requirement {
            JsonValue::String(version) => Some(version.clone()),
            JsonValue::Number(version) => Some(version.to_string()),
            _ => None,
        };
        symbols.push(crate::Symbol::Import {
            name: name.clone(),
            alias: None,
            library,
            offset: key_offset(text, name),
            ordinal: None,
        });
    }
}

/// Where `name` first stands alone in `text`, so `Foo::Bar` is not found
/// inside `Foo::Bar::Baz`.
fn key_offset(text: &str, name: &str) -> Option<u64> {
    let part_of_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(name)
        .find(|(at, _)| {
            let before = text.get(..*at).unwrap_or_default();
            let after = text.get(at + name.len()..).unwrap_or_default();
            !before.ends_with(|c| part_of_name(c) || c == ':')
                && !after.starts_with(part_of_name)
                && !after.starts_with("::")
        })
        .map(|(at, _)| at as u64)
}

#[cfg(test)]
mod tests;
