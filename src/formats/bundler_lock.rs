//! Registry provenance in Bundler's resolved lockfile, independent of its
//! list of dependency references.

use std::collections::{BTreeMap, BTreeSet};

use crate::{Values, value_key};

pub(super) fn extract(bytes: &[u8], values: &mut Values) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    // The normal single-registry lockfile needs no spec index.
    if text.lines().filter(|line| *line == "GEM").take(2).count() < 2 {
        return;
    }
    let mut direct = BTreeSet::new();
    let mut registries = BTreeMap::new();
    let mut ambiguous = BTreeSet::new();
    let mut section = "";
    let mut remote = None;
    let mut has_remote = false;
    let mut specs = false;
    for line in text.lines() {
        if !line.is_empty() && !line.starts_with(' ') {
            section = line;
            remote = None;
            has_remote = false;
            specs = false;
        } else if section == "GEM" {
            if line == "  specs:" {
                specs = true;
            } else if !specs && let Some(url) = line.strip_prefix("  remote: ") {
                // Several remotes in one stanza share a spec list. No
                // individual spec can be attributed to a single remote there.
                remote = (!has_remote).then(|| url.trim_end_matches('/'));
                has_remote = true;
            } else if specs
                && let Some(origin) = remote.filter(|url| !url.is_empty())
                && let Some((name, platform)) = registry_spec(line)
            {
                let previous = registries.entry((name, platform)).or_insert(origin);
                if *previous != origin {
                    ambiguous.insert(name);
                }
            }
        } else if section == "DEPENDENCIES"
            && let Some(entry) = line.strip_prefix("  ")
            && !entry.starts_with(' ')
            && !entry.ends_with('!')
        {
            direct.insert(entry.split_once(" (").map_or(entry, |(name, _)| name));
        }
    }
    let conflicts: Vec<_> = ambiguous.intersection(&direct).copied().collect();
    if !conflicts.is_empty() {
        values.insert_key(
            value_key!("bundler_lock.direct_registry_conflicts"),
            serde_json::json!(conflicts),
        );
    }
}

fn registry_spec(line: &str) -> Option<(&str, &str)> {
    let (name, version) = line.strip_prefix("    ")?.split_once(" (")?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return None;
    }
    let version = version.strip_suffix(')')?;
    if !version.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some((
        name,
        version
            .split_once('-')
            .map_or("ruby", |(_, platform)| platform),
    ))
}

#[cfg(test)]
mod tests {
    fn conflicts(second: &str, direct: &str) -> Option<serde_json::Value> {
        let lock = format!(
            "GEM\n  remote: https://registry.example/\n  specs:\n    example (1.0)\n\n{second}\n\nDEPENDENCIES\n  {direct}\n"
        );
        let parsed = crate::OpenOptions::new()
            .path(std::path::Path::new("Gemfile.lock"))
            .open(lock.as_bytes());
        parsed
            .values()
            .get("bundler_lock.direct_registry_conflicts")
            .cloned()
    }

    #[test]
    fn unpinned_direct_spec_can_have_conflicting_registries() {
        let other = "GEM\n  remote: https://other.example/\n  specs:\n    example (2.0)";
        assert_eq!(
            conflicts(other, "example (~> 2.0)"),
            Some(serde_json::json!(["example"]))
        );
        assert_eq!(conflicts(other, "example!"), None);
        assert_eq!(conflicts(other, "different"), None);
    }

    #[test]
    fn registry_conflicts_exclude_platform_variants_and_ambiguous_stanzas() {
        for other in [
            "GEM\n  remote: https://registry.example\n  specs:\n    example (2.0)",
            "GEM\n  remote: https://other.example/\n  specs:\n    example (2.0-x86_64-linux)",
            "GEM\n  remote: https://other.example/\n  remote: https://registry.example/\n  specs:\n    example (2.0)",
            "PATH\n  remote: vendor\n  specs:\n    example (2.0)",
            "GEM\n  remote: https://other.example/\n  specs:\n    dependency (1.0)\n      example (>= 2.0)",
        ] {
            assert_eq!(conflicts(other, "example"), None, "{other}");
        }
    }
}
