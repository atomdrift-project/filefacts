//! Same-package Go context, independent of scanners and archive extractors.
use crate::Values;
use crate::fileid::FileType;
use crate::formats::source::{Budget, GoMember, TreeCache, go_syntax, package_flow};
use crate::package_context::{ContextLimits, Coverage, Phase, SourceFile, member_directory};
use constraint::PLATFORMS;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

mod constraint;

/// What [`crate::package_context::go_package_payload_flow`] found for one package variant.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GoPackageFlow {
    /// One entry per member that parsed, in input order.
    pub files: Vec<GoFileFlow>,
    /// A budget was exhausted, a member failed to parse, or helper summaries
    /// did not settle, so coverage is incomplete — not clean.
    pub truncated: bool,
}

/// Payload-flow facts for one Go member.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GoFileFlow {
    /// The member's logical path.
    pub path: String,
    /// Its `source.payload_flow.*` and `source.go.*` values.
    pub facts: Values,
}

/// What [`go_source_context`] found.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GoSourceContext {
    /// One entry per package directory, build variant and phase.
    pub packages: Vec<GoPackage>,
    /// Members no known platform builds: excluded by a custom build tag
    /// (`//go:build ignore`, `integration`), or carrying a constraint
    /// `go/build` rejects. Their own facts still come from extraction.
    pub unselected: Vec<String>,
    /// The input was incomplete, a member did not parse, analysis was
    /// cancelled, or a budget was exhausted, so coverage is incomplete — not
    /// clean.
    pub truncated: bool,
}

/// One Go package variant: the members compiled together for one set of
/// platforms, in one phase.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GoPackage {
    /// The package directory, as a logical member path.
    pub directory: String,
    /// The package clause's name.
    pub package: String,
    /// [`Phase::Runtime`], or [`Phase::Test`] when `_test.go` members join.
    pub phase: Phase,
    /// The `GOOS/GOARCH` ports (`linux/amd64`) whose default build selects
    /// exactly these members, judged by file-name suffixes and build
    /// constraints as `go/build` judges them. A port's default build sets
    /// its GOOS and GOARCH, the GOOS it implies (`android` → `linux`),
    /// `unix`, `cgo` where the port enables it, the `gc` compiler and every
    /// `go1.N` release tag; no custom tag. Empty when every port builds the
    /// same members.
    pub platforms: Vec<String>,
    /// The members compiled together, in input order.
    pub members: Vec<String>,
    /// The payload flow of these members analysed together, one entry per
    /// member, as [`crate::package_context::go_package_payload_flow`] reports it.
    pub files: Vec<GoFileFlow>,
    /// The payload-flow analysis of this variant hit a budget.
    pub truncated: bool,
}

/// Analyze supplied Go members without filesystem access or execution.
/// Package directories, test variants, and build constraints bound helper
/// resolution. `sources` are one artifact's members; see [the path
/// contract](crate::package_context#paths). Each member is parsed once, and
/// every variant's payload flow shares one
/// [`ContextLimits::max_flow_steps`] budget. Raising `cancel` stops parsing
/// and analysis early and marks the result truncated. An incomplete input
/// or analysis budget remains explicit in the result.
#[must_use]
pub fn go_source_context(
    sources: &[SourceFile<'_>],
    coverage: Coverage,
    limits: &ContextLimits,
    cancel: Option<&AtomicBool>,
) -> GoSourceContext {
    source_context(sources, coverage, limits, cancel, true)
}

/// [`go_source_context`]. Without `ahead` every package is analysed in its
/// turn, which is what the result is defined by; tests compare the two.
fn source_context(
    sources: &[SourceFile<'_>],
    coverage: Coverage,
    limits: &ContextLimits,
    cancel: Option<&AtomicBool>,
    ahead: bool,
) -> GoSourceContext {
    let total_bytes = sources.iter().map(|s| s.source.len()).sum::<usize>();
    if sources.len() > limits.max_go_members || total_bytes > limits.max_go_bytes {
        tracing::debug!(
            target: "filefacts::go_package_context",
            stage = "input",
            members = sources.len(),
            len = total_bytes,
            "Go source context over its input budget; not analysed"
        );
        return GoSourceContext {
            packages: Vec::new(),
            unselected: Vec::new(),
            truncated: true,
        };
    }
    let mut groups: BTreeMap<(&str, &str), Vec<Member<'_>>> = BTreeMap::new();
    let mut unselected = Vec::new();
    let mut truncated = coverage == Coverage::Incomplete;
    for &SourceFile { path, source } in sources {
        let directory = member_directory(path);
        let name = &path[directory.len()..];
        // `go/build` reads only `.go` files, matched case-sensitively, and
        // skips `_`- and `.`-prefixed ones.
        if std::path::Path::new(name)
            .extension()
            .is_none_or(|extension| extension != "go")
            || name.starts_with(['_', '.'])
        {
            continue;
        }
        if source.len() > limits.max_go_member_bytes {
            tracing::debug!(
                target: "filefacts::go_package_context",
                stage = "member",
                path,
                len = source.len(),
                "Go member over its size budget; skipped"
            );
            truncated = true;
            continue;
        }
        let constraint = match constraint::file_constraint(source) {
            Ok(constraint) => constraint,
            Err(error) => {
                tracing::debug!(
                    target: "filefacts::go_package_context",
                    stage = "constraint",
                    path,
                    %error,
                    "Go member build constraint rejected; no platform builds it"
                );
                unselected.push(path.to_string());
                continue;
            }
        };
        let builds: Vec<bool> = PLATFORMS
            .iter()
            .map(|platform| {
                let tag = |name: &str| platform.has_tag(name);
                constraint::file_name_matches(name, &tag)
                    && constraint.as_ref().is_none_or(|expr| expr.eval(&tag))
            })
            .collect();
        if !builds.contains(&true) {
            unselected.push(path.to_string());
            continue;
        }
        let package = go_syntax::package_clause(source);
        groups
            .entry((directory.strip_suffix('/').unwrap_or(directory), package))
            .or_default()
            .push(Member {
                path,
                source,
                builds,
                test: name.ends_with("_test.go"),
            });
    }
    let groups: Vec<(&str, &str, &[Member<'_>])> = groups
        .iter()
        .map(|(&(directory, package), members)| (directory, package, members.as_slice()))
        .collect();
    // One package beside another is analysed ahead of its turn, on another
    // thread: the packages of a 357-member source tree took 2.3 s one after
    // the other, on one thread of an otherwise idle scan. A lone package has
    // nothing to run beside.
    let mut ahead = if ahead && groups.len() > 1 {
        analyse_ahead(&groups, limits, cancel)
    } else {
        Vec::new()
    };
    // A flag raised by now may have cut any of those short; none is kept. A
    // flag is only ever raised, so one that is still down cut none of them.
    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        ahead.clear();
    }
    let mut ahead = ahead.into_iter();
    let mut packages = Vec::new();
    let mut budget = Budget::new(limits.max_flow_steps, cancel);
    for &(directory, package, members) in &groups {
        let room = limits.max_go_packages.saturating_sub(packages.len());
        // What ran ahead stands for this turn only if this turn would have
        // done the same: every step it took is still left, with one to
        // spare so that no check finds the budget spent, and every variant
        // it reported still fits.
        let group = match ahead.next().flatten() {
            Some(early)
                if early.steps < budget.left()
                    && !early.group.full
                    && early.group.packages.len() <= room =>
            {
                budget.take(early.steps);
                early.group
            }
            _ => analyse_group(
                directory,
                package,
                members,
                limits,
                cancel,
                &mut budget,
                room,
            ),
        };
        truncated |= group.truncated;
        packages.extend(group.packages);
        if group.full {
            break;
        }
    }
    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        truncated = true;
    }
    GoSourceContext {
        packages,
        unselected,
        truncated,
    }
}

/// The variants of one package directory and name.
struct Group {
    packages: Vec<GoPackage>,
    /// A member did not parse or a variant's analysis hit a budget.
    truncated: bool,
    /// The variant budget ran out; later variants and packages are left out.
    full: bool,
}

/// A [`Group`] analysed before its turn, with a step budget of its own.
struct Early {
    group: Group,
    /// Steps the analysis took.
    steps: usize,
}

/// Analyse every group at once, each within what is left of
/// [`ContextLimits::max_flow_steps`] when it starts, so that input which
/// spends the budget does little more work here than it would in turn. `None`
/// is a group that found the budget spent, before or during its analysis: its
/// result is not what its turn would produce.
fn analyse_ahead(
    groups: &[(&str, &str, &[Member<'_>])],
    limits: &ContextLimits,
    cancel: Option<&AtomicBool>,
) -> Vec<Option<Early>> {
    let spent = AtomicUsize::new(0);
    groups
        .par_iter()
        .with_max_len(1)
        .map(|&(directory, package, members)| {
            let steps = limits
                .max_flow_steps
                .saturating_sub(spent.load(Ordering::Relaxed));
            let mut budget = Budget::new(steps, cancel);
            let room = limits.max_go_packages;
            let group = analyse_group(
                directory,
                package,
                members,
                limits,
                cancel,
                &mut budget,
                room,
            );
            let left = budget.left();
            let steps = steps.saturating_sub(left);
            spent.fetch_add(steps, Ordering::Relaxed);
            (left > 0).then_some(Early { group, steps })
        })
        .collect()
}

/// Parse the members of one package directory and name and analyse each of
/// its variants within `budget`, reporting at most `room` of them.
fn analyse_group(
    directory: &str,
    package: &str,
    members: &[Member<'_>],
    limits: &ContextLimits,
    cancel: Option<&AtomicBool>,
    budget: &mut Budget<'_>,
    room: usize,
) -> Group {
    let mut group = Group {
        packages: Vec::new(),
        truncated: false,
        full: false,
    };
    // Parse each member once; every variant below analyses these trees.
    // Side by side: a member's tree and what is read from it are its own.
    let trees: Vec<_> = members
        .par_iter()
        .map(|m| TreeCache::parse(m.source.as_bytes(), FileType::Go, cancel))
        .collect();
    let parsed: Vec<Option<GoMember<'_>>> = members
        .par_iter()
        .zip(&trees)
        .map(|(member, tree)| {
            let cache = tree.cache();
            if cache.is_none() {
                tracing::debug!(
                    target: "filefacts::go_package_context",
                    stage = "parse",
                    path = member.path,
                    len = member.source.len(),
                    "Go member did not parse; left out of its package"
                );
            }
            Some(GoMember::new(member.path, cache?))
        })
        .collect();
    group.truncated = parsed.iter().any(Option::is_none);
    for phase in [Phase::Runtime, Phase::Test] {
        let test = phase == Phase::Test;
        if test && !members.iter().any(|m| m.test) {
            continue;
        }
        // Ports that build the same members share one variant, listed in
        // [`PLATFORMS`] order. Each variant holds indices into `members`.
        let mut variants: Vec<(Vec<usize>, Vec<String>)> = Vec::new();
        for (index, platform) in PLATFORMS.iter().enumerate() {
            let selected: Vec<usize> = members
                .iter()
                .enumerate()
                .filter(|&(i, m)| {
                    (!m.test || test)
                        && m.builds.get(index) == Some(&true)
                        && parsed.get(i).is_some_and(Option::is_some)
                })
                .map(|(i, _)| i)
                .collect();
            let has_test = selected
                .iter()
                .any(|&i| members.get(i).is_some_and(|m| m.test));
            if selected.is_empty() || test && !has_test {
                continue;
            }
            let platform = format!("{}/{}", platform.goos, platform.goarch);
            match variants.iter_mut().find(|(s, _)| *s == selected) {
                Some((_, platforms)) => platforms.push(platform),
                None => variants.push((selected, vec![platform])),
            }
        }
        let everywhere =
            matches!(variants.as_slice(), [(_, platforms)] if platforms.len() == PLATFORMS.len());
        for (selected, platforms) in variants {
            if group.packages.len() >= room {
                tracing::debug!(
                    target: "filefacts::go_package_context",
                    stage = "variants",
                    budget = limits.max_go_packages,
                    "Go package variant budget spent; later variants left out"
                );
                group.truncated = true;
                group.full = true;
                return group;
            }
            let inputs: Vec<&GoMember<'_>> = selected
                .iter()
                .filter_map(|&i| parsed.get(i)?.as_ref())
                .collect();
            let flow = package_flow(&inputs, limits, budget);
            group.truncated |= flow.truncated;
            group.packages.push(GoPackage {
                directory: directory.to_string(),
                package: package.to_string(),
                phase,
                platforms: if everywhere { Vec::new() } else { platforms },
                members: selected
                    .iter()
                    .filter_map(|&i| members.get(i))
                    .map(|m| m.path.to_string())
                    .collect(),
                files: flow.files,
                truncated: flow.truncated,
            });
        }
    }
    group
}

/// One Go member grouped under its package.
struct Member<'a> {
    path: &'a str,
    source: &'a str,
    /// Whether each of [`PLATFORMS`] builds this member.
    builds: Vec<bool>,
    test: bool,
}

#[cfg(test)]
mod tests;
