//! One Go package's members analysed together: helper summaries and package
//! globals flow between members until they settle.

use super::{
    Bits, Budget, Collected, Imports, Outcome, Prepared, Summary, analyse, collect, prepare,
};
use crate::Values;
use crate::fileid::FileType;
use crate::formats::source::{TreeCache, go_syntax};
use crate::go_package_context::{GoFileFlow, GoPackageFlow};
use crate::package_context::{ContextLimits, SourceFile};
use crate::value_key;
use rayon::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;

/// Rounds of package-wide refinement before the analysis gives up on a fixed
/// point and is reported truncated. Each round evaluates every member once,
/// with the summaries the previous round produced.
const MAX_PACKAGE_ROUNDS: usize = 16;

/// One Go member, parsed and indexed once for every package variant that
/// includes it.
pub(crate) struct GoMember<'t> {
    path: &'t str,
    prepared: Prepared<'t>,
    /// Its `source.go.*` execution facts.
    facts: Values,
}

impl<'t> GoMember<'t> {
    pub(crate) fn new(path: &'t str, tree: &'t TreeCache<'_>) -> Self {
        let root = tree.tree().root_node();
        let source = tree.source();
        let config = tree.config();
        let mut facts = Values::new();
        go_syntax::execution_facts(root, source, &mut facts);
        let imports = go_syntax::imports(root, source);
        let collected: Collected<'t> = collect(root, source, config);
        Self {
            path,
            prepared: prepare(root, source, config, collected, &Imports::Go(&imports)),
            facts,
        }
    }
}

/// One round over a variant's members: each analysed with what the round
/// before summarised, so none reads another's result and they are analysed
/// side by side. A package of 60 files was otherwise 0.3 s on one thread, the
/// last thing its archive waited for.
fn analyse_round(
    members: &[&GoMember<'_>],
    seeds: &BTreeMap<String, Summary>,
    globals: &BTreeMap<String, Bits>,
    budget: &mut Budget<'_>,
) -> Vec<(Values, Outcome)> {
    side_by_side(members, seeds, globals, budget)
        .unwrap_or_else(|| in_turn(members, seeds, globals, budget))
}

/// The members from which a round is analysed side by side: fewer are done
/// before a second thread has taken one.
const SIDE_BY_SIDE_MEMBERS: usize = 4;

fn analyse_member(
    member: &GoMember<'_>,
    seeds: &BTreeMap<String, Summary>,
    globals: &BTreeMap<String, Bits>,
    budget: &mut Budget<'_>,
) -> (Values, Outcome) {
    let mut values = member.facts.clone();
    let outcome = analyse(&member.prepared, &mut values, seeds, globals, budget, 1);
    (values, outcome)
}

/// Each member with what the ones before it left of `budget`.
fn in_turn(
    members: &[&GoMember<'_>],
    seeds: &BTreeMap<String, Summary>,
    globals: &BTreeMap<String, Bits>,
    budget: &mut Budget<'_>,
) -> Vec<(Values, Outcome)> {
    members
        .iter()
        .map(|member| analyse_member(member, seeds, globals, budget))
        .collect()
}

/// Every member at once, or `None` with `budget` untouched when that is not
/// what [`in_turn`] would make. The budget is the one thing the members
/// share: each is given all of it, and the round stands when together they
/// took less than there was, since in turn none would have run out either.
fn side_by_side(
    members: &[&GoMember<'_>],
    seeds: &BTreeMap<String, Summary>,
    globals: &BTreeMap<String, Bits>,
    budget: &mut Budget<'_>,
) -> Option<Vec<(Values, Outcome)>> {
    if members.len() < SIDE_BY_SIDE_MEMBERS {
        return None;
    }
    let left = budget.left();
    let cancel = budget.cancel;
    let round: Vec<_> = members
        .par_iter()
        .map(|member| {
            let mut own = Budget::new(left, cancel);
            let analysed = analyse_member(member, seeds, globals, &mut own);
            (analysed, left.saturating_sub(own.left()))
        })
        .collect();
    let took: usize = round.iter().map(|&(_, steps)| steps).sum();
    if took >= left {
        return None;
    }
    budget.take(took);
    Some(round.into_iter().map(|(analysed, _)| analysed).collect())
}

/// Analyse one package variant's members together within `budget`. A variant
/// over [`ContextLimits::max_flow_members`] or
/// [`ContextLimits::max_flow_bytes`] is left empty and truncated.
pub(crate) fn package_flow(
    members: &[&GoMember<'_>],
    limits: &ContextLimits,
    budget: &mut Budget<'_>,
) -> GoPackageFlow {
    let total: usize = members.iter().map(|m| m.prepared.source.len()).sum();
    if members.len() > limits.max_flow_members || total > limits.max_flow_bytes {
        tracing::debug!(
            target: "filefacts::source",
            format = "go",
            members = members.len(),
            len = total,
            "package payload flow: package exceeds the flow budget"
        );
        return GoPackageFlow {
            files: Vec::new(),
            truncated: true,
        };
    }
    // Pre-populate every non-duplicate, non-init helper across the package
    // with `Summary::default()` before round 0 so benign packages settle in
    // one round instead of always paying a second round to stabilize zero
    // summaries. Duplicates are detected across all members as before.
    let mut seeds: BTreeMap<String, Summary> = BTreeMap::new();
    let mut pre_dups: Vec<String> = Vec::new();
    for member in members {
        for name in member.prepared.functions.keys() {
            if name.starts_with("init@") {
                continue;
            }
            if seeds.insert(name.clone(), Summary::default()).is_some() {
                pre_dups.push(name.clone());
            }
        }
    }
    let mut truncated = !pre_dups.is_empty();
    for name in &pre_dups {
        seeds.remove(name);
    }
    let mut globals = BTreeMap::new();
    let mut files = Vec::new();
    let mut settled = false;
    for _ in 0..MAX_PACKAGE_ROUNDS {
        if budget.spent() {
            tracing::debug!(
                target: "filefacts::source",
                format = "go",
                members = members.len(),
                "package payload flow: step budget spent or cancelled"
            );
            truncated = true;
            break;
        }
        let mut next = BTreeMap::new();
        let mut next_globals = globals.clone();
        let mut duplicates = Vec::new();
        files.clear();
        for (member, (values, outcome)) in members
            .iter()
            .zip(analyse_round(members, &seeds, &globals, budget))
        {
            truncated |= outcome.truncated;
            for (name, summary) in outcome.summaries {
                if next.insert(name.clone(), summary).is_some() {
                    duplicates.push(name);
                }
            }
            next_globals.extend(outcome.globals);
            files.push(GoFileFlow {
                path: member.path.to_string(),
                facts: values,
            });
        }
        for name in duplicates {
            tracing::debug!(
                target: "filefacts::source",
                format = "go",
                helper = %name,
                "package payload flow: helper defined in more than one member"
            );
            next.remove(&name);
            truncated = true;
        }
        if seeds == next && globals == next_globals {
            settled = true;
            break;
        }
        seeds = next;
        globals = next_globals;
    }
    if !settled && !truncated {
        tracing::debug!(
            target: "filefacts::source",
            format = "go",
            rounds = MAX_PACKAGE_ROUNDS,
            "package payload flow: helper summaries did not settle"
        );
    }
    truncated |= !settled;
    for file in &mut files {
        file.facts.insert_key(
            value_key!("source.payload_flow.truncated"),
            json!(truncated),
        );
    }
    GoPackageFlow { files, truncated }
}

/// Reanalyze same-package Go files with source-local import scopes and shared
/// package function/global summaries. The caller supplies only one directory
/// and package variant. No imports are fetched and no source is executed.
/// Results are bounded by [`ContextLimits::max_flow_members`],
/// [`ContextLimits::max_flow_bytes`] and [`ContextLimits::max_flow_steps`];
/// `truncated` means coverage is incomplete, not clean. Raising `cancel`
/// stops parsing and analysis early, as [`crate::OpenOptions::cancellation`]
/// does.
#[must_use]
pub fn go_package_payload_flow(
    sources: &[SourceFile<'_>],
    limits: &ContextLimits,
    cancel: Option<&AtomicBool>,
) -> GoPackageFlow {
    let total: usize = sources.iter().map(|f| f.source.len()).sum();
    if sources.len() > limits.max_flow_members || total > limits.max_flow_bytes {
        tracing::debug!(
            target: "filefacts::source",
            format = "go",
            members = sources.len(),
            len = total,
            "package payload flow: package exceeds the flow budget"
        );
        return GoPackageFlow {
            files: Vec::new(),
            truncated: true,
        };
    }
    // The shared parser applies the work budget, wall-clock backstop and
    // scanner guards that every other source parse gets.
    let trees: Vec<_> = sources
        .iter()
        .map(|f| TreeCache::parse(f.source.as_bytes(), FileType::Go, cancel))
        .collect();
    let mut parse_failed = false;
    let members: Vec<GoMember<'_>> = sources
        .iter()
        .zip(&trees)
        .filter_map(|(file, tree)| {
            let cache = tree.cache();
            if cache.is_none() {
                tracing::debug!(
                    target: "filefacts::source",
                    format = "go",
                    path = file.path,
                    error = tree.diagnostic().map_or("", |d| d.message.as_str()),
                    "package payload flow: member did not parse"
                );
                parse_failed = true;
            }
            Some(GoMember::new(file.path, cache?))
        })
        .collect();
    let members: Vec<&GoMember<'_>> = members.iter().collect();
    let mut budget = Budget::new(limits.max_flow_steps, cancel);
    let mut flow = package_flow(&members, limits, &mut budget);
    flow.truncated |= parse_failed;
    flow
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A round analysed side by side is the round analysed in turn, to the
    /// step, while the budget covers it; with less, it is declined and the
    /// budget is as it was.
    #[test]
    fn a_round_side_by_side_is_the_round_in_turn() {
        let sources: Vec<(String, String)> = (0..8)
            .map(|i| {
                let next = (i + 1) % 8;
                (
                    format!("p/f{i}.go"),
                    format!(
                        "package p\nimport o \"os\"\nvar g{i} = o.Getenv(\"GITHUB_TOKEN\")\n\
                         func h{i}(x string) string {{ if x != \"\" {{ return h{next}(g{i}) }}; return x }}\n"
                    ),
                )
            })
            .collect();
        let trees: Vec<_> = sources
            .iter()
            .map(|(_, source)| TreeCache::parse(source.as_bytes(), FileType::Go, None))
            .collect();
        let owned: Vec<GoMember<'_>> = sources
            .iter()
            .zip(&trees)
            .map(|((path, _), tree)| GoMember::new(path, tree.cache().unwrap()))
            .collect();
        let members: Vec<&GoMember<'_>> = owned.iter().collect();
        let (seeds, globals) = (BTreeMap::new(), BTreeMap::new());
        let shown = |round: &[(Values, Outcome)]| {
            round
                .iter()
                .map(|(values, outcome)| {
                    format!(
                        "{values:?} {:?} {:?} {} {}",
                        outcome.summaries, outcome.globals, outcome.settled, outcome.truncated
                    )
                })
                .collect::<Vec<_>>()
        };

        let ample = 1_000_000;
        let mut turn_budget = Budget::new(ample, None);
        let turn = in_turn(&members, &seeds, &globals, &mut turn_budget);
        let took = ample - turn_budget.left();
        assert!(took > 0);
        let mut side_budget = Budget::new(ample, None);
        let side = side_by_side(&members, &seeds, &globals, &mut side_budget).unwrap();
        assert_eq!(shown(&side), shown(&turn));
        assert_eq!(side_budget.left(), turn_budget.left());

        // One step more than the round takes is enough; exactly what it
        // takes is not known to be.
        let mut enough = Budget::new(took + 1, None);
        let side = side_by_side(&members, &seeds, &globals, &mut enough).unwrap();
        assert_eq!(shown(&side), shown(&turn));
        assert_eq!(enough.left(), 1);
        for short in [took, took / 2, 1] {
            let mut budget = Budget::new(short, None);
            assert!(side_by_side(&members, &seeds, &globals, &mut budget).is_none());
            assert_eq!(budget.left(), short, "a declined round takes nothing");
        }
        // Few members are not worth a second thread.
        let mut budget = Budget::new(ample, None);
        assert!(side_by_side(&members[..3], &seeds, &globals, &mut budget).is_none());
    }
}
