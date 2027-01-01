//! Declared source units, separate from arbitrary strings or encoded payloads.
use crate::{FileType, Values};
use serde_json::Value;
use std::borrow::Cow;

pub(crate) mod command_hosts;
pub(crate) mod html;
mod yaml_blocks;

/// A script explicitly declared by a container format.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EmbeddedSource<'a> {
    /// Where the body was found. For [`Origin::Value`] a JSON Pointer into
    /// the file's [`Values`]; for [`Origin::Script`] the name
    /// `/html/scripts/<n>`, where `n` counts the page's `<script>` elements
    /// from zero, which points into nothing.
    pub pointer: String,
    /// Decoded script body: borrowed from the values tree or the host bytes,
    /// or owned when decoding changed it.
    pub source: Cow<'a, str>,
    /// Known declared interpreter, or None for missing/dynamic/custom shells.
    /// None is an analysis limitation, not evidence that the body is benign.
    pub file_type: Option<FileType>,
    /// How the body relates to its host file.
    pub origin: Origin,
}

impl EmbeddedSource<'_> {
    /// This unit as part of a stream: of document `index`, which starts at
    /// `start`.
    fn into_stream<'s>(mut self, index: usize, start: usize) -> EmbeddedSource<'s> {
        if let Origin::Script { offset, .. } = &mut self.origin {
            *offset += start;
        }
        EmbeddedSource {
            pointer: format!("/{index}{}", self.pointer),
            source: Cow::Owned(self.source.into_owned()),
            file_type: self.file_type,
            origin: self.origin,
        }
    }
}

/// How an [`EmbeddedSource`] relates to the file that declares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Origin {
    /// An independent program held in a structured value, such as one
    /// workflow step among others: its own offsets, lines and scope. Not a
    /// byte range of the host: YAML folding and escapes can make the decoded
    /// body non-contiguous.
    Value,
    /// A script in the host's own markup (a page's inline `<script>`): part
    /// of the host, to be analysed as a layer of it, but parsed on its own as
    /// the browser parses it.
    Script {
        /// Byte offset in the host of the body's first byte.
        offset: usize,
        /// Which scope the script runs in.
        scope: ScriptScope,
        /// Byte `i` of the source is byte `offset + i` of the host, so the
        /// host's offsets and line breaks apply. `false` when decoding (an
        /// SVG script's character references) changed widths; offsets past
        /// the first decoded reference are then approximate.
        aligned: bool,
    },
}

/// The scope a page script runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScriptScope {
    /// A classic script: its top-level declarations are globals that every
    /// other classic script of the page sees.
    Classic,
    /// A module script (`type="module"`): its own module scope.
    Module,
}

/// Interpreter for a declared `shell:` value: a GitHub built-in name, or a
/// custom `command [options] {0}` template whose command is one of them
/// (`bash -e {0}`, `/bin/sh -x {0}`).
fn shell_type(shell: &Value) -> Option<FileType> {
    let shell = shell.as_str()?;
    let mut words = shell.split_whitespace();
    let command = words.next()?;
    // A dynamic expression is resolved at run time. A multi-word value that
    // is not a `{0}` template is not a shell GitHub would accept.
    if shell.contains("${{") || (words.next().is_some() && !shell.contains("{0}")) {
        return None;
    }
    match command.rsplit('/').next()? {
        "bash" | "sh" => Some(FileType::Shell),
        "pwsh" | "powershell" => Some(FileType::PowerShell),
        "python" | "python3" => Some(FileType::Python),
        // `cmd` and other custom interpreters stay explicit unknowns.
        _ => None,
    }
}

/// Whether any string anywhere in `value` satisfies `pred`.
fn any_string(value: &Value, pred: &dyn Fn(&str) -> bool) -> bool {
    match value {
        Value::String(s) => pred(s),
        Value::Array(items) => items.iter().any(|v| any_string(v, pred)),
        Value::Object(map) => map.values().any(|v| any_string(v, pred)),
        _ => false,
    }
}

/// GitHub's shell for a workflow step that declares none: `bash` on Linux
/// and macOS runners, `pwsh` on Windows. Runner labels are AND-ed, so any
/// Windows label selects Windows. A dynamic `runs-on` is resolved to bash
/// only when neither it nor the job's matrix names Windows; with no
/// `runs-on` at all the job is malformed and the shell stays unknown.
fn runner_default(job: &Value) -> Option<FileType> {
    let windows = |s: &str| s.to_ascii_lowercase().contains("windows");
    let runs_on = job.get("runs-on")?;
    if any_string(runs_on, &windows) {
        return Some(FileType::PowerShell);
    }
    let dynamic = any_string(runs_on, &|s: &str| s.contains("${{"));
    if dynamic && job.get("strategy").is_some_and(|s| any_string(s, &windows)) {
        return None;
    }
    Some(FileType::Shell)
}

fn steps<'a>(
    value: Option<&'a Value>,
    prefix: String,
    default_shell: Option<FileType>,
) -> impl Iterator<Item = EmbeddedSource<'a>> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(move |(index, step)| {
            // `uses` and `run` are mutually exclusive. Do not reinterpret
            // action inputs, descriptions, env values or malformed mixed steps.
            if step.get("uses").is_some() {
                return None;
            }
            let source = step.get("run")?.as_str()?;
            Some(EmbeddedSource {
                pointer: format!("{prefix}/{index}/run"),
                source: Cow::Borrowed(source),
                file_type: step.get("shell").map_or(default_shell, shell_type),
                origin: Origin::Value,
            })
        })
}

pub(crate) fn github_actions(values: Option<&Values>) -> impl Iterator<Item = EmbeddedSource<'_>> {
    values.into_iter().flat_map(|values| {
        let root = values.as_json();
        let action_steps = root
            .get("runs")
            .filter(|runs| runs.get("using").and_then(Value::as_str) == Some("composite"))
            .and_then(|runs| runs.get("steps"));
        let workflow_default = root.pointer("/defaults/run/shell");
        let jobs = root.get("jobs").and_then(Value::as_object);
        steps(action_steps, "/runs/steps".to_owned(), None).chain(
            jobs.into_iter().flatten().flat_map(move |(name, job)| {
                let escaped = name.replace('~', "~0").replace('/', "~1");
                let default = job
                    .pointer("/defaults/run/shell")
                    .or(workflow_default)
                    .map_or_else(|| runner_default(job), shell_type);
                steps(job.get("steps"), format!("/jobs/{escaped}/steps"), default)
            }),
        )
    })
}

fn rpm_interpreter(script: &Value) -> Option<FileType> {
    // Runtime macro/queryformat expansion is intentionally not evaluated.
    // Conservatively retain flagged bodies as unknown source units.
    if let Some(flags) = script.get("flags")
        && flags.as_u64()? != 0
    {
        return None;
    }
    let executable = match script.get("program") {
        None => "/bin/sh",
        Some(program) => {
            let [argv0] = program.as_array()?.as_slice() else {
                return None;
            };
            argv0.as_str()?
        }
    };
    match executable {
        "/bin/sh" | "/usr/bin/sh" | "/bin/bash" | "/usr/bin/bash" | "/bin/dash"
        | "/usr/bin/dash" | "/bin/zsh" | "/usr/bin/zsh" => Some(FileType::Shell),
        "/usr/bin/python" | "/usr/bin/python3" => Some(FileType::Python),
        "/usr/bin/perl" => Some(FileType::Perl),
        "/usr/bin/ruby" => Some(FileType::Ruby),
        "<lua>" | "/usr/bin/lua" => Some(FileType::Lua),
        _ => None,
    }
}

pub(crate) fn rpm(values: Option<&Values>) -> impl Iterator<Item = EmbeddedSource<'_>> {
    values
        .and_then(|v| v.lookup(crate::value_key!("rpm.scriptlets")))
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(name, script)| {
            Some(EmbeddedSource {
                pointer: format!("/rpm/scriptlets/{name}/body"),
                source: Cow::Borrowed(script.get("body")?.as_str()?),
                file_type: rpm_interpreter(script),
                origin: Origin::Value,
            })
        })
}

pub(crate) fn rpyc(values: Option<&Values>) -> impl Iterator<Item = EmbeddedSource<'_>> {
    values
        .and_then(|v| v.lookup(crate::value_key!("rpyc")))
        .and_then(|v| v.get("python_sources"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(|(index, item)| {
            Some(EmbeddedSource {
                pointer: format!("/rpyc/python_sources/{index}/source"),
                source: Cow::Borrowed(item.get("source")?.as_str()?),
                file_type: Some(FileType::Python),
                origin: Origin::Value,
            })
        })
}

pub(crate) fn jxa(values: Option<&Values>) -> Option<EmbeddedSource<'_>> {
    let source = values?
        .lookup(crate::value_key!("scpt.jxa_source"))?
        .as_str()?;
    Some(EmbeddedSource {
        pointer: "/scpt/jxa_source".into(),
        source: Cow::Borrowed(source),
        file_type: Some(FileType::JavaScript),
        origin: Origin::Value,
    })
}

fn escape_pointer(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// The commands of a script value, a string or a list of them, in order.
/// GitLab flattens nested lists.
fn join_script_value(value: &Value) -> Option<Cow<'_, str>> {
    fn collect<'a>(items: &'a [Value], lines: &mut Vec<&'a str>) {
        for item in items {
            match item {
                Value::String(line) => lines.push(line),
                Value::Array(nested) => collect(nested, lines),
                _ => {}
            }
        }
    }
    match value {
        Value::String(s) if !s.trim().is_empty() => Some(Cow::Borrowed(s.as_str())),
        Value::Array(items) => {
            let mut lines = Vec::new();
            collect(items, &mut lines);
            (!lines.is_empty()).then(|| Cow::Owned(lines.join("\n")))
        }
        _ => None,
    }
}

fn push_gitlab_scripts<'a>(
    out: &mut Vec<EmbeddedSource<'a>>,
    prefix: &str,
    obj: &'a serde_json::Map<String, Value>,
) {
    for key in ["before_script", "script", "after_script"] {
        if let Some(val) = obj.get(key)
            && let Some(source) = join_script_value(val)
        {
            out.push(EmbeddedSource {
                pointer: format!("{prefix}/{key}"),
                source,
                file_type: Some(FileType::Shell),
                origin: Origin::Value,
            });
        }
    }
}

fn push_azure_steps<'a>(out: &mut Vec<EmbeddedSource<'a>>, prefix: &str, steps: &'a [Value]) {
    for (idx, step) in steps.iter().enumerate() {
        let Some(obj) = step.as_object() else {
            continue;
        };
        for (key, ft) in [
            ("script", FileType::Shell),
            ("bash", FileType::Shell),
            ("pwsh", FileType::PowerShell),
            ("powershell", FileType::PowerShell),
        ] {
            if let Some(src) = obj.get(key).and_then(Value::as_str)
                && !src.trim().is_empty()
            {
                out.push(EmbeddedSource {
                    pointer: format!("{prefix}/{idx}/{key}"),
                    source: Cow::Borrowed(src),
                    file_type: Some(ft),
                    origin: Origin::Value,
                });
            }
        }
    }
}

/// The steps of an Azure job: its own, and those a deployment job runs in the
/// hooks of its strategy (`strategy.runOnce.deploy.steps`,
/// `strategy.canary.on.failure.steps`).
fn push_azure_job<'a>(out: &mut Vec<EmbeddedSource<'a>>, prefix: &str, job: &'a Value) {
    if let Some(steps) = job.get("steps").and_then(Value::as_array) {
        push_azure_steps(out, &format!("{prefix}/steps"), steps);
    }
    let mut hooks: Vec<(String, &'a Value)> = job
        .get("strategy")
        .map(|strategy| (format!("{prefix}/strategy"), strategy))
        .into_iter()
        .collect();
    while let Some((prefix, value)) = hooks.pop() {
        for (name, value) in value.as_object().into_iter().flatten() {
            let pointer = format!("{prefix}/{}", escape_pointer(name));
            match value {
                Value::Array(steps) if name == "steps" => push_azure_steps(out, &pointer, steps),
                Value::Object(_) => hooks.push((pointer, value)),
                _ => {}
            }
        }
    }
}

/// CircleCI steps, with those a `when` or `unless` step holds.
fn push_circleci_steps<'a>(out: &mut Vec<EmbeddedSource<'a>>, prefix: &str, holder: &'a Value) {
    let steps = holder.get("steps").and_then(Value::as_array);
    for (idx, step) in steps.into_iter().flatten().enumerate() {
        for condition in ["when", "unless"] {
            if let Some(nested) = step.get(condition) {
                push_circleci_steps(out, &format!("{prefix}/steps/{idx}/{condition}"), nested);
            }
        }
        let Some(run) = step.get("run") else {
            continue;
        };
        let pointer = format!("{prefix}/steps/{idx}/run");
        let (pointer, command) = match run {
            Value::String(command) => (pointer, command.as_str()),
            _ => match run.get("command").and_then(Value::as_str) {
                Some(command) => (format!("{pointer}/command"), command),
                None => continue,
            },
        };
        if command.trim().is_empty() {
            continue;
        }
        let powershell = run.get("shell").and_then(Value::as_str).is_some_and(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("powershell") || lower.contains("pwsh")
        });
        out.push(EmbeddedSource {
            pointer,
            source: Cow::Borrowed(command),
            file_type: Some(if powershell {
                FileType::PowerShell
            } else {
                FileType::Shell
            }),
            origin: Origin::Value,
        });
    }
}

/// Buildkite steps, with those a `group` step holds.
fn push_buildkite_steps<'a>(out: &mut Vec<EmbeddedSource<'a>>, prefix: &str, steps: &'a [Value]) {
    for (idx, step) in steps.iter().enumerate() {
        for key in ["command", "commands"] {
            if let Some(source) = step.get(key).and_then(join_script_value) {
                out.push(EmbeddedSource {
                    pointer: format!("{prefix}/{idx}/{key}"),
                    source,
                    file_type: Some(FileType::Shell),
                    origin: Origin::Value,
                });
            }
        }
        if let Some(nested) = step.get("steps").and_then(Value::as_array) {
            push_buildkite_steps(out, &format!("{prefix}/{idx}/steps"), nested);
        }
    }
}

fn looks_like_circleci(root: &serde_json::Map<String, Value>) -> bool {
    let version_ok = root.get("version").is_some_and(|v| match v {
        Value::Number(n) => n.as_f64().is_some_and(|f| (2.0..3.0).contains(&f)),
        Value::String(s) => s.starts_with("2.") || s == "2",
        _ => false,
    });
    if !version_ok {
        return false;
    }
    // Reusable commands hold steps as jobs do.
    ["jobs", "commands"]
        .into_iter()
        .filter_map(|key| root.get(key)?.as_object())
        .flat_map(serde_json::Map::values)
        .filter_map(|holder| holder.get("steps")?.as_array())
        .flatten()
        .any(|step| step.as_str() == Some("checkout") || step.get("run").is_some())
}

fn looks_like_gitlab_ci(root: &serde_json::Map<String, Value>) -> bool {
    // Keys of other schemas, unless a job has that name.
    if ["apiVersion", "kind", "traits", "composite_rules"]
        .iter()
        .any(|key| root.get(*key).is_some_and(|value| !value.is_object()))
    {
        return false;
    }
    let has_stages = root
        .get("stages")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty() && a.iter().all(|v| v.is_string()));
    let has_gitlab_job = root.values().any(|v| {
        v.as_object().is_some_and(|m| {
            m.contains_key("script")
                && [
                    "stage",
                    "image",
                    "before_script",
                    "after_script",
                    "rules",
                    "only",
                    "except",
                    "artifacts",
                    "needs",
                    "extends",
                    "tags",
                ]
                .iter()
                .any(|k| m.contains_key(*k))
        })
    });
    has_stages || has_gitlab_job
}

fn looks_like_azure_pipelines(root: &serde_json::Map<String, Value>) -> bool {
    if root.contains_key("apiVersion") || root.contains_key("kind") {
        return false;
    }
    let has_header = ["trigger", "pr", "pool", "schedules", "resources"]
        .iter()
        .any(|k| root.contains_key(*k))
        || root
            .get("stages")
            .and_then(Value::as_array)
            .is_some_and(|stages| {
                stages.iter().any(|s| {
                    s.as_object()
                        .is_some_and(|m| m.contains_key("stage") && m.contains_key("jobs"))
                })
            });
    if !has_header {
        return false;
    }
    root.contains_key("steps") || root.contains_key("jobs") || root.contains_key("stages")
}

fn looks_like_buildkite(root: &serde_json::Map<String, Value>) -> bool {
    if root.contains_key("apiVersion") || root.contains_key("kind") || root.contains_key("runs") {
        return false;
    }
    fn runs_command(step: &Value) -> bool {
        step.get("uses").is_none()
            && step.get("run").is_none()
            && (["command", "commands"]
                .iter()
                .any(|key| step.get(*key).and_then(join_script_value).is_some())
                || step
                    .get("steps")
                    .and_then(Value::as_array)
                    .is_some_and(|nested| nested.iter().any(runs_command)))
    }
    root.get("steps")
        .and_then(Value::as_array)
        .is_some_and(|steps| steps.iter().any(runs_command))
}

/// The code a YAML file carries. `host` is the file's bytes: the values tree
/// has no place for a stream of several documents, which are read from there
/// one by one, each pointer then starting with its document's index.
pub(crate) fn yaml<'a>(
    file: Option<(&'a Values, &[u8])>,
    basename: Option<&str>,
) -> Vec<EmbeddedSource<'a>> {
    let Some((values, host)) = file else {
        return Vec::new();
    };
    let found = yaml_document(values.as_json(), host, basename);
    if !found.is_empty() {
        return found;
    }
    yaml_blocks::documents(host)
        .enumerate()
        .flat_map(|(index, (start, document))| {
            let root = crate::formats::parse_yaml(document).unwrap_or_default();
            yaml_document(&root, document, basename)
                .into_iter()
                .map(|unit| unit.into_stream(index, start))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The declared steps of a CI configuration, or else the blocks of code among
/// a document's values.
fn yaml_document<'a>(
    root: &'a Value,
    host: &[u8],
    basename: Option<&str>,
) -> Vec<EmbeddedSource<'a>> {
    let steps = ci_yaml(root, basename);
    if steps.is_empty() {
        yaml_blocks::blocks(root, host)
    } else {
        steps
    }
}

/// Declared script steps inside non-GitHub CI YAML configurations:
/// GitLab CI (`.gitlab-ci.yml`), CircleCI (`.circleci/config.yml`),
/// Azure Pipelines (`azure-pipelines.yml`), and Buildkite (`.buildkite/pipeline.yml`).
/// Strictly schema-gated so generic YAML configs emit nothing; a file named
/// `.gitlab-ci.yml` is one whatever keys it has.
fn ci_yaml<'a>(root: &'a Value, basename: Option<&str>) -> Vec<EmbeddedSource<'a>> {
    let Some(root) = root.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let gitlab_name =
        basename.is_some_and(|n| n.ends_with(".gitlab-ci.yml") || n.ends_with(".gitlab-ci.yaml"));

    if !gitlab_name && looks_like_circleci(root) {
        for key in ["jobs", "commands"] {
            for (name, holder) in root
                .get(key)
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                push_circleci_steps(
                    &mut out,
                    &format!("/{key}/{}", escape_pointer(name)),
                    holder,
                );
            }
        }
        return out;
    }

    if gitlab_name || looks_like_gitlab_ci(root) {
        push_gitlab_scripts(&mut out, "", root);
        if let Some(default_obj) = root.get("default").and_then(Value::as_object) {
            push_gitlab_scripts(&mut out, "/default", default_obj);
        }
        for (name, val) in root {
            if name == "default" {
                continue;
            }
            if let Some(obj) = val.as_object() {
                let escaped = escape_pointer(name);
                push_gitlab_scripts(&mut out, &format!("/{escaped}"), obj);
            }
        }
        return out;
    }

    if looks_like_azure_pipelines(root) {
        if let Some(steps) = root.get("steps").and_then(Value::as_array) {
            push_azure_steps(&mut out, "/steps", steps);
        }
        if let Some(jobs) = root.get("jobs").and_then(Value::as_array) {
            for (j, job) in jobs.iter().enumerate() {
                push_azure_job(&mut out, &format!("/jobs/{j}"), job);
            }
        }
        if let Some(stages) = root.get("stages").and_then(Value::as_array) {
            for (s, stage) in stages.iter().enumerate() {
                if let Some(jobs) = stage.get("jobs").and_then(Value::as_array) {
                    for (j, job) in jobs.iter().enumerate() {
                        push_azure_job(&mut out, &format!("/stages/{s}/jobs/{j}"), job);
                    }
                }
            }
        }
        return out;
    }

    if looks_like_buildkite(root)
        && let Some(steps) = root.get("steps").and_then(Value::as_array)
    {
        push_buildkite_steps(&mut out, "/steps", steps);
    }

    out
}

fn push_msbuild_code<'a>(out: &mut Vec<EmbeddedSource<'a>>, prefix: &str, code_val: &'a Value) {
    match code_val {
        Value::String(s) if !s.trim().is_empty() => {
            out.push(EmbeddedSource {
                pointer: prefix.to_string(),
                source: Cow::Borrowed(s.as_str()),
                file_type: Some(FileType::CSharp),
                origin: Origin::Value,
            });
        }
        Value::Object(obj) => {
            let lang = obj
                .get("@Language")
                .and_then(Value::as_str)
                .unwrap_or("cs")
                .to_ascii_lowercase();
            let ft = match lang.as_str() {
                "cs" | "c#" | "csharp" => Some(FileType::CSharp),
                "powershell" | "ps1" => Some(FileType::PowerShell),
                _ => None,
            };
            if let Some(src) = obj.get("_text").and_then(Value::as_str)
                && !src.trim().is_empty()
            {
                out.push(EmbeddedSource {
                    pointer: prefix.to_string(),
                    source: Cow::Borrowed(src),
                    file_type: ft,
                    origin: Origin::Value,
                });
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                push_msbuild_code(out, &format!("{prefix}/{i}"), item);
            }
        }
        _ => {}
    }
}

/// Declared inline task source inside MSBuild XML (`.targets`, `.props`, `.csproj`):
/// `<UsingTask TaskFactory="CodeTaskFactory|RoslynCodeTaskFactory"> <Task> <Code Language="cs">`.
pub(crate) fn msbuild_xml(values: Option<&Values>) -> Vec<EmbeddedSource<'_>> {
    let Some(using_task) = values.and_then(|v| v.as_json().pointer("/Project/UsingTask")) else {
        return Vec::new();
    };
    let tasks: Vec<(&Value, String)> = match using_task {
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(i, item)| (item, format!("/Project/UsingTask/{i}/Task/Code")))
            .collect(),
        obj @ Value::Object(_) => vec![(obj, "/Project/UsingTask/Task/Code".to_string())],
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for (task, ptr) in tasks {
        let is_code_factory = task
            .get("@TaskFactory")
            .and_then(Value::as_str)
            .is_some_and(|tf| tf.to_ascii_lowercase().contains("codetaskfactory"));
        if !is_code_factory {
            continue;
        }
        if let Some(code) = task.pointer("/Task/Code") {
            push_msbuild_code(&mut out, &ptr, code);
        }
    }
    out
}

#[cfg(test)]
mod tests;
