//! Statically known executable references in browser JavaScript.
use std::borrow::Cow;
use std::collections::HashMap;

use tree_sitter::Node;

use crate::embedded_sources::html;
use crate::formats::source::TreeCache;
use crate::output::{RefKind, RefLocator, Reference};

/// Most references one file adds here. Real bundles stay far below it; a
/// file that reaches it is reported as cut short.
const MAX_REFERENCES: usize = 4096;
/// Steps one file's search may take: syntax nodes visited, plus what each
/// name lookup reads. A file that spends them is reported as cut short.
const MAX_STEPS: usize = 8_000_000;
const MAX_SIBLINGS: usize = 16;
const MAX_VALUE_DEPTH: usize = 8;
const MAX_URL_BYTES: usize = 4096;
/// Most nodes searched in a loader function for a copy of its parameter.
const MAX_ALIAS_NODES: usize = 10_000;
/// A script a page downloads by request and then runs, through a helper such
/// as `getJS(name)` that reads the response for `eval` or a worker.
const REQUESTED_SCRIPT: &str = "browser.xhr-script";

/// The references a file adds, indexed so that a repeated one costs a lookup.
struct Found<'r> {
    references: &'r mut Vec<Reference>,
    index: HashMap<RefLocator, usize>,
    added: usize,
}

impl<'r> Found<'r> {
    fn new(references: &'r mut Vec<Reference>) -> Self {
        let mut index = HashMap::new();
        for (at, reference) in references.iter().enumerate() {
            index.entry(reference.locator.clone()).or_insert(at);
        }
        Self {
            references,
            index,
            added: 0,
        }
    }

    fn full(&self) -> bool {
        self.added >= MAX_REFERENCES
    }

    /// Record the load of `value`, written at `offset`, unless it names
    /// nothing that can be followed.
    fn push(&mut self, value: String, source: &str, offset: usize) {
        let Some((locator, kind)) = locate(&value, source) else {
            return;
        };
        let mut reference = Reference::new(locator.clone(), kind, source, value);
        reference.offset = Some(offset as u64);
        if let Some(existing) = self
            .index
            .get(&locator)
            .and_then(|&at| self.references.get_mut(at))
        {
            if kind == RefKind::Local && existing.source == "import" {
                *existing = reference;
            }
            return;
        }
        self.index.insert(locator, self.references.len());
        self.references.push(reference);
        self.added += 1;
    }
}

/// Add what the scripts and frames of an HTML page load. Returns whether
/// every one was read.
pub(crate) fn extend_html(page: &[u8], references: &mut Vec<Reference>) -> bool {
    let mut found = Found::new(references);
    for load in html::external_loads(page) {
        if found.full() {
            return false;
        }
        let source = if load.frame {
            "browser.html-frame"
        } else {
            "browser.html-script"
        };
        found.push(load.url.into_owned(), source, load.offset);
    }
    true
}

/// Add what a JavaScript or TypeScript file loads as code. Returns whether
/// the whole file was searched.
pub(crate) fn extend(cache: &TreeCache<'_>, references: &mut Vec<Reference>) -> bool {
    let source = cache.source();
    if ![
        "createElement",
        "import",
        "export",
        "Worker",
        "XMLHttpRequest",
        "fetch",
    ]
    .iter()
    .any(|keyword| source.contains(keyword))
    {
        return true;
    }
    let mut found = Found::new(references);
    let mut search = Search {
        source,
        steps: MAX_STEPS,
        depth: 0,
    };
    // Functions that load the URL one of their parameters names.
    let mut loaders: HashMap<&str, (u32, &str)> = HashMap::new();
    let complete = walk(cache, &mut search, |node, function, search| {
        let target = match node.kind() {
            "variable_declarator" => element_target(node, search),
            "call_expression" => import_target(node)
                .map(|url| (url, "javascript.dynamic-import"))
                .or_else(|| request_target(node, source).map(|url| (url, REQUESTED_SCRIPT))),
            "new_expression" => worker_target(node, source).map(|url| (url, "browser.worker")),
            "import_statement" | "export_statement" => {
                module_source(node).map(|url| (url, "javascript.module-source"))
            }
            _ => None,
        };
        if let Some((url, origin)) = target {
            // A request for a fixed URL is not a script until something runs
            // it; a helper's callers say which of their requests are scripts.
            let constant = (origin != REQUESTED_SCRIPT)
                .then(|| constant_string(url, search, 0))
                .flatten();
            if let Some(value) = constant {
                found.push(value, origin, literal_offset(url));
            } else if matches!(
                origin,
                "browser.script.src" | "browser.frame.src" | REQUESTED_SCRIPT
            ) && let Some((name, index)) =
                function.and_then(|function| loader_parameter(url, function, search))
            {
                loaders.entry(name).or_insert((index, origin));
            }
        }
        !found.full()
    });
    if !complete || loaders.is_empty() {
        return complete;
    }
    walk(cache, &mut search, |node, _, search| {
        if node.kind() == "call_expression"
            && let Some(callee) = node.child_by_field_name("function")
            && callee.kind() == "identifier"
            && let Some(&(index, origin)) = loaders.get(text(callee, source))
            && let Some(url) = node
                .child_by_field_name("arguments")
                .and_then(|arguments| arguments.named_child(index))
            && let Some(value) = constant_string(url, search, 0)
            && (origin != REQUESTED_SCRIPT || names_script(&value))
        {
            found.push(value, origin, literal_offset(url));
        }
        !found.full()
    })
}

/// Whether `url`'s path names a JavaScript file.
fn names_script(url: &str) -> bool {
    let path = url.split(['?', '#']).next().unwrap_or_default();
    path.len() > 3
        && path
            .get(path.len() - 3..)
            .is_some_and(|extension| extension.eq_ignore_ascii_case(".js"))
}

/// The URL argument of `request.open(method, url)` or `fetch(url)`.
fn request_target<'tree>(call: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let callee = call.child_by_field_name("function")?;
    let arguments = call.child_by_field_name("arguments")?;
    if callee.kind() == "identifier" {
        return (text(callee, source) == "fetch").then(|| arguments.named_child(0))?;
    }
    let (object, method) = member(callee, source)?;
    // `window.open(url, name)` opens a window, not a request.
    if method != "open"
        || matches!(
            text(object, source),
            "window" | "self" | "globalThis" | "document"
        )
        || arguments.named_child(0)?.kind() != "string"
    {
        return None;
    }
    arguments.named_child(1)
}

/// One file's search and what it may still cost.
struct Search<'a> {
    source: &'a str,
    steps: usize,
    /// Depth of the node being visited. Finding a node's parent or sibling
    /// walks down from the root, so it costs this many steps.
    depth: usize,
}

impl Search<'_> {
    /// Take `steps` off the allowance; `None` once it does not cover them.
    fn spend(&mut self, steps: usize) -> Option<()> {
        let left = self.steps.checked_sub(steps);
        self.steps = left.unwrap_or(0);
        left.map(|_| ())
    }
}

/// Visit the cached tree in source order until `visit` returns false, handing
/// it each node and the innermost function around it. Walking the tree keeps
/// comments and quoted examples out of the result. Returns whether every node
/// was visited.
fn walk<'tree, 'a>(
    cache: &'tree TreeCache<'_>,
    search: &mut Search<'a>,
    mut visit: impl FnMut(Node<'tree>, Option<Node<'tree>>, &mut Search<'a>) -> bool,
) -> bool {
    let mut cursor = cache.tree().walk();
    // The functions around the cursor, each with its depth.
    let mut functions: Vec<(usize, Node<'tree>)> = Vec::new();
    search.depth = 0;
    loop {
        let node = cursor.node();
        let function = functions.last().map(|&(_, function)| function);
        if search.spend(1).is_none() || !visit(node, function, search) || search.steps == 0 {
            return false;
        }
        if cursor.goto_first_child() {
            if matches!(
                node.kind(),
                "function_declaration"
                    | "function_expression"
                    | "arrow_function"
                    | "method_definition"
            ) {
                functions.push((search.depth, node));
            }
            search.depth += 1;
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return true;
            }
            search.depth = search.depth.saturating_sub(1);
            functions.pop_if(|(depth, _)| *depth == search.depth);
        }
    }
}

/// Where the text of a string node starts, past its quote.
fn literal_offset(node: Node<'_>) -> usize {
    node.start_byte() + usize::from(node.kind() == "string")
}

/// The name of `function`, the innermost one around `url`, and which of its
/// parameters `url` holds, when it holds one: `function load(src) { … script.src = src; … }`. The
/// parameter may pass through one plain copy (`url = name`) or a template
/// that is nothing else (`` `${url}` ``).
fn loader_parameter<'a>(
    url: Node<'_>,
    function: Node<'_>,
    search: &mut Search<'a>,
) -> Option<(&'a str, u32)> {
    let source = search.source;
    let url = if url.kind() == "template_string" {
        let substitution = url.named_child(0)?;
        (url.named_child_count() == 1 && substitution.kind() == "template_substitution")
            .then(|| substitution.named_child(0))??
    } else {
        url
    };
    if url.kind() != "identifier" || function.kind() != "function_declaration" {
        return None;
    }
    let parameters = function.child_by_field_name("parameters")?;
    search.spend(parameters.named_child_count())?;
    let mut cursor = parameters.walk();
    let names: Vec<&str> = parameters
        .named_children(&mut cursor)
        .map(|parameter| text(parameter, source))
        .collect();
    let name = text(url, source);
    let held = if names.contains(&name) {
        name
    } else {
        copied_from(function, name, &names, search)?
    };
    let index = u32::try_from(names.iter().position(|&parameter| parameter == held)?).ok()?;
    Some((text(function.child_by_field_name("name")?, source), index))
}

/// The parameter in `parameters` that `function` copies into `name` with a
/// plain `name = parameter` or `let name = parameter`.
fn copied_from<'a>(
    function: Node<'_>,
    name: &str,
    parameters: &[&'a str],
    search: &mut Search<'a>,
) -> Option<&'a str> {
    let source = search.source;
    let mut cursor = function.child_by_field_name("body")?.walk();
    for _ in 0..MAX_ALIAS_NODES {
        search.spend(1)?;
        let node = cursor.node();
        let (target, value) = match node.kind() {
            "assignment_expression" => (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ),
            "variable_declarator" => (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ),
            _ => (None, None),
        };
        if let (Some(target), Some(value)) = (target, value)
            && value.kind() == "identifier"
            && text(target, source) == name
        {
            search.spend(parameters.len())?;
            if let Some(parameter) = parameters.iter().find(|p| **p == text(value, source)) {
                return Some(parameter);
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return None;
            }
        }
    }
    None
}

fn import_target(call: Node<'_>) -> Option<Node<'_>> {
    (call.child_by_field_name("function")?.kind() == "import").then(|| first_argument(call))?
}

fn worker_target<'tree>(expression: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let constructor = expression.child_by_field_name("constructor")?;
    let name = if constructor.kind() == "identifier" {
        text(constructor, source)
    } else {
        let (object, name) = member(constructor, source)?;
        if !matches!(text(object, source), "window" | "self" | "globalThis") {
            return None;
        }
        name
    };
    matches!(name, "Worker" | "SharedWorker").then(|| first_argument(expression))?
}

fn module_source(statement: Node<'_>) -> Option<Node<'_>> {
    // TypeScript erases type-only imports and exports in emitted code.
    let mut cursor = statement.walk();
    if statement
        .children(&mut cursor)
        .any(|child| child.kind() == "type")
    {
        return None;
    }
    statement.child_by_field_name("source")
}

/// The URL of a script or frame element that is built and inserted into the
/// document, and the source that names it.
fn element_target<'tree>(
    declarator: Node<'tree>,
    search: &mut Search<'_>,
) -> Option<(Node<'tree>, &'static str)> {
    let source = search.source;
    let name = declarator.child_by_field_name("name")?;
    let init = declarator.child_by_field_name("value")?;
    let (document, create) = member(init.child_by_field_name("function")?, source)?;
    if name.kind() != "identifier"
        || init.kind() != "call_expression"
        || text(document, source) != "document"
        || create != "createElement"
    {
        return None;
    }
    let tag = literal(first_argument(init)?, source)?;
    let frame = tag.eq_ignore_ascii_case("iframe");
    let origin = if frame {
        "browser.frame.src"
    } else if tag.eq_ignore_ascii_case("script") {
        "browser.script.src"
    } else {
        return None;
    };
    let name = text(name, source);
    let mut statement = declarator.parent()?;
    // Multiple declarators may alias or mutate the element before insertion.
    if statement.named_child_count() != 1 {
        return None;
    }
    let mut url = None;
    for _ in 0..MAX_SIBLINGS {
        search.spend(search.depth + 1)?;
        statement = statement.next_named_sibling()?;
        if statement.kind() == "comment" {
            continue;
        }
        if statement.kind() != "expression_statement" {
            return None;
        }
        let expression = statement.named_child(0)?;
        if expression.kind() == "call_expression" {
            let (parent, method) = member(expression.child_by_field_name("function")?, source)?;
            if matches!(
                method,
                "appendChild" | "insertBefore" | "append" | "prepend"
            ) && document_container(parent, source)
                && text(first_argument(expression)?, source) == name
            {
                return url.map(|url| (url, origin));
            }
            if method == "setAttribute"
                && text(parent, source) == name
                && literal(first_argument(expression)?, source)?.eq_ignore_ascii_case("src")
            {
                url = expression.child_by_field_name("arguments")?.named_child(1);
                continue;
            }
            if frame && method == "setAttribute" && text(parent, source) == name {
                continue;
            }
            return None;
        }
        if expression.kind() != "assignment_expression" {
            return None;
        }
        let (object, property) = member(expression.child_by_field_name("left")?, source)?;
        // Frames are usually sized or hidden before they are inserted.
        if frame
            && let Some((owner, "style")) = member(object, source)
            && text(owner, source) == name
        {
            continue;
        }
        if text(object, source) != name {
            return None;
        }
        let value = expression.child_by_field_name("right")?;
        match property {
            "src" => url = Some(value),
            "async" | "defer" if matches!(value.kind(), "true" | "false") => {}
            // `srcdoc` replaces what `src` names.
            _ if frame && property != "srcdoc" => {}
            _ => return None,
        }
    }
    None
}

fn document_container(node: Node<'_>, source: &str) -> bool {
    let node = if node.kind() == "parenthesized_expression" {
        let Some(inner) = node.named_child(0) else {
            return false;
        };
        inner
    } else {
        node
    };
    let is_container = |node| {
        member(node, source).is_some_and(|(object, property)| {
            text(object, source) == "document"
                && matches!(property, "head" | "body" | "documentElement")
        })
    };
    is_container(node)
        || node.kind() == "binary_expression"
            && node.child_by_field_name("operator").map(|op| op.kind()) == Some("||")
            && node.child_by_field_name("left").is_some_and(is_container)
            && node.child_by_field_name("right").is_some_and(is_container)
}

fn first_argument(call: Node<'_>) -> Option<Node<'_>> {
    call.child_by_field_name("arguments")?.named_child(0)
}

fn member<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    let object = node.child_by_field_name("object")?;
    let property = match node.kind() {
        "member_expression" => text(node.child_by_field_name("property")?, source),
        "subscript_expression" => literal(node.child_by_field_name("index")?, source)?,
        _ => return None,
    };
    Some((object, property))
}

fn literal<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    (node.kind() == "string").then_some(())?;
    let raw = text(node, source);
    let value = raw.get(1..raw.len().checked_sub(1)?)?;
    (!value.contains('\\') && !node.has_error()).then_some(value)
}

fn constant_string(node: Node<'_>, search: &mut Search<'_>, depth: usize) -> Option<String> {
    let source = search.source;
    if depth >= MAX_VALUE_DEPTH {
        return None;
    }
    let value = match node.kind() {
        "string" => literal(node, source)?.to_owned(),
        // A template with no substitutions is a string literal.
        "template_string" if node.named_child_count() <= 1 => {
            let raw = text(node, source);
            let value = raw.get(1..raw.len().checked_sub(1)?)?;
            (!value.contains(['\\', '$']) && !node.has_error()).then(|| value.to_owned())?
        }
        "parenthesized_expression" => constant_string(node.named_child(0)?, search, depth + 1)?,
        "binary_expression" if node.child_by_field_name("operator")?.kind() == "+" => {
            let mut value = constant_string(node.child_by_field_name("left")?, search, depth + 1)?;
            let right = constant_string(node.child_by_field_name("right")?, search, depth + 1)?;
            value.push_str(&right);
            value
        }
        "identifier" => constant_string(local_const(node, search)?, search, depth + 1)?,
        _ => return None,
    };
    (value.len() <= MAX_URL_BYTES).then_some(value)
}

fn local_const<'tree>(use_site: Node<'tree>, search: &mut Search<'_>) -> Option<Node<'tree>> {
    let source = search.source;
    let name = text(use_site, source);
    let mut statement = use_site;
    // Resolve only preceding, immutable bindings in the same statement list.
    // A separate function or block can shadow the name.
    for _ in 0..MAX_VALUE_DEPTH {
        search.spend(search.depth + 1)?;
        let scope = statement.parent()?;
        if matches!(scope.kind(), "statement_block" | "program") {
            for _ in 0..MAX_SIBLINGS {
                search.spend(search.depth + 1)?;
                statement = statement.prev_named_sibling()?;
                if statement.kind() != "lexical_declaration" {
                    continue;
                }
                let mut cursor = statement.walk();
                for declaration in statement.named_children(&mut cursor) {
                    search.spend(1)?;
                    let Some(binding) = declaration.child_by_field_name("name") else {
                        continue;
                    };
                    if text(binding, source) == name {
                        return (binding.kind() == "identifier"
                            && statement.child_by_field_name("kind")?.kind() == "const")
                            .then(|| declaration.child_by_field_name("value"))?;
                    }
                }
            }
            return None;
        }
        if matches!(
            scope.kind(),
            "arrow_function" | "function_expression" | "function_declaration"
        ) {
            return None;
        }
        statement = scope;
    }
    None
}

fn text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.byte_range()).unwrap_or("")
}

fn is_http_url(value: &str) -> bool {
    let Some(authority) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .and_then(|rest| rest.split(['/', '?', '#']).next())
    else {
        return false;
    };
    !authority.is_empty()
        && !authority.contains('@')
        && value.len() <= MAX_URL_BYTES
        && !value
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
}

/// `value` as a browser's URL parser reads it: surrounding whitespace, line
/// breaks and tabs are dropped, and, before the query, `\\` is `/`. An HTTP
/// scheme is matched in any case and its slashes, however many, are `//`. An
/// address that takes the page's scheme (`//host/path`) starts `https://`,
/// as a loose file has no scheme to give it.
pub(crate) fn browser_url(value: &str) -> Cow<'_, str> {
    let trimmed = value.trim_matches(|c: char| c <= ' ');
    let clean: Cow<'_, str> = if trimmed.contains(['\t', '\n', '\r']) {
        Cow::Owned(trimmed.replace(['\t', '\n', '\r'], ""))
    } else {
        Cow::Borrowed(trimmed)
    };
    let scheme = ["https:", "http:"].into_iter().find(|scheme| {
        clean
            .get(..scheme.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    });
    let rest = clean.get(scheme.map_or(0, str::len)..).unwrap_or_default();
    let slash = |c: char| matches!(c, '/' | '\\');
    let host_relative = scheme.is_none() && rest.chars().take(2).filter(|&c| slash(c)).count() == 2;
    let query = rest.find(['?', '#']).unwrap_or(rest.len());
    let (path, query) = rest.split_at(query);
    if scheme.is_none() && !host_relative {
        if path.contains('\\') {
            return Cow::Owned(path.replace('\\', "/") + query);
        }
        return clean;
    }
    let path = path.trim_start_matches(slash).replace('\\', "/");
    Cow::Owned(format!("{}//{path}{query}", scheme.unwrap_or("https:")))
}

/// What a browser loads for `value` as named by `source`: an HTTP URL, or a
/// file beside the one that names it.
fn locate(value: &str, source: &str) -> Option<(RefLocator, RefKind)> {
    let url = browser_url(value);
    if is_http_url(&url) {
        return Some((RefLocator::Url(url.into_owned()), RefKind::UrlFetch));
    }
    let relative =
        matches!(
            source,
            "browser.html-script"
                | "browser.html-frame"
                | "browser.script.src"
                | "browser.frame.src"
                | REQUESTED_SCRIPT
        ) || matches!(
            source,
            "javascript.dynamic-import" | "javascript.module-source"
        ) && (url.starts_with("./") || url.starts_with("../") || url.starts_with('/'));
    // A consuming URL scan can resolve these against the fetched module
    // or document. Loose files keep them inside their local artifact.
    (relative
        && !url.is_empty()
        && !url.starts_with(['?', '#'])
        && !url.contains(':')
        && url.len() <= MAX_URL_BYTES
        && !url
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control()))
    .then(|| (RefLocator::Path(url.into_owned()), RefKind::Local))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn resolves_simple_constants_and_worker_targets_without_crossing_scope() {
        let source = br#"
            function page() {
                const base = 'https://example.invalid/';
                const src = base + 'bound';
                const script = document.createElement('script');
                script.setAttribute('src', src);
                document.head.appendChild(script);
                import(base + 'module');
                import('./relative.js');
                new Worker(base + 'worker');
                function unknown(src) { import(src); }
                if (other) { import(src); }
                let mutable = 'https://example.invalid/mutable';
                import(mutable);
            }
        "#;
        let parsed = crate::OpenOptions::new()
            .path(Path::new("bundle.js"))
            .open(source);
        let refs: Vec<_> = parsed
            .references()
            .iter()
            .map(|r| (r.source.as_str(), &r.locator))
            .collect();
        assert_eq!(
            refs,
            [
                (
                    "javascript.dynamic-import",
                    &RefLocator::Path("./relative.js".into())
                ),
                (
                    "browser.script.src",
                    &RefLocator::Url("https://example.invalid/bound".into())
                ),
                (
                    "javascript.dynamic-import",
                    &RefLocator::Url("https://example.invalid/module".into())
                ),
                (
                    "browser.worker",
                    &RefLocator::Url("https://example.invalid/worker".into())
                ),
            ]
        );
    }

    fn locators(name: &str, source: &[u8]) -> Vec<(String, RefLocator)> {
        crate::OpenOptions::new()
            .path(Path::new(name))
            .open(source)
            .references()
            .iter()
            .map(|r| (r.source.clone(), r.locator.clone()))
            .collect()
    }

    #[test]
    fn script_loader_helpers_resolve_their_literal_arguments() {
        let source = br"
            (function () {
                function inject(kind, src) {
                    var s = document.createElement('script');
                    s.src = src;
                    (document.body || document.documentElement).appendChild(s);
                }
                function other(src) { console.log(src); }
                if (v >= 18) { inject('a', 'stage18.js'); } else { inject('b', 'stage13.js'); }
                inject('c', computed);
                other('unrelated.js');
            })();
        ";
        assert_eq!(
            locators("router.js", source),
            ["stage18.js", "stage13.js"]
                .map(|path| ("browser.script.src".into(), RefLocator::Path(path.into())))
        );
    }

    #[test]
    fn scripts_fetched_by_a_request_helper_are_references() {
        let source = br#"
            var url;
            function getJS(fname) {
                url = fname;
                let xhr = new XMLHttpRequest();
                xhr.open("GET", `${url}`, false);
                xhr.send(null);
                return xhr.responseText;
            }
            async function load(path) { return (await fetch(path)).text(); }
            function popup(href, name) { window.open("about:blank", name); }
            eval(getJS(`05a1481817e68ee4.js`));
            var plan = getJS("chain_plan.json");
            var dynamic = getJS(`${base}/x.js`);
            load('./module.js?v=2');
            popup("x", "named.js");
        "#;
        assert_eq!(
            locators("loader.js", source),
            ["05a1481817e68ee4.js", "./module.js?v=2"]
                .map(|path| ("browser.xhr-script".into(), RefLocator::Path(path.into())))
        );
    }

    #[test]
    fn frames_built_in_the_dom_are_references() {
        let source = br"
            (function () {
                var f = document.createElement('iframe');
                f.style.cssText = 'display:none';
                f.width = 1;
                f.setAttribute('aria-hidden', 'true');
                f.src = 'group.html';
                document.body.appendChild(f);
                var inline = document.createElement('iframe');
                inline.srcdoc = '<p>x</p>';
                inline.src = 'replaced.html';
                document.body.appendChild(inline);
                var detached = document.createElement('iframe');
                detached.src = 'detached.html';
            })();
        ";
        assert_eq!(
            locators("parent.js", source),
            [(
                "browser.frame.src".to_owned(),
                RefLocator::Path("group.html".into())
            )]
        );
    }

    #[test]
    fn html_references_include_frames_and_every_url_spelling() {
        let source = br#"<!doctype html>
            <script async defer src=https://bare.invalid/m.js></script>
            <script src="//cdn.invalid/s.js"></script>
            <script src="&#104;ttps://entity.invalid/e.js?a=1&amp;b=2&c"></script>
            <iframe src="https://frame.invalid/group.html" width=0></iframe>
            <iframe src="about:blank"></iframe><iframe srcdoc="x"></iframe>
            <noscript><iframe src="https://noscript.invalid/"></iframe></noscript>
            <template><iframe src="https://inert.invalid/"></iframe></template>
            <!-- <iframe src="https://comment.invalid/"></iframe> -->
        "#;
        let url = |source: &str, url: &str| (source.to_owned(), RefLocator::Url(url.into()));
        assert_eq!(
            locators("page.html", source),
            [
                url("browser.html-script", "https://bare.invalid/m.js"),
                url("browser.html-script", "https://cdn.invalid/s.js"),
                url(
                    "browser.html-script",
                    "https://entity.invalid/e.js?a=1&b=2&c"
                ),
                url("browser.html-frame", "https://frame.invalid/group.html"),
            ]
        );
    }

    #[test]
    fn html_references_skip_templates_data_blocks_and_comments() {
        let source = br#"<!doctype html>
            <script type="module" src="./run.js"></script>
            <script src="https://example.invalid/direct"></script>
            <script type="application/json" src="./data"></script>
            <template><script src="./inert"></script></template>
            <!-- <script src="./comment"></script> -->
            <script src=after-template.js></script>
            <textarea><script src="./quoted"></script></textarea>
        "#;
        let parsed = crate::OpenOptions::new()
            .path(Path::new("page.html"))
            .open(source);
        let refs: Vec<_> = parsed
            .references()
            .iter()
            .map(|r| r.evidence.as_str())
            .collect();
        assert_eq!(
            refs,
            [
                "./run.js",
                "https://example.invalid/direct",
                "after-template.js"
            ]
        );
    }

    #[test]
    fn executable_references_have_offsets_and_ignore_other_urls() {
        let source = br#"
            (function(){try{var s=document.createElement('script');
              s.src='https://example.invalid/a'; s.async=true;
              (document.head||document.documentElement).appendChild(s);
            }catch(e){}})();
            const other = document['createElement']('script');
            other['src'] = 'https://example.invalid/b';
            document['body']['insertBefore'](other, null);
            import('https://example.invalid/c');
            export { d } from 'https://example.invalid/d';
            // import('https://example.invalid/comment')
            const text = "import('https://example.invalid/string')";
            const img = document.createElement('img');
            img.src = 'https://example.invalid/image';
            document.head.appendChild(img);
            const unused = document.createElement('script');
            unused.src = 'https://example.invalid/unused';
        "#;
        let parsed = crate::OpenOptions::new()
            .path(Path::new("bundle.js"))
            .open(source);
        let urls: Vec<_> = parsed
            .references()
            .iter()
            .filter(|r| r.kind == RefKind::UrlFetch)
            .map(|r| {
                let RefLocator::Url(url) = &r.locator else {
                    panic!("expected URL")
                };
                let offset = r.offset.unwrap() as usize;
                assert_eq!(&source[offset..offset + url.len()], url.as_bytes());
                url.as_str()
            })
            .collect();
        assert_eq!(
            urls,
            [
                "https://example.invalid/a",
                "https://example.invalid/b",
                "https://example.invalid/c",
                "https://example.invalid/d",
            ]
        );
    }

    #[test]
    fn stops_at_object_replacement_and_rejects_non_http_imports() {
        let source = br#"
            let script = document.createElement('script');
            script.src = 'https://example.invalid/unused';
            script = anotherElement;
            document.head.appendChild(script);
            import('data:text/javascript,0');
            import('https://name@example.invalid/confusing');
            import type { T } from 'https://example.invalid/types';
            export type { T } from 'https://example.invalid/re-export';
        "#;
        let parsed = crate::OpenOptions::new()
            .path(Path::new("bundle.ts"))
            .open(source);
        assert!(parsed.references().is_empty());
    }

    #[test]
    fn a_short_multibyte_argument_does_not_lose_the_references() {
        let source = "import('https://ok.invalid/a.js');\
             function load(p) { fetch(p); }\nload('a\u{20ac}b');\nload('b\u{20ac}.js');\n";
        assert_eq!(
            locators("loader.js", source.as_bytes()),
            [
                (
                    "javascript.dynamic-import".to_owned(),
                    RefLocator::Url("https://ok.invalid/a.js".into())
                ),
                (
                    "browser.xhr-script".to_owned(),
                    RefLocator::Path("b\u{20ac}.js".into())
                ),
            ]
        );
    }

    #[test]
    fn urls_are_read_as_a_browser_reads_them() {
        let page = r#"<!doctype html><html><body>
            <script src="HTTPS://upper.invalid/a.js"></script>
            <script src="https:\\back.invalid\a.js?q=\"></script>
            <script src="/\mixed.invalid/a.js"></script>
            <script src="ht&#10;tps://newline.invalid/a.js"></script>
            <script src="https&colon;&sol;/named.invalid/a.js"></script>
            <script src="&#X68;ttps://hex.invalid/a.js"></script>
            <script src="&#104ttps://bare.invalid/a.js"></script>
            <script src="https:one.invalid/a.js"></script>
            <script src="sub\local.js"></script>
            <script src="&#xD800;&#99999999999;&unknown;.js"></script>
            <script src="data:text/javascript,x"></script>
        "#;
        let url =
            |host: &str, rest: &str| RefLocator::Url(format!("https://{host}.invalid/a.js{rest}"));
        let found: Vec<_> = locators("page.html", page.as_bytes())
            .into_iter()
            .map(|(_, locator)| locator)
            .collect();
        assert_eq!(
            found,
            [
                url("upper", ""),
                url("back", "?q=\\"),
                url("mixed", ""),
                url("newline", ""),
                url("named", ""),
                url("hex", ""),
                url("bare", ""),
                url("one", ""),
                RefLocator::Path("sub/local.js".into()),
                // References that stand for no character stay as written.
                RefLocator::Path("&#xD800;&#99999999999;&unknown;.js".into()),
            ]
        );
    }

    #[test]
    fn only_a_real_base_element_makes_relative_urls_unknown() {
        let page = |base: &str| {
            let page = format!(
                "<!doctype html><html><head>{base}</head><body>\
                 <script src=payload.js></script>\
                 <script src=HTTPS://x.invalid/a.js></script></body></html>"
            );
            locators("page.html", page.as_bytes()).len()
        };
        assert_eq!(page("<!--<base href=/x/>-->"), 2);
        assert_eq!(page("<base href=/x/>"), 1);
    }

    #[test]
    fn many_decoys_neither_hide_a_reference_nor_go_unreported() {
        let decoys = |count: usize| -> String {
            (0..count)
                .map(|i| format!("import('https://d{i}.invalid/a.js');\n"))
                .collect()
        };
        let open = |source: &str| {
            let parsed = crate::OpenOptions::new()
                .path(Path::new("bundle.js"))
                .open(source.as_bytes());
            let seen = parsed
                .references()
                .iter()
                .any(|r| r.evidence.contains("evil"));
            let cut = parsed
                .errors()
                .iter()
                .any(|e| e.kind == crate::DiagnosticKind::Truncated);
            (seen, cut)
        };
        let evil = "import('https://evil.invalid/a.js');\n";
        assert_eq!(open(&format!("{}{evil}", decoys(200))), (true, false));
        assert_eq!(
            open(&format!("{}{evil}", decoys(MAX_REFERENCES))),
            (false, true)
        );
        // Padding that names nothing no longer ends the search either.
        assert_eq!(
            open(&format!("{}{evil}", "0;".repeat(130_000))),
            (true, false)
        );
    }

    #[test]
    fn html_decoys_are_reported_when_they_reach_the_limit() {
        let mut page = String::from("<!doctype html><html><body>");
        for i in 0..=MAX_REFERENCES {
            page.push_str(&format!("<script src=https://d{i}.invalid/a.js></script>"));
        }
        let parsed = crate::OpenOptions::new()
            .path(Path::new("page.html"))
            .open(page.as_bytes());
        assert_eq!(parsed.references().len(), MAX_REFERENCES);
        assert!(
            parsed
                .errors()
                .iter()
                .any(|e| e.kind == crate::DiagnosticKind::Truncated)
        );
    }

    #[test]
    fn alias_searches_share_one_allowance() {
        // Each call searches the whole function for a copy of `q`.
        let source = format!("function f(a) {{ {} }}", "fetch(q);".repeat(3000));
        let bytes = source.as_bytes();
        let parse =
            crate::formats::source::TreeCache::parse(bytes, crate::FileType::JavaScript, None);
        assert!(!extend(parse.cache().unwrap(), &mut Vec::new()));
    }
}
