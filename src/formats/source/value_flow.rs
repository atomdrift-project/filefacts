//! Source-language producer for the shared flow view.
use super::langs::{Lang, LangConfig};
use super::scope::Scope;
use super::{MAX_FLOW_DEPTH, ast_walk, expand_alias, named_children, text};
use crate::{Arg, Flow, FlowFunction, FlowKind, FlowValue, Limitation, Symbol, Symbols};
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

const NODE_LIMIT: usize = 20_000;
const STEP_LIMIT: usize = 100_000;

mod perl;

type Bindings<'g> = Scope<'g, usize>;

struct Builder<'a> {
    source: &'a str,
    config: &'a LangConfig,
    aliases: BTreeMap<String, String>,
    flow: Flow,
    steps: usize,
    in_function: bool,
    /// Perl: the `@_` positions the current subroutine reads, and how many
    /// `shift` has removed.
    parameters: Vec<usize>,
    shifted: usize,
}

fn field_nested<'a>(mut node: Node<'a>, field: &str) -> Option<Node<'a>> {
    for _ in 0..32 {
        if let Some(value) = node.child_by_field_name(field) {
            return Some(value);
        }
        node = node.child_by_field_name("declarator")?;
    }
    None
}

fn function_name(mut node: Node<'_>) -> Option<Node<'_>> {
    for _ in 0..32 {
        if let Some(name) = node.child_by_field_name("name") {
            return Some(name);
        }
        node = node.child_by_field_name("declarator")?;
        if node.kind().ends_with("identifier") {
            return Some(node);
        }
    }
    None
}

/// The name of the JavaScript `const` a function is the value of. A `const` is
/// never rebound, so the name means this function as surely as a declaration's
/// does; `let` and `var` do not promise that.
fn const_name(node: Node<'_>) -> Option<Node<'_>> {
    if !matches!(node.kind(), "arrow_function" | "function_expression") {
        return None;
    }
    let declarator = node
        .parent()
        .filter(|parent| parent.kind() == "variable_declarator")?;
    let declaration = declarator
        .parent()
        .filter(|parent| parent.kind() == "lexical_declaration")?;
    let kind = declaration.child_by_field_name("kind")?;
    let name = declarator.child_by_field_name("name")?;
    (kind.kind() == "const" && name.kind() == "identifier").then_some(name)
}

/// The anonymous JavaScript function `callee` spells out, if it does: the
/// `(async () => { … })` of `(async () => { … })()`. Such a function runs
/// exactly once, where it is written. A callback does not.
fn invoked_function(mut callee: Node<'_>) -> Option<Node<'_>> {
    for _ in 0..32 {
        if callee.kind() != "parenthesized_expression" {
            break;
        }
        callee = callee.named_child(0)?;
    }
    (matches!(callee.kind(), "arrow_function" | "function_expression")
        && callee.child_by_field_name("name").is_none())
    .then_some(callee)
}

/// Whether `function` is what an enclosing call invokes on the spot.
fn is_invoked(function: Node<'_>) -> bool {
    let mut node = function;
    for _ in 0..32 {
        let Some(parent) = node.parent() else {
            return false;
        };
        if parent.kind() != "parenthesized_expression" {
            return parent.kind() == "call_expression"
                && parent.child_by_field_name("function") == Some(node)
                && invoked_function(node) == Some(function);
        }
        node = parent;
    }
    false
}

/// The patterns a function binds its arguments to, each with its parameter.
fn parameters(function: Node<'_>) -> Vec<(Node<'_>, Node<'_>)> {
    // `x => …` has one bare parameter and no list.
    if let Some(only) = function.child_by_field_name("parameter") {
        return vec![(only, only)];
    }
    let Some(list) = field_nested(function, "parameters") else {
        return Vec::new();
    };
    named_children(list)
        .map(|param| {
            // Python's `typed_parameter` (`url: str`) has no name field: its
            // identifier is the first named child.
            let pattern = param
                .child_by_field_name("pattern")
                .or_else(|| param.child_by_field_name("name"))
                .or_else(|| param.child_by_field_name("declarator"))
                .or_else(|| {
                    (param.kind() == "typed_parameter")
                        .then(|| param.named_child(0))
                        .flatten()
                })
                .unwrap_or(param);
            (param, pattern)
        })
        .collect()
}

impl Builder<'_> {
    fn text(&self, n: Node<'_>) -> &str {
        text(n, self.source)
    }
    /// Interpolated strings carry expression values rather than being opaque
    /// constants. Escaped interpolation markers have no substitution node.
    fn interpolates(&self, node: Node<'_>) -> bool {
        match self.config.lang {
            Lang::Python => named_children(node).any(|child| child.kind() == "interpolation"),
            Lang::JavaScript | Lang::TypeScript => {
                node.kind() == "template_string"
                    && named_children(node).any(|child| child.kind() == "template_substitution")
            }
            _ => false,
        }
    }
    /// A constant run of text inside an interpolated string, as a literal.
    fn constant_piece(&mut self, node: Node<'_>) -> usize {
        let value = self.text(node).to_string();
        let id = self.add(FlowKind::Literal, node, Vec::new());
        if let Some(entry) = self.flow.values.get_mut(id).filter(|_| id != 0) {
            entry.literal = Some(Arg::String { value });
        }
        id
    }
    fn add(&mut self, kind: FlowKind, node: Node<'_>, inputs: Vec<usize>) -> usize {
        if self.flow.values.len() >= NODE_LIMIT {
            self.flow.limitations.insert(Limitation::NodeBudget);
            return 0;
        }
        let id = self.flow.values.len();
        self.flow.values.push(FlowValue {
            kind,
            offset: node.start_byte() as u64,
            literal: None,
            target: None,
            inputs,
            receiver: None,
            fields: BTreeMap::new(),
            // `eval` never enters a definition, so outside a helper body every
            // value is load-time code.
            module_level: !self.in_function,
        });
        id
    }
    /// Bind every name `node` declares to `value`.
    ///
    /// Iterative: a C declarator chain nests one node per `*` or `[]`, so a
    /// recursive walk overflowed the stack on `int ****…p`. Deeper than
    /// [`MAX_FLOW_DEPTH`] is reported as a budget limitation, as in `eval`.
    fn bind(&mut self, node: Node<'_>, value: usize, bindings: &mut Bindings<'_>) {
        let mut stack = vec![(node, 0usize)];
        while let Some((node, depth)) = stack.pop() {
            if depth > MAX_FLOW_DEPTH {
                self.flow.limitations.insert(Limitation::AnalysisBudget);
                continue;
            }
            if self.config.identifier_kinds.contains(&node.kind()) {
                bindings.insert(self.text(node).to_string(), value);
            } else if matches!(
                node.kind(),
                "expression_list"
                    | "variable_list"
                    | "pattern_list"
                    | "tuple_pattern"
                    | "as_pattern_target"
            ) {
                // Reversed so names bind left to right, as the recursive
                // walk did: a repeated name keeps its last binding.
                // `named_children` only walks forward: push, then reverse
                // the pushed run in place.
                let start = stack.len();
                stack.extend(named_children(node).map(|child| (child, depth + 1)));
                if let Some(pushed) = stack.get_mut(start..) {
                    pushed.reverse();
                }
            } else if let Some(declarator) = node.child_by_field_name("declarator") {
                stack.push((declarator, depth + 1));
            }
        }
    }
    /// Evaluate mutually exclusive or optional `branches`, each from the
    /// bindings before them, then merge what they change into `bindings`.
    fn branches(
        &mut self,
        branches: &[Node<'_>],
        bindings: &mut Bindings<'_>,
        returns: &mut Vec<usize>,
        depth: usize,
    ) -> Vec<usize> {
        let mut merged: BTreeMap<String, usize> = BTreeMap::new();
        let mut values = Vec::new();
        for &branch in branches {
            let mut local = Bindings::under(bindings);
            values.push(self.eval(branch, &mut local, returns, depth + 1));
            // Only a name this branch changed can need a merge: what an
            // earlier branch left in `merged` already holds the value from
            // before the branches. In name order, so value ids are stable.
            let mut changes = Vec::new();
            for name in local.names() {
                let Some(id) = local.get(name) else {
                    continue;
                };
                let previous = merged.get(name).copied().or_else(|| bindings.get(name));
                if let Some(previous) = previous {
                    if previous != id {
                        let merge = self.add(FlowKind::Merge, branch, vec![previous, id]);
                        changes.push((name.clone(), merge));
                    }
                } else {
                    changes.push((name.clone(), id));
                }
            }
            merged.extend(changes);
        }
        for (name, id) in merged {
            bindings.insert(name, id);
        }
        values
    }
    /// Evaluate the body of `function`, which `call` invokes where it stands,
    /// and return what it returns.
    fn invoke(
        &mut self,
        call: Node<'_>,
        function: Node<'_>,
        arguments: &[usize],
        bindings: &mut Bindings<'_>,
        depth: usize,
    ) -> usize {
        let mut local = Bindings::under(bindings);
        for (index, (_, pattern)) in parameters(function).into_iter().enumerate() {
            let argument = arguments.get(index).copied().unwrap_or(0);
            self.bind(pattern, argument, &mut local);
        }
        let mut returns = Vec::new();
        if let Some(body) = function.child_by_field_name("body") {
            let value = self.eval(body, &mut local, &mut returns, depth + 1);
            if body.kind() != "statement_block" {
                returns.push(value);
            }
        }
        // Names of its own end with it. An outer name it assigned may hold
        // either value afterward, since an async body can finish later.
        let changed: Vec<(String, usize, usize)> = local
            .names()
            .filter_map(|name| {
                let (before, after) = (bindings.get(name)?, local.get(name)?);
                (before != after).then(|| (name.clone(), before, after))
            })
            .collect();
        for (name, before, after) in changed {
            let merged = self.add(FlowKind::Merge, function, vec![before, after]);
            bindings.insert(name, merged);
        }
        self.add(FlowKind::Merge, call, returns)
    }
    fn eval(
        &mut self,
        node: Node<'_>,
        bindings: &mut Bindings<'_>,
        returns: &mut Vec<usize>,
        depth: usize,
    ) -> usize {
        if self.steps == STEP_LIMIT
            || depth > MAX_FLOW_DEPTH
            || self.flow.values.len() >= NODE_LIMIT
        {
            self.flow.limitations.insert(Limitation::AnalysisBudget);
            return 0;
        }
        self.steps += 1;
        if self.config.is_function(node) {
            // The outer function walk deliberately stops at named functions.
            // Anonymous definitions encountered while evaluating their bodies
            // must report the same limitation as top-level callbacks, rather
            // than silently omitting all calls inside the callback.
            if function_name(node).or_else(|| const_name(node)).is_none() {
                self.flow.limitations.insert(Limitation::AnonymousFunction);
            } else if self.in_function {
                self.flow.limitations.insert(Limitation::NestedFunction);
            }
            return 0;
        }
        if self.config.lang == Lang::Cpp {
            // Member initializers depend on object construction; variable
            // templates depend on instantiation. Neither is an unconditional
            // namespace-level initializer. The separate definition walk still
            // analyzes named methods and function-template bodies.
            let limitation = match node.kind() {
                "class_specifier" | "struct_specifier" | "union_specifier" => {
                    Some(Limitation::ClassInitializersUnmodeled)
                }
                "template_declaration" => Some(Limitation::TemplateInstantiationUnmodeled),
                _ => None,
            };
            if let Some(limitation) = limitation {
                self.flow.limitations.insert(limitation);
                return 0;
            }
        }
        if node.kind().contains("comment")
            || node.kind().starts_with("import")
            || node.kind() == "use_declaration"
        {
            return 0;
        }
        if self.config.lang == Lang::Perl
            && let Some(value) = self.eval_perl(node, bindings, returns, depth)
        {
            return value;
        }
        if self.config.identifier_kinds.contains(&node.kind()) {
            return bindings.get(self.text(node)).unwrap_or(0);
        }
        if self.interpolates(node) {
            // The constant pieces between substitutions are literals that
            // contribute to the result as much as concatenated operands do;
            // keep them beside the values the substitutions embed.
            let inputs = named_children(node)
                .filter_map(|child| match child.kind() {
                    "string_content" | "string_fragment" => Some(self.constant_piece(child)),
                    "interpolation" | "template_substitution" => {
                        Some(self.eval(child, bindings, returns, depth + 1))
                    }
                    _ => None,
                })
                .collect();
            return self.add(FlowKind::Merge, node, inputs);
        }
        let literal = ast_walk::build_arg(node, self.source, self.config);
        if matches!(
            literal,
            Arg::String { .. }
                | Arg::Number { .. }
                | Arg::Bool { .. }
                | Arg::Null
                | Arg::Template { .. }
        ) && !self.interpolates(node)
        {
            let id = self.add(FlowKind::Literal, node, Vec::new());
            if id != 0
                && let Some(value) = self.flow.values.get_mut(id)
            {
                value.literal = Some(literal);
            }
            return id;
        }
        // Lua's assignments expose sibling lists rather than left/right
        // fields. Evaluate all RHS expressions before updating bindings so
        // parallel assignments (a, b = b, a) preserve their old inputs.
        if self.config.lang == Lang::Lua && node.kind() == "assignment_statement" {
            let target = named_children(node).find(|child| child.kind() == "variable_list");
            let value = named_children(node).find(|child| child.kind() == "expression_list");
            if let (Some(target), Some(value)) = (target, value) {
                let inputs: Vec<usize> = named_children(value)
                    .map(|child| self.eval(child, bindings, returns, depth + 1))
                    .collect();
                for (index, name) in named_children(target).enumerate() {
                    // A final call may yield additional values. Their individual
                    // return positions are unmodeled, so keep them unknown.
                    self.bind(name, inputs.get(index).copied().unwrap_or(0), bindings);
                }
                return self.add(FlowKind::Merge, node, inputs);
            }
        }
        if self.config.lang == Lang::Lua
            && node.kind() == "variable_declaration"
            && let Some(names) = named_children(node).find(|child| child.kind() == "variable_list")
        {
            self.bind(names, 0, bindings);
            return 0;
        }
        if self.config.lang == Lang::Python && node.kind() == "as_pattern" {
            let mut children = named_children(node);
            if let (Some(expr), Some(alias)) = (children.next(), children.next()) {
                let value_id = self.eval(expr, bindings, returns, depth + 1);
                self.bind(alias, value_id, bindings);
                return value_id;
            }
        }
        // Some grammars name the `+=` form directly; others reuse the plain
        // assignment kind and hang the operator off it. Each kind is named
        // once here so the two spellings cannot drift apart.
        let augmented = matches!(
            node.kind(),
            "augmented_assignment_expression" | "augmented_assignment" | "compound_assignment_expr"
        );
        if augmented
            || matches!(
                node.kind(),
                "assignment"
                    | "assignment_expression"
                    | "assignment_statement"
                    | "short_var_declaration"
                    | "let_declaration"
                    | "let_condition"
                    | "variable_declarator"
                    | "var_spec"
                    | "init_declarator"
            )
        {
            let target = node
                .child_by_field_name("left")
                .or_else(|| node.child_by_field_name("pattern"))
                .or_else(|| node.child_by_field_name("name"))
                .or_else(|| node.child_by_field_name("declarator"));
            let value = node
                .child_by_field_name("right")
                .or_else(|| node.child_by_field_name("value"));
            if let (Some(target), Some(value)) = (target, value) {
                let compound = augmented
                    || node
                        .child_by_field_name("operator")
                        .is_some_and(|operator| !matches!(self.text(operator), "=" | ":="));
                let previous = if compound {
                    // Go wraps even a single assignment place in an
                    // expression_list. Do not treat that wrapper as a new name.
                    let place =
                        if target.kind() == "expression_list" && target.named_child_count() == 1 {
                            target.named_child(0).unwrap_or(target)
                        } else {
                            target
                        };
                    if self.config.identifier_kinds.contains(&place.kind()) {
                        bindings.get(self.text(place)).unwrap_or(0)
                    } else {
                        self.flow
                            .limitations
                            .insert(Limitation::CompoundAssignmentTarget);
                        0
                    }
                } else {
                    0
                };
                let value_id = self.eval(value, bindings, returns, depth + 1);
                let place = if target.kind() == "expression_list" && target.named_child_count() == 1
                {
                    target.named_child(0).unwrap_or(target)
                } else {
                    target
                };
                if !compound
                    && self.config.lang == Lang::Go
                    && place.kind() == "index_expression"
                    && let Some(operand) = place.child_by_field_name("operand")
                    && self.config.identifier_kinds.contains(&operand.kind())
                {
                    let prev = bindings.get(self.text(operand)).unwrap_or(0);
                    let merged = if prev != 0 {
                        self.add(FlowKind::Merge, node, vec![prev, value_id])
                    } else {
                        value_id
                    };
                    bindings.insert(self.text(operand).to_string(), merged);
                    return merged;
                }
                let id = if compound {
                    self.add(FlowKind::Merge, node, vec![previous, value_id])
                } else {
                    value_id
                };
                self.bind(target, id, bindings);
                return id;
            }
        }
        if self.config.is_call(node) {
            let callee = self.config.callee(node);
            let inputs: Vec<usize> = self
                .config
                .arguments(node)
                .into_iter()
                .map(|arg| self.eval(arg, bindings, returns, depth + 1))
                .collect();
            if let Some(function) = callee.and_then(invoked_function) {
                return self.invoke(node, function, &inputs, bindings, depth);
            }
            let receiver = callee
                .and_then(|n| n.child_by_field_name(self.config.member_object_field))
                .map(|n| self.eval(n, bindings, returns, depth + 1));
            let id = self.add(FlowKind::Call, node, inputs);
            // Nested calls can have the same start offset (f().g()). Resolve
            // this callee with the symbol extractor's shared syntax helper;
            // an offset-to-single-target map would conflate the calls.
            let mut target = callee.and_then(|n| {
                ast_walk::static_dotted_chain(n, self.source, self.config).or_else(|| {
                    // A computed receiver can still have a statically named
                    // method: `frame[2:].decode()`. Preserve only the suffix,
                    // with a leading dot so it cannot impersonate a free or
                    // module-qualified function. The receiver graph remains
                    // separate; library transfers still require an explicit model.
                    if !self.config.member_kinds.contains(&n.kind()) {
                        return None;
                    }
                    let property = self.config.member_property(n)?;
                    property
                        .kind()
                        .ends_with("identifier")
                        .then(|| format!(".{}", self.text(property)))
                })
            });
            // A local binding shadows an import of the same name.
            if let Some(expanded) = target.as_deref().and_then(|raw| {
                expand_alias(raw, |head| {
                    bindings
                        .get(head)
                        .is_none()
                        .then(|| self.aliases.get(head).map(String::as_str))
                        .flatten()
                })
            }) {
                target = Some(expanded);
            }
            if id != 0
                && let Some(value) = self.flow.values.get_mut(id)
            {
                value.target = target;
                value.receiver = receiver;
            }
            if self.config.lang == Lang::Perl {
                self.perl_call_effects(node, id, bindings, returns, depth);
            }
            return id;
        }
        if self.config.member_kinds.contains(&node.kind()) {
            // A member read derives from its object, which it keeps as its
            // input, and names its path: `el.value`, or `.value` off a
            // computed object. Evaluating the property as a name would bind
            // it to an unrelated local of the same spelling.
            let inputs = node
                .child_by_field_name(self.config.member_object_field)
                .map(|object| self.eval(object, bindings, returns, depth + 1))
                .into_iter()
                .collect();
            let mut target =
                ast_walk::static_dotted_chain(node, self.source, self.config).or_else(|| {
                    let property = self.config.member_property(node)?;
                    property
                        .kind()
                        .ends_with("identifier")
                        .then(|| format!(".{}", self.text(property)))
                });
            if let Some(expanded) = target.as_deref().and_then(|raw| {
                expand_alias(raw, |head| {
                    bindings
                        .get(head)
                        .is_none()
                        .then(|| self.aliases.get(head).map(String::as_str))
                        .flatten()
                })
            }) {
                target = Some(expanded);
            }
            let id = self.add(FlowKind::Member, node, inputs);
            if id != 0
                && let Some(value) = self.flow.values.get_mut(id)
            {
                value.target = target;
            }
            return id;
        }
        if self.config.object_kinds.contains(&node.kind()) || node.kind() == "keyword_argument" {
            let mut fields = BTreeMap::new();
            let entries = if node.kind() == "keyword_argument" {
                vec![node]
            } else if node.kind() == "composite_literal" {
                node.child_by_field_name("body")
                    .map(|body| named_children(body).collect())
                    .unwrap_or_default()
            } else {
                named_children(node).collect()
            };
            for entry in entries {
                let key = entry
                    .child_by_field_name("key")
                    .or_else(|| entry.child_by_field_name("name"));
                if let (Some(key), Some(value)) = (key, entry.child_by_field_name("value")) {
                    let key = self.text(key).trim_matches(['\'', '"']).to_string();
                    fields.insert(key, self.eval(value, bindings, returns, depth + 1));
                } else if entry.kind() == "keyed_element" {
                    let mut parts = named_children(entry);
                    if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                        let k_inner = if k.kind() == "literal_element" {
                            k.named_child(0).unwrap_or(k)
                        } else {
                            k
                        };
                        let v_inner = if v.kind() == "literal_element" {
                            v.named_child(0).unwrap_or(v)
                        } else {
                            v
                        };
                        let key = self
                            .text(k_inner)
                            .trim_matches(['\'', '"', '`'])
                            .to_string();
                        fields.insert(key, self.eval(v_inner, bindings, returns, depth + 1));
                    } else {
                        self.flow
                            .limitations
                            .insert(Limitation::UnresolvedObjectField);
                    }
                } else if entry.kind() == "shorthand_property_identifier" {
                    fields.insert(
                        self.text(entry).into(),
                        bindings.get(self.text(entry)).unwrap_or(0),
                    );
                } else {
                    self.flow
                        .limitations
                        .insert(Limitation::UnresolvedObjectField);
                }
            }
            let kind = if node.kind() == "keyword_argument" {
                FlowKind::Keyword
            } else {
                FlowKind::Object
            };
            let id = self.add(kind, node, Vec::new());
            if id != 0
                && let Some(value) = self.flow.values.get_mut(id)
            {
                value.fields = fields;
            }
            return id;
        }
        if matches!(node.kind(), "if_statement" | "if_expression") {
            // Go's initializer executes before the condition and is visible
            // in both branches. Short declarations belong to the implicit if
            // scope; ordinary assignments still update the surrounding scope.
            let mut shadowed = Vec::new();
            if let Some(initializer) = node.child_by_field_name("initializer") {
                if initializer.kind() == "short_var_declaration"
                    && let Some(pattern) = initializer.child_by_field_name("left")
                {
                    let mut declared = Bindings::default();
                    self.bind(pattern, 0, &mut declared);
                    shadowed = bindings.save(declared.into_names());
                }
                self.eval(initializer, bindings, returns, depth + 1);
            }
            if let Some(condition) = node.child_by_field_name("condition") {
                self.eval(condition, bindings, returns, depth + 1);
            }
            let consequence = node
                .child_by_field_name("consequence")
                .or_else(|| node.child_by_field_name("body"));
            if consequence.is_none() {
                self.flow.limitations.insert(Limitation::UnmodeledIfBody);
            }
            let mut cursor = node.walk();
            let branches = consequence
                .into_iter()
                .chain(node.children_by_field_name("alternative", &mut cursor));
            let branches: Vec<Node<'_>> = branches.collect();
            let values = self.branches(&branches, bindings, returns, depth);
            bindings.restore(shadowed);
            return self.add(FlowKind::Merge, node, values);
        }
        if node.kind() == "try_statement" {
            // Treat `try` and its `except`/`catch`/`else` handlers as branches
            // so a fallback assignment in an error handler does not overwrite
            // the primary value produced in the `try` body. `finally` runs
            // afterward on the merged bindings.
            let is_finally =
                |child: &Node<'_>| matches!(child.kind(), "finally_clause" | "finalizer");
            let finally_clause = named_children(node).filter(is_finally).last();
            let branches: Vec<Node<'_>> = named_children(node)
                .filter(|child| !is_finally(child))
                .collect();
            let mut values = self.branches(&branches, bindings, returns, depth);
            if let Some(clause) = finally_clause {
                values.push(self.eval(clause, bindings, returns, depth + 1));
            }
            return self.add(FlowKind::Merge, node, values);
        }
        let sequential = matches!(
            node.kind(),
            "source_file"
                | "program"
                | "module"
                | "block"
                | "statement_block"
                | "compound_statement"
        );
        let scoped = sequential
            && !matches!(node.kind(), "source_file" | "program" | "module")
            && self.config.block_scoped;
        let mut declared = Bindings::default();
        if scoped {
            for child in named_children(node) {
                let declarations = if matches!(
                    child.kind(),
                    "lexical_declaration"
                        | "var_declaration"
                        | "local_variable_declaration"
                        | "declaration"
                ) {
                    named_children(child).collect()
                } else {
                    vec![child]
                };
                for declaration in declarations {
                    if matches!(
                        declaration.kind(),
                        "let_declaration"
                            | "short_var_declaration"
                            | "variable_declarator"
                            | "var_spec"
                            | "init_declarator"
                    ) && let Some(pattern) = declaration
                        .child_by_field_name("pattern")
                        .or_else(|| declaration.child_by_field_name("left"))
                        .or_else(|| declaration.child_by_field_name("name"))
                        .or_else(|| declaration.child_by_field_name("declarator"))
                    {
                        self.bind(pattern, 0, &mut declared);
                    }
                }
            }
        }
        // The names the block declares are restored after it.
        let saved = bindings.save(declared.into_names());
        let mut inputs = Vec::new();
        for child in named_children(node) {
            inputs.push(self.eval(child, bindings, returns, depth + 1));
        }
        bindings.restore(saved);
        if node.kind().starts_with("return") {
            returns.extend(inputs.iter().copied());
        }
        if sequential {
            return inputs.last().copied().unwrap_or(0);
        }
        match inputs.as_slice() {
            [] => 0,
            [only] => *only,
            _ => self.add(FlowKind::Merge, node, inputs),
        }
    }
}

pub(super) fn build(root: Node<'_>, source: &str, config: &LangConfig, symbols: &Symbols) -> Flow {
    let mut builder = Builder {
        source,
        config,
        aliases: BTreeMap::new(),
        flow: Flow {
            version: 1,
            producer: "tree-sitter".into(),
            language: config.name().into(),
            ..Default::default()
        },
        steps: 0,
        in_function: false,
        parameters: Vec::new(),
        shifted: 0,
    };
    builder
        .flow
        .limitations
        .insert(Limitation::SourceLocalMayFlowNotReachability);
    for symbol in symbols {
        if let Symbol::Import {
            name,
            alias,
            library,
            ..
        } = symbol
        {
            // A path's last segment is its default local name.
            let alias = alias.clone().or_else(|| match config.lang {
                Lang::Rust => name.rsplit("::").next().map(str::to_string),
                Lang::Go => name.rsplit('/').next().map(str::to_string),
                _ => None,
            });
            if let Some(alias) = alias.filter(|alias| !matches!(alias.as_str(), "*" | "_" | ".")) {
                let target = match (config.lang, library.as_deref()) {
                    (Lang::Python, Some(owner)) if !name.starts_with('.') => {
                        format!("{owner}.{name}")
                    }
                    _ => name.clone(),
                };
                let binding = builder
                    .aliases
                    .entry(alias)
                    .or_insert_with(|| target.clone());
                if *binding != target {
                    // The imported target is ambiguous across the file.
                    binding.clear();
                }
            }
        }
    }
    if source.len() > 2 * 1024 * 1024 {
        builder
            .flow
            .limitations
            .insert(Limitation::SourceByteBudget);
    } else {
        builder.add(FlowKind::Unknown, root, Vec::new());
        let mut module = Bindings::default();
        builder.eval(root, &mut module, &mut Vec::new(), 0);
        let globals = module.into_map();
        let mut stack = vec![root];
        let mut duplicate_names = BTreeSet::new();
        while let Some(node) = stack.pop() {
            if builder.steps >= STEP_LIMIT {
                builder.flow.limitations.insert(Limitation::AnalysisBudget);
                break;
            }
            if config.is_function(node) {
                let Some(name) = function_name(node).or_else(|| const_name(node)) else {
                    if is_invoked(node) {
                        // `eval` ran its body where it is called; the named
                        // functions it defines are still to be analyzed.
                        stack.extend(named_children(node));
                    } else {
                        builder
                            .flow
                            .limitations
                            .insert(Limitation::AnonymousFunction);
                    }
                    continue;
                };
                let name = builder.text(name).to_string();
                let mut function = FlowFunction::default();
                let mut bindings = Bindings::over(&globals);
                builder.in_function = true;
                for (param, pattern) in parameters(node) {
                    let id = builder.add(FlowKind::Parameter, param, Vec::new());
                    builder.bind(pattern, id, &mut bindings);
                    function.parameters.push(id);
                }
                builder.parameters.clear();
                builder.shifted = 0;
                if let Some(body) = node.child_by_field_name("body") {
                    let tail = builder.eval(body, &mut bindings, &mut function.returns, 0);
                    if config.tail_returns
                        || (node.kind() == "arrow_function" && body.kind() != "statement_block")
                    {
                        function.returns.push(tail);
                    }
                }
                builder.in_function = false;
                function.parameters.append(&mut builder.parameters);
                if builder
                    .flow
                    .functions
                    .insert(name.clone(), function)
                    .is_some()
                {
                    duplicate_names.insert(name);
                }
                continue;
            }
            stack.extend(named_children(node));
        }
        for name in duplicate_names {
            builder.flow.functions.remove(&name);
            builder.flow.limitations.insert(Limitation::AmbiguousHelper);
        }
        if root.has_error() {
            builder.flow.limitations.insert(Limitation::ParseError);
        }
    }
    builder.flow
}

#[cfg(test)]
mod perl_tests;
#[cfg(test)]
mod tests;
