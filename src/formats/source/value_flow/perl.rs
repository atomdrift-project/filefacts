//! Perl shapes for the shared flow producer.
//!
//! Perl spells its variables with a sigil, and an element access changes it:
//! `$x`, `@x` and `%x` are three variables, and `$x{k}` reads `%x`. Bindings
//! are therefore keyed by the container's own sigil (`%x`), never by the text
//! at the access.
use super::super::ast_walk;
use super::{Bindings, Builder, named_children};
use crate::{Arg, FlowKind, Limitation};
use std::collections::BTreeMap;
use tree_sitter::Node;

/// Positions of `@_` modelled per subroutine.
const PARAMETER_LIMIT: usize = 64;
/// Nested element accesses (`$h->{a}{b}[0]`) followed to their container.
const CONTAINER_LIMIT: usize = 32;

/// The items of a possibly parenthesized, possibly single-item list.
fn list_items(mut node: Node<'_>) -> Vec<Node<'_>> {
    for _ in 0..CONTAINER_LIMIT {
        match node.kind() {
            "parenthesized_expression" | "localization_expression" => {
                let Some(inner) = node.named_child(0) else {
                    return Vec::new();
                };
                node = inner;
            }
            "list_expression" | "variable_declaration" => return named_children(node).collect(),
            _ => break,
        }
    }
    vec![node]
}

/// Whether `node` can expand to any number of list items, so the positions
/// after it are unknown.
fn expands(node: Node<'_>) -> bool {
    !matches!(
        node.kind(),
        "scalar"
            | "string_literal"
            | "interpolated_string_literal"
            | "autoquoted_bareword"
            | "number"
            | "hash_element_expression"
            | "array_element_expression"
            | "anonymous_hash_expression"
            | "anonymous_array_expression"
            | "undef_expression"
            | "refgen_expression"
    )
}

impl Builder<'_> {
    /// The bare name of a variable node; `None` for a dereference, whose name
    /// is computed.
    fn perl_name<'t>(&self, node: Node<'t>) -> Option<String> {
        let name: Node<'t> = node.named_child(0)?;
        (name.kind() == "varname" && name.named_child_count() == 0)
            .then(|| self.text(name).to_string())
    }

    /// The binding key of a plain variable.
    fn perl_key(&self, node: Node<'_>) -> Option<String> {
        let sigil = match node.kind() {
            "scalar" => '$',
            "array" => '@',
            "hash" => '%',
            _ => return None,
        };
        Some(format!("{sigil}{}", self.perl_name(node)?))
    }

    /// The binding key of a file handle: a lexical `$fh` or a bareword `FH`.
    fn perl_handle_key(&self, node: Node<'_>) -> Option<String> {
        match node.kind() {
            "scalar" => self.perl_key(node),
            "variable_declaration" => self.perl_key(node.child_by_field_name("variable")?),
            "bareword" => Some(self.text(node).to_string()),
            "filehandle" => Some(
                self.perl_name(node)
                    .map_or_else(|| self.text(node).to_string(), |name| format!("${name}")),
            ),
            _ => None,
        }
    }

    fn perl_literal(&mut self, node: Node<'_>, value: String) -> usize {
        let id = self.add(FlowKind::Literal, node, Vec::new());
        if let Some(entry) = self.flow.values.get_mut(id).filter(|_| id != 0) {
            entry.literal = Some(Arg::String { value });
        }
        id
    }

    fn perl_named(
        &mut self,
        kind: FlowKind,
        node: Node<'_>,
        target: Option<String>,
        inputs: Vec<usize>,
    ) -> usize {
        let id = self.add(kind, node, inputs);
        if let Some(entry) = self.flow.values.get_mut(id).filter(|_| id != 0) {
            entry.target = target;
        }
        id
    }

    /// One value for `inputs`: nothing known, the only input, or a merge.
    fn perl_merge(&mut self, node: Node<'_>, mut inputs: Vec<usize>) -> usize {
        inputs.retain(|id| *id != 0);
        inputs.dedup();
        match inputs.as_slice() {
            [] => 0,
            [only] => *only,
            _ => self.add(FlowKind::Merge, node, inputs),
        }
    }

    /// A hash key or array index written as a constant.
    fn perl_static_key(&self, key: Node<'_>) -> Option<String> {
        match key.kind() {
            "autoquoted_bareword" | "number" => Some(self.text(key).to_string()),
            "string_literal" | "interpolated_string_literal" => {
                match ast_walk::build_arg(key, self.source, self.config) {
                    Arg::String { value } => Some(value),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The `index`th value of `@_` in the subroutine being evaluated.
    fn perl_parameter(&mut self, node: Node<'_>, index: usize) -> usize {
        if !self.in_function {
            return 0;
        }
        if index >= PARAMETER_LIMIT {
            self.flow.limitations.insert(Limitation::AnalysisBudget);
            return 0;
        }
        while self.parameters.len() <= index {
            let id = self.add(FlowKind::Parameter, node, Vec::new());
            self.parameters.push(id);
        }
        self.parameters.get(index).copied().unwrap_or(0)
    }

    fn is_perl_arguments_array(&self, node: Node<'_>) -> bool {
        self.in_function
            && node.kind() == "array"
            && self.perl_name(node).is_some_and(|name| name == "_")
    }

    /// `$h{k}`, `$h->{k}`, `$a[0]`: a member read named by its path, which
    /// keeps its container as its input. `$ENV{NAME}` is `ENV.NAME`, and a
    /// computed key leaves `ENV` with the key's values as inputs.
    fn perl_element(
        &mut self,
        node: Node<'_>,
        bindings: &mut Bindings<'_>,
        returns: &mut Vec<usize>,
        depth: usize,
    ) -> usize {
        let is_hash = node.kind() == "hash_element_expression";
        let key = node.child_by_field_name(if is_hash { "key" } else { "index" });
        let named = key.and_then(|key| self.perl_static_key(key));
        let computed = match key {
            Some(key) if named.is_none() => self.eval(key, bindings, returns, depth + 1),
            _ => 0,
        };
        let container = node.child_by_field_name(if is_hash { "hash" } else { "array" });
        let (path, object) = if let Some(container) = container {
            let Some(name) = self.perl_name(container) else {
                return self.eval(container, bindings, returns, depth + 1);
            };
            if is_hash && name == "ENV" {
                let (target, inputs) = match named {
                    Some(key) => (format!("ENV.{key}"), Vec::new()),
                    None => ("ENV".to_string(), vec![computed]),
                };
                return self.perl_named(FlowKind::Member, node, Some(target), inputs);
            }
            if !is_hash && name == "_" {
                return match named.and_then(|index| index.parse().ok()) {
                    Some(index) => self.perl_parameter(node, index),
                    None => 0,
                };
            }
            let sigil = if is_hash { '%' } else { '@' };
            let object = bindings.get(&format!("{sigil}{name}")).unwrap_or(0);
            (Some(format!("${name}")), object)
        } else {
            let Some(object) = node.named_child(0) else {
                return 0;
            };
            let id = self.eval(object, bindings, returns, depth + 1);
            let path = match object.kind() {
                "scalar" => self.perl_key(object),
                // A call or another element in the path is a joint.
                _ => self.flow.values.get(id).and_then(|value| {
                    matches!(value.kind, FlowKind::Member | FlowKind::Call)
                        .then(|| value.target.clone())
                        .flatten()
                }),
            };
            (path, id)
        };
        let target = path.zip(named).map(|(path, key)| format!("{path}.{key}"));
        self.perl_named(FlowKind::Member, node, target, vec![object])
    }

    /// `@h{...}`: one member per constant key of `%ENV`, else the container.
    fn perl_slice(
        &mut self,
        node: Node<'_>,
        bindings: &mut Bindings<'_>,
        returns: &mut Vec<usize>,
        depth: usize,
    ) -> usize {
        let hash = node.child_by_field_name("hash");
        let container = hash.or_else(|| node.child_by_field_name("array"));
        let Some(name) = container.and_then(|container| self.perl_name(container)) else {
            let Some(object) = node.named_child(0) else {
                return 0;
            };
            return self.eval(object, bindings, returns, depth + 1);
        };
        if hash.is_none() || name != "ENV" {
            let sigil = if hash.is_some() { '%' } else { '@' };
            return bindings.get(&format!("{sigil}{name}")).unwrap_or(0);
        }
        let mut members = Vec::new();
        for keys in
            named_children(node).filter(|child| Some(child.id()) != container.map(|c| c.id()))
        {
            let mut names = Vec::new();
            if keys.kind() == "quoted_word_list" {
                names.extend(self.perl_words(keys).into_iter().map(Some));
            } else {
                names.extend(
                    list_items(keys)
                        .into_iter()
                        .map(|key| self.perl_static_key(key)),
                );
            }
            for name in names {
                let target = name.map_or_else(|| "ENV".to_string(), |name| format!("ENV.{name}"));
                members.push(self.perl_named(FlowKind::Member, node, Some(target), Vec::new()));
            }
        }
        self.perl_merge(node, members)
    }

    fn perl_words(&self, node: Node<'_>) -> Vec<String> {
        node.child_by_field_name("content")
            .map(|content| {
                self.text(content)
                    .split_ascii_whitespace()
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The constant text and embedded values of an interpolating string, in
    /// order; empty when nothing is interpolated.
    fn perl_interpolation(
        &mut self,
        node: Node<'_>,
        bindings: &mut Bindings<'_>,
        returns: &mut Vec<usize>,
        depth: usize,
    ) -> Vec<usize> {
        let Some(content) = node.child_by_field_name("content") else {
            return Vec::new();
        };
        let mut parts = Vec::new();
        let mut start = content.start_byte();
        for child in named_children(content).filter(|child| child.kind() != "escape_sequence") {
            if let Some(text) = self.source.get(start..child.start_byte())
                && !text.is_empty()
            {
                let text = text.to_string();
                parts.push(self.perl_literal(content, text));
            }
            parts.push(self.eval(child, bindings, returns, depth + 1));
            start = child.end_byte();
        }
        if start == content.start_byte() {
            return Vec::new();
        }
        if let Some(text) = self.source.get(start..content.end_byte())
            && !text.is_empty()
        {
            let text = text.to_string();
            parts.push(self.perl_literal(content, text));
        }
        parts
    }

    /// `{ key => value, ... }`. A spread (`{ %defaults, ... }`) contributes
    /// its container beside the named fields.
    fn perl_hash_constructor(
        &mut self,
        node: Node<'_>,
        bindings: &mut Bindings<'_>,
        returns: &mut Vec<usize>,
        depth: usize,
    ) -> usize {
        let mut fields = BTreeMap::new();
        let mut spread = Vec::new();
        let items: Vec<Node<'_>> = named_children(node).flat_map(list_items).collect();
        let mut items = items.into_iter();
        while let Some(key) = items.next() {
            let name = self.perl_static_key(key);
            if name.is_none() && expands(key) {
                self.flow
                    .limitations
                    .insert(Limitation::UnresolvedObjectField);
                spread.push(self.eval(key, bindings, returns, depth + 1));
                continue;
            }
            let Some(value) = items.next() else {
                break;
            };
            let value = self.eval(value, bindings, returns, depth + 1);
            if let Some(name) = name {
                fields.insert(name, value);
            } else {
                self.flow
                    .limitations
                    .insert(Limitation::UnresolvedObjectField);
                spread.push(value);
            }
        }
        let id = self.add(FlowKind::Object, node, Vec::new());
        if let Some(entry) = self.flow.values.get_mut(id).filter(|_| id != 0) {
            entry.fields = fields;
        }
        if spread.is_empty() {
            return id;
        }
        spread.insert(0, id);
        self.perl_merge(node, spread)
    }

    /// Store `value` in one assignment target. A whole variable is replaced;
    /// an element only adds to what its container may hold.
    fn perl_store(
        &mut self,
        mut target: Node<'_>,
        value: usize,
        add: bool,
        bindings: &mut Bindings<'_>,
    ) {
        let mut weak = add;
        for _ in 0..CONTAINER_LIMIT {
            let key = match target.kind() {
                "localization_expression" | "variable_declaration" | "parenthesized_expression" => {
                    let Some(inner) = target.named_child(0) else {
                        return;
                    };
                    target = inner;
                    continue;
                }
                "hash_element_expression" | "array_element_expression" => {
                    weak = true;
                    let (container, sigil) = match (
                        target.child_by_field_name("hash"),
                        target.child_by_field_name("array"),
                    ) {
                        (Some(hash), _) => (hash, '%'),
                        (_, Some(array)) => (array, '@'),
                        _ => {
                            let Some(inner) = target.named_child(0) else {
                                return;
                            };
                            target = inner;
                            continue;
                        }
                    };
                    self.perl_name(container)
                        .filter(|name| name != "ENV")
                        .map(|name| format!("{sigil}{name}"))
                }
                _ => self.perl_key(target),
            };
            let Some(key) = key else {
                return;
            };
            let stored = if weak {
                let previous = bindings.get(&key).unwrap_or(0);
                self.perl_merge(target, vec![previous, value])
            } else {
                value
            };
            bindings.insert(key, stored);
            return;
        }
    }

    fn perl_assign(
        &mut self,
        node: Node<'_>,
        bindings: &mut Bindings<'_>,
        returns: &mut Vec<usize>,
        depth: usize,
    ) -> Option<usize> {
        let left = node.child_by_field_name("left")?;
        let right = node.child_by_field_name("right")?;
        let compound = node
            .child_by_field_name("operator")
            .is_some_and(|operator| self.text(operator) != "=");
        // `my ($a, $b) = ...` and `($a, $b) = ...` take list items in turn.
        let is_list = left.kind() == "parenthesized_expression"
            || (left.kind() == "variable_declaration"
                && left.child_by_field_name("variables").is_some());
        if is_list {
            let targets = list_items(left);
            if self.is_perl_arguments_array(right) {
                for (index, target) in targets.into_iter().enumerate() {
                    if target.kind() != "scalar" {
                        break;
                    }
                    let value = self.perl_parameter(right, self.shifted + index);
                    self.perl_store(target, value, false, bindings);
                }
                return Some(0);
            }
            let items = list_items(right);
            if items.iter().all(|item| !expands(*item))
                && targets.iter().all(|target| target.kind() == "scalar")
            {
                // Evaluate every item first: `($a, $b) = ($b, $a)`.
                let values: Vec<usize> = items
                    .into_iter()
                    .map(|item| self.eval(item, bindings, returns, depth + 1))
                    .collect();
                for (index, target) in targets.into_iter().enumerate() {
                    let value = values.get(index).copied().unwrap_or(0);
                    self.perl_store(target, value, false, bindings);
                }
                return Some(self.perl_merge(node, values));
            }
            let value = self.eval(right, bindings, returns, depth + 1);
            for target in targets {
                self.perl_store(target, value, false, bindings);
            }
            return Some(value);
        }
        let value = self.eval(right, bindings, returns, depth + 1);
        self.perl_store(left, value, compound, bindings);
        Some(value)
    }

    /// Evaluate `body` with `$_` (or `variable`) standing for `items`.
    fn perl_each(
        &mut self,
        variable: Option<Node<'_>>,
        items: usize,
        body: Node<'_>,
        bindings: &mut Bindings<'_>,
        returns: &mut Vec<usize>,
        depth: usize,
    ) -> usize {
        let key = variable
            .and_then(|variable| self.perl_key(variable))
            .unwrap_or_else(|| "$_".to_string());
        let saved = bindings.save([key.clone()]);
        bindings.insert(key, items);
        // The body may run no times at all.
        let values = self.branches(&[body], bindings, returns, depth);
        bindings.restore(saved);
        values.last().copied().unwrap_or(0)
    }

    /// What a builtin call does to its arguments' variables.
    pub(super) fn perl_call_effects(
        &mut self,
        node: Node<'_>,
        call: usize,
        bindings: &mut Bindings<'_>,
        returns: &mut Vec<usize>,
        depth: usize,
    ) {
        let arguments = self.config.arguments(node);
        if node.kind() == "method_call_expression" {
            // `$socket->recv($buffer, 4096)` fills its first argument.
            let reads = node
                .child_by_field_name("method")
                .is_some_and(|method| matches!(self.text(method), "recv" | "read" | "sysread"));
            if reads && let Some(buffer) = arguments.first() {
                self.perl_store(*buffer, call, true, bindings);
            }
            return;
        }
        // `print $fh LIST` writes to its indirect object.
        if let Some(handle) = named_children(node).find(|child| child.kind() == "indirect_object") {
            let handle = handle
                .named_child(0)
                .map_or(0, |inner| self.eval(inner, bindings, returns, depth + 1));
            if let Some(entry) = self.flow.values.get_mut(call).filter(|_| call != 0) {
                entry.receiver = Some(handle);
            }
        }
        let Some((target, inputs)) = self
            .flow
            .values
            .get(call)
            .filter(|_| call != 0)
            .and_then(|value| Some((value.target.clone()?, value.inputs.clone())))
        else {
            return;
        };
        match target.as_str() {
            // The handle stands for the call, whose arguments name the file.
            "open" | "sysopen" => {
                if let Some(key) = arguments.first().and_then(|fh| self.perl_handle_key(*fh)) {
                    bindings.insert(key, call);
                }
            }
            "read" | "sysread" | "recv" => {
                if let Some(buffer) = arguments.get(1) {
                    self.perl_store(*buffer, call, true, bindings);
                }
            }
            "push" | "unshift" => {
                if let Some(array) = arguments.first() {
                    let added = self.perl_merge(node, inputs.into_iter().skip(1).collect());
                    self.perl_store(*array, added, true, bindings);
                }
            }
            _ => {}
        }
    }

    /// The value of a Perl-specific `node`, or `None` to evaluate it as any
    /// other language's.
    pub(super) fn eval_perl(
        &mut self,
        node: Node<'_>,
        bindings: &mut Bindings<'_>,
        returns: &mut Vec<usize>,
        depth: usize,
    ) -> Option<usize> {
        let value = match node.kind() {
            "scalar" | "array" | "hash" => match self.perl_key(node) {
                Some(key) if key == "%ENV" => {
                    self.perl_named(FlowKind::Member, node, Some("ENV".into()), Vec::new())
                }
                Some(key) => bindings.get(&key).unwrap_or(0),
                // `@{$list}`, `%$hash`: the reference stands for its referent.
                None => {
                    let inner = node.named_child(0)?;
                    self.eval(inner, bindings, returns, depth + 1)
                }
            },
            "hash_element_expression" | "array_element_expression" => {
                self.perl_element(node, bindings, returns, depth)
            }
            "slice_expression" => self.perl_slice(node, bindings, returns, depth),
            "autoquoted_bareword" => {
                let word = self.text(node).to_string();
                self.perl_literal(node, word)
            }
            "quoted_word_list" => {
                let words = self.perl_words(node);
                let ids = words
                    .into_iter()
                    .map(|word| self.perl_literal(node, word))
                    .collect();
                self.perl_merge(node, ids)
            }
            "interpolated_string_literal" => {
                let parts = self.perl_interpolation(node, bindings, returns, depth);
                if parts.is_empty() {
                    return None;
                }
                self.add(FlowKind::Merge, node, parts)
            }
            "anonymous_hash_expression" => {
                self.perl_hash_constructor(node, bindings, returns, depth)
            }
            "variable_declaration" => {
                for variable in named_children(node) {
                    self.perl_store(variable, 0, false, bindings);
                }
                0
            }
            "assignment_expression" => {
                return self.perl_assign(node, bindings, returns, depth);
            }
            // A comparison yields a truth value, not either operand.
            "equality_expression" | "relational_expression" => {
                for operand in named_children(node) {
                    self.eval(operand, bindings, returns, depth + 1);
                }
                0
            }
            "binary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| matches!(self.text(operator), "=~" | "!~")) =>
            {
                for operand in named_children(node) {
                    self.eval(operand, bindings, returns, depth + 1);
                }
                0
            }
            "conditional_expression" => {
                let condition = node.child_by_field_name("condition")?;
                self.eval(condition, bindings, returns, depth + 1);
                let choices = ["consequent", "alternative"]
                    .into_iter()
                    .filter_map(|field| node.child_by_field_name(field))
                    .map(|choice| self.eval(choice, bindings, returns, depth + 1))
                    .collect();
                self.add(FlowKind::Alternative, node, choices)
            }
            "conditional_statement"
            | "elsif"
            | "loop_statement"
            | "postfix_loop_expression"
            | "postfix_conditional_expression" => {
                let condition = node.child_by_field_name("condition");
                if let Some(condition) = condition {
                    let value = self.eval(condition, bindings, returns, depth + 1);
                    // `while (<$fh>)` assigns each line to `$_`.
                    if condition.kind() == "readline_expression" {
                        bindings.insert("$_".to_string(), value);
                    }
                }
                let bodies: Vec<Node<'_>> = named_children(node)
                    .filter(|child| Some(child.id()) != condition.map(|c| c.id()))
                    .collect();
                let values = self.branches(&bodies, bindings, returns, depth);
                self.perl_merge(node, values)
            }
            "for_statement" | "postfix_for_expression" => {
                let list = node.child_by_field_name("list")?;
                let body = node
                    .child_by_field_name("block")
                    .or_else(|| node.named_child(0))?;
                let items = self.eval(list, bindings, returns, depth + 1);
                let variable = node.child_by_field_name("variable");
                self.perl_each(variable, items, body, bindings, returns, depth)
            }
            "map_grep_expression" => {
                let list = node.child_by_field_name("list")?;
                let callback = node.child_by_field_name("callback")?;
                let items = self.eval(list, bindings, returns, depth + 1);
                let mapped = self.perl_each(None, items, callback, bindings, returns, depth);
                // `grep` selects from its list; `map` builds a new one.
                if node.child(0).is_some_and(|word| self.text(word) == "grep") {
                    items
                } else {
                    mapped
                }
            }
            "sort_expression" => {
                let list = node.child_by_field_name("list")?;
                self.eval(list, bindings, returns, depth + 1)
            }
            "func0op_call_expression" | "func1op_call_expression" => {
                let name = self.text(node.child(0)?).to_string();
                let argument = node.named_child(0);
                if matches!(name.as_str(), "shift" | "pop") {
                    let from_arguments = argument.is_none_or(|a| self.is_perl_arguments_array(a));
                    if !from_arguments {
                        return argument.map(|a| self.eval(a, bindings, returns, depth + 1));
                    }
                    if self.in_function && name == "shift" {
                        let id = self.perl_parameter(node, self.shifted);
                        self.shifted += 1;
                        return Some(id);
                    }
                }
                let inputs = named_children(node)
                    .map(|argument| self.eval(argument, bindings, returns, depth + 1))
                    .collect();
                self.perl_named(FlowKind::Call, node, Some(name), inputs)
            }
            "readline_expression" => {
                let handle = named_children(node).find(|child| child.kind() == "filehandle")?;
                let key = self.perl_handle_key(handle)?;
                let source = match bindings.get(&key) {
                    Some(opened) => opened,
                    None if key.starts_with('$') => 0,
                    None => self.perl_named(FlowKind::Member, handle, Some(key), Vec::new()),
                };
                self.perl_named(FlowKind::Call, node, Some("readline".into()), vec![source])
            }
            "command_string" => {
                let mut parts = self.perl_interpolation(node, bindings, returns, depth);
                if parts.is_empty()
                    && let Some(content) = node.child_by_field_name("content")
                {
                    parts.push(self.constant_piece(content));
                }
                let command = self.perl_merge(node, parts);
                self.perl_named(FlowKind::Call, node, Some("qx".into()), vec![command])
            }
            _ => return None,
        };
        Some(value)
    }
}
