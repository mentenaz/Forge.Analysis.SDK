//! Where a module goes after it is loaded: through a name for `require`, a parameter, a return
//! value, an object, an array, `.then`, `.bind` or a later assignment.
//!
//! It answers "may this name hold that module", not "does it on this run": nothing is ordered, and a
//! name that can hold two modules keeps the one that can do more. Within one file only.

use super::visitor::{tracked, unwrap_callee};
use super::{normalize_module, BindingKind, Ctx, Require};
use forge_analysis_catalog::Catalog;
use oxc_ast::ast::*;
use oxc_ast_visit::{walk, Visit};
use oxc_semantic::ScopeFlags;
use std::collections::{BTreeMap, BTreeSet};

/// How often the file is walked, so that a value can travel through that many steps in any order.
const MAX_ROUNDS: usize = 6;

pub(super) type Value = (BindingKind, String);

#[derive(Debug, Default)]
pub(super) struct Reach {
    /// By the declaration offset of a name.
    pub(super) names: BTreeMap<u32, Value>,
    /// Names that hold `require`, or a function that loads modules the same way.
    loaders: BTreeSet<u32>,
    /// What a key of an object, or an index of an array, held in a name.
    fields: BTreeMap<(u32, String), Value>,
    /// What a function declared here returns.
    returns: BTreeMap<u32, Value>,
    /// The parameters of a function declared here.
    params: BTreeMap<u32, Vec<Option<u32>>>,
    changed: bool,
}

/// How much a module can do, to choose between two that reach one name.
fn weight(module: &str) -> u8 {
    match module {
        "child_process" => 4,
        "vm" | "module" | "worker_threads" => 3,
        "fs" | "fs/promises" => 2,
        "http" | "https" | "net" | "tls" | "dgram" | "dns" => 1,
        _ => 0,
    }
}

/// Keeps the first value, unless a later one can do more. So it settles.
fn keep<K: Ord>(map: &mut BTreeMap<K, Value>, key: K, value: Value, changed: &mut bool) {
    if map.get(&key).is_none_or(|old| weight(&value.1) > weight(&old.1)) {
        map.insert(key, value);
        *changed = true;
    }
}

impl Ctx<'_> {
    /// The declaration offset of the name an identifier refers to.
    fn decl_of(&self, id: &IdentifierReference<'_>) -> Option<u32> {
        let scoping = self.scoping?;
        let sym = scoping.get_reference(id.reference_id.get()?).symbol_id()?;
        Some(scoping.symbol_span(sym).start)
    }

    fn decl_of_binding(&self, id: &BindingIdentifier<'_>) -> Option<u32> {
        Some(self.scoping?.symbol_span(id.symbol_id.get()?).start)
    }

    fn is_global_named(&self, e: &Expression<'_>, name: &str) -> bool {
        matches!(unwrap_callee(e), Expression::Identifier(id) if self.text(id.span) == name && self.is_global_ref(id))
    }

    /// `require` itself, or anything that loads a module by name the way it does.
    fn is_loader(&self, e: &Expression<'_>) -> bool {
        match unwrap_callee(e) {
            Expression::Identifier(id) => {
                (self.text(id.span) == "require" && self.is_global_ref(id))
                    || self.decl_of(id).is_some_and(|d| self.reach.loaders.contains(&d))
            }
            Expression::StaticMemberExpression(m) => match self.text(m.property.span) {
                "require" => {
                    self.is_global_named(&m.object, "module")
                        || matches!(unwrap_callee(&m.object), Expression::StaticMemberExpression(p)
                            if self.text(p.property.span) == "mainModule" && self.is_global_named(&p.object, "process"))
                }
                "_load" => {
                    matches!(unwrap_callee(&m.object), Expression::StaticMemberExpression(c)
                        if self.text(c.property.span) == "constructor" && self.is_global_named(&c.object, "module"))
                }
                "getBuiltinModule" => self.is_global_named(&m.object, "process"),
                _ => false,
            },
            Expression::CallExpression(call) => match unwrap_callee(&call.callee) {
                // `require.bind(..)`
                Expression::StaticMemberExpression(m) if self.text(m.property.span) == "bind" => self.is_loader(&m.object),
                // `createRequire(..)` from the `module` module
                Expression::StaticMemberExpression(m) => {
                    self.text(m.property.span) == "createRequire"
                        && matches!(&m.object, Expression::CallExpression(inner)
                            if self.loaded(inner).is_some_and(|(r, _)| matches!(r, Require::Literal(v) if normalize_module(&v) == "module")))
                        || self.text(m.property.span) == "createRequire" && self.module_is(&m.object, "module")
                }
                Expression::Identifier(id) => self.resolve_binding(id).is_some_and(|b| {
                    b.module == "module" && matches!(b.kind, BindingKind::Named { ref imported } if imported == "createRequire")
                }),
                _ => false,
            },
            _ => false,
        }
    }

    fn module_is(&self, e: &Expression<'_>, module: &str) -> bool {
        matches!(unwrap_callee(e), Expression::Identifier(id)
            if self.resolve_binding(id).is_some_and(|b| b.module == module))
    }

    /// A call that loads a module, by `require` or any other loader.
    pub(super) fn loaded(&self, call: &CallExpression<'_>) -> Option<(Require, oxc_span::Span)> {
        if let Some(hit) = self.classify_call(call) {
            return Some(hit);
        }
        if !self.is_loader(&call.callee) {
            return None;
        }
        let outcome = match (call.arguments.len(), call.arguments.first()) {
            (1, Some(Argument::StringLiteral(lit))) => self.literal(lit).map_or(Require::Dynamic, Require::Literal),
            _ => Require::Dynamic,
        };
        Some((outcome, call.span))
    }

    /// The module, or member of one, that an expression may stand for.
    pub(super) fn value_of(&self, catalog: &Catalog, e: &Expression<'_>) -> Option<Value> {
        match unwrap_callee(e) {
            Expression::Identifier(id) => self.resolve_binding(id).map(|b| (b.kind, b.module)),
            // `import()` gives a promise, not the module: only awaiting it (or `.then`) does.
            Expression::AwaitExpression(a) => self.awaited(catalog, &a.argument),
            Expression::StaticMemberExpression(m) => {
                let name = self.text(m.property.span);
                self.field(&m.object, name)
                    .or_else(|| self.value_of(catalog, &m.object).and_then(|v| member(catalog, &v, name)))
            }
            Expression::ComputedMemberExpression(m) => {
                let key = match &m.expression {
                    Expression::StringLiteral(l) => self.literal(l)?,
                    Expression::NumericLiteral(n) => n.value.to_string(),
                    _ => return None,
                };
                self.field(&m.object, &key)
                    .or_else(|| self.value_of(catalog, &m.object).and_then(|v| member(catalog, &v, &key)))
            }
            Expression::CallExpression(call) => {
                if let Some((Require::Literal(m), _)) = self.loaded(call) {
                    return Some((BindingKind::Namespace, normalize_module(&m)));
                }
                match unwrap_callee(&call.callee) {
                    Expression::Identifier(id) => self.decl_of(id).and_then(|d| self.reach.returns.get(&d).cloned()),
                    Expression::StaticMemberExpression(m) if self.text(m.property.span) == "bind" => {
                        self.value_of(catalog, &m.object)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// What a promise of an expression gives.
    pub(super) fn awaited(&self, catalog: &Catalog, e: &Expression<'_>) -> Option<Value> {
        match unwrap_callee(e) {
            Expression::ImportExpression(i) => match &i.source {
                Expression::StringLiteral(l) => self.literal(l).map(|m| (BindingKind::Namespace, normalize_module(&m))),
                _ => None,
            },
            other => self.value_of(catalog, other),
        }
    }

    fn field(&self, object: &Expression<'_>, key: &str) -> Option<Value> {
        let Expression::Identifier(id) = unwrap_callee(object) else { return None };
        self.reach.fields.get(&(self.decl_of(id)?, key.to_string())).cloned()
    }
}

fn member(catalog: &Catalog, (kind, module): &Value, name: &str) -> Option<Value> {
    match kind {
        BindingKind::Namespace | BindingKind::Default => {
            Some((BindingKind::Named { imported: name.to_string() }, module.clone()))
        }
        BindingKind::Named { .. } | BindingKind::Opaque => Some((BindingKind::Opaque, module.clone())),
        BindingKind::GlobalObject => {
            tracked(catalog, name).map(|_| (BindingKind::GlobalAlias { name: name.to_string() }, String::new()))
        }
        BindingKind::GlobalAlias { .. } => None,
    }
}

/// Fills `ctx.reach`. Runs after the plain bindings are known.
pub(super) fn follow(ctx: &mut Ctx<'_>, catalog: &Catalog, program: &Program<'_>) {
    for _ in 0..MAX_ROUNDS {
        ctx.reach.changed = false;
        Walker { ctx, catalog, functions: Vec::new() }.visit_program(program);
        if !ctx.reach.changed {
            break;
        }
    }
}

struct Walker<'w, 's> {
    ctx: &'w mut Ctx<'s>,
    catalog: &'w Catalog,
    /// The name of each function we are inside, if it has one.
    functions: Vec<Option<u32>>,
}

impl Walker<'_, '_> {
    fn value(&self, e: &Expression<'_>) -> Option<Value> {
        self.ctx.value_of(self.catalog, e)
    }

    /// A name declared here now may hold what `e` gives.
    fn flows_into(&mut self, name: u32, e: &Expression<'_>) {
        if self.ctx.is_loader(e) {
            self.ctx.reach.changed |= self.ctx.reach.loaders.insert(name);
            return;
        }
        if let Some(v) = self.value(e) {
            let reach = &mut self.ctx.reach;
            keep(&mut reach.names, name, v, &mut reach.changed);
        }
    }

    fn declare_params(&mut self, function: u32, params: &FormalParameters<'_>) {
        let decls = params.items.iter().map(|p| self.param(&p.pattern)).collect();
        // A call seen earlier may now have somewhere to pass to.
        self.ctx.reach.changed |= self.ctx.reach.params.insert(function, decls).is_none();
    }

    fn param(&self, p: &BindingPattern<'_>) -> Option<u32> {
        match p {
            BindingPattern::BindingIdentifier(id) => self.ctx.decl_of_binding(id),
            BindingPattern::AssignmentPattern(a) => self.param(&a.left),
            _ => None,
        }
    }

    /// Arguments reach the parameters of the function being called.
    fn pass(&mut self, call: &CallExpression<'_>) {
        let params: Vec<Option<u32>> = match unwrap_callee(&call.callee) {
            Expression::Identifier(id) => match self.ctx.decl_of(id).and_then(|d| self.ctx.reach.params.get(&d)) {
                Some(p) => p.clone(),
                None => return,
            },
            Expression::ArrowFunctionExpression(f) => f.params.items.iter().map(|p| self.param(&p.pattern)).collect(),
            Expression::FunctionExpression(f) => f.params.items.iter().map(|p| self.param(&p.pattern)).collect(),
            // `import("m").then(m => ..)`
            Expression::StaticMemberExpression(m) if self.ctx.text(m.property.span) == "then" => {
                let Some(v) = self.ctx.awaited(self.catalog, &m.object) else { return };
                let first = match call.arguments.first() {
                    Some(Argument::ArrowFunctionExpression(f)) => f.params.items.first(),
                    Some(Argument::FunctionExpression(f)) => f.params.items.first(),
                    _ => None,
                };
                if let Some(name) = first.and_then(|p| self.param(&p.pattern)) {
                    let reach = &mut self.ctx.reach;
                    keep(&mut reach.names, name, v, &mut reach.changed);
                }
                return;
            }
            _ => return,
        };
        for (name, arg) in params.into_iter().zip(&call.arguments) {
            if let (Some(name), Some(arg)) = (name, arg.as_expression()) {
                self.flows_into(name, arg);
            }
        }
    }

    fn give_back(&mut self, e: &Expression<'_>) {
        if let (Some(Some(function)), Some(v)) = (self.functions.last().copied(), self.value(e)) {
            let reach = &mut self.ctx.reach;
            keep(&mut reach.returns, function, v, &mut reach.changed);
        }
    }

    fn held(&mut self, name: u32, key: String, e: &Expression<'_>) {
        if let Some(v) = self.value(e) {
            let reach = &mut self.ctx.reach;
            keep(&mut reach.fields, (name, key), v, &mut reach.changed);
        }
    }
}

impl<'a> Visit<'a> for Walker<'_, '_> {
    fn visit_variable_declarator(&mut self, d: &VariableDeclarator<'a>) {
        let name = match &d.id {
            BindingPattern::BindingIdentifier(id) => self.ctx.decl_of_binding(id),
            _ => None,
        };
        let Some(init) = &d.init else {
            walk::walk_variable_declarator(self, d);
            return;
        };
        match (name, unwrap_callee(init)) {
            (Some(name), Expression::ArrowFunctionExpression(f)) => {
                self.declare_params(name, &f.params);
                // Walked here so that its returns belong to this name.
                self.functions.push(Some(name));
                match &f.body {
                    ArrowFunctionBody::FunctionBody(body) => walk::walk_function_body(self, body),
                    body => {
                        // `() => value`: the expression is what is returned.
                        if let Some(value) = body.as_expression() {
                            self.give_back(value);
                            self.visit_expression(value);
                        }
                    }
                }
                self.functions.pop();
                return;
            }
            (Some(name), Expression::FunctionExpression(f)) => {
                self.declare_params(name, &f.params);
                if let Some(body) = &f.body {
                    self.functions.push(Some(name));
                    walk::walk_function_body(self, body);
                    self.functions.pop();
                }
                return;
            }
            (Some(name), Expression::ObjectExpression(o)) => {
                for p in &o.properties {
                    let ObjectPropertyKind::ObjectProperty(p) = p else { continue };
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(k) => self.ctx.text(k.span).to_string(),
                        PropertyKey::StringLiteral(l) => match self.ctx.literal(l) {
                            Some(k) => k,
                            None => continue,
                        },
                        _ => continue,
                    };
                    self.held(name, key, &p.value);
                }
            }
            (Some(name), Expression::ArrayExpression(a)) => {
                for (i, el) in a.elements.iter().enumerate() {
                    if let Some(e) = el.as_expression() {
                        self.held(name, i.to_string(), e);
                    }
                }
            }
            (Some(name), _) => self.flows_into(name, init),
            (None, _) => {
                // `const { a } = <value>`
                if let (BindingPattern::ObjectPattern(p), Some(v)) = (&d.id, self.value(init)) {
                    for prop in &p.properties {
                        let PropertyKey::StaticIdentifier(k) = &prop.key else { continue };
                        let Some(name) = self.param(&prop.value) else { continue };
                        if let Some(part) = member(self.catalog, &v, self.ctx.text(k.span)) {
                            let reach = &mut self.ctx.reach;
                            keep(&mut reach.names, name, part, &mut reach.changed);
                        }
                    }
                }
            }
        }
        walk::walk_variable_declarator(self, d);
    }

    fn visit_assignment_expression(&mut self, a: &AssignmentExpression<'a>) {
        if let AssignmentTarget::AssignmentTargetIdentifier(id) = &a.left {
            if let Some(name) = self.ctx.decl_of(id) {
                self.flows_into(name, &a.right);
            }
        }
        walk::walk_assignment_expression(self, a);
    }

    fn visit_call_expression(&mut self, c: &CallExpression<'a>) {
        self.pass(c);
        walk::walk_call_expression(self, c);
    }

    fn visit_function(&mut self, f: &Function<'a>, flags: ScopeFlags) {
        let name = f.id.as_ref().and_then(|id| self.ctx.decl_of_binding(id));
        if let Some(name) = name {
            self.declare_params(name, &f.params);
        }
        self.functions.push(name);
        walk::walk_function(self, f, flags);
        self.functions.pop();
    }

    fn visit_arrow_function_expression(&mut self, f: &ArrowFunctionExpression<'a>) {
        self.functions.push(None);
        walk::walk_arrow_function_expression(self, f);
        self.functions.pop();
    }

    fn visit_return_statement(&mut self, r: &ReturnStatement<'a>) {
        if let Some(e) = &r.argument {
            self.give_back(e);
        }
        walk::walk_return_statement(self, r);
    }
}
