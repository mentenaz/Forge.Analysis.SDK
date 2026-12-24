//! Reads of environment variables: `process.env`, through whichever name `process` or `env`
//! goes by. A read of one variable carries its name; a read of the whole environment carries
//! nothing; a key chosen at run time carries the key as written, in brackets.
//!
//! Assigning to or deleting a variable is not a read and is not recorded.

use super::{normalize_module, BindingKind, Ctx, Require};
use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, BindingPattern, CallExpression,
    ComputedMemberExpression, Expression, IdentifierReference, PropertyKey,
    StaticMemberExpression, UnaryExpression, VariableDeclarator,
};
use oxc_ast_visit::{walk, Visit};
use oxc_span::{GetSpan, Span};
use std::collections::BTreeSet;

const GLOBAL_OBJECTS: [&str; 4] = ["globalThis", "window", "self", "global"];

/// One read: where, and the variable if it is named.
pub(super) struct EnvRead {
    pub at: Span,
    pub name: Option<String>,
    /// The expression whose value is what was read (`at`, except for a destructuring).
    pub source: Span,
}

/// Every read of the environment in the file, in the order met.
pub(super) fn reads<'a>(ctx: &Ctx<'_>, program: &oxc_ast::ast::Program<'a>) -> Vec<EnvRead> {
    let mut v = Env { ctx, out: Vec::new(), done: BTreeSet::new(), process_names: BTreeSet::new() };
    v.visit_program(program);
    v.out
}

struct Env<'c, 's> {
    ctx: &'c Ctx<'s>,
    out: Vec<EnvRead>,
    /// Expressions already accounted for, by start and end.
    done: BTreeSet<(u32, u32)>,
    /// Declarations that hold `process` (`const p = process`).
    process_names: BTreeSet<u32>,
}

fn key(sp: Span) -> (u32, u32) {
    (sp.start, sp.end)
}

fn peel<'x, 'a>(mut e: &'x Expression<'a>) -> &'x Expression<'a> {
    loop {
        match e {
            Expression::ParenthesizedExpression(p) => e = &p.expression,
            Expression::TSAsExpression(t) => e = &t.expression,
            Expression::TSNonNullExpression(t) => e = &t.expression,
            Expression::TSSatisfiesExpression(t) => e = &t.expression,
            other => return other,
        }
    }
}

impl<'c, 's> Env<'c, 's> {
    fn text(&self, sp: Span) -> &str {
        self.ctx.text(sp)
    }

    fn declared_at(&self, id: &IdentifierReference<'_>) -> Option<u32> {
        let s = self.ctx.scoping?;
        let sym = s.get_reference(id.reference_id.get()?).symbol_id()?;
        Some(s.symbol_span(sym).start)
    }

    /// The member name, if it is written out: `a.b` and `a["b"]`.
    fn member<'x, 'a>(&self, e: &'x Expression<'a>) -> Option<(&'x Expression<'a>, String)> {
        match e {
            Expression::StaticMemberExpression(m) => {
                Some((&m.object, self.text(m.property.span).to_string()))
            }
            Expression::ComputedMemberExpression(m) => match &m.expression {
                Expression::StringLiteral(l) => Some((&m.object, self.ctx.literal(l)?)),
                _ => None,
            },
            _ => None,
        }
    }

    fn is_global_object(&self, e: &Expression<'_>) -> bool {
        match peel(e) {
            Expression::Identifier(id) => match self.ctx.resolve_binding(id) {
                Some(b) => b.kind == BindingKind::GlobalObject,
                None => {
                    self.ctx.is_global_ref(id) && GLOBAL_OBJECTS.contains(&self.text(id.span))
                }
            },
            _ => false,
        }
    }

    fn is_process(&self, e: &Expression<'_>) -> bool {
        let e = peel(e);
        match e {
            Expression::Identifier(id) => {
                if self.ctx.is_global_ref(id) {
                    return self.text(id.span) == "process";
                }
                if self.declared_at(id).is_some_and(|d| self.process_names.contains(&d)) {
                    return true;
                }
                self.ctx.resolve_binding(id).is_some_and(|b| {
                    b.module == "process"
                        && matches!(b.kind, BindingKind::Namespace | BindingKind::Default)
                })
            }
            Expression::CallExpression(c) => self.loads_process(c),
            _ => self
                .member(e)
                .is_some_and(|(o, n)| n == "process" && self.is_global_object(o)),
        }
    }

    fn loads_process(&self, c: &CallExpression<'_>) -> bool {
        matches!(self.ctx.classify_call(c),
            Some((Require::Literal(lit), _)) if normalize_module(&lit) == "process")
    }

    /// The environment object itself.
    fn is_env(&self, e: &Expression<'_>) -> bool {
        let e = peel(e);
        if let Expression::Identifier(id) = e {
            return self.ctx.resolve_binding(id).is_some_and(|b| {
                b.module == "process"
                    && matches!(&b.kind, BindingKind::Named { imported } if imported == "env")
            });
        }
        self.member(e).is_some_and(|(o, n)| n == "env" && self.is_process(o))
    }

    fn record(&mut self, at: Span, name: Option<String>) {
        self.out.push(EnvRead { at, name, source: at });
    }

    /// `env.NAME` or `env[key]`, where `object` is the environment. True if it was one.
    fn of_one(&mut self, at: Span, object: &Expression<'_>, name: Option<String>) -> bool {
        if !self.is_env(object) {
            return false;
        }
        if !self.done.contains(&key(at)) {
            self.record(at, name);
        }
        self.done.insert(key(peel(object).span()));
        true
    }

    /// A target being written to is not read.
    fn skip_target(&mut self, at: Span, object: &Expression<'_>) {
        if self.is_env(object) {
            self.done.insert(key(at));
            self.done.insert(key(peel(object).span()));
        }
    }
}

impl<'a> Visit<'a> for Env<'_, '_> {
    fn visit_variable_declarator(&mut self, d: &VariableDeclarator<'a>) {
        if let Some(init) = &d.init {
            match &d.id {
                BindingPattern::BindingIdentifier(id) if self.is_process(init) => {
                    if let Some(s) = self.ctx.scoping {
                        self.process_names.insert(s.symbol_span(id.symbol_id()).start);
                    }
                }
                // `const { TOKEN } = process.env`
                BindingPattern::ObjectPattern(p) if self.is_env(init) => {
                    self.done.insert(key(peel(init).span()));
                    for prop in &p.properties {
                        let name = match &prop.key {
                            PropertyKey::StaticIdentifier(k) if !prop.computed => {
                                Some(self.text(k.span).to_string())
                            }
                            PropertyKey::StringLiteral(l) => self.ctx.literal(l),
                            other => Some(format!("[{}]", self.text(other.span()))),
                        };
                        self.record(prop.span, name);
                    }
                    if p.rest.is_some() {
                        self.record(p.span, None);
                    }
                }
                // `const { env } = process`
                BindingPattern::ObjectPattern(p) if self.is_process(init) => {
                    for prop in &p.properties {
                        if matches!(&prop.key, PropertyKey::StaticIdentifier(k) if self.text(k.span) == "env")
                        {
                            // What the pattern takes from `process` is `env`: a name bound here is it.
                            let at = prop.span;
                            self.out.push(EnvRead { at, name: None, source: prop.span });
                        }
                    }
                }
                _ => {}
            }
        }
        walk::walk_variable_declarator(self, d);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        if it.operator.is_assign() {
            match &it.left {
                AssignmentTarget::StaticMemberExpression(m) => {
                    self.skip_target(m.span, &m.object);
                    if self.text(m.property.span) == "env" && self.is_process(&m.object) {
                        self.done.insert(key(m.span));
                    }
                }
                AssignmentTarget::ComputedMemberExpression(m) => {
                    self.skip_target(m.span, &m.object)
                }
                _ => {}
            }
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_unary_expression(&mut self, it: &UnaryExpression<'a>) {
        if it.operator.is_delete() {
            match &it.argument {
                Expression::StaticMemberExpression(m) => self.skip_target(m.span, &m.object),
                Expression::ComputedMemberExpression(m) => self.skip_target(m.span, &m.object),
                _ => {}
            }
        }
        walk::walk_unary_expression(self, it);
    }

    fn visit_static_member_expression(&mut self, m: &StaticMemberExpression<'a>) {
        let name = self.text(m.property.span).to_string();
        if !self.of_one(m.span, &m.object, Some(name.clone()))
            && name == "env"
            && self.is_process(&m.object)
            && !self.done.contains(&key(m.span))
        {
            self.record(m.span, None);
        }
        walk::walk_static_member_expression(self, m);
    }

    fn visit_computed_member_expression(&mut self, m: &ComputedMemberExpression<'a>) {
        let literal = match &m.expression {
            Expression::StringLiteral(l) => self.ctx.literal(l),
            _ => None,
        };
        let name = literal
            .clone()
            .or_else(|| Some(format!("[{}]", self.text(m.expression.span()))));
        if !self.of_one(m.span, &m.object, name)
            && literal.as_deref() == Some("env")
            && self.is_process(&m.object)
            && !self.done.contains(&key(m.span))
        {
            self.record(m.span, None);
        }
        walk::walk_computed_member_expression(self, m);
    }

    /// `import { env } from "process"`, used.
    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        if self.done.contains(&key(it.span)) {
            return;
        }
        let is_env = self.ctx.resolve_binding(it).is_some_and(|b| {
            b.module == "process"
                && matches!(&b.kind, BindingKind::Named { imported } if imported == "env")
        });
        if is_env {
            self.record(it.span, None);
        }
    }
}
