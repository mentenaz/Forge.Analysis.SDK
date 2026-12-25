//! Can the whole environment, or a file that holds credentials, be sent over the network?
//!
//! Narrower than the network flow check on purpose. A value is followed only through copies and
//! re-packaging (names, literals, templates, `JSON.stringify`, encoders, `join`, `map`, a
//! parameter of a function in the same file), never through any other call: `fetch(urlFrom(env))`
//! is how ordinary programs are configured. One named variable is not the environment: sending a
//! token to the service it belongs to is what every API client does.
//!
//! Like the other checks it works inside one file and means "may", with no ordering.

use super::{BindingKind, Ctx};
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, AssignmentExpression, AssignmentTarget, BindingPattern,
    CallExpression, Expression, FormalParameters, Function, IdentifierReference, NewExpression,
    ObjectPropertyKind, Program, VariableDeclarator,
};
use oxc_ast_visit::{walk, Visit};
use oxc_semantic::{ScopeFlags, SymbolId};
use oxc_span::{GetSpan, Span};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

/// The environment or a credential file may be sent: `sink` is the sending call, `origin` the read.
pub(super) struct Leak {
    pub sink: Span,
    pub origin: Span,
}

/// Parts of a path that name a file holding credentials.
const CREDENTIAL_PATHS: [&str; 10] = [
    ".ssh", "id_rsa", "id_ed25519", ".npmrc", ".netrc", ".git-credentials", ".aws",
    ".docker/config.json", ".kube", ".pypirc",
];

/// Packages whose whole purpose is to send requests. The catalog does not cover them.
const SENDING_PACKAGES: [&str; 7] =
    ["axios", "got", "node-fetch", "request", "superagent", "undici", "ws"];

/// Methods of a request, socket or WebSocket that put data on the wire.
const SEND_METHODS: [&str; 5] = ["write", "end", "send", "post", "sendBeacon"];

const MAX_ROUNDS: usize = 16;

/// How far back one value or chain of calls is followed. Without a limit a file made of one very
/// long chain would cost the square of its length. A check that stops here says so.
const MAX_DEPTH: u32 = 512;

/// What the check found, and whether it got to the end.
#[derive(Default)]
pub(super) struct Found {
    pub leaks: Vec<Leak>,
    /// False when a limit was reached, so a send may be missing.
    pub finished: bool,
}

type Span2 = (u32, u32);

fn key(sp: Span) -> Span2 {
    (sp.start, sp.end)
}

/// `env_reads`: where the whole environment is read. `requests`: the calls the catalog matched as
/// network requests.
pub(super) fn find(
    ctx: &Ctx<'_>,
    program: &Program<'_>,
    env_reads: &BTreeSet<Span2>,
    requests: &BTreeSet<Span2>,
) -> Found {
    let mut credential = Credentials { ctx, out: BTreeMap::new() };
    credential.visit_program(program);
    if env_reads.is_empty() && credential.out.is_empty() {
        return Found { leaks: Vec::new(), finished: true };
    }
    let mut params = Params { by_name: BTreeMap::new() };
    params.visit_program(program);

    let mut t = Tracer {
        ctx,
        env_reads,
        requests,
        files: credential.out,
        params: params.by_name,
        tainted: BTreeMap::new(),
        connections: BTreeSet::new(),
        changed: false,
        hits: BTreeMap::new(),
        depth: Cell::new(0),
        cut: Cell::new(false),
    };
    let mut settled = false;
    for _ in 0..MAX_ROUNDS {
        t.changed = false;
        t.hits.clear();
        t.visit_program(program);
        if !t.changed {
            settled = true;
            break;
        }
    }
    Found {
        finished: settled && !t.cut.get(),
        leaks: t.hits.into_iter().map(|((start, end), origin)| Leak { sink: Span::new(start, end), origin }).collect(),
    }
}

// ---- calls that read a credential file ----

struct Credentials<'c, 's> {
    ctx: &'c Ctx<'s>,
    out: BTreeMap<Span2, Span>,
}

/// Does any string written inside this expression name a credential file?
struct Mentioned<'c, 's> {
    ctx: &'c Ctx<'s>,
    found: bool,
}

impl Mentioned<'_, '_> {
    fn look(&mut self, text: &str) {
        let text = text.to_ascii_lowercase().replace('\\', "/");
        self.found |= CREDENTIAL_PATHS.iter().any(|p| text.contains(p));
    }
}

impl<'a> Visit<'a> for Mentioned<'_, '_> {
    fn visit_string_literal(&mut self, it: &oxc_ast::ast::StringLiteral<'a>) {
        if let Some(value) = self.ctx.literal(it) {
            self.look(&value);
        }
    }
    fn visit_template_element(&mut self, it: &oxc_ast::ast::TemplateElement<'a>) {
        self.look(&it.value.raw);
    }
}

impl<'a> Visit<'a> for Credentials<'_, '_> {
    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let callee = it.callee.without_parentheses();
        let name = match callee {
            Expression::StaticMemberExpression(m) => Some(self.ctx.text(m.property.span)),
            Expression::Identifier(id) => Some(self.ctx.text(id.span)),
            _ => None,
        };
        if matches!(name, Some("readFile" | "readFileSync" | "createReadStream")) {
            if let Some(path) = it.arguments.first() {
                let mut m = Mentioned { ctx: self.ctx, found: false };
                m.visit_argument(path);
                if m.found {
                    self.out.insert(key(it.span), it.span);
                }
            }
        }
        walk::walk_call_expression(self, it);
    }
}

// ---- parameters of the functions named in this file ----

struct Params {
    by_name: BTreeMap<SymbolId, Vec<Option<SymbolId>>>,
}

fn simple_params(p: &FormalParameters<'_>) -> Vec<Option<SymbolId>> {
    p.items
        .iter()
        .map(|i| match &i.pattern {
            BindingPattern::BindingIdentifier(id) => id.symbol_id.get(),
            _ => None,
        })
        .collect()
}

fn literal_params<'x, 'a>(e: &'x Expression<'a>) -> Option<&'x FormalParameters<'a>> {
    match e.without_parentheses() {
        Expression::ArrowFunctionExpression(f) => Some(&f.params),
        Expression::FunctionExpression(f) => Some(&f.params),
        _ => None,
    }
}

impl<'a> Visit<'a> for Params {
    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        if let Some(sym) = it.id.as_ref().and_then(|id| id.symbol_id.get()) {
            self.by_name.insert(sym, simple_params(&it.params));
        }
        walk::walk_function(self, it, flags);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&it.id, &it.init) {
            if let (Some(sym), Some(p)) = (id.symbol_id.get(), literal_params(init)) {
                self.by_name.insert(sym, simple_params(p));
            }
        }
        walk::walk_variable_declarator(self, it);
    }
}

// ---- following the value to a send ----

struct Tracer<'c, 's> {
    ctx: &'c Ctx<'s>,
    env_reads: &'c BTreeSet<Span2>,
    requests: &'c BTreeSet<Span2>,
    files: BTreeMap<Span2, Span>,
    params: BTreeMap<SymbolId, Vec<Option<SymbolId>>>,
    /// Names that may hold it, and where it was read.
    tainted: BTreeMap<SymbolId, Span>,
    /// Names that hold a request, socket or WebSocket.
    connections: BTreeSet<SymbolId>,
    changed: bool,
    hits: BTreeMap<Span2, Span>,
    depth: Cell<u32>,
    /// Set when something was not followed because of `MAX_DEPTH`.
    cut: Cell<bool>,
}

impl Tracer<'_, '_> {
    fn symbol(&self, id: &IdentifierReference<'_>) -> Option<SymbolId> {
        self.ctx.scoping?.get_reference(id.reference_id.get()?).symbol_id()
    }

    fn read_at(&self, sp: Span) -> Option<Span> {
        if self.env_reads.contains(&key(sp)) {
            Some(sp)
        } else {
            self.files.get(&key(sp)).copied()
        }
    }

    /// Where the value came from, if `e` may hold it.
    fn carries(&self, e: &Expression<'_>) -> Option<Span> {
        if self.depth.get() >= MAX_DEPTH {
            self.cut.set(true);
            return None;
        }
        self.depth.set(self.depth.get() + 1);
        let found = self.carries_step(e);
        self.depth.set(self.depth.get() - 1);
        found
    }

    fn carries_step(&self, e: &Expression<'_>) -> Option<Span> {
        if let Some(at) = self.read_at(e.span()) {
            return Some(at);
        }
        match e {
            Expression::Identifier(id) => self.symbol(id).and_then(|s| self.tainted.get(&s).copied()),
            Expression::ParenthesizedExpression(p) => self.carries(&p.expression),
            Expression::AwaitExpression(a) => self.carries(&a.argument),
            Expression::TSAsExpression(a) => self.carries(&a.expression),
            Expression::TSNonNullExpression(a) => self.carries(&a.expression),
            Expression::TSSatisfiesExpression(a) => self.carries(&a.expression),
            Expression::ObjectExpression(o) => o.properties.iter().find_map(|p| match p {
                ObjectPropertyKind::ObjectProperty(p) => self.carries(&p.value),
                ObjectPropertyKind::SpreadProperty(s) => self.carries(&s.argument),
            }),
            Expression::ArrayExpression(a) => a.elements.iter().find_map(|el| match el {
                ArrayExpressionElement::SpreadElement(s) => self.carries(&s.argument),
                other => other.as_expression().and_then(|x| self.carries(x)),
            }),
            Expression::TemplateLiteral(t) => t.expressions.iter().find_map(|x| self.carries(x)),
            Expression::BinaryExpression(b) if b.operator.is_arithmetic() => {
                self.carries(&b.left).or_else(|| self.carries(&b.right))
            }
            Expression::LogicalExpression(l) => {
                self.carries(&l.left).or_else(|| self.carries(&l.right))
            }
            Expression::ConditionalExpression(c) => {
                self.carries(&c.consequent).or_else(|| self.carries(&c.alternate))
            }
            Expression::NewExpression(n) if repackages_new(n, self.ctx) => {
                self.any_argument(&n.arguments)
            }
            Expression::CallExpression(c) => self.carried_by_call(c),
            _ => None,
        }
    }

    fn any_argument(&self, args: &[Argument<'_>]) -> Option<Span> {
        args.iter().find_map(|a| match a {
            Argument::SpreadElement(s) => self.carries(&s.argument),
            other => other.as_expression().and_then(|x| self.carries(x)),
        })
    }

    fn carried_by_call(&self, c: &CallExpression<'_>) -> Option<Span> {
        match c.callee.without_parentheses() {
            Expression::Identifier(id)
                if matches!(self.ctx.text(id.span), "btoa" | "encodeURIComponent" | "encodeURI" | "String") =>
            {
                self.any_argument(&c.arguments)
            }
            Expression::StaticMemberExpression(m) => {
                let method = self.ctx.text(m.property.span);
                let owner = match &m.object {
                    Expression::Identifier(id) => self.ctx.text(id.span),
                    _ => "",
                };
                let wraps = matches!(
                    (owner, method),
                    ("JSON", "stringify") | ("Buffer", "from") | ("querystring" | "qs", "stringify")
                        | ("Object", "entries" | "values" | "assign" | "fromEntries")
                );
                if wraps {
                    return self.any_argument(&c.arguments);
                }
                if matches!(method, "toString" | "join" | "map" | "filter" | "concat" | "then") {
                    return self.carries(&m.object).or_else(|| self.any_argument(&c.arguments));
                }
                None
            }
            _ => None,
        }
    }

    fn taint(&mut self, sym: SymbolId, at: Span) {
        if let std::collections::btree_map::Entry::Vacant(v) = self.tainted.entry(sym) {
            v.insert(at);
            self.changed = true;
        }
    }

    fn connect(&mut self, sym: SymbolId) {
        self.changed |= self.connections.insert(sym);
    }

    /// `e` is, or was built from, a network request the catalog matched.
    fn is_connection(&self, e: &Expression<'_>) -> bool {
        if self.depth.get() >= MAX_DEPTH {
            self.cut.set(true);
            return false;
        }
        self.depth.set(self.depth.get() + 1);
        let found = self.connection_step(e);
        self.depth.set(self.depth.get() - 1);
        found
    }

    fn connection_step(&self, e: &Expression<'_>) -> bool {
        match e.without_parentheses() {
            Expression::Identifier(id) => {
                self.symbol(id).is_some_and(|s| self.connections.contains(&s))
            }
            Expression::CallExpression(c) => {
                self.requests.contains(&key(c.span))
                    || matches!(&c.callee, Expression::StaticMemberExpression(m) if self.is_connection(&m.object))
            }
            Expression::NewExpression(n) => self.requests.contains(&key(n.span)),
            Expression::AwaitExpression(a) => self.is_connection(&a.argument),
            _ => false,
        }
    }

    fn uses_sending_package(&self, e: &Expression<'_>) -> bool {
        let mut e = e.without_parentheses();
        loop {
            match e {
                Expression::StaticMemberExpression(m) => e = &m.object,
                Expression::Identifier(id) => {
                    return self.ctx.resolve_binding(id).is_some_and(|b| {
                        !matches!(b.kind, BindingKind::GlobalObject | BindingKind::GlobalAlias { .. })
                            && SENDING_PACKAGES.contains(&b.module.as_str())
                    });
                }
                _ => return false,
            }
        }
    }

    fn sends(&self, call: &CallExpression<'_>) -> bool {
        if self.requests.contains(&key(call.span)) || self.uses_sending_package(&call.callee) {
            return true;
        }
        matches!(call.callee.without_parentheses(), Expression::StaticMemberExpression(m)
            if SEND_METHODS.contains(&self.ctx.text(m.property.span)) && self.is_connection(&m.object))
    }
}

/// `new URLSearchParams(x)`, `new FormData(x)`: the same data in another wrapper.
fn repackages_new(n: &NewExpression<'_>, ctx: &Ctx<'_>) -> bool {
    matches!(&n.callee, Expression::Identifier(id) if ctx.text(id.span) == "URLSearchParams")
}

impl<'a> Visit<'a> for Tracer<'_, '_> {
    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let Some(init) = &it.init {
            match &it.id {
                BindingPattern::BindingIdentifier(id) => {
                    if let Some(sym) = id.symbol_id.get() {
                        if let Some(at) = self.carries(init) {
                            self.taint(sym, at);
                        }
                        if self.is_connection(init) {
                            self.connect(sym);
                        }
                    }
                }
                // `const { PATH, ...rest } = env`: only the rest is still "the environment".
                BindingPattern::ObjectPattern(p) => {
                    // `const { env } = process`
                    for prop in &p.properties {
                        if let (Some(at), BindingPattern::BindingIdentifier(id)) =
                            (self.read_at(prop.span), &prop.value)
                        {
                            if let Some(sym) = id.symbol_id.get() {
                                self.taint(sym, at);
                            }
                        }
                    }
                    if let (Some(at), Some(rest)) = (self.carries(init), &p.rest) {
                        if let BindingPattern::BindingIdentifier(id) = &rest.argument {
                            if let Some(sym) = id.symbol_id.get() {
                                self.taint(sym, at);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        let target = match &it.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => Some(&**id),
            AssignmentTarget::StaticMemberExpression(m) => match &m.object {
                Expression::Identifier(id) => Some(&**id),
                _ => None,
            },
            _ => None,
        };
        if let Some(sym) = target.and_then(|id| self.symbol(id)) {
            if let Some(at) = self.carries(&it.right) {
                self.taint(sym, at);
            }
            if self.is_connection(&it.right) {
                self.connect(sym);
            }
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        // `send(process.env)` where `send` is a function of this file.
        if let Expression::Identifier(id) = it.callee.without_parentheses() {
            if let Some(params) = self.symbol(id).and_then(|s| self.params.get(&s).cloned()) {
                for (arg, param) in it.arguments.iter().zip(params) {
                    let at = arg.as_expression().and_then(|x| self.carries(x));
                    if let (Some(at), Some(param)) = (at, param) {
                        self.taint(param, at);
                    }
                }
            }
        }
        // The callback of reading a credential file, and of `.then` on a value that holds it.
        let handed = self.files.get(&key(it.span)).copied().or_else(|| {
            match it.callee.without_parentheses() {
                Expression::StaticMemberExpression(m) if self.ctx.text(m.property.span) == "then" => {
                    self.carries(&m.object)
                }
                _ => None,
            }
        });
        if let Some(at) = handed {
            for arg in &it.arguments {
                if let Some(p) = arg.as_expression().and_then(literal_params) {
                    for sym in simple_params(p).into_iter().flatten() {
                        self.taint(sym, at);
                    }
                }
            }
        }
        if self.sends(it) {
            if let Some(at) = self.any_argument(&it.arguments) {
                self.hits.insert(key(it.span), at);
            }
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        if self.requests.contains(&key(it.span)) {
            if let Some(at) = self.any_argument(&it.arguments) {
                self.hits.insert(key(it.span), at);
            }
        }
        walk::walk_new_expression(self, it);
    }
}
