//! Calls that turn stored, encoded text back into text: `atob`, `Buffer.from(x, "base64" | "hex")`
//! and `String.fromCharCode`. Code that runs what one of them returns is hiding what it runs from a
//! reader, so the flow check treats these calls as a second kind of source.
//!
//! Not recognised: an encoding chosen at run time, a decoder written by hand, decompression, and
//! an alias of the decoding method (`const from = Buffer.from`).

use super::{BindingKind, Ctx};
use oxc_ast::ast::{Argument, CallExpression, Expression, IdentifierReference, Program};
use oxc_ast_visit::{walk, Visit};

const GLOBAL_OBJECTS: [&str; 4] = ["globalThis", "window", "self", "global"];

/// The span of every decoding call in the file.
pub(super) fn calls(ctx: &Ctx<'_>, program: &Program<'_>) -> Vec<(u32, u32)> {
    let mut v = Decode { ctx, out: Vec::new() };
    v.visit_program(program);
    v.out
}

struct Decode<'c, 's> {
    ctx: &'c Ctx<'s>,
    out: Vec<(u32, u32)>,
}

impl Decode<'_, '_> {
    fn text_of(&self, id: &IdentifierReference<'_>) -> &str {
        self.ctx.text(id.span)
    }

    /// `a.b` and `a["b"]`.
    fn member<'x, 'a>(&self, e: &'x Expression<'a>) -> Option<(&'x Expression<'a>, String)> {
        match e {
            Expression::StaticMemberExpression(m) => {
                Some((&m.object, self.ctx.text(m.property.span).to_string()))
            }
            Expression::ComputedMemberExpression(m) => match &m.expression {
                Expression::StringLiteral(l) => Some((&m.object, self.ctx.literal(l)?)),
                _ => None,
            },
            _ => None,
        }
    }

    /// The built-in `name`: unbound in the file, on a global object, or imported from `module`.
    fn is_builtin(&self, e: &Expression<'_>, name: &str, module: &str) -> bool {
        let e = e.without_parentheses();
        if let Expression::Identifier(id) = e {
            return match self.ctx.resolve_binding(id) {
                Some(b) => {
                    b.module == module
                        && matches!(&b.kind, BindingKind::Named { imported } if imported == name)
                }
                None => self.ctx.is_global_ref(id) && self.text_of(id) == name,
            };
        }
        self.member(e).is_some_and(|(o, n)| {
            n == name
                && matches!(o, Expression::Identifier(id)
                    if self.ctx.is_global_ref(id) && GLOBAL_OBJECTS.contains(&self.text_of(id)))
        })
    }

    fn decodes(&self, call: &CallExpression<'_>) -> bool {
        if self.is_builtin(&call.callee, "atob", "buffer") {
            return true;
        }
        let Some((object, name)) = self.member(call.callee.without_parentheses()) else {
            return false;
        };
        match name.as_str() {
            "from" if self.is_builtin(object, "Buffer", "buffer") => {
                matches!(call.arguments.get(1), Some(Argument::StringLiteral(l))
                    if self.ctx.literal(l).is_some_and(|e| {
                        matches!(e.to_ascii_lowercase().as_str(), "base64" | "base64url" | "hex")
                    }))
            }
            "fromCharCode" | "fromCodePoint" => self.is_builtin(object, "String", ""),
            _ => false,
        }
    }
}

impl<'a> Visit<'a> for Decode<'_, '_> {
    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        if self.decodes(it) {
            self.out.push((it.span.start, it.span.end));
        }
        walk::walk_call_expression(self, it);
    }
}
