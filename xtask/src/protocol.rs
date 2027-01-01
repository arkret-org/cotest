//! Check source boundaries without compiling the application graph.
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use cargo_metadata::MetadataCommand;
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Expr, Item, Pat, ReturnType, Type};

use crate::Result;

const BUILDERS: &[&str] = &[
    "event_envelope",
    "event_envelope_with_signing_seed",
    "event_envelope_with_signing_seed_and_verification_method",
    "event_envelope_with_signing_identity",
    "event_envelope_for_device",
];

fn returns_event(file: &syn::File, name: &str) -> bool {
    let mut functions = file.items.iter().filter_map(|item| match item {
        Item::Fn(function) if function.sig.ident == name => Some(function),
        _ => None,
    });
    let Some(function) = functions.next() else {
        return false;
    };
    let ReturnType::Type(_, ty) = &function.sig.output else {
        return false;
    };
    functions.next().is_none()
        && matches!(ty.as_ref(), Type::Path(path)
        if path.qself.is_none() && path.path.is_ident("Event"))
}

#[derive(Clone, Copy)]
enum Body {
    Untyped,
    Constructed,
    Unresolved,
}

#[derive(Default)]
struct RequestBodies {
    scopes: Vec<HashMap<String, Body>>,
    violations: Vec<usize>,
    unresolved: Vec<usize>,
    retired_publication: bool,
}

impl RequestBodies {
    fn record(&mut self, method: &syn::Ident, body: &Expr) {
        let line = method.span().start().line;
        match self.origin(body) {
            Body::Untyped => self.violations.push(line),
            Body::Unresolved => self.unresolved.push(line),
            Body::Constructed => {}
        }
    }

    // syn leaves macro arguments opaque. Check explicit calls inside wrappers
    // (e.g. assert! or tokio::join!) without expanding arbitrary macros.
    fn macro_tokens(&mut self, stream: TokenStream) {
        let tokens = stream.into_iter().collect::<Vec<_>>();
        for (i, token) in tokens.iter().enumerate() {
            if let TokenTree::Group(group) = token {
                self.macro_tokens(group.stream());
            }
            if let TokenTree::Ident(ident) = token {
                self.retired_publication |= ident == "initial_submission_value";
            }
            if let [
                TokenTree::Punct(dot),
                TokenTree::Ident(method),
                TokenTree::Group(args),
                ..,
            ] = &tokens[i..]
                && dot.as_char() == '.'
                && (method == "json" || method == "canonical_json")
                && args.delimiter() == Delimiter::Parenthesis
                && !args.stream().is_empty()
            {
                let parsed =
                    Punctuated::<Expr, syn::Token![,]>::parse_terminated.parse2(args.stream());
                if let Some(body) = parsed.as_ref().ok().and_then(Punctuated::first) {
                    self.record(method, body);
                } else {
                    self.unresolved.push(method.span().start().line);
                }
            }
        }
    }

    fn origin(&self, expr: &Expr) -> Body {
        match expr {
            Expr::Reference(r) => self.origin(&r.expr),
            Expr::Paren(p) => self.origin(&p.expr),
            Expr::Try(t) => self.origin(&t.expr),
            Expr::Macro(m)
                if m.mac
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "json") =>
            {
                Body::Untyped
            }
            Expr::Path(p) => {
                let Some(ident) = p.path.get_ident() else {
                    return Body::Unresolved;
                };
                let name = ident.to_string();
                self.scopes
                    .iter()
                    .rev()
                    .find_map(|s| s.get(&name))
                    .copied()
                    .unwrap_or(Body::Unresolved)
            }
            Expr::MethodCall(m) if m.method == "clone" => self.origin(&m.receiver),
            Expr::Struct(_) => Body::Constructed,
            Expr::Call(c)
                if matches!(c.func.as_ref(), Expr::Path(p)
                if p.path.segments.last().is_some_and(|s| s.ident == "wire_negative_from_sdk")
                || (p.path.segments.last().is_some_and(|s| s.ident == "new")
                    && p.path.segments.iter().any(|s| s.ident == "NonProtocolTestBody"))) =>
            {
                Body::Constructed
            }
            _ => Body::Unresolved,
        }
    }
}

impl<'ast> Visit<'ast> for RequestBodies {
    fn visit_block(&mut self, block: &'ast syn::Block) {
        self.scopes.push(HashMap::new());
        visit::visit_block(self, block);
        self.scopes.pop();
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        visit::visit_local(self, local);
        let pat = match &local.pat {
            Pat::Type(typed) => typed.pat.as_ref(),
            other => other,
        };
        if let Pat::Ident(name) = pat {
            let body = local
                .init
                .as_ref()
                .map_or(Body::Unresolved, |init| self.origin(&init.expr));
            self.scopes
                .last_mut()
                .unwrap()
                .insert(name.ident.to_string(), body);
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if (call.method == "json" || call.method == "canonical_json")
            && let Some(body) = call.args.first()
        {
            self.record(&call.method, body);
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.macro_tokens(mac.tokens.clone());
        visit::visit_macro(self, mac);
    }

    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        self.retired_publication |= ident == "initial_submission_value";
    }
}

fn collect_sources(path: &Path, files: &mut BTreeSet<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            collect_sources(&entry.path(), files)?;
        } else if entry.path().extension().is_some_and(|ext| ext == "rs") {
            files.insert(entry.path());
        }
    }
    Ok(())
}

pub fn check(args: &[&str]) -> Result<()> {
    let mut manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../Cargo.toml");
    let mut show_unresolved = false;
    let mut args = args.iter();
    while let Some(&arg) = args.next() {
        match arg {
            "--manifest-path" => {
                manifest = PathBuf::from(*args.next().ok_or("expected manifest path")?)
            }
            "--show-unresolved" => show_unresolved = true,
            _ => return Err(format!("unknown argument {arg}").into()),
        }
    }
    let data = MetadataCommand::new()
        .manifest_path(manifest)
        .no_deps()
        .other_options(vec!["--locked".into()])
        .exec()?;
    let root = data.workspace_root.as_std_path();
    let mut directories = BTreeSet::new();
    let mut files = BTreeSet::new();
    for package in data.workspace_packages() {
        let base = package
            .manifest_path
            .parent()
            .ok_or("missing manifest directory")?;
        for target in &package.targets {
            let relative = target.src_path.strip_prefix(base)?;
            let mut parts = relative.components();
            if let (Some(dir), Some(_)) = (parts.next(), parts.next()) {
                directories.insert(base.join(dir.as_str()).into_std_path_buf());
            } else {
                files.insert(target.src_path.as_std_path().to_owned());
            }
        }
    }
    for dir in directories {
        collect_sources(&dir, &mut files)?;
    }
    let mut errors = Vec::new();
    let builder = root.join("src/harness/event_builder.rs");
    let publication = root.join("src/publication.rs");
    if !files.contains(&builder) || !files.contains(&publication) {
        return Err(
            "workspace does not contain the Cotest event builders and publication helpers".into(),
        );
    }
    let mut unresolved = 0;
    for path in &files {
        let source = fs::read_to_string(path)?;
        if path != &builder && path != &publication && !source.contains("json") {
            continue;
        }
        let relative = path.strip_prefix(root)?.display();
        let file = syn::parse_file(&source).map_err(|e| format!("{relative}: {e}"))?;
        let mut bodies = RequestBodies::default();
        bodies.visit_file(&file);
        for line in bodies.violations {
            errors.push(format!("{relative}:{line}: untyped json! request body"));
        }
        unresolved += bodies.unresolved.len();
        if show_unresolved {
            for line in bodies.unresolved {
                println!("{relative}:{line}: request type needs resolution");
            }
        }
        if path == &builder {
            for name in BUILDERS {
                if !returns_event(&file, name) {
                    errors.push(format!(
                        "{relative}: expected exactly one {name} returning Event"
                    ));
                }
            }
        }
        if path == &publication && bodies.retired_publication {
            errors.push(format!("{relative}: untyped initial submission"));
        }
    }
    println!(
        "protocol type check: {} source files, {unresolved} unresolved bodies",
        files.len()
    );
    if !errors.is_empty() {
        return Err(format!(
            "Use SDK requests, wire_negative_from_sdk or NonProtocolTestBody:\n{}",
            errors.join("\n")
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subpackage_sources_are_traversed_including_nested_modules() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/test-support/src");
        let mut files = BTreeSet::new();
        collect_sources(&root, &mut files).unwrap();
        assert!(files.contains(&root.join("provisioning/gate.rs")));
    }

    #[test]
    fn exact_function_and_return_type() {
        let file =
            syn::parse_file("fn event_extra() -> Event {} fn event() -> EventJson {}").unwrap();
        assert!(!returns_event(&file, "event"));
        assert!(!returns_event(&file, "event_ex"));
        assert!(returns_event(&file, "event_extra"));
    }

    #[test]
    fn wrapped_direct_calls_and_retired_publication_remain_detectable() {
        let file = syn::parse_file(
            r#"fn run() {
            assert!(client.json(&serde_json::json!({})).is_ok());
            join!(client.canonical_json(&json!({})), client.json(&Request {}));
            assert!(initial_submission_value(&body).is_ok());
            assert_eq!(message, "client.json(&json!({}))");
        }"#,
        )
        .unwrap();
        let mut bodies = RequestBodies::default();
        bodies.visit_file(&file);
        assert_eq!(bodies.violations, [2, 3]);
        assert!(bodies.retired_publication);
    }

    #[test]
    fn request_arguments_follow_bindings_and_respect_scope() {
        let file = syn::parse_file(
            r#"fn run() {
            // client.json(&json!({}));
            let bad: Value = serde_json::json!({});
            let copy = bad.clone();
            { let bad = Request {}; client.json(&bad); }
            client.json(
                &json!({})
            );
            client.json(&copy);
            client.canonical_json(&bad);
            client.json(&NonProtocolTestBody::new(json!({})));
            client.json(&wire_negative_from_sdk(&base, |_| {})?);
            client.json(request);
            response.json();
        }"#,
        )
        .unwrap();
        let mut bodies = RequestBodies::default();
        bodies.visit_file(&file);
        assert_eq!(bodies.violations, [6, 9, 10]);
        assert_eq!(bodies.unresolved, [13]);
    }
}
