//! Pre-admission AST and token-stream scanner for Rust/Verus sources.
//!
//! Uses `syn` (`full`, `visit`) and `proc-macro2` instead of substring matching
//! so comments and string literals are ignored while both outer Rust items and
//! token streams nested inside `verus! { ... }` or other macros are inspected
//! fail-closed.

use std::path::PathBuf;

use proc_macro2::{Delimiter, Group, Spacing, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprCall, ExprMethodCall, ExprPath, Macro, UseName, UsePath, UseRename,
};

/// Verifier attributes that bypass proof checking in either `#[verifier::...]`
/// or legacy `#[verifier(...)]` form.
const BANNED_VERIFIER_ATTRS: &[&str] = &[
    "external",
    "external_body",
    "external_fn_specification",
    "external_type_specification",
    "external_trait_specification",
    "external_trait_extension",
    "external_derive",
    "assume_specification",
    "assume_termination",
    "assume_external_impl",
    "assume_compatibility_with_trait_spec",
    "trusted",
    "exec_allows_no_decreases_clause",
    "no_method_body",
    "internal",
    "verus_spec",
    "verus_verify",
    "verus_verify_core",
    "verus_enum_synthesize",
];

/// Rust attributes that can bypass verification, pull external code, or alter ABI/safety.
const BANNED_RUST_ATTRS: &[&str] = &[
    "automatically_derived",
    "rustc_builtin_macro",
    "derive_const",
    "test",
    "bench",
    "global_allocator",
    "link",
    "link_name",
    "export_name",
    "no_mangle",
    "naked",
];

/// Built-in attributes and macros that must never be imported, aliased, or renamed.
const BANNED_USE_IMPORTS: &[&str] = &[
    "derive",
    "derive_const",
    "cfg_attr",
    "test",
    "bench",
    "global_allocator",
];

/// Explicit allowlist of leading attribute root identifiers permitted inside `verus! { ... }`.
const SAFE_VERUS_ATTR_ROOTS: &[&str] = &[
    "allow",
    "warn",
    "deny",
    "forbid",
    "expect",
    "doc",
    "inline",
    "cold",
    "must_use",
    "deprecated",
    "repr",
    "non_exhaustive",
    "track_caller",
    "trigger",
    "verifier",
    "verus",
];

/// Macros that can hide arbitrary code, bypass scanning, emit inline assembly, or pull unpinned files.
const BANNED_MACROS: &[&str] = &[
    "macro_rules",
    "include",
    "include_str",
    "include_bytes",
    "asm",
    "global_asm",
    "naked_asm",
    "cfg",
    "cfg_select",
    "cfg_match",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "option_env",
    "env",
    "file",
    "module_path",
    "verus_only",
    "verus_no_vstd",
    "verus_keep_ghost",
    "verus_erase_ghost",
    "verus_keep_ghost_body",
    "verus_spec",
    "verus_verify",
    "verus_verify_core",
    "verus_exec_expr",
    "verus_proof_expr",
    "verus_proof_macro_exprs",
    "verus_proof_macro_explicit_triggers",
    "verus_exec_expr_erase_ghost",
    "verus_exec_expr_keep_ghost",
    "verus_",
];

/// Verus internal crates that must never be aliased or imported bare.
const BANNED_ALIAS_CRATES: &[&str] = &[
    "verus_builtin_macros",
    "verus_builtin",
    "builtin",
    "verus_state_machines_macros",
];

/// Unsound proof-escape functions/macros/specifications.
const BANNED_PROOF_ESCAPES: &[&str] = &[
    "admit",
    "assume",
    "assume_",
    "assume_specification",
    "inline_air_stmt",
];

/// Normalize a Rust identifier by stripping any leading raw-identifier `r#` prefix.
fn ident_name(id: &proc_macro2::Ident) -> String {
    let s = id.to_string();
    s.strip_prefix("r#").unwrap_or(&s).to_string()
}

/// One scanner finding preventing admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanViolation {
    /// Stable rule identifier.
    pub rule: &'static str,
    /// File path where the construct was found.
    pub file: String,
    /// Human-readable description of the rejected construct.
    pub message: String,
}

impl std::fmt::Display for ScanViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: [{}] {}", self.file, self.rule, self.message)
    }
}

/// Scan a single Rust/Verus source file fail-closed.
///
/// Returns an empty list only when the outer Rust syntax parses cleanly and
/// neither the outer AST nor any macro token stream contains a banned construct.
pub fn scan_source(file: &str, source: &str) -> Vec<ScanViolation> {
    let parsed = match syn::parse_file(source) {
        Ok(f) => f,
        Err(err) => {
            return vec![ScanViolation {
                rule: "unparseable_syntax",
                file: file.to_string(),
                message: format!("Rust syntax failed to parse: {err}"),
            }];
        }
    };

    let mut scanner = AstScanner {
        file: file.to_string(),
        violations: Vec::new(),
    };
    scanner.visit_file(&parsed);
    scanner.violations
}

/// Scan every UTF-8 file in a unit, collecting all violations.
pub fn scan_files(files: &[(PathBuf, Vec<u8>)]) -> Vec<ScanViolation> {
    let mut all = Vec::new();
    for (path, bytes) in files {
        let display = path.to_string_lossy().replace('\\', "/");
        match std::str::from_utf8(bytes) {
            Ok(text) => all.extend(scan_source(&display, text)),
            Err(err) => all.push(ScanViolation {
                rule: "non_utf8_source",
                file: display,
                message: format!("source file is not valid UTF-8: {err}"),
            }),
        }
    }
    all
}

/// Format violations into a single concise refusal message.
pub fn format_violations(violations: &[ScanViolation]) -> String {
    violations
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

struct AstScanner {
    file: String,
    violations: Vec<ScanViolation>,
}

impl AstScanner {
    fn push(&mut self, rule: &'static str, message: String) {
        self.violations.push(ScanViolation {
            rule,
            file: self.file.clone(),
            message,
        });
    }

    fn check_path_escape(&mut self, path: &syn::Path, context: &str) {
        let full = path
            .segments
            .iter()
            .map(|s| ident_name(&s.ident))
            .collect::<Vec<_>>()
            .join("::");
        for seg in &path.segments {
            let name = ident_name(&seg.ident);
            if name == "assume_specification" {
                self.push(
                    "banned_verifier_attr",
                    format!("{context} `{full}` is forbidden"),
                );
            } else if BANNED_PROOF_ESCAPES.contains(&name.as_str()) {
                self.push(
                    "banned_proof_escape",
                    format!("{context} `{full}` is forbidden"),
                );
            }
            if BANNED_MACROS.contains(&name.as_str()) {
                self.push(
                    "banned_macro",
                    format!("{context} `{full}` references forbidden macro `{name}`"),
                );
            }
        }
    }

    fn check_attr_tokens(&mut self, tokens: TokenStream, in_macro: bool) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        self.scan_attr_token_slice(&trees, in_macro, in_macro);
    }

    fn scan_attr_token_slice(&mut self, mut trees: &[TokenTree], in_macro: bool, check_root: bool) {
        // Skip optional leading `::` on attribute paths (e.g. `#[::cfg_attr(...)]`).
        while is_double_colon(trees, 0) {
            trees = &trees[2..];
        }
        if trees.is_empty() {
            return;
        }

        // Enforce an explicit root identifier allowlist on attributes inside macro/verus blocks
        // so imported or renamed attribute macros (such as `use ...::derive as d; #[d(Default)]`)
        // fail closed by construction. Continue scanning to emit specific rules as well.
        if in_macro && check_root {
            match trees.first() {
                Some(TokenTree::Ident(id)) => {
                    let root = ident_name(id);
                    if !SAFE_VERUS_ATTR_ROOTS.contains(&root.as_str()) {
                        self.push(
                            "unrecognized_verus_attr",
                            format!("attribute `#[{root}...]` inside verus! is not in the safe allowlist"),
                        );
                    }
                }
                _ => {
                    self.push(
                        "unrecognized_verus_attr",
                        "attribute inside verus! must start with an allowlisted identifier"
                            .to_string(),
                    );
                }
            }
        }

        // `#[path = "..."]`, `#[r#path = "..."]`, `#[::path = "..."]`.
        if let Some(TokenTree::Ident(id)) = trees.first() {
            if ident_name(id) == "path"
                && matches!(trees.get(1), Some(TokenTree::Punct(p)) if p.as_char() == '=')
            {
                self.push(
                    "banned_path_attr",
                    "`#[path = ...]` module redirection is forbidden".to_string(),
                );
                return;
            }
        }

        let mut idx = 0usize;
        let mut last_ident: Option<String> = None;
        while idx < trees.len() {
            match &trees[idx] {
                TokenTree::Ident(id) => {
                    let name = ident_name(id);
                    if name == "path"
                        && matches!(trees.get(idx + 1), Some(TokenTree::Punct(p)) if p.as_char() == '=')
                    {
                        self.push(
                            "banned_path_attr",
                            "`#[path = ...]` module redirection is forbidden".to_string(),
                        );
                    }
                    if name == "cfg" || name == "cfg_attr" {
                        self.push(
                            "banned_cfg_attr",
                            format!(
                                "`#[{name}(...)]` conditional compilation attribute is forbidden"
                            ),
                        );
                    }
                    if name == "feature" {
                        self.push(
                            "banned_feature_attr",
                            "`#[feature(...)]` unstable feature attribute is forbidden".to_string(),
                        );
                    }
                    if BANNED_VERIFIER_ATTRS.contains(&name.as_str()) {
                        self.push(
                            "banned_verifier_attr",
                            format!("`#[...{name}...]` bypass attribute is forbidden"),
                        );
                    }
                    if BANNED_ALIAS_CRATES.contains(&name.as_str()) {
                        self.push(
                            "banned_verifier_attr",
                            format!("`#[{name}::...]` attribute is forbidden"),
                        );
                    }
                    if BANNED_RUST_ATTRS.contains(&name.as_str()) {
                        self.push(
                            "banned_rust_attr",
                            format!("`#[...{name}...]` attribute is forbidden"),
                        );
                    }
                    if name != "cfg" && BANNED_MACROS.contains(&name.as_str()) {
                        self.push(
                            "banned_macro",
                            format!("attribute references forbidden macro `{name}`"),
                        );
                    }
                    if in_macro && name == "derive" {
                        self.push(
                            "banned_rust_attr",
                            "`#[...derive(...)]` inside macro/verus blocks is forbidden"
                                .to_string(),
                        );
                    }
                    last_ident = Some(name);
                }
                TokenTree::Group(g) => {
                    let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                    match last_ident.as_deref() {
                        Some("verifier") => {
                            self.scan_legacy_verifier_args(&inner);
                        }
                        Some("cfg_attr") => {
                            for segment in split_top_level_commas(&inner) {
                                self.scan_attr_token_slice(segment, in_macro, in_macro);
                            }
                        }
                        _ => {
                            for segment in split_top_level_commas(&inner) {
                                self.scan_attr_token_slice(segment, in_macro, false);
                            }
                        }
                    }
                }
                TokenTree::Punct(p) if p.as_char() == '=' => {
                    // Scan all tokens after `=` via `scan_tokens` so macro invocations
                    // such as `#[doc = include_str!("...")]` are rejected while plain
                    // string literals (including doc comments) remain harmless.
                    let rest: TokenStream = trees[idx + 1..].iter().cloned().collect();
                    self.scan_tokens(rest, false);
                    break;
                }
                _ => {}
            }
            idx += 1;
        }
    }

    fn scan_legacy_verifier_args(&mut self, trees: &[TokenTree]) {
        for segment in split_top_level_commas(trees) {
            let mut seg = segment;
            while is_double_colon(seg, 0) {
                seg = &seg[2..];
            }
            let mut idx = 0usize;
            while idx < seg.len() {
                match &seg[idx] {
                    TokenTree::Ident(id) => {
                        let name = ident_name(id);
                        if BANNED_VERIFIER_ATTRS.contains(&name.as_str()) {
                            self.push(
                                "banned_verifier_attr",
                                format!("`#[verifier({name})]` is forbidden"),
                            );
                        }
                        if BANNED_ALIAS_CRATES.contains(&name.as_str()) {
                            self.push(
                                "banned_verifier_attr",
                                format!("`#[verifier({name}::...)]` is forbidden"),
                            );
                        }
                        if BANNED_RUST_ATTRS.contains(&name.as_str()) {
                            self.push(
                                "banned_rust_attr",
                                format!("`#[verifier({name})]` is forbidden"),
                            );
                        }
                        if BANNED_MACROS.contains(&name.as_str()) {
                            self.push(
                                "banned_macro",
                                format!("`#[verifier({name})]` references forbidden macro"),
                            );
                        }
                    }
                    TokenTree::Group(g) => {
                        let nested: Vec<TokenTree> = g.stream().into_iter().collect();
                        self.scan_legacy_verifier_args(&nested);
                    }
                    TokenTree::Punct(p) if p.as_char() == '=' => {
                        let rest: TokenStream = seg[idx + 1..].iter().cloned().collect();
                        self.scan_tokens(rest, false);
                        break;
                    }
                    _ => {}
                }
                idx += 1;
            }
        }
    }

    fn scan_tokens(&mut self, tokens: TokenStream, in_use_tree: bool) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        let mut i = 0usize;
        let mut in_use = in_use_tree;

        while i < trees.len() {
            // Attributes inside macro bodies: `#[...]` and `#![...]`.
            if matches!(&trees[i], TokenTree::Punct(p) if p.as_char() == '#') {
                let bracket_idx = if matches!(trees.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                {
                    i + 2
                } else {
                    i + 1
                };
                if let Some(TokenTree::Group(g)) = trees.get(bracket_idx) {
                    if g.delimiter() == Delimiter::Bracket {
                        self.check_attr_tokens(g.stream(), true);
                        i = bracket_idx + 1;
                        continue;
                    }
                }
            }

            match &trees[i] {
                TokenTree::Ident(id) => {
                    let name = ident_name(id);

                    if name == "use" {
                        in_use = true;
                    }

                    if name == "unsafe" {
                        self.push(
                            "banned_unsafe",
                            "`unsafe` is forbidden inside macro/verus blocks".to_string(),
                        );
                    }

                    if name == "axiom"
                        && matches!(trees.get(i + 1), Some(TokenTree::Ident(next)) if ident_name(next) == "fn")
                    {
                        self.push(
                            "banned_axiom_fn",
                            "`axiom fn` declarations are forbidden".to_string(),
                        );
                    }

                    if name == "assume_specification" {
                        self.push(
                            "banned_verifier_attr",
                            "`assume_specification` is forbidden".to_string(),
                        );
                    } else if BANNED_PROOF_ESCAPES.contains(&name.as_str()) {
                        self.push(
                            "banned_proof_escape",
                            format!("proof escape `{name}` is forbidden"),
                        );
                    }

                    if name == "macro" && matches!(trees.get(i + 1), Some(TokenTree::Ident(_))) {
                        self.push(
                            "banned_macro",
                            "declarative `macro` 2.0 definitions are forbidden".to_string(),
                        );
                    }

                    if name == "extern"
                        && matches!(trees.get(i + 1), Some(TokenTree::Ident(next)) if ident_name(next) == "crate")
                    {
                        if let Some(TokenTree::Ident(krate)) = trees.get(i + 2) {
                            let krate_name = ident_name(krate);
                            if BANNED_ALIAS_CRATES.contains(&krate_name.as_str()) {
                                self.push(
                                    "banned_macro",
                                    format!("`extern crate {krate_name}` is forbidden"),
                                );
                            }
                        }
                    }

                    if (name == "verus" || BANNED_ALIAS_CRATES.contains(&name.as_str()))
                        && matches!(trees.get(i + 1), Some(TokenTree::Ident(next)) if ident_name(next) == "as")
                    {
                        self.push("banned_macro", format!("renaming `{name}` is forbidden"));
                    }

                    if name == "verus_builtin_macros" && is_double_colon(&trees, i + 1) {
                        match trees.get(i + 3) {
                            Some(TokenTree::Ident(next)) => {
                                let next_name = ident_name(next);
                                if next_name != "verus" || is_double_colon(&trees, i + 4) {
                                    self.push(
                                        "banned_macro",
                                        format!("`verus_builtin_macros::{next_name}` is forbidden"),
                                    );
                                }
                            }
                            Some(TokenTree::Punct(p)) if p.as_char() == '*' => {
                                self.push(
                                    "banned_macro",
                                    "glob import `verus_builtin_macros::*` is forbidden"
                                        .to_string(),
                                );
                            }
                            Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => {
                                let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                                for seg in split_top_level_commas(&inner) {
                                    let is_plain_verus = seg.len() == 1
                                        && matches!(&seg[0], TokenTree::Ident(id) if ident_name(id) == "verus");
                                    if !is_plain_verus {
                                        self.push(
                                            "banned_macro",
                                            "importing non-`verus` item from `verus_builtin_macros` is forbidden".to_string(),
                                        );
                                    }
                                }
                            }
                            _ => {}
                        }
                    } else if BANNED_ALIAS_CRATES.contains(&name.as_str())
                        && (is_double_colon(&trees, i + 1)
                            || matches!(trees.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == ';'))
                    {
                        self.push("banned_macro", format!("referencing `{name}` is forbidden"));
                    }

                    if BANNED_USE_IMPORTS.contains(&name.as_str())
                        && (in_use
                            || matches!(trees.get(i + 1), Some(TokenTree::Ident(next)) if ident_name(next) == "as")
                            || matches!(trees.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!'))
                    {
                        self.push(
                            "banned_macro",
                            format!("importing/invoking `{name}` is forbidden"),
                        );
                    }

                    if BANNED_MACROS.contains(&name.as_str()) {
                        self.push(
                            "banned_macro",
                            format!("`{name}` macro reference is forbidden"),
                        );
                    }
                }
                TokenTree::Punct(p) if p.as_char() == ';' => {
                    in_use = false;
                }
                TokenTree::Group(group) => {
                    self.scan_group(group, in_use);
                }
                _ => {}
            }

            i += 1;
        }
    }

    fn scan_group(&mut self, group: &Group, in_use_tree: bool) {
        self.scan_tokens(group.stream(), in_use_tree);
    }

    fn check_verus_builtin_macros_tree(&mut self, tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Name(n) if ident_name(&n.ident) == "verus" => {}
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    self.check_verus_builtin_macros_tree(item);
                }
            }
            other => {
                let desc = match other {
                    syn::UseTree::Name(n) => ident_name(&n.ident),
                    syn::UseTree::Rename(r) => {
                        format!("{} as {}", ident_name(&r.ident), ident_name(&r.rename))
                    }
                    syn::UseTree::Glob(_) => "*".to_string(),
                    syn::UseTree::Path(p) => format!("{}::...", ident_name(&p.ident)),
                    syn::UseTree::Group(_) => unreachable!(),
                };
                self.push(
                    "banned_macro",
                    format!("importing `{desc}` from `verus_builtin_macros` is forbidden"),
                );
            }
        }
    }
}

fn is_double_colon(trees: &[TokenTree], start: usize) -> bool {
    matches!(
        (trees.get(start), trees.get(start + 1)),
        (Some(TokenTree::Punct(p1)), Some(TokenTree::Punct(p2)))
            if p1.as_char() == ':' && p1.spacing() == Spacing::Joint && p2.as_char() == ':'
    )
}

fn split_top_level_commas(trees: &[TokenTree]) -> Vec<&[TokenTree]> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    for (idx, tt) in trees.iter().enumerate() {
        if matches!(tt, TokenTree::Punct(p) if p.as_char() == ',') {
            if start < idx {
                parts.push(&trees[start..idx]);
            }
            start = idx + 1;
        }
    }
    if start < trees.len() {
        parts.push(&trees[start..]);
    }
    parts
}

fn unwrap_callee(expr: &Expr) -> &Expr {
    match expr {
        Expr::Paren(p) => unwrap_callee(&p.expr),
        Expr::Group(g) => unwrap_callee(&g.expr),
        other => other,
    }
}

impl<'ast> Visit<'ast> for AstScanner {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        use proc_macro2::TokenTree;
        // Reconstruct the inner bracket token stream (preserving leading `::`)
        // so colon-paths, legacy lists, raw identifiers, and nested `cfg_attr(...)`
        // share one exact checking routine.
        match &attr.meta {
            syn::Meta::Path(p) => {
                let vec = path_to_tokens(p);
                self.scan_attr_token_slice(&vec, false, false);
            }
            syn::Meta::NameValue(nv) => {
                let mut vec = path_to_tokens(&nv.path);
                vec.push(TokenTree::Punct(proc_macro2::Punct::new(
                    '=',
                    Spacing::Alone,
                )));
                self.scan_attr_token_slice(&vec, false, false);
            }
            syn::Meta::List(list) => {
                let mut vec = path_to_tokens(&list.path);
                vec.push(TokenTree::Group(Group::new(
                    Delimiter::Parenthesis,
                    list.tokens.clone(),
                )));
                self.scan_attr_token_slice(&vec, false, false);
            }
        }
        visit::visit_attribute(self, attr);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(ExprPath { path, .. }) = unwrap_callee(&node.func) {
            self.check_path_escape(path, "call to");
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let name = ident_name(&node.method);
        if BANNED_PROOF_ESCAPES.contains(&name.as_str()) {
            self.push(
                "banned_proof_escape",
                format!("method call `.{name}(...)` is forbidden"),
            );
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        self.check_path_escape(&node.path, "path");
        visit::visit_expr_path(self, node);
    }

    fn visit_use_name(&mut self, node: &'ast UseName) {
        let name = ident_name(&node.ident);
        if name == "assume_specification" {
            self.push(
                "banned_verifier_attr",
                format!("importing `{name}` is forbidden"),
            );
        } else if BANNED_PROOF_ESCAPES.contains(&name.as_str()) {
            self.push(
                "banned_proof_escape",
                format!("importing `{name}` is forbidden"),
            );
        }
        if BANNED_ALIAS_CRATES.contains(&name.as_str())
            || BANNED_MACROS.contains(&name.as_str())
            || BANNED_USE_IMPORTS.contains(&name.as_str())
        {
            self.push("banned_macro", format!("importing `{name}` is forbidden"));
        }
        visit::visit_use_name(self, node);
    }

    fn visit_use_rename(&mut self, node: &'ast UseRename) {
        let name = ident_name(&node.ident);
        if name == "assume_specification" {
            self.push(
                "banned_verifier_attr",
                format!("renaming/importing `{name}` is forbidden"),
            );
        } else if BANNED_PROOF_ESCAPES.contains(&name.as_str()) {
            self.push(
                "banned_proof_escape",
                format!("renaming/importing `{name}` is forbidden"),
            );
        }
        if name == "verus" {
            self.push(
                "banned_macro",
                "renaming/importing `verus` macro is forbidden".to_string(),
            );
        }
        if BANNED_ALIAS_CRATES.contains(&name.as_str()) {
            self.push(
                "banned_macro",
                format!("aliasing crate `{name}` is forbidden"),
            );
        }
        if BANNED_MACROS.contains(&name.as_str()) || BANNED_USE_IMPORTS.contains(&name.as_str()) {
            self.push(
                "banned_macro",
                format!("renaming/importing `{name}` is forbidden"),
            );
        }
        visit::visit_use_rename(self, node);
    }

    fn visit_use_path(&mut self, node: &'ast UsePath) {
        let name = ident_name(&node.ident);
        if name == "assume_specification" {
            self.push(
                "banned_verifier_attr",
                format!("importing path segment `{name}` is forbidden"),
            );
        } else if BANNED_PROOF_ESCAPES.contains(&name.as_str()) {
            self.push(
                "banned_proof_escape",
                format!("importing path segment `{name}` is forbidden"),
            );
        }
        if name == "verus_builtin_macros" {
            self.check_verus_builtin_macros_tree(&node.tree);
        } else if BANNED_ALIAS_CRATES.contains(&name.as_str()) {
            self.push(
                "banned_macro",
                format!("importing from `{name}` is forbidden"),
            );
        }
        if BANNED_MACROS.contains(&name.as_str()) || BANNED_USE_IMPORTS.contains(&name.as_str()) {
            self.push(
                "banned_macro",
                format!("importing path segment `{name}` is forbidden"),
            );
        }
        visit::visit_use_path(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        let name = ident_name(&node.ident);
        if BANNED_ALIAS_CRATES.contains(&name.as_str()) {
            self.push(
                "banned_macro",
                format!("`extern crate {name}` is forbidden"),
            );
        }
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.push("banned_unsafe", "`unsafe` block is forbidden".to_string());
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if node.sig.unsafety.is_some() {
            self.push(
                "banned_unsafe",
                format!("`unsafe fn {}` is forbidden", node.sig.ident),
            );
        }
        self.push(
            "unverified_outer_item",
            format!(
                "function `{}` declared outside `verus! {{ ... }}` is forbidden",
                node.sig.ident
            ),
        );
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if node.sig.unsafety.is_some() {
            self.push(
                "banned_unsafe",
                format!("`unsafe fn {}` is forbidden", node.sig.ident),
            );
        }
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if node.sig.unsafety.is_some() {
            self.push(
                "banned_unsafe",
                format!("`unsafe fn {}` is forbidden", node.sig.ident),
            );
        }
        visit::visit_trait_item_fn(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if node.unsafety.is_some() {
            self.push("banned_unsafe", "`unsafe impl` is forbidden".to_string());
        }
        self.push(
            "unverified_outer_item",
            "`impl` block declared outside `verus! { ... }` is forbidden".to_string(),
        );
        visit::visit_item_impl(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        if node.unsafety.is_some() {
            self.push(
                "banned_unsafe",
                format!("`unsafe trait {}` is forbidden", node.ident),
            );
        }
        self.push(
            "unverified_outer_item",
            format!(
                "trait `{}` declared outside `verus! {{ ... }}` is forbidden",
                node.ident
            ),
        );
        visit::visit_item_trait(self, node);
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        self.push(
            "unverified_outer_item",
            format!(
                "const `{}` declared outside `verus! {{ ... }}` is forbidden",
                node.ident
            ),
        );
        visit::visit_item_const(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        self.push(
            "unverified_outer_item",
            format!(
                "static `{}` declared outside `verus! {{ ... }}` is forbidden",
                node.ident
            ),
        );
        visit::visit_item_static(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast syn::ItemForeignMod) {
        if node.unsafety.is_some() {
            self.push(
                "banned_unsafe",
                "`unsafe extern` block is forbidden".to_string(),
            );
        }
        self.push(
            "unverified_outer_item",
            "`extern` block declared outside `verus! { ... }` is forbidden".to_string(),
        );
        visit::visit_item_foreign_mod(self, node);
    }

    fn visit_type_bare_fn(&mut self, node: &'ast syn::TypeBareFn) {
        if node.unsafety.is_some() {
            self.push(
                "banned_unsafe",
                "`unsafe fn` pointer type is forbidden".to_string(),
            );
        }
        visit::visit_type_bare_fn(self, node);
    }

    fn visit_token_stream(&mut self, tokens: &'ast TokenStream) {
        // Covers every `syn::*::Verbatim` variant (items, impl/trait/foreign items,
        // expressions, patterns, types, bounds) as well as macro/meta token streams.
        self.scan_tokens(tokens.clone(), false);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        let first_name = mac.path.segments.first().map(|s| ident_name(&s.ident));
        let last_name = mac.path.segments.last().map(|s| ident_name(&s.ident));
        let is_exact_vbm_verus = mac.path.segments.len() == 2
            && first_name.as_deref() == Some("verus_builtin_macros")
            && last_name.as_deref() == Some("verus");
        if !is_exact_vbm_verus {
            for seg in &mac.path.segments {
                let name = ident_name(&seg.ident);
                if BANNED_ALIAS_CRATES.contains(&name.as_str()) {
                    let suffix = last_name.as_deref().unwrap_or("<unknown>");
                    self.push(
                        "banned_macro",
                        format!("`{name}::{suffix}!` macro invocation is forbidden"),
                    );
                }
            }
        }
        for seg in &mac.path.segments {
            let name = ident_name(&seg.ident);
            if BANNED_MACROS.contains(&name.as_str()) {
                self.push(
                    "banned_macro",
                    format!("`{name}!` macro invocation is forbidden"),
                );
            }
            if name == "assume_specification" {
                self.push(
                    "banned_verifier_attr",
                    format!("macro `{name}!` is forbidden"),
                );
            } else if BANNED_PROOF_ESCAPES.contains(&name.as_str()) {
                self.push(
                    "banned_proof_escape",
                    format!("macro `{name}!` is forbidden"),
                );
            }
        }
        visit::visit_macro(self, mac);
    }
}

fn quote_colons() -> [TokenTree; 2] {
    [
        TokenTree::Punct(proc_macro2::Punct::new(':', Spacing::Joint)),
        TokenTree::Punct(proc_macro2::Punct::new(':', Spacing::Alone)),
    ]
}

fn path_to_tokens(path: &syn::Path) -> Vec<TokenTree> {
    let mut out = Vec::new();
    if path.leading_colon.is_some() {
        out.extend(quote_colons());
    }
    for (idx, seg) in path.segments.iter().enumerate() {
        if idx > 0 {
            out.extend(quote_colons());
        }
        out.push(TokenTree::Ident(seg.ident.clone()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_rule(src: &str, rule: &str) -> bool {
        scan_source("test.rs", src).iter().any(|v| v.rule == rule)
    }

    #[test]
    fn clean_verus_source_passes_scan_even_with_comments_and_strings() {
        let src = r#"
use vstd::prelude::*;

// Never use admit(), assume(), unsafe, macro_rules!, include!, or #[verifier::external_body].
verus! {
    pub fn add_one(x: u32) -> (r: u32)
        requires x < u32::MAX,
        ensures r == x + 1,
    {
        let _note = "admit() assume() unsafe axiom fn macro_rules! #[verifier::external_body]";
        let admit_count: u32 = 0;
        let _ = admit_count;
        let mut i: u32 = 0;
        while i < 1
            invariant
                i <= 1,
                x < u32::MAX,
            decreases 1 - i,
        {
            i = i + 1;
        }
        x + 1
    }
}
"#;
        let violations = scan_source("lib.rs", src);
        assert!(
            violations.is_empty(),
            "unexpected violations: {violations:?}"
        );
    }

    #[test]
    fn unparseable_syntax_fails_closed() {
        assert!(has_rule("pub fn broken( { ", "unparseable_syntax"));
    }

    #[test]
    fn rejects_admit_and_assume_outer_and_inside_verus() {
        for snippet in [
            "fn f() { admit(); }",
            "fn f() { assume(false); }",
            "fn f() { verus_builtin::admit(); }",
            "fn f() { vstd::pervasive::admit(); }",
            "fn f() { builtin::admit(); }",
            "fn f() { builtin::assume(false); }",
            "fn f() { verus_builtin::assume(false); }",
            "fn f() { custom::mod_a::admit(); }",
            "fn f() { custom::mod_a::assume(false); }",
            "use vstd::pervasive::admit as cheat; fn f() { cheat(); }",
            "use vstd::pervasive::assume as cheat; fn f() { cheat(false); }",
            "fn f() { admit!(); }",
            "verus! { pub fn f() { admit(); } }",
            "verus! { pub fn f() { assume(false); } }",
            "verus! { pub fn f() { verus_builtin::admit(); } }",
            "verus! { pub fn f() { vstd::pervasive::admit(); } }",
            "verus! { pub fn f() { builtin::assume(false); } }",
            "verus! { pub fn f() { { { custom::admit::<u32>(); } } } }",
            "verus! { use vstd::pervasive::{admit as cheat}; pub fn f() { cheat(); } }",
        ] {
            assert!(
                has_rule(snippet, "banned_proof_escape"),
                "expected banned_proof_escape for: {snippet}"
            );
        }
    }

    #[test]
    fn rejects_all_bypass_attributes_modern_and_legacy() {
        let attrs = [
            "external",
            "external_body",
            "external_fn_specification",
            "external_type_specification",
            "external_trait_specification",
            "external_trait_extension",
            "external_derive",
            "assume_specification",
            "assume_termination",
            "assume_external_impl",
            "assume_compatibility_with_trait_spec",
            "trusted",
            "exec_allows_no_decreases_clause",
            "no_method_body",
            "internal",
        ];
        for attr in attrs {
            let modern_outer = format!("#[verifier::{attr}]\npub fn f() {{}}");
            let legacy_outer = format!("#[verifier({attr})]\npub fn f() {{}}");
            let modern_inner = format!("verus! {{ #[verifier::{attr}] pub fn f() {{}} }}");
            let legacy_inner = format!("verus! {{ #[verifier({attr})] pub fn f() {{}} }}");
            let cfg_attr_inner =
                format!("verus! {{ #[cfg_attr(all(), verifier::{attr})] pub fn f() {{}} }}");
            for case in [
                modern_outer,
                legacy_outer,
                modern_inner,
                legacy_inner,
                cfg_attr_inner,
            ] {
                assert!(
                    has_rule(&case, "banned_verifier_attr"),
                    "expected banned_verifier_attr for: {case}"
                );
            }
        }
        assert!(has_rule(
            "verus! { pub assume_specification[ foo::bar ]; }",
            "banned_verifier_attr"
        ));
    }

    #[test]
    fn rejects_extended_escapes_attrs_and_attr_rhs_macros() {
        for snippet in [
            "verus! { pub fn f() ensures false { proof { verus_builtin::assume_(false); } } }",
            "use verus_builtin::assume_ as sneak; verus! { pub fn f() { proof { sneak(false); } } }",
            "verus! { pub fn f() { proof { inline_air_stmt(\"(assert false)\"); } } }",
        ] {
            assert!(
                has_rule(snippet, "banned_proof_escape"),
                "expected banned_proof_escape for: {snippet}"
            );
        }

        for snippet in [
            "#[verifier::assume_termination] pub fn f() { loop {} }",
            "verus! { #[verifier::assume_termination] pub fn f() ensures false { loop {} } }",
            "#[verifier::external_trait_extension] trait T {}",
            "#[verifier::external_derive] struct S;",
            "#[verifier::assume_external_impl] impl S {}",
            "#[verifier::assume_compatibility_with_trait_spec] fn f() {}",
            "#[verifier::no_method_body] fn f() {}",
            "#[verus::internal(foo)] fn f() {}",
            "#[verus::trusted] fn f() {}",
            "verus! { #[verus::internal(foo)] pub fn f() {} }",
            "verus! { #[verus::trusted] pub fn f() {} }",
        ] {
            assert!(
                has_rule(snippet, "banned_verifier_attr"),
                "expected banned_verifier_attr for: {snippet}"
            );
        }

        for snippet in [
            "#[rustc_builtin_macro] pub fn f() {}",
            "#[link(name = \"c\")] extern \"C\" {}",
            "#[link_name = \"foo\"] fn f() {}",
            "#[export_name = \"foo\"] fn f() {}",
            "#[no_mangle] pub fn f() {}",
            "#[naked] pub fn f() {}",
            "verus! { #[no_mangle] pub fn f() {} }",
            "verus! { #[cfg_attr(all(), link_name = \"foo\")] pub fn f() {} }",
        ] {
            assert!(
                has_rule(snippet, "banned_rust_attr"),
                "expected banned_rust_attr for: {snippet}"
            );
        }

        for snippet in [
            "#[doc = include_str!(\"secret.txt\")] pub fn f() {}",
            "#[cfg_attr(all(), doc = include_str!(\"secret.txt\"))] pub fn f() {}",
            "verus! { #[doc = include_str!(\"secret.txt\")] pub fn f() ensures true {} }",
            "verus! { #[cfg_attr(all(), doc = include_str!(\"secret.txt\"))] pub fn f() ensures true {} }",
            "verus! { #[doc = include_bytes!(\"secret.bin\")] pub fn f() {} }",
            "verus! { pub fn f() { core::arch::asm!(\"nop\"); } }",
            "verus! { core::arch::global_asm!(\"nop\"); }",
            "verus! { pub fn f() { core::arch::naked_asm!(\"nop\"); } }",
        ] {
            assert!(
                has_rule(snippet, "banned_macro"),
                "expected banned_macro for: {snippet}"
            );
        }

        // Plain doc comments and string-literal doc attributes mentioning banned names stay allowed.
        let doc_attr_ok = r#"
/// admit() assume() assume_()
#[doc = "admit()"]
verus! {
    /// assume_termination() inside doc comment
    #[doc = "admit()"]
    pub fn clean(x: u32) -> (r: u32)
        ensures r == x,
    {
        x
    }
}
"#;
        let violations = scan_source("doc_attr.rs", doc_attr_ok);
        assert!(
            violations.is_empty(),
            "harmless doc attributes must pass: {violations:?}"
        );
    }

    #[test]
    fn rejects_axiom_fn_inside_verus_and_nested_groups() {
        assert!(has_rule(
            "verus! { pub axiom fn fake_axiom(x: int) ensures false; }",
            "banned_axiom_fn"
        ));
        assert!(has_rule(
            "custom_macro! { { axiom fn hidden(); } }",
            "banned_axiom_fn"
        ));
    }

    #[test]
    fn rejects_unsafe_in_all_forms_outer_and_inner() {
        for snippet in [
            "fn f() { unsafe {} }",
            "unsafe fn f() {}",
            "struct S; trait T {} unsafe impl T for S {}",
            "unsafe trait T {}",
            "unsafe extern \"C\" { fn ext(); }",
            "type F = unsafe fn();",
            "verus! { pub fn f() { unsafe { let _ = 1; } } }",
            "verus! { pub unsafe fn f() {} }",
            "verus! { unsafe impl Foo for Bar {} }",
            "verus! { unsafe trait Foo {} }",
        ] {
            assert!(
                has_rule(snippet, "banned_unsafe"),
                "expected banned_unsafe for: {snippet}"
            );
        }
    }

    #[test]
    fn rejects_macro_rules_include_and_path_attr() {
        for snippet in [
            "macro_rules! m { () => {}; }",
            "fn f() { include!(\"evil.rs\"); }",
            "const S: &str = include_str!(\"secret.txt\");",
            "const B: &[u8] = include_bytes!(\"secret.bin\");",
            "verus! { macro_rules! m { () => {}; } }",
            "verus! { fn f() { include!(\"evil.rs\"); } }",
            "verus! { const S: &str = include_str!(\"a.txt\"); }",
            "verus! { const B: &[u8] = include_bytes!(\"a.bin\"); }",
            "verus! { { std::include!(\"nested.rs\"); } }",
        ] {
            assert!(
                has_rule(snippet, "banned_macro"),
                "expected banned_macro for: {snippet}"
            );
        }
        for snippet in [
            "#[path = \"../other.rs\"] mod other;",
            "#![path = \"other.rs\"]",
            "#[::path = \"other.rs\"] mod other;",
            "#[r#path = \"other.rs\"] mod other;",
            "verus! { #[path = \"other.rs\"] mod other; }",
            "verus! { #[::path = \"other.rs\"] mod other; }",
            "verus! { #[r#path = \"other.rs\"] mod other; }",
        ] {
            assert!(
                has_rule(snippet, "banned_path_attr"),
                "expected banned_path_attr for: {snippet}"
            );
        }
    }

    #[test]
    fn rejects_parenthesized_raw_ident_and_alternate_path_bypasses() {
        for snippet in [
            "fn f() { (admit)(); }",
            "fn f() { ((assume))(false); }",
            "fn f() { r#admit(); }",
            "fn f() { let g = admit; g(); }",
            "verus! { pub fn f() ensures false { proof { (admit)(); } } }",
            "verus! { pub fn f() ensures false { proof { ((assume))(false); } } }",
            "verus! { pub fn f() ensures false { proof { r#admit(); } } }",
            "verus! { pub fn f() ensures false { let g = admit; g(); } }",
            "verus! { pub fn f() ensures false { proof { vstd::pervasive::r#assume(false); } } }",
        ] {
            assert!(
                has_rule(snippet, "banned_proof_escape"),
                "expected banned_proof_escape for: {snippet}"
            );
        }

        for snippet in [
            "#[verifier::r#external_body] pub fn f() {}",
            "#[r#verifier::external_body] pub fn f() {}",
            "#[r#cfg_attr(all(), verifier::external_body)] pub fn f() {}",
            "#[::cfg_attr(all(), verifier::external_body)] pub fn f() {}",
            "#[verus_builtin::external_body] pub fn f() {}",
            "#[builtin::external_body] pub fn f() {}",
            "#[::verifier::trusted] pub fn f() {}",
            "verus! { #[verifier::r#external_body] pub fn f() ensures false {} }",
            "verus! { #[r#cfg_attr(all(), verifier::external_body)] pub fn f() ensures false {} }",
            "verus! { #[::cfg_attr(all(), verifier::external_body)] pub fn f() ensures false {} }",
            "verus! { #[verus_builtin::external_body] pub fn f() ensures false {} }",
            "verus! { #[builtin::external_body] pub fn f() ensures false {} }",
            "verus! { #[::verifier::trusted] pub fn f() ensures false {} }",
        ] {
            assert!(
                has_rule(snippet, "banned_verifier_attr"),
                "expected banned_verifier_attr for: {snippet}"
            );
        }

        // Doc comments mentioning banned names are string literals, not idents.
        let doc_ok = r#"
/// Never invoke admit(), assume(), or #[verifier::external_body].
verus! {
    /// Also safe inside verus! doc comments: admit, assume, assume_specification.
    pub fn ok(x: u32) -> (r: u32)
        ensures r == x,
    {
        x
    }
}
"#;
        let violations = scan_source("doc.rs", doc_ok);
        assert!(
            violations.is_empty(),
            "doc comments should not trigger scanner: {violations:?}"
        );
    }

    #[test]
    fn rejects_decl_macro_feature_and_verbatim_bodies() {
        for snippet in [
            "#![feature(decl_macro)]\nmacro cheat() { admit() }",
            "#![feature(decl_macro)]\nmacro smuggle() { include!(\"secret.rs\") }",
            "#![feature(decl_macro)]\nmacro bad() { unsafe { let _ = 1; } }",
            "#[feature(decl_macro)]\nfn f() {}",
            "#[::feature(decl_macro)]\nfn f() {}",
            "#[r#feature(decl_macro)]\nfn f() {}",
            "verus! { #![feature(decl_macro)] macro cheat() { admit() } }",
            "#[cfg_attr(all(), feature(decl_macro))]\nfn f() {}",
        ] {
            let v = scan_source("decl.rs", snippet);
            assert!(
                v.iter().any(|x| x.rule == "banned_feature_attr"),
                "expected banned_feature_attr for {snippet}: {v:?}"
            );
        }

        // Declarative macro 2.0 items are parsed into Item::Verbatim by syn;
        // verify verbatim scanning catches macro, admit, include, and unsafe.
        assert!(has_rule("macro cheat() { admit() }", "banned_macro"));
        assert!(has_rule("macro cheat() { admit() }", "banned_proof_escape"));
        assert!(has_rule(
            "macro smuggle() { include!(\"x.rs\") }",
            "banned_macro"
        ));
        assert!(has_rule(
            "macro bad() { unsafe { let _ = 1; } }",
            "banned_unsafe"
        ));
    }

    #[test]
    fn rejects_use_aliases_and_bare_paths_for_banned_macros() {
        for snippet in [
            "use core::include as my_inc;",
            "use std::include_str as grab;",
            "use core::include_bytes;",
            "use core::{include as my_inc};",
            "verus! { use core::include as my_inc; }",
            "verus! { use core::include_str as grab; }",
            "verus! { use core::include_bytes; }",
            "fn f() { let _ = core::include; }",
            "verus! { fn f() { let _ = core::include_str; } }",
        ] {
            assert!(
                has_rule(snippet, "banned_macro"),
                "expected banned_macro for: {snippet}"
            );
        }
    }

    #[test]
    fn rejects_cfg_attributes_outer_and_inner() {
        for snippet in [
            "#[cfg(not(verus_keep_ghost))] pub fn f() {}",
            "#[cfg(false)] pub fn f() {}",
            "#![cfg(not(verus_keep_ghost))]",
            "#[r#cfg(false)] pub fn f() {}",
            "#[::cfg(false)] pub fn f() {}",
            "#[cfg_attr(all(), cfg(false))] pub fn f() {}",
            "#[cfg_attr(not(verus_keep_ghost), allow(dead_code))] pub fn f() {}",
            "#[r#cfg_attr(not(verus_keep_ghost), allow(dead_code))] pub fn f() {}",
            "#[::cfg_attr(not(verus_keep_ghost), allow(dead_code))] pub fn f() {}",
            "#![cfg_attr(not(verus_keep_ghost), allow(dead_code))]",
            "verus! { #[cfg(not(verus_keep_ghost))] pub fn f() {} }",
            "verus! { #[cfg(false)] pub fn f() {} }",
            "verus! { #[r#cfg(false)] pub fn f() {} }",
            "verus! { #[::cfg(false)] pub fn f() {} }",
            "verus! { #[cfg_attr(not(verus_keep_ghost), allow(dead_code))] pub fn f() {} }",
        ] {
            assert!(
                has_rule(snippet, "banned_cfg_attr"),
                "expected banned_cfg_attr for: {snippet}"
            );
        }

        for snippet in [
            "fn f() -> bool { cfg!(verus_keep_ghost) }",
            "fn f() -> bool { core::cfg!(verus_keep_ghost) }",
            "fn f() -> bool { std::cfg!(verus_keep_ghost) }",
            "use core::cfg as c; fn f() -> bool { c!(verus_keep_ghost) }",
            "verus! { pub fn f(x: u32) -> u32 { if cfg!(verus_keep_ghost) { x } else { x + 1 } } }",
            "verus! { pub fn f(x: u32) -> u32 { if core::cfg!(verus_keep_ghost) { x } else { x + 1 } } }",
            "verus! { use core::cfg as c; pub fn f() -> bool { c!(verus_keep_ghost) } }",
            "verus_builtin_macros::verus_keep_ghost! { pub fn f() {} }",
            "verus_builtin_macros::verus_erase_ghost! { pub fn f() {} }",
            "verus_builtin_macros::verus_keep_ghost_body! { pub fn f() {} }",
            "fn f() { verus_builtin_macros::verus_exec_expr_erase_ghost!(1); }",
            "fn f() { verus_builtin_macros::verus_exec_expr_keep_ghost!(1); }",
            "use vstd::prelude::verus as v; v! { pub fn f() {} }",
            "use verus_builtin_macros::verus as v; v! { pub fn f() {} }",
            "verus! { use vstd::prelude::verus as v; }",
            "fn f() -> Option<&'static str> { option_env!(\"VERUS_Z3_PATH\") }",
            "fn f() -> Option<&'static str> { core::option_env!(\"CARGO_PKG_NAME\") }",
            "use core::option_env as oe; fn f() -> Option<&'static str> { oe!(\"CARGO_PKG_NAME\") }",
            "fn f() -> &'static str { env!(\"VERUS_Z3_PATH\") }",
            "fn f() -> &'static str { file!() }",
            "fn f() -> &'static str { module_path!() }",
            "fn f(x: u32) -> u32 { cfg_select! { verus_only => { x } _ => { x + 1 } } }",
            "fn f(x: u32) -> u32 { cfg_select! { debug_assertions => { x } _ => { x + 1 } } }",
            "fn f(x: u32) -> u32 { cfg_select! { not(feature = \"prod\") => { x } _ => { x + 1 } } }",
            "fn f(x: u32) -> u32 { core::cfg_select! { debug_assertions => { x } _ => { x + 1 } } }",
            "use core::cfg_select as cs; fn f(x: u32) -> u32 { cs! { debug_assertions => { x } _ => { x + 1 } } }",
            "fn f(x: u32) -> u32 { cfg_match! { debug_assertions => { x } _ => { x + 1 } } }",
            "fn f(x: u32) -> u32 { let mut y = 0; debug_assert!({ y = x; true }); y }",
            "fn f(x: u32) -> u32 { let mut y = 0; debug_assert_eq!({ y = x; y }, x); y }",
            "fn f(x: u32) -> u32 { let mut y = 0; debug_assert_ne!({ y = x; y }, x + 1); y }",
            "verus_builtin_macros::verus_exec_expr! { 1 }",
            "verus_builtin_macros::verus_proof_expr! { 1 }",
            "verus_builtin_macros::verus_proof_macro_exprs! { 1 }",
            "verus_builtin_macros::verus_proof_macro_explicit_triggers! { 1 }",
            "verus_! { pub fn f() {} }",
            "use verus_builtin_macros as m; m::verus_exec_expr! { 1 }",
            "use verus_builtin as vb; fn f() { vb::admit(); }",
            "use builtin as b; fn f() { b::assume(false); }",
            "use verus_builtin_macros::*; fn f() {}",
            "use verus_builtin_macros::verus_exec_expr; fn f() {}",
            "use verus_builtin_macros::{verus, custom_helper}; fn f() {}",
            "use verus_builtin_macros; fn f() {}",
            "verus! { use verus_builtin_macros as m; }",
            "verus! { use verus_builtin as vb; }",
            "verus! { use builtin as b; }",
            "verus! { use verus_builtin_macros::*; }",
            "verus! { use verus_builtin_macros::{verus, custom_helper}; }",
            "verus! { use verus_builtin_macros; }",
        ] {
            assert!(
                has_rule(snippet, "banned_macro"),
                "expected banned_macro for: {snippet}"
            );
        }

        for snippet in [
            "impl S { #[verus_builtin_macros::verus_spec(requires false, ensures false)] pub fn target() {} }",
            "#[verus_spec(requires false, ensures false)] pub fn target() {}",
            "#[verus_verify] pub fn target() {}",
            "#[verus_verify_core] pub fn target() {}",
            "#[verus_builtin_macros::custom_attr] pub fn target() {}",
        ] {
            assert!(
                has_rule(snippet, "banned_verifier_attr"),
                "expected banned_verifier_attr for: {snippet}"
            );
        }

        // Standard prelude and direct verus imports remain permitted.
        for ok_src in [
            "use vstd::prelude::*;\nverus! { pub fn ok(x: u32) -> (r: u32) ensures r == x { x } }\n",
            "use vstd::prelude::verus;\nverus! { pub fn ok(x: u32) -> (r: u32) ensures r == x { x } }\n",
            "use verus_builtin_macros::verus;\nverus! { pub fn ok(x: u32) -> (r: u32) ensures r == x { x } }\n",
        ] {
            let v = scan_source("ok.rs", ok_src);
            assert!(
                v.is_empty(),
                "expected clean scan for {ok_src:?}, got: {v:?}"
            );
        }
    }

    #[test]
    fn rejects_unverified_outer_items_and_extern_crate_aliases() {
        for snippet in [
            "pub fn make_bad() -> u32 { 42 }",
            "pub mod helper { pub fn overflow(x: u32) -> u32 { x + u32::MAX } }",
            "struct S; impl S { pub fn new() -> S { S } }",
            "pub trait T { fn f(&self); }",
            "pub const BAD: u32 = 42;",
            "pub static BAD: u32 = 42;",
            "extern \"C\" { fn ext(); }",
        ] {
            assert!(
                has_rule(snippet, "unverified_outer_item"),
                "expected unverified_outer_item for: {snippet}"
            );
        }

        for snippet in [
            "extern crate verus_builtin_macros as m;",
            "extern crate verus_builtin_macros;",
            "extern crate verus_builtin as vb;",
            "extern crate builtin as b;",
            "verus! { extern crate verus_builtin_macros as m; }",
            "verus! { extern crate verus_builtin as vb; }",
            "verus! { extern crate builtin as b; }",
        ] {
            assert!(
                has_rule(snippet, "banned_macro"),
                "expected banned_macro for: {snippet}"
            );
        }

        for snippet in [
            "#[verus_enum_synthesize] pub enum E { A }",
            "#[m::verus_enum_synthesize] pub enum E { A }",
            "verus! { #[verus_enum_synthesize] pub enum E { A } }",
        ] {
            assert!(
                has_rule(snippet, "banned_verifier_attr"),
                "expected banned_verifier_attr for: {snippet}"
            );
        }
    }

    #[test]
    fn rejects_derive_inside_verus_automatically_derived_and_state_machines_macros() {
        for snippet in [
            "verus! { #[derive(Default)] pub struct Bad { x: u32 } }",
            "verus! { #[derive(Default)] pub struct Bad(u32); }",
            "verus! { #[core::prelude::v1::derive(Default)] pub struct Bad { x: u32 } }",
            "verus! { #[std::prelude::v1::derive(Default)] pub struct Bad { x: u32 } }",
            "verus! { #[r#derive(Default)] pub struct Bad { x: u32 } }",
            "#[automatically_derived] impl Default for Bad { fn default() -> Self { Bad } }",
            "verus! { #[automatically_derived] impl Default for Bad { fn default() -> Self { Bad } } }",
        ] {
            assert!(
                has_rule(snippet, "banned_rust_attr"),
                "expected banned_rust_attr for: {snippet}"
            );
        }

        for snippet in [
            "extern crate verus_state_machines_macros as sm;",
            "extern crate verus_state_machines_macros;",
            "use verus_state_machines_macros as sm;",
            "use verus_state_machines_macros::state_machine;",
            "use verus_state_machines_macros::*;",
            "use verus_builtin::*;",
            "use verus_builtin::admit;",
            "use builtin::*;",
            "verus_state_machines_macros::state_machine! { X {} }",
            "verus! { extern crate verus_state_machines_macros as sm; }",
            "verus! { use verus_state_machines_macros::state_machine; }",
            "verus! { use verus_builtin::*; }",
            "verus! { use builtin::*; }",
            "use core::prelude::v1::derive as my_d;",
            "use std::prelude::v1::derive as my_d;",
            "use core::prelude::rust_2021::derive as my_d;",
            "use core::prelude::v1::derive;",
            "use core::prelude::v1::derive_const as dc;",
            "use core::prelude::v1::cfg_attr as ca;",
            "use core::prelude::v1::test as t;",
            "use core::prelude::v1::bench as b;",
            "use core::prelude::v1::global_allocator as ga;",
            "verus! { use core::prelude::v1::derive as my_d; }",
            "verus! { use std::prelude::v1::derive as my_d; }",
            "verus! { use core::prelude::rust_2021::{derive as my_d}; }",
            "verus! { use core::prelude::v1::derive; }",
        ] {
            assert!(
                has_rule(snippet, "banned_macro"),
                "expected banned_macro for: {snippet}"
            );
        }

        for snippet in [
            "verus! { #[my_d(Default)] pub struct Bad { x: u32 } }",
            "verus! { #[::my_d(Default)] pub struct Bad { x: u32 } }",
            "verus! { #[unknown_attr] pub fn f() {} }",
            "verus! { #[r#unknown_attr] pub fn f() {} }",
            "verus! { #[core::prelude::v1::derive(Default)] pub struct Bad { x: u32 } }",
        ] {
            assert!(
                has_rule(snippet, "unrecognized_verus_attr"),
                "expected unrecognized_verus_attr for: {snippet}"
            );
        }

        for snippet in [
            "#[test] pub fn f() {}",
            "#[bench] pub fn f() {}",
            "#[global_allocator] pub static A: () = ();",
            "#[derive_const(Default)] pub struct S;",
            "verus! { #[test] pub fn f() {} }",
            "verus! { #[bench] pub fn f() {} }",
            "verus! { #[global_allocator] pub static A: () = (); }",
            "verus! { #[derive_const(Default)] pub struct S; }",
        ] {
            assert!(
                has_rule(snippet, "banned_rust_attr"),
                "expected banned_rust_attr for: {snippet}"
            );
        }

        // Safe allowlisted attributes inside verus! continue to pass.
        let safe_attrs_src = r#"
use vstd::prelude::*;
verus! {
    #[allow(dead_code)]
    #[must_use]
    #[inline(always)]
    #[repr(C)]
    pub struct OkStruct {
        pub x: u32,
    }
    impl OkStruct {
        #[verifier::type_invariant]
        spec fn inv(self) -> bool { self.x < 10 }
    }
    #[doc = "safe doc string"]
    pub fn ok(x: u32) -> (r: u32)
        requires x < 10,
        ensures r == x,
    {
        assert(forall|k: int| #[trigger] (k + 0) == k);
        x
    }
}
"#;
        let violations = scan_source("safe_attrs.rs", safe_attrs_src);
        assert!(
            violations.is_empty(),
            "allowlisted attributes inside verus! must pass: {violations:?}"
        );
    }

    #[test]
    fn rejects_banned_macros_in_attribute_parens_and_legacy_verifier_attrs() {
        for snippet in [
            "verus! { #[verifier::custom_err(include_str!(\"secret\"))] pub fn f() {} }",
            "verus! { #[doc(include!(\"secret\"))] pub fn f() {} }",
            "verus! { #[verifier(custom_err = include_str!(\"secret\"))] pub fn f() {} }",
            "verus! { #[verifier(custom_err(include_str!(\"secret\")))] pub fn f() {} }",
            "#[verifier::custom_err(include_str!(\"secret\"))] pub fn f() {}",
            "#[doc(include!(\"secret\"))] pub fn f() {}",
        ] {
            assert!(
                has_rule(snippet, "banned_macro"),
                "expected banned_macro for: {snippet}"
            );
        }

        assert!(has_rule(
            "verus! { #[verifier(no_mangle)] pub fn f() {} }",
            "banned_rust_attr"
        ));
        assert!(has_rule(
            "verus! { #[verifier(verus_builtin_macros::external)] pub fn f() {} }",
            "banned_verifier_attr"
        ));

        let benign = r#"
use vstd::prelude::*;
verus! {
    pub fn ok(x: u32) -> (r: u32)
        requires x < 10,
        ensures r == x,
    {
        x
    }
}
"#;
        assert!(scan_source("benign.rs", benign).is_empty());
    }
}
