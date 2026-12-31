// SPDX-License-Identifier: Apache-2.0
//! Compare whole file versions so hunk boundaries and formatting do not
//! determine which function an attribute belongs to.

use std::collections::BTreeMap;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::ext::IdentExt;
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, Item, ItemFn, ItemMacro, ItemMod, Meta};

const MAX_NESTING_DEPTH: usize = 64;

/// Limit on the tokens with which a parser can recurse without a delimiter.
pub(super) const MAX_PARSER_STEPS: usize = 8192;

fn token_tree_exceeds_depth(tokens: TokenStream, max_depth: usize) -> bool {
    tokens.into_iter().any(|token| match token {
        TokenTree::Group(group) => {
            max_depth == 0 || token_tree_exceeds_depth(group.stream(), max_depth - 1)
        }
        _ => false,
    })
}

// Between delimiters, syn descends only after an operator or a keyword. Any
// punctuation can be an operator, and a name directly after another name or a
// group implies a keyword. Adjacent groups are chained calls. A comma or the
// `#` of an attribute descends only along with one of these. A semicolon ends
// every construct begun in its group, but not the ones around it.
fn parser_steps_exceed(tokens: TokenStream, outer: usize) -> bool {
    let mut steps = outer;
    let (mut after_name, mut after_group) = (false, false);
    for token in tokens {
        let (name, group) = match &token {
            TokenTree::Ident(_) => (true, false),
            TokenTree::Group(_) => (false, true),
            _ => (false, false),
        };
        match token {
            TokenTree::Punct(p) => match p.as_char() {
                ';' => steps = outer,
                ',' | '#' => {}
                _ => steps += 1,
            },
            TokenTree::Ident(_) => steps += usize::from(after_name || after_group),
            TokenTree::Group(group) => {
                steps += usize::from(after_group);
                if parser_steps_exceed(group.stream(), steps) {
                    return true;
                }
            }
            TokenTree::Literal(_) => {}
        }
        if steps > MAX_PARSER_STEPS {
            return true;
        }
        (after_name, after_group) = (name, group);
    }
    false
}

/// Whether tokens are too deep for the recursive parser. The lexer itself
/// does not recurse, so this has to be checked before anything else.
fn exceeds_limits(tokens: TokenStream) -> bool {
    token_tree_exceeds_depth(tokens.clone(), MAX_NESTING_DEPTH) || parser_steps_exceed(tokens, 0)
}

pub(super) fn source_exceeds_limits(source: &str) -> bool {
    // Source that is not even a sequence of tokens never reaches the parser.
    source.parse().is_ok_and(exceeds_limits)
}

// Only direct literals in comparisons and output are data. Inspect nested
// calls separately so command arguments in the same assertion still count.
fn mask_text_literals(tokens: TokenStream, source: &mut String, data: bool) {
    let tokens: Vec<_> = tokens.into_iter().collect();
    for (i, token) in tokens.iter().enumerate() {
        match token {
            TokenTree::Literal(literal) if data => {
                // Keep byte offsets valid for subsequent literals.
                let range = literal.span().byte_range();
                let masked = source[range.clone()].replace("--skip", "      ");
                source.replace_range(range, &masked);
            }
            TokenTree::Group(group) => {
                let data = match &tokens[..i] {
                    [.., TokenTree::Punct(p), TokenTree::Ident(name)] if p.as_char() == '.' => {
                        matches!(
                            name.to_string().as_str(),
                            "contains" | "starts_with" | "ends_with" | "find"
                        )
                    }
                    [.., TokenTree::Ident(name), TokenTree::Punct(p)] if p.as_char() == '!' => {
                        matches!(
                            name.to_string().as_str(),
                            "assert_eq" | "assert_ne" | "print" | "println" | "eprintln"
                        )
                    }
                    _ => false,
                };
                mask_text_literals(group.stream(), source, data);
            }
            _ => {}
        }
    }
}

fn is_pure_doc_attribute(line: &str) -> Option<bool> {
    let line = line.trim();
    if !line.starts_with("#[doc") || !line.ends_with(']') {
        return Some(false);
    }
    let Ok(tokens) = line.parse::<TokenStream>() else {
        return Some(false);
    };
    if exceeds_limits(tokens.clone()) {
        return None;
    }
    // Let Rust's token parser match brackets through strings and nested groups.
    // Check the closing span too, since parsing discards trailing comments.
    Some(Attribute::parse_outer.parse2(tokens).is_ok_and(|attrs| {
        attrs.len() == 1
            && attrs[0].path().is_ident("doc")
            && attrs[0].bracket_token.span.close().byte_range().end == line.len()
    }))
}

pub(super) fn added_skip(key: &str, before: &str, after: &str) -> bool {
    if !after.contains("--skip") || key.ends_with(".md") || key.ends_with(".rst") {
        return false;
    }
    let prepare = |source: &str| {
        let mut text = source.to_owned();
        if key.ends_with(".rs") && let Ok(tokens) = source.parse::<TokenStream>() {
            if exceeds_limits(tokens.clone()) {
                return None;
            }
            mask_text_literals(tokens, &mut text, false);
        }
        Some(text)
    };
    let (Some(before), Some(after)) = (prepare(before), prepare(after)) else {
        return true;
    };
    let slash_comments = matches!(
        key.rsplit_once('.').map(|(_, ext)| ext),
        Some(
            "rs" | "c" | "h" | "cc" | "cpp" | "hpp" | "cs" | "go" | "java" | "kt" | "swift"
                | "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx"
        )
    );
    let has_option = |line: &str| {
        let line = line.trim_start();
        if (slash_comments && line.starts_with("//"))
            || (line.starts_with("# ") && !key.ends_with(".rs"))
            || is_pure_doc_attribute(line)?
        {
            return Some(false);
        }
        // Match the whole option next to any punctuation, without matching
        // longer option names. An escape such as \n leaves its letter behind.
        let mut words = line.split(|c: char| !c.is_alphanumeric() && !matches!(c, '-' | '_'));
        Some(words.any(|word| word.trim_start_matches(['n', 'r', 't']) == "--skip"))
    };
    let mut existing = BTreeMap::<_, usize>::new();
    for (text, adding) in [(&before, false), (&after, true)] {
        for line in text.lines() {
            match has_option(line) {
                None => return true,
                Some(false) => continue,
                Some(true) => {}
            }
            let count = existing.entry(line).or_default();
            if !adding {
                *count += 1;
            } else if *count == 0 {
                return true;
            } else {
                *count -= 1;
            }
        }
    }
    false
}

/// Inspect parsed Cargo tables so quoting, dotted keys and inline targets
/// have the same meaning. A target can change while its flag stays in place.
pub(super) fn disables_tests(after: &str) -> bool {
    fn too_deep(value: &toml::Value, remaining: usize) -> bool {
        match value {
            toml::Value::Array(items) => {
                remaining == 0 || items.iter().any(|v| too_deep(v, remaining - 1))
            }
            toml::Value::Table(table) => {
                remaining == 0 || table.values().any(|v| too_deep(v, remaining - 1))
            }
            _ => false,
        }
    }

    fn disabled(table: &toml::Table) -> bool {
        ["autotests", "test", "harness", "doctest"]
            .iter()
            .any(|key| table.get(*key).and_then(toml::Value::as_bool) == Some(false))
    }

    fn requires_features(table: &toml::Table) -> bool {
        match table.get("required-features") {
            None => false,
            Some(toml::Value::Array(features)) => !features.is_empty(),
            Some(_) => true, // Invalid target setting needs review.
        }
    }

    // Each level of a TOML value needs one of these, including dotted keys.
    if after.matches(['.', '[', '{']).count() > MAX_PARSER_STEPS {
        return true;
    }
    let Ok(manifest) = toml::from_str::<toml::Table>(after) else {
        // A manifest we cannot interpret needs review.
        return true;
    };
    manifest.values().any(|v| too_deep(v, MAX_NESTING_DEPTH))
        || disabled(&manifest)
        || ["package", "project", "lib", "bin", "test", "bench", "example"]
            .into_iter()
            .any(|key| {
                let needs_review = |table: &toml::Table| {
                    disabled(table) || (matches!(key, "lib" | "test") && requires_features(table))
                };
                match manifest.get(key) {
                    Some(toml::Value::Table(table)) => needs_review(table),
                    Some(toml::Value::Array(targets)) => targets
                        .iter()
                        .filter_map(toml::Value::as_table)
                        .any(needs_review),
                    _ => false,
                }
            })
}

/// Whether a file other than `build.rs` can select or supply the code of a build
/// script. Shared code is known by its name or by the Cargo directives it prints.
pub(super) fn build_input(key: &str, before: &str, after: &str) -> bool {
    let (directory, name) = key.rsplit_once('/').unwrap_or(("", key));
    if name == "cargo.toml" {
        // The section of a key can change without its line, so any version counts.
        return before.lines().chain(after.lines()).any(|line| {
            let line = line.replace(['"', '\'', ' ', '\t'], "");
            // An escape in a quoted key can spell any name.
            ["build=", "\\u", "\\U", "\\x"]
                .iter()
                .any(|s| line.contains(s))
        });
    }
    let module = directory.split('/').any(|d| d == "src" || d == "tests");
    name.ends_with(".rs")
        && ((name.starts_with("build") && !module)
            || [before, after].iter().any(|text| {
                ["cargo:rustc-", "cargo:rerun-if-", "cargo::"]
                    .iter()
                    .any(|directive| text.contains(directive))
            }))
}

/// Each test has the restrictions of its enclosing items as well as its own.
/// An external module stands for the tests in its file, under a `mod` suffix.
/// A macro invocation stands for the tests it can generate, under a `call `
/// prefix. The scope of a body, where rustc collects no tests, ends with `()`.
#[derive(Default)]
struct Inventory {
    depth: usize,
    too_deep: bool,
    scope: Vec<String>,
    guards: Vec<String>,
    body: Vec<String>,
    tests: BTreeMap<Vec<String>, Vec<Vec<String>>>,
}

impl Inventory {
    fn parse(source: &str, rust: bool) -> Option<Self> {
        let mut inventory = Self::default();
        // include! accepts arbitrary filenames. Inspect complete Rust items
        // on either side of a change, even without a Rust file extension.
        let source = source.strip_prefix('\u{feff}').unwrap_or(source);
        // syn can discard a shebang even when it isn't valid Rust tokens.
        if source_exceeds_limits(source)
            || (source.starts_with("#!")
                && source
                    .split_once('\n')
                    .is_some_and(|(_, body)| source_exceeds_limits(body)))
        {
            return None;
        }
        match syn::parse_file(source) {
            Ok(file) => inventory.visit_file(&file),
            Err(_) if rust => return None,
            Err(_) => {}
        }
        (!inventory.too_deep).then_some(inventory)
    }

    // Delimiter depth does not include nested operators, types or patterns.
    fn nested<T: Default>(&mut self, visit: impl FnOnce(&mut Self) -> T) -> T {
        if self.too_deep || self.depth == MAX_NESTING_DEPTH {
            self.too_deep = true;
            return T::default();
        }
        self.depth += 1;
        let result = visit(self);
        self.depth -= 1;
        result
    }

    fn record(&mut self, name: String, guards: Vec<String>) {
        let mut key = self.scope.clone();
        key.push(name);
        self.tests.entry(key).or_default().push(guards);
    }

    // Macro definitions can wrap items in multiple groups. For groups with
    // parameters that are not Rust items yet, inspect literal attributes.
    // Literal strings and comments never become attributes here.
    fn visit_tokens(&mut self, tokens: TokenStream) {
        self.nested(|this| this.inspect_tokens(tokens));
    }

    fn inspect_tokens(&mut self, tokens: TokenStream) {
        if let Ok(items) = syn::parse2::<syn::File>(tokens.clone()) {
            self.visit_file(&items);
            return;
        }
        let depth = self.guards.len();
        let mut attribute = false;
        let mut test = false;
        let mut named = false;
        let mut name = String::new();
        for token in tokens {
            let mut end = false;
            match token {
                TokenTree::Punct(p) if p.as_char() == '#' => {
                    attribute = true;
                    continue;
                }
                TokenTree::Punct(p) if attribute && p.as_char() == '!' => continue,
                TokenTree::Group(group) if attribute && group.delimiter() == Delimiter::Bracket => {
                    let (path, args) = describe_tokens(group.stream());
                    test |= self.declares_test(&path, &args, false);
                    let guard = self.restriction(&path, &args);
                    self.guards.extend(guard);
                }
                TokenTree::Group(group) => {
                    self.visit_tokens(group.stream());
                    named = true;
                    end = group.delimiter() == Delimiter::Brace;
                }
                TokenTree::Punct(p) => end = matches!(p.as_char(), ',' | ';'),
                token if !named => name = token.to_string(),
                _ => {}
            }
            attribute = false;
            if end {
                self.end_tokens(depth, test, std::mem::take(&mut name));
                (test, named) = (false, false);
            }
        }
        self.end_tokens(depth, test, name);
    }

    // The expansion is unknown, so keep exclusions even without a test.
    fn end_tokens(&mut self, depth: usize, test: bool, name: String) {
        if test || self.guards[depth..].iter().any(|guard| excludes(guard)) {
            self.record(name, self.guards.clone());
        }
        self.guards.truncate(depth);
    }
}

fn describe(meta: &Meta) -> (String, String) {
    let args = match meta {
        Meta::List(list) => list.tokens.to_string(),
        _ => String::new(),
    };
    let name = &meta.path().segments.last().unwrap().ident;
    // Raw and ordinary spellings refer to the same Rust attribute.
    (name.unraw().to_string(), args)
}

/// Macro parameters make an attribute invalid as `Meta`. A name that is itself
/// a parameter is reported as `$`.
fn describe_tokens(tokens: TokenStream) -> (String, String) {
    let mut name = String::new();
    for token in tokens {
        match token {
            TokenTree::Ident(ident) => name = ident.unraw().to_string(),
            TokenTree::Punct(p) if p.as_char() == ':' => {}
            TokenTree::Punct(p) if p.as_char() == '$' => return ("$".to_owned(), String::new()),
            TokenTree::Group(group) => return (name, group.stream().to_string()),
            _ => break,
        }
    }
    (name, String::new())
}

impl Inventory {
    fn declares_test(&mut self, name: &str, args: &str, conditional_only: bool) -> bool {
        if name == "cfg_attr" {
            return Punctuated::<Meta, syn::Token![,]>::parse_terminated
                .parse_str(args)
                .is_ok_and(|items| {
                    // Only cfg(test) is guaranteed. Keep looking for a condition
                    // inside it, even when several cfg_attr levels are nested.
                    let guaranteed =
                        matches!(items.first(), Some(Meta::Path(p)) if p.is_ident("test"));
                    items.iter().skip(1).any(|meta| {
                        let (name, args) = describe(meta);
                        self.nested(|this| {
                            this.declares_test(&name, &args, conditional_only && guaranteed)
                        })
                    })
                });
        }
        // Includes test attributes of other crates, such as `tokio::test`.
        !conditional_only && name.contains("test")
    }

    fn restriction(&mut self, name: &str, args: &str) -> Option<String> {
        let args: String = args.split_whitespace().collect();
        match name {
            "ignore" | "$" => Some(name.to_owned()),
            "cfg" => Some(format!("cfg:{args}")),
            "cfg_attr" => {
                let restricted = ["ignore", "cfg(", "$"].iter().any(|s| args.contains(s));
                let conditional_test = self.declares_test(name, &args, true);
                (restricted || conditional_test).then(|| format!("cfg_attr:{args}"))
            }
            _ => None,
        }
    }

    fn attribute_restriction(&mut self, attr: &Attribute) -> Option<String> {
        let (name, args) = describe(&attr.meta);
        self.restriction(&name, &args)
    }

    fn push_restrictions(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            if let Some(guard) = self.attribute_restriction(attr) {
                self.guards.push(guard);
            }
        }
    }
}

// A path on an inline module also selects the directory of its children.
fn module_path(attr: &Attribute) -> Option<String> {
    let (name, args) = describe(&attr.meta);
    match name.as_str() {
        "path" => {
            let value = &attr.meta.require_name_value().ok()?.value;
            if let Expr::Lit(expr) = value
                && let syn::Lit::Str(path) = &expr.lit
            {
                return Some(format!("path:{}", path.value()));
            }
            None
        }
        // Keep the condition with the path, without evaluating features.
        "cfg_attr" if args.contains("path") => Some(format!("cfg_attr({args})")),
        _ => None,
    }
}

fn excludes(guard: &str) -> bool {
    ["ignore", "not(", "any()", "false"]
        .iter()
        .any(|s| guard.contains(s))
}

impl<'ast> Visit<'ast> for Inventory {
    fn visit_file(&mut self, file: &'ast syn::File) {
        let depth = self.guards.len();
        self.push_restrictions(&file.attrs);
        visit::visit_file(self, file);
        self.guards.truncate(depth);
    }

    fn visit_item(&mut self, item: &'ast Item) {
        self.nested(|this| {
            let attrs: &[Attribute] = match item {
                Item::Const(item) => &item.attrs,
                Item::Fn(item) => &item.attrs,
                Item::Impl(item) => &item.attrs,
                Item::Macro(item) => &item.attrs,
                Item::Mod(item) => &item.attrs,
                Item::Static(item) => &item.attrs,
                Item::Trait(item) => &item.attrs,
                _ => &[],
            };
            let depth = this.guards.len();
            let scope = this.scope.len();
            this.push_restrictions(attrs);
            if !matches!(item, Item::Fn(_) | Item::Macro(_) | Item::Mod(_)) {
                this.scope.push("()".to_owned());
            }
            visit::visit_item(this, item);
            this.scope.truncate(scope);
            this.guards.truncate(depth);
        });
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        self.nested(|this| visit::visit_block(this, block));
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        // A chain such as `a.b().c()` or `a + b + c` is a deep tree only
        // because its left operand is a child. It is not nested source.
        if matches!(
            expr,
            Expr::Await(_)
                | Expr::Binary(_)
                | Expr::Call(_)
                | Expr::Cast(_)
                | Expr::Field(_)
                | Expr::Index(_)
                | Expr::MethodCall(_)
                | Expr::Try(_)
        ) {
            visit::visit_expr(self, expr);
        } else {
            self.nested(|this| visit::visit_expr(this, expr));
        }
    }

    // Each `else if` is a child of the previous branch, but not nested in it.
    fn visit_expr_if(&mut self, mut expr: &'ast syn::ExprIf) {
        loop {
            for attr in &expr.attrs {
                self.visit_attribute(attr);
            }
            self.visit_expr(&expr.cond);
            self.visit_block(&expr.then_branch);
            match expr.else_branch.as_ref().map(|(_, branch)| &**branch) {
                Some(Expr::If(next)) => expr = next,
                Some(branch) => return self.visit_expr(branch),
                None => return,
            }
        }
    }

    fn visit_type(&mut self, ty: &'ast syn::Type) {
        self.nested(|this| visit::visit_type(this, ty));
    }

    fn visit_pat(&mut self, pat: &'ast syn::Pat) {
        self.nested(|this| visit::visit_pat(this, pat));
    }

    fn visit_use_tree(&mut self, tree: &'ast syn::UseTree) {
        self.nested(|this| visit::visit_use_tree(this, tree));
    }

    fn visit_item_mod(&mut self, item: &'ast ItemMod) {
        let paths: Vec<_> = item.attrs.iter().filter_map(module_path).collect();
        self.scope.push(format!("{} {paths:?}", item.ident));
        if item.content.is_none() {
            self.record("mod".to_owned(), self.guards.clone());
        }
        visit::visit_item_mod(self, item);
        self.scope.pop();
    }

    fn visit_item_fn(&mut self, item: &'ast ItemFn) {
        let name = item.sig.ident.to_string();
        // A macro can turn any function into a test.
        let expanded = self.scope.iter().any(|name| name.ends_with('!'));
        let test = item.attrs.iter().any(|attr| {
            let (name, args) = describe(&attr.meta);
            let guard = self.restriction(&name, &args).unwrap_or_default();
            self.declares_test(&name, &args, false)
                || guard.contains("ignore")
                || (expanded && excludes(&guard))
        });
        self.scope.push(format!("{name}()"));
        let outer = std::mem::take(&mut self.body);
        self.visit_signature(&item.sig);
        self.visit_block(&item.block);
        let body = std::mem::replace(&mut self.body, outer);
        self.scope.pop();
        if test {
            let guards = self.guards.iter().cloned().chain(body).collect();
            self.record(name, guards);
        }
    }

    fn visit_item_macro(&mut self, item: &'ast ItemMacro) {
        // An invocation can generate tests that are not visible here.
        if item.ident.is_none()
            && item.attrs.iter().any(|attr| {
                self.attribute_restriction(attr)
                    .is_some_and(|guard| excludes(&guard))
            })
        {
            let first = item.mac.tokens.clone().into_iter().next();
            let name = first.map(|token| token.to_string()).unwrap_or_default();
            self.record(name, self.guards.clone());
        }
        if item.ident.is_none() && !self.scope.iter().any(|name| name.ends_with("()")) {
            let segments = item.mac.path.segments.iter();
            let path: Vec<_> = segments.map(|s| s.ident.to_string()).collect();
            let path = path.join("::");
            let tokens = &item.mac.tokens;
            let first = tokens.clone().into_iter().next();
            let first = first.map(|token| token.to_string()).unwrap_or_default();
            // The first token still identifies a call with other arguments.
            for args in [first, tokens.to_string()] {
                self.record(format!("call {path}! {args}"), self.guards.clone());
            }
        }
        let depth = self.scope.len();
        self.scope.extend(item.ident.as_ref().map(|name| name.to_string()));
        visit::visit_item_macro(self, item);
        self.scope.truncate(depth);
    }

    fn visit_macro(&mut self, invocation: &'ast syn::Macro) {
        // Item wrappers can contain complete test modules. Inspect their
        // literal Rust items without invoking any candidate macros.
        let name = &invocation.path.segments.last().unwrap().ident;
        self.scope.push(format!("{name}!"));
        self.visit_tokens(invocation.tokens.clone());
        self.scope.pop();
    }

    // Attributes of items are handled above. The rest matter inside a test,
    // where they are distinct from a restriction on the test itself.
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if let Some(guard) = self
            .attribute_restriction(attr)
            .filter(|guard| excludes(guard))
        {
            self.body.push(format!("body:{guard}"));
        }
    }
}

/// Whether every restriction in `new` was already in `old`. Tests are always
/// built with `cfg(test)`, so that one excludes nothing.
fn covers(old: &[String], new: &[String]) -> bool {
    let mut old = old.to_vec();
    for guard in new.iter().filter(|guard| guard.as_str() != "cfg:test") {
        let Some(i) = old.iter().position(|other| other == guard) else {
            return false;
        };
        old.swap_remove(i);
    }
    true
}

/// None rejects new test restrictions or incomplete Rust source. Removing a
/// test identity (including a rename) requires separate review.
pub(super) fn removed_test(before: &str, after: &str, rust: bool) -> Option<bool> {
    let mut old = Inventory::parse(before, rust)?.tests;
    let new = Inventory::parse(after, rust)?.tests;
    let names: Vec<_> = old.keys().cloned().collect();
    let mut removed = false;
    for (name, versions) in new {
        let mut prior = old.remove(&name).unwrap_or_default();
        let (last, module) = name.split_last()?;
        // A change manifest may omit the unchanged file behind any existing
        // module. Its name cannot establish that an exclusion is safe.
        let tests = last != "mod"
            || (!prior.is_empty() && versions.iter().flatten().any(|guard| excludes(guard)))
            || module.last()?.contains("test")
            || prior.iter().flatten().any(|guard| guard == "cfg:test")
            || names.iter().any(|n| *n != name && n.starts_with(module));
        // Pair equal versions first, so that they are not used for others.
        let mut changed = Vec::new();
        for guards in versions {
            match prior.iter().position(|old| *old == guards) {
                Some(i) => drop(prior.swap_remove(i)),
                None => changed.push(guards),
            }
        }
        for guards in changed {
            let excluded = guards.iter().any(|g| excludes(g) || g.contains('$'));
            // Not every macro generates tests, so a call is refused only if an
            // existing one is excluded. Other changes to it require review.
            let refused = if last.starts_with("call ") {
                excluded && !prior.is_empty()
            } else {
                tests && (excluded || !prior.is_empty())
            };
            if let Some(i) = prior.iter().position(|old| covers(old, &guards)) {
                prior.swap_remove(i);
            } else if refused {
                return None;
            }
        }
        removed |= !prior.is_empty();
    }
    Some(removed || !old.is_empty())
}
