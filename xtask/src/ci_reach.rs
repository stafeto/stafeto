// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Every command of xtask that checks something, and every `break-*` feature of the workspace,
//! runs in a request (issue 1341). The check reads the sources of xtask: it starts at the jobs of
//! `boot_jobs`, the steps of `ci` and the commands of the workflow, follows the names each item
//! uses, and asks what that walk reaches.
//!
//! The walk is by name, so it errs on the side of "runs": a method call reaches every method of
//! that name, and a comparison with the name of a break counts like a use of it. A list of
//! features for the lints alone (`ci_lints`) is left out of the walk.
//!
//! What no request runs stands in `tests/ci/unrun.txt`, each with its reason.
//! `cargo test -p xtask -- ci_reach::table --ignored --nocapture` prints the whole inventory.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use syn::visit::Visit;
use syn::visit_mut::VisitMut;

/// An item of xtask: its module (`""` for main.rs, `a::b` below) and its name (`f`, `Type::m`,
/// `Enum::Variant`).
type Node = (String, String);

#[derive(Default)]
struct Item {
    tokens: TokenStream,
    /// The `break-*` words of its match arms that belong to a variant of an enum.
    literals: Vec<String>,
}

#[derive(Default)]
struct Sources {
    items: BTreeMap<Node, Item>,
    modules: BTreeSet<String>,
    /// Module, alias, path.
    uses: BTreeMap<(String, String), Vec<String>>,
    globs: BTreeMap<String, Vec<Vec<String>>>,
    methods: BTreeMap<String, Vec<Node>>,
}

/// The items the walk does not enter: the lists of jobs, which it splits into its starts, the
/// dispatch of the commands, the lints, which build with a feature and run nothing, the deal of
/// the nightly breaks of `lib/datafs` into parts, whose lengths the plan of a run prints, and the
/// check of a release's programs, which compares the names of features and runs nothing.
const CUT: [&str; 7] = [
    "boot_jobs",
    "all_steps",
    "main",
    "ci_lints",
    "ci_kernel_lints",
    "datafs_part",
    "release_programs_check",
];

fn child(module: &str, name: &str) -> String {
    if module.is_empty() {
        name.to_owned()
    } else {
        format!("{module}::{name}")
    }
}

fn parent(module: &str) -> String {
    module
        .rsplit_once("::")
        .map_or(String::new(), |(p, _)| p.to_owned())
}

fn is_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("test")
            || (a.path().is_ident("cfg")
                && a.meta
                    .require_list()
                    .is_ok_and(|l| l.tokens.to_string() == "test"))
    })
}

/// Takes the arms `Enum::Variant => .. "break-x" ..` out of a body, and the string patterns out of
/// the others: a name that a command only parses is no use of the break.
#[derive(Default)]
struct Arms {
    variants: Vec<(String, String, Vec<String>)>,
}

impl VisitMut for Arms {
    fn visit_expr_match_mut(&mut self, m: &mut syn::ExprMatch) {
        for arm in &mut m.arms {
            let mut names = Vec::new();
            let mut pats = vec![&arm.pat];
            while let Some(p) = pats.pop() {
                match p {
                    syn::Pat::Or(or) => pats.extend(or.cases.iter()),
                    syn::Pat::Path(p) => names.push(&p.path),
                    syn::Pat::TupleStruct(p) => names.push(&p.path),
                    syn::Pat::Struct(p) => names.push(&p.path),
                    _ => {}
                }
            }
            let words = break_words(arm.body.to_token_stream());
            if !words.is_empty() {
                let mut moved = false;
                for path in names {
                    let n = path.segments.len();
                    if n >= 2 {
                        self.variants.push((
                            path.segments[n - 2].ident.to_string(),
                            path.segments[n - 1].ident.to_string(),
                            words.clone(),
                        ));
                        moved = true;
                    }
                }
                if moved {
                    *arm.body = syn::parse_quote!(());
                }
            }
            strip_literal_patterns(&mut arm.pat);
        }
        syn::visit_mut::visit_expr_match_mut(self, m);
    }
}

fn strip_literal_patterns(pat: &mut syn::Pat) {
    match pat {
        syn::Pat::Lit(_) => *pat = syn::parse_quote!(_),
        syn::Pat::Or(or) => or.cases.iter_mut().for_each(strip_literal_patterns),
        syn::Pat::Tuple(t) => t.elems.iter_mut().for_each(strip_literal_patterns),
        syn::Pat::TupleStruct(t) => t.elems.iter_mut().for_each(strip_literal_patterns),
        syn::Pat::Slice(s) => s.elems.iter_mut().for_each(strip_literal_patterns),
        _ => {}
    }
}

/// The `use` items of a file, wherever they stand, with the module they stand in.
struct Uses<'a> {
    module: &'a str,
    sources: &'a mut Sources,
}

impl<'ast> Visit<'ast> for Uses<'_> {
    fn visit_item_use(&mut self, u: &'ast syn::ItemUse) {
        self.tree(&u.tree, &mut Vec::new());
    }
    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        if is_test(&m.attrs) {
            return;
        }
        if let Some((_, items)) = &m.content {
            let module = child(self.module, &m.ident.to_string());
            let mut inner = Uses {
                module: &module,
                sources: self.sources,
            };
            items.iter().for_each(|i| inner.visit_item(i));
        }
    }
}

impl Uses<'_> {
    fn tree(&mut self, tree: &syn::UseTree, path: &mut Vec<String>) {
        match tree {
            syn::UseTree::Path(p) => {
                path.push(p.ident.to_string());
                self.tree(&p.tree, path);
                path.pop();
            }
            syn::UseTree::Name(n) => {
                let name = n.ident.to_string();
                let mut full = path.clone();
                let alias = if name == "self" {
                    full.last().cloned().unwrap_or_default()
                } else {
                    full.push(name.clone());
                    name
                };
                self.sources
                    .uses
                    .insert((self.module.to_owned(), alias), full);
            }
            syn::UseTree::Rename(r) => {
                let mut full = path.clone();
                full.push(r.ident.to_string());
                self.sources
                    .uses
                    .insert((self.module.to_owned(), r.rename.to_string()), full);
            }
            syn::UseTree::Glob(_) => self
                .sources
                .globs
                .entry(self.module.to_owned())
                .or_default()
                .push(path.clone()),
            syn::UseTree::Group(g) => g.items.iter().for_each(|t| self.tree(t, path)),
        }
    }
}

impl Sources {
    fn load(&mut self, file: &Path, module: &str, dir: &Path) {
        let text = std::fs::read_to_string(file).expect("a source file of xtask");
        let parsed = syn::parse_file(&text).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        self.modules.insert(module.to_owned());
        Uses {
            module,
            sources: self,
        }
        .visit_file(&parsed);
        self.items(parsed.items, module, dir, file);
    }

    fn items(&mut self, items: Vec<syn::Item>, module: &str, dir: &Path, file: &Path) {
        for item in items {
            match item {
                syn::Item::Fn(mut f) if !is_test(&f.attrs) => {
                    let mut arms = Arms::default();
                    arms.visit_item_fn_mut(&mut f);
                    let name = f.sig.ident.to_string();
                    self.add(module, name, f.to_token_stream(), arms);
                }
                syn::Item::Const(c) if !is_test(&c.attrs) => self.add(
                    module,
                    c.ident.to_string(),
                    c.expr.to_token_stream(),
                    Arms::default(),
                ),
                syn::Item::Static(s) if !is_test(&s.attrs) => self.add(
                    module,
                    s.ident.to_string(),
                    s.expr.to_token_stream(),
                    Arms::default(),
                ),
                syn::Item::Impl(i) if !is_test(&i.attrs) => {
                    let ty = match &*i.self_ty {
                        syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                        _ => None,
                    };
                    let Some(ty) = ty else { continue };
                    for member in i.items {
                        let (name, tokens, arms) = match member {
                            syn::ImplItem::Fn(mut f) if !is_test(&f.attrs) => {
                                let mut arms = Arms::default();
                                arms.visit_impl_item_fn_mut(&mut f);
                                (f.sig.ident.to_string(), f.to_token_stream(), arms)
                            }
                            syn::ImplItem::Const(c) => (
                                c.ident.to_string(),
                                c.expr.to_token_stream(),
                                Arms::default(),
                            ),
                            _ => continue,
                        };
                        let full = format!("{ty}::{name}");
                        self.methods
                            .entry(name)
                            .or_default()
                            .push((module.to_owned(), full.clone()));
                        self.add(module, full, tokens, arms);
                    }
                }
                syn::Item::Mod(m) if !is_test(&m.attrs) => {
                    let name = m.ident.to_string();
                    let inner = child(module, &name);
                    if let Some((_, items)) = m.content {
                        self.modules.insert(inner.clone());
                        self.items(items, &inner, &dir.join(&name), file);
                        continue;
                    }
                    let given = m.attrs.iter().find_map(|a| {
                        if !a.path().is_ident("path") {
                            return None;
                        }
                        match &a.meta.require_name_value().ok()?.value {
                            syn::Expr::Lit(syn::ExprLit {
                                lit: syn::Lit::Str(s),
                                ..
                            }) => Some(s.value()),
                            _ => None,
                        }
                    });
                    let path: PathBuf = match given {
                        Some(p) => file.parent().expect("a directory").join(p),
                        None => {
                            let flat = dir.join(format!("{name}.rs"));
                            if flat.exists() {
                                flat
                            } else {
                                dir.join(&name).join("mod.rs")
                            }
                        }
                    };
                    let below = dir.join(&name);
                    self.load(&path, &inner, &below);
                }
                _ => {}
            }
        }
    }

    fn add(&mut self, module: &str, name: String, tokens: TokenStream, arms: Arms) {
        for (ty, variant, words) in arms.variants {
            self.items
                .entry((module.to_owned(), format!("{ty}::{variant}")))
                .or_default()
                .literals
                .extend(words);
        }
        let item = self.items.entry((module.to_owned(), name)).or_default();
        item.tokens.extend(tokens);
    }

    /// The item `name` of `module`, or of a module that `module` takes all names from. The variants
    /// of an enum stand in the module that matches on them, so `Type::name` is looked for in every
    /// module when the module of the path has none.
    fn find(&self, module: &str, name: &str, depth: u8, out: &mut Vec<Node>) {
        let node = (module.to_owned(), name.to_owned());
        if self.items.contains_key(&node) {
            out.push(node);
            return;
        }
        if depth == 4 {
            return;
        }
        if let Some(path) = self.uses.get(&(module.to_owned(), name.to_owned())) {
            self.path(module, path, depth + 1, out);
            return;
        }
        for glob in self.globs.get(module).into_iter().flatten() {
            let mut full = glob.clone();
            full.push(name.to_owned());
            self.path(module, &full, depth + 1, out);
        }
    }

    fn path(&self, from: &str, segments: &[String], depth: u8, out: &mut Vec<Node>) {
        let mut at = from.to_owned();
        let mut rest = segments;
        match rest.first().map(String::as_str) {
            Some("crate") => {
                at = String::new();
                rest = &rest[1..];
            }
            Some("self") => rest = &rest[1..],
            Some(first) => {
                if first != "super"
                    && !self.modules.contains(&child(from, first))
                    && rest.len() > 1
                    && depth < 4
                    && let Some(full) = self.uses.get(&(from.to_owned(), first.to_owned()))
                {
                    let mut joined = full.clone();
                    joined.extend_from_slice(&rest[1..]);
                    self.path(from, &joined, depth + 1, out);
                    return;
                }
            }
            None => return,
        }
        while rest.first().is_some_and(|s| s == "super") {
            at = parent(&at);
            rest = &rest[1..];
        }
        while rest.len() > 1 && self.modules.contains(&child(&at, &rest[0])) {
            at = child(&at, &rest[0]);
            rest = &rest[1..];
        }
        match rest {
            [name] => self.find(&at, name, depth, out),
            [ty, name, ..] => {
                let full = format!("{ty}::{name}");
                let before = out.len();
                self.find(&at, &full, depth, out);
                if out.len() == before {
                    out.extend(self.items.keys().filter(|(_, n)| *n == full).cloned());
                }
                // The type may be a `use` of a type of another module.
                if let Some(path) = self.uses.get(&(at.clone(), ty.clone())) {
                    let mut joined = path.clone();
                    joined.push(name.clone());
                    if depth < 4 {
                        self.path(&at, &joined, depth + 1, out);
                    }
                }
            }
            [] => {}
        }
    }

    /// The items `tokens` names, read in `module`.
    fn refs(&self, module: &str, tokens: TokenStream, out: &mut Vec<Node>) {
        let mut flat = Vec::new();
        flatten(tokens, &mut flat);
        let locals = locals(&flat);
        let is = |i: usize, c: char| matches!(flat.get(i), Some(Tok::Punct(p)) if *p == c);
        let mut i = 0;
        while i < flat.len() {
            let Tok::Ident(first) = &flat[i] else {
                i += 1;
                continue;
            };
            let method = i >= 1 && is(i - 1, '.') && !(i >= 2 && is(i - 2, '.'));
            let mut segments = vec![first.clone()];
            let mut end = i + 1;
            while is(end, ':') && is(end + 1, ':') {
                let Some(Tok::Ident(next)) = flat.get(end + 2) else {
                    break;
                };
                segments.push(next.clone());
                end += 3;
            }
            let called = matches!(flat.get(end), Some(Tok::Open('(')));
            let field = is(end, ':') && !is(end + 1, ':');
            if method {
                if called {
                    out.extend(self.methods.get(first).into_iter().flatten().cloned());
                }
            } else if segments.len() > 1 {
                self.path(module, &segments, 0, out);
            } else if !field && (called || !locals.contains(first)) {
                self.find(module, first, 0, out);
            }
            i = end;
        }
    }

    /// The items the walk from `starts` reaches and the string literals they hold.
    fn walk(&self, starts: &[(String, TokenStream)]) -> (BTreeSet<Node>, BTreeSet<String>) {
        let mut seen = BTreeSet::new();
        let mut words = BTreeSet::new();
        let mut queue = VecDeque::new();
        let mut found = Vec::new();
        for (module, tokens) in starts {
            literals(tokens.clone(), &mut words);
            self.refs(module, tokens.clone(), &mut found);
            queue.extend(found.drain(..));
        }
        while let Some(node) = queue.pop_front() {
            if CUT.contains(&node.1.as_str()) || !seen.insert(node.clone()) {
                continue;
            }
            let item = &self.items[&node];
            words.extend(item.literals.iter().cloned());
            literals(item.tokens.clone(), &mut words);
            self.refs(&node.0, item.tokens.clone(), &mut found);
            queue.extend(found.drain(..));
        }
        (seen, words)
    }
}

enum Tok {
    Ident(String),
    Punct(char),
    Open(char),
    Literal(String),
}

fn flatten(tokens: TokenStream, out: &mut Vec<Tok>) {
    for tree in tokens {
        match tree {
            TokenTree::Ident(i) => out.push(Tok::Ident(i.to_string())),
            TokenTree::Punct(p) => out.push(Tok::Punct(p.as_char())),
            TokenTree::Literal(l) => {
                if let syn::Lit::Str(s) = syn::Lit::new(l) {
                    out.push(Tok::Literal(s.value()));
                }
            }
            TokenTree::Group(g) => {
                out.push(Tok::Open(match g.delimiter() {
                    proc_macro2::Delimiter::Parenthesis => '(',
                    proc_macro2::Delimiter::Bracket => '[',
                    _ => '{',
                }));
                flatten(g.stream(), out);
                out.push(Tok::Punct(';'));
            }
        }
    }
}

/// The names a body binds (`let x`, `x: T`, `for x`, `|x|`), so that a variable named like a
/// function is not taken for it.
fn locals(flat: &[Tok]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (i, t) in flat.iter().enumerate() {
        let Tok::Ident(name) = t else { continue };
        let before = i.checked_sub(1).map(|j| &flat[j]);
        let after = flat.get(i + 1);
        let bound = matches!(before, Some(Tok::Ident(k)) if k == "let" || k == "mut" || k == "for")
            || matches!(before, Some(Tok::Punct('|')))
            || (matches!(after, Some(Tok::Punct(':')))
                && !matches!(flat.get(i + 2), Some(Tok::Punct(':')))
                && !matches!(before, Some(Tok::Punct(':'))));
        if bound {
            out.insert(name.clone());
        }
    }
    out
}

fn literals(tokens: TokenStream, out: &mut BTreeSet<String>) {
    let mut flat = Vec::new();
    flatten(tokens, &mut flat);
    out.extend(flat.into_iter().filter_map(|t| match t {
        Tok::Literal(s) => Some(s),
        _ => None,
    }));
}

fn break_words(tokens: TokenStream) -> Vec<String> {
    let mut all = BTreeSet::new();
    literals(tokens, &mut all);
    all.into_iter().filter(|s| s.contains("break-")).collect()
}

/// The calls `name(..)` anywhere in `tokens`, taken out of them: the arguments of each, and the
/// tokens that are left.
fn split_calls(tokens: TokenStream, names: &[&str]) -> (Vec<TokenStream>, TokenStream) {
    let mut calls = Vec::new();
    let mut left = TokenStream::new();
    let mut last: Option<String> = None;
    for tree in tokens {
        match tree {
            TokenTree::Group(g) => {
                if g.delimiter() == proc_macro2::Delimiter::Parenthesis
                    && last.as_deref().is_some_and(|n| names.contains(&n))
                {
                    calls.push(g.stream());
                } else {
                    let (more, rest) = split_calls(g.stream(), names);
                    calls.extend(more);
                    left.extend([TokenTree::Group(proc_macro2::Group::new(
                        g.delimiter(),
                        rest,
                    ))]);
                }
                last = None;
            }
            other => {
                last = match &other {
                    TokenTree::Ident(i) => Some(i.to_string()),
                    _ => None,
                };
                left.extend([other]);
            }
        }
    }
    (calls, left)
}

/// A command of the dispatch of `main`: its words, and the tokens of its arm.
struct Command {
    words: String,
    /// The module whose names the body reads.
    module: String,
    body: TokenStream,
}

/// The arms of `match args.first()` in `main`, and of the matches on the next word inside them.
fn commands(main: &syn::Block) -> Vec<Command> {
    struct Find(Vec<Command>);
    fn words_of(pat: &syn::Pat, out: &mut Vec<String>) {
        match pat {
            syn::Pat::Or(or) => or.cases.iter().for_each(|p| words_of(p, out)),
            syn::Pat::TupleStruct(t) => t.elems.iter().for_each(|p| words_of(p, out)),
            syn::Pat::Lit(l) => {
                if let syn::Lit::Str(s) = &l.lit {
                    out.push(s.value());
                }
            }
            _ => {}
        }
    }
    /// Whether the match reads the words of the command line.
    fn reads_args(m: &syn::ExprMatch) -> bool {
        m.expr.to_token_stream().to_string().contains("args")
    }
    fn arms(m: &syn::ExprMatch, prefix: &str, out: &mut Vec<Command>) {
        for arm in &m.arms {
            let mut words = Vec::new();
            words_of(&arm.pat, &mut words);
            let mut inner = &*arm.body;
            if let syn::Expr::Block(b) = inner
                && let [syn::Stmt::Expr(e, _)] = b.block.stmts.as_slice()
            {
                inner = e;
            }
            let nested = matches!(inner, syn::Expr::Match(n) if reads_args(n));
            let names: Vec<String> = if words.is_empty() {
                // `None` and `_` of a nested match run under the words of the outer arm.
                if prefix.is_empty() {
                    continue;
                }
                vec![prefix.to_owned()]
            } else {
                words
                    .iter()
                    .map(|w| format!("{prefix} {w}").trim().to_owned())
                    .collect()
            };
            let names: Vec<String> = match arm.guard {
                Some(_) => names.into_iter().map(|n| format!("{n} ARGS")).collect(),
                None => names,
            };
            for name in names {
                match inner {
                    syn::Expr::Match(n) if nested => arms(n, &name, out),
                    body => out.push(Command {
                        words: name,
                        module: String::new(),
                        body: body.to_token_stream(),
                    }),
                }
            }
        }
    }
    impl<'ast> Visit<'ast> for Find {
        fn visit_expr_match(&mut self, m: &'ast syn::ExprMatch) {
            if self.0.is_empty() && reads_args(m) {
                arms(m, "", &mut self.0);
            } else {
                syn::visit::visit_expr_match(self, m);
            }
        }
    }
    let mut find = Find(Vec::new());
    find.visit_block(main);
    find.0
}

/// A command whose arm hands the words on to a function of a module that matches on them
/// stands for the commands of that match.
fn subcommands(src: &Path, sources: &Sources, commands: Vec<Command>) -> Vec<Command> {
    let mut out = Vec::new();
    for command in commands {
        let mut targets = Vec::new();
        sources.refs("", command.body.clone(), &mut targets);
        let takes_args = command.body.to_string().contains("args");
        let inner = targets
            .iter()
            .filter(|_| takes_args)
            .filter(|(m, _)| !m.is_empty())
            .find_map(|(module, name)| {
                let file = src.join(format!("{}.rs", module.replace("::", "/")));
                let parsed = syn::parse_file(&std::fs::read_to_string(file).ok()?).ok()?;
                let found = parsed.items.into_iter().find_map(|i| match i {
                    syn::Item::Fn(f) if f.sig.ident == name.as_str() => Some(f),
                    _ => None,
                })?;
                let arms = crate::ci_reach::commands(&found.block);
                (!arms.is_empty()).then_some((module.clone(), arms))
            });
        match inner {
            Some((module, arms)) => out.extend(arms.into_iter().map(|a| Command {
                words: format!("{} {}", command.words, a.words),
                module: module.clone(),
                body: a.body,
            })),
            None => out.push(command),
        }
    }
    out
}

/// Where a command or a break feature runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Runs {
    /// In a request (and so in the full run).
    Request,
    /// In the nightly run alone, which is switched off.
    Nightly,
    Nowhere,
}

struct Inventory {
    commands: BTreeMap<String, Runs>,
    /// `package/feature`.
    features: BTreeMap<String, Runs>,
    /// The items a request runs, `module::name`.
    reached: BTreeSet<String>,
}

/// The `break-*` features of the packages of the repository, each with the features it turns on.
fn break_features(root: &Path) -> BTreeMap<String, Vec<String>> {
    fn manifests(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("a directory").flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if path.is_dir() {
                if !matches!(
                    name.to_str(),
                    Some("target" | "third-party" | ".git" | "fuzz")
                ) {
                    manifests(&path, out);
                }
            } else if name == "Cargo.toml" {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    manifests(root, &mut files);
    let mut all = BTreeMap::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a manifest");
        let (mut table, mut package) = (String::new(), String::new());
        let mut open: Option<(String, String)> = None;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if let Some((name, mut value)) = open.take() {
                value.push_str(line);
                open = Some((name, value));
            } else if line.starts_with('[') {
                table = line.to_owned();
                continue;
            } else if let Some((key, value)) = line.split_once('=') {
                let (key, value) = (key.trim(), value.trim());
                if table == "[package]" && key == "name" {
                    package = value.trim_matches('"').to_owned();
                }
                if table == "[features]" && key.starts_with("break-") {
                    open = Some((key.to_owned(), value.to_owned()));
                }
            }
            if let Some((name, value)) = open.take_if(|(_, v)| v.ends_with(']')) {
                let on = value
                    .split('"')
                    .skip(1)
                    .step_by(2)
                    .map(|v| match v.contains('/') {
                        true => v.replace('?', ""),
                        false => format!("{package}/{v}"),
                    })
                    .collect();
                all.insert(format!("{package}/{name}"), on);
            }
        }
    }
    all
}

/// The words after `cargo xtask` in the workflow of a request.
fn workflow_words(root: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("ci.yml");
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split_once("cargo xtask "))
        .map(|(_, rest)| {
            rest.split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

/// The `break-model-*` features of `kcore` that `tools/interleave.py` builds, the script of the
/// command `interleave`: the first word of each pair of its list of controls.
fn interleave_breaks(script: &str) -> BTreeSet<String> {
    let list = script
        .split_once("for feature, test")
        .and_then(|(_, rest)| rest.split_once('['))
        .and_then(|(_, rest)| rest.split_once("]:"))
        .expect("the list of controls of tools/interleave.py")
        .0;
    list.split("(\"")
        .skip(1)
        .filter_map(|pair| pair.split_once('"'))
        .map(|(name, _)| format!("kcore/break-model-{name}"))
        .collect()
}

fn inventory() -> Inventory {
    let root = crate::root();
    let src = root.join("xtask/src");
    let mut s = Sources::default();
    s.load(&src.join("main.rs"), "", &src);

    let text = std::fs::read_to_string(src.join("main.rs")).expect("main.rs");
    let file = syn::parse_file(&text).expect("main.rs parses");
    let main = file
        .items
        .iter()
        .find_map(|i| match i {
            syn::Item::Fn(f) if f.sig.ident == "main" => Some(f),
            _ => None,
        })
        .expect("fn main");
    let commands = subcommands(&src, &s, commands(&main.block));

    let mut request: Vec<(String, TokenStream)> = Vec::new();
    let mut nightly: Vec<(String, TokenStream)> = Vec::new();

    // The boot jobs: one start each, the nightly ones by their names.
    let jobs = s.items[&(String::new(), "boot_jobs".to_owned())]
        .tokens
        .clone();
    let (calls, left) = split_calls(jobs, &["job"]);
    request.push((String::new(), left));
    for call in calls {
        let mut words = BTreeSet::new();
        literals(call.clone(), &mut words);
        let late = words.iter().any(|w| crate::ci::is_nightly(w));
        if late { &mut nightly } else { &mut request }.push((String::new(), call));
    }
    // The steps of `ci`: those of a nightly group apart.
    let steps = s.items[&("ci".to_owned(), "all_steps".to_owned())]
        .tokens
        .clone();
    let (calls, left) = split_calls(steps, &["step", "jobs_step"]);
    request.push(("ci".to_owned(), left));
    for call in calls {
        let mut flat = Vec::new();
        flatten(call.clone(), &mut flat);
        let late = flat.iter().any(|t| match t {
            Tok::Literal(l) => l.starts_with("nightly"),
            Tok::Ident(i) => i.starts_with("NIGHTLY") || i == "nightly",
            _ => false,
        });
        if late { &mut nightly } else { &mut request }.push(("ci".to_owned(), call));
    }
    // The files every share makes first, and the commands the workflow and the shares start.
    request.push(("ci::shares".to_owned(), quote::quote!(seed())));
    let mut started: Vec<String> = workflow_words(&root);
    started.extend(crate::ci::shares::command_words());
    // The job `deep` names its part by a matrix; a test of `ci` holds it to these.
    started.extend(crate::ci::DEEP_PARTS.map(|p| format!("ci-deep {p}")));
    started.extend(crate::ci::LINT_PARTS.map(|(p, _)| format!("ci-lint {p}")));
    // The steps of `ci` that run xtask again take their words from this list.
    started.extend(crate::ci::OWN_STEPS.map(|w| w.join(" ")));
    let mut started_late = crate::ci::nightly_stress_words();
    let start = |words: &str| -> Vec<(String, TokenStream)> {
        commands
            .iter()
            .filter(|c| words == c.words || words.starts_with(&format!("{} ", c.words)))
            .map(|c| (c.module.clone(), c.body.clone()))
            .collect()
    };
    for words in &started {
        request.extend(start(words));
    }
    for words in &mut started_late {
        nightly.extend(start(words));
    }

    let (in_request, request_words) = s.walk(&request);
    let (in_nightly, nightly_words) = s.walk(&nightly);

    let mut out = Inventory {
        commands: BTreeMap::new(),
        features: BTreeMap::new(),
        reached: in_request
            .iter()
            .map(|(m, n)| format!("{m}::{n}"))
            .collect(),
    };
    for command in &commands {
        let mut targets = Vec::new();
        s.refs(&command.module, command.body.clone(), &mut targets);
        targets.retain(|n| !CUT.contains(&n.1.as_str()));
        let named = |list: &[String]| {
            list.iter()
                .any(|w| *w == command.words || w.starts_with(&format!("{} ", command.words)))
        };
        let runs = if named(&started) || targets.iter().all(|t| in_request.contains(t)) {
            Runs::Request
        } else if named(&started_late)
            || targets
                .iter()
                .all(|t| in_request.contains(t) || in_nightly.contains(t))
        {
            Runs::Nightly
        } else {
            Runs::Nowhere
        };
        // An arm that names no item of xtask (a usage message) is no command of its own.
        if !targets.is_empty() {
            let at = out.commands.entry(command.words.clone()).or_insert(runs);
            *at = (*at).max(runs);
        }
    }

    let features = break_features(&root);
    let reached = |words: &BTreeSet<String>| -> BTreeSet<String> {
        let mut parts = BTreeSet::new();
        for word in words {
            parts.extend(word.split([',', ' ']).map(str::to_owned));
        }
        let mut on: BTreeSet<String> = features
            .keys()
            .filter(|k| {
                let feature = k.split_once('/').map_or("", |(_, f)| f);
                parts.contains(k.as_str()) || parts.contains(feature)
            })
            .cloned()
            .collect();
        loop {
            let more: Vec<String> = on
                .iter()
                .filter_map(|k| features.get(k))
                .flatten()
                .filter(|k| features.contains_key(*k) && !on.contains(*k))
                .cloned()
                .collect();
            if more.is_empty() {
                return on;
            }
            on.extend(more);
        }
    };
    let mut request_words = request_words;
    // A walk of Rust sources cannot read the script that the command `interleave` runs.
    if out.commands.get("interleave") == Some(&Runs::Request) {
        let script = std::fs::read_to_string(root.join("tools/interleave.py")).expect("the script");
        request_words.extend(interleave_breaks(&script));
    }
    let in_request = reached(&request_words);
    let in_nightly = reached(&nightly_words);
    for name in features.keys() {
        let runs = if in_request.contains(name) {
            Runs::Request
        } else if in_nightly.contains(name) {
            Runs::Nightly
        } else {
            Runs::Nowhere
        };
        out.features.insert(name.clone(), runs);
    }
    out
}

#[test]
#[ignore = "prints the inventory"]
fn table() {
    let inventory = inventory();
    for (kind, list) in [
        ("command", &inventory.commands),
        ("feature", &inventory.features),
    ] {
        for (name, runs) in list {
            println!("{kind}\t{runs:?}\t{name}");
        }
    }
}

/// A section of `tests/ci/unrun.txt`: its mark, its reason, and its entries as `(kind, name)`.
struct Section {
    mark: String,
    reason: String,
    entries: Vec<(String, String)>,
}

fn exceptions(text: &str) -> Vec<Section> {
    let mut all: Vec<Section> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
        } else if let Some(head) = line.strip_prefix('[') {
            let (mark, reason) = head.split_once(']').expect("a mark in brackets");
            all.push(Section {
                mark: mark.to_owned(),
                reason: reason.trim().to_owned(),
                entries: Vec::new(),
            });
        } else {
            let (kind, name) = line
                .split_once(' ')
                .expect("`command NAME` or `feature NAME`");
            let section = all.last_mut().expect("a section before the entries");
            section.entries.push((kind.to_owned(), name.to_owned()));
        }
    }
    all
}

/// What the inventory and the list of exceptions disagree about, one line each.
fn judge(inventory: &Inventory, sections: &[Section]) -> Vec<String> {
    const MARKS: [&str; 7] = [
        "tool",
        "measurement",
        "hardware",
        "aws",
        "release",
        "nightly",
        "unrun",
    ];
    let mut wrong = Vec::new();
    let mut listed = BTreeSet::new();
    for section in sections {
        let by = section.mark.strip_prefix("as ");
        if by.is_none() && !MARKS.contains(&section.mark.as_str()) {
            wrong.push(format!("unknown mark [{}]", section.mark));
        }
        if section.reason.is_empty() {
            wrong.push(format!("[{}] has no reason", section.mark));
        }
        for item in by.into_iter().flat_map(str::split_whitespace) {
            if !inventory.reached.contains(item)
                && !inventory.reached.contains(&format!("::{item}"))
            {
                wrong.push(format!("[{}]: no job runs {item}", section.mark));
            }
        }
        for (kind, name) in &section.entries {
            let list = match kind.as_str() {
                "command" => &inventory.commands,
                "feature" => &inventory.features,
                _ => {
                    wrong.push(format!("{kind} {name}: neither a command nor a feature"));
                    continue;
                }
            };
            if !listed.insert((kind.clone(), name.clone())) {
                wrong.push(format!("{kind} {name}: listed twice"));
            }
            match list.get(name) {
                None => wrong.push(format!("{kind} {name}: listed and unknown")),
                Some(Runs::Request) => wrong.push(format!(
                    "{kind} {name}: a request runs it, take the line out"
                )),
                Some(&runs) if section.mark == "nightly" && runs != Runs::Nightly => {
                    wrong.push(format!("{kind} {name}: the nightly run leaves it out too"))
                }
                Some(_) => {}
            }
        }
    }
    for (kind, list) in [
        ("command", &inventory.commands),
        ("feature", &inventory.features),
    ] {
        for (name, &runs) in list {
            if runs != Runs::Request && !listed.contains(&(kind.to_owned(), name.clone())) {
                wrong.push(format!(
                    "{kind} {name}: no job of a request runs it ({runs:?}): give it a job in \
                     boot_jobs or a step of ci, or a line with its reason in tests/ci/unrun.txt"
                ));
            }
        }
    }
    wrong
}

#[test]
fn every_probe_and_break_runs_or_says_why() {
    let text =
        std::fs::read_to_string(crate::root().join("tests/ci/unrun.txt")).expect("unrun.txt");
    let wrong = judge(&inventory(), &exceptions(&text));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_command_and_a_break_without_a_job_fail_the_check() {
    let inventory = Inventory {
        commands: BTreeMap::from([
            ("new-probe".to_owned(), Runs::Nowhere),
            ("run-probe".to_owned(), Runs::Request),
        ]),
        features: BTreeMap::from([("a/break-new".to_owned(), Runs::Nightly)]),
        reached: BTreeSet::from(["m::f".to_owned()]),
    };
    let wrong = judge(&inventory, &[]);
    assert_eq!(wrong.len(), 2, "{wrong:?}");
    let listed =
        exceptions("[as m::f] by f\ncommand new-probe\n[nightly] off\nfeature a/break-new\n");
    assert!(judge(&inventory, &listed).is_empty());
    let stale = exceptions("[tool] t\ncommand run-probe\ncommand gone\n[as m::g] by g\n");
    let wrong = judge(&inventory, &stale).join("\n");
    for words in [
        "take the line out",
        "listed and unknown",
        "no job runs m::g",
    ] {
        assert!(wrong.contains(words), "{wrong}");
    }
}
