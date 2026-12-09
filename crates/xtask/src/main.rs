//! Developer tasks: corpus census, validation and registry mining.
//!
//! Usage:
//!   cargo run -p xtask -- fmt-debug FILE
//!   cargo run -p xtask -- census        [--corpus DIR] [--limit N]
//!   cargo run -p xtask -- check-corpus  [--corpus DIR] [--skip-fmt] [--limit N]
//!   cargo run -p xtask -- mine-corpus   [--corpus DIR] [--out FILE]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use sbpl::format::{format, FormatOptions, Style};
use sbpl::ops::{self, Analysis, Effect, Filter, Rule};

const DEFAULT_CORPUS: &str = "/home/rafael/sbpl-corpus/files";
const REGISTRY_OUT: &str = "crates/sbpl/src/ops/registry_data.rs";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first().map(String::as_str) else {
        eprintln!("usage: xtask <census|check-corpus|mine-corpus|fmt-debug> [options]");
        return ExitCode::from(2);
    };
    let options = Options::from_args(&args[1..]);
    match command {
        "census" => census(&options),
        "check-corpus" => check_corpus(&options),
        "mine-corpus" => mine_corpus(&options),
        "fmt-debug" => fmt_debug(&options),
        other => {
            eprintln!("unknown command `{other}`");
            ExitCode::from(2)
        }
    }
}

#[derive(Debug)]
struct Options {
    corpus: PathBuf,
    out: PathBuf,
    file: Option<PathBuf>,
    limit: Option<usize>,
    skip_fmt: bool,
}

impl Options {
    fn from_args(args: &[String]) -> Self {
        let mut options = Self {
            corpus: PathBuf::from(DEFAULT_CORPUS),
            out: PathBuf::from(REGISTRY_OUT),
            file: None,
            limit: None,
            skip_fmt: false,
        };
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--corpus" => {
                    if let Some(value) = args.get(i + 1) {
                        options.corpus = PathBuf::from(value);
                        i += 1;
                    }
                }
                "--out" => {
                    if let Some(value) = args.get(i + 1) {
                        options.out = PathBuf::from(value);
                        i += 1;
                    }
                }
                "--limit" => {
                    if let Some(value) = args.get(i + 1) {
                        options.limit = value.parse().ok();
                        i += 1;
                    }
                }
                "--skip-fmt" => options.skip_fmt = true,
                other if other.starts_with('-') => {
                    eprintln!("warning: ignoring unknown argument `{other}`")
                }
                other => options.file = Some(PathBuf::from(other)),
            }
            i += 1;
        }
        options
    }
}

fn corpus_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    walk(root, &mut files);
    files.sort();
    files
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            walk(&path, out);
        } else if file_type.is_file() {
            out.push(path);
        }
    }
}

fn load(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    match String::from_utf8(bytes) {
        Ok(text) => Some(text),
        Err(err) => {
            eprintln!("skip (non-utf8): {} ({err})", path.display());
            None
        }
    }
}

fn census(options: &Options) -> ExitCode {
    let files = corpus_files(&options.corpus);
    let files = limit(files, options.limit);
    println!("corpus: {}", options.corpus.display());
    println!("files: {}", files.len());

    let started = Instant::now();
    let mut total_bytes = 0usize;
    let mut parse_errors = 0usize;
    let mut lex_errors = 0usize;
    let mut max_depth = 0usize;
    let mut rules = 0usize;
    let mut dynamic_files = 0usize;
    let mut operations: HashMap<String, usize> = HashMap::new();
    let mut filters: HashMap<String, usize> = HashMap::new();
    let mut modifiers: HashMap<String, usize> = HashMap::new();
    let mut versions: BTreeMap<String, usize> = BTreeMap::new();
    let mut non_utf8 = 0usize;

    for path in &files {
        let Some(source) = load(path) else {
            non_utf8 += 1;
            continue;
        };
        total_bytes += source.len();
        let tree = sbpl::parse(&source);
        max_depth = max_depth.max(tree.depth());
        let lexer_errors = tree
            .diagnostics
            .iter()
            .filter(|d| d.code == sbpl::DiagnosticCode::UnterminatedString)
            .count();
        lex_errors += lexer_errors;
        let errors = tree.errors().count();
        if errors > 0 {
            parse_errors += 1;
        }
        let analysis = ops::analyze(&tree);
        if !analysis.complete() {
            dynamic_files += 1;
        }
        rules += analysis.rules.len();
        if let Some(version) = &analysis.version {
            *versions.entry(version.value.clone()).or_default() += 1;
        }
        for rule in &analysis.rules {
            for operation in &rule.operations {
                *operations.entry(operation.name.clone()).or_default() += 1;
            }
            collect_filters(&rule.filters, &mut filters);
            for modifier in &rule.modifiers {
                *modifiers.entry(modifier.name.clone()).or_default() += 1;
            }
        }
    }

    let mut top_operations: Vec<_> = operations.iter().collect();
    top_operations.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let mut top_filters: Vec<_> = filters.iter().collect();
    top_filters.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));

    println!("bytes: {total_bytes}");
    println!("rules: {rules}");
    println!("distinct operations: {}", operations.len());
    println!("distinct filters: {}", filters.len());
    println!("distinct modifiers: {}", modifiers.len());
    println!("versions: {versions:?}");
    println!("files with parse errors: {parse_errors}");
    println!("lexer errors: {lex_errors}");
    println!("non-utf8 files: {non_utf8}");
    println!("files with dynamic constructs: {dynamic_files}");
    println!("max depth: {max_depth}");
    println!("elapsed: {:?}", started.elapsed());
    println!("\ntop operations:");
    for (name, count) in top_operations.iter().take(30) {
        println!("  {count:>9}  {name}");
    }
    println!("\ntop filters:");
    for (name, count) in top_filters.iter().take(30) {
        println!("  {count:>9}  {name}");
    }
    println!("\nmodifiers: {modifiers:?}");
    ExitCode::SUCCESS
}

fn collect_filters(filters: &[Filter], counts: &mut HashMap<String, usize>) {
    for filter in filters {
        *counts.entry(filter.name.clone()).or_default() += 1;
        collect_filters(&filter.nested, counts);
    }
}

fn check_corpus(options: &Options) -> ExitCode {
    let files = corpus_files(&options.corpus);
    let files = limit(files, options.limit);
    println!(
        "checking {} files in {}",
        files.len(),
        options.corpus.display()
    );
    let started = Instant::now();

    let mut failures: Vec<String> = Vec::new();
    let mut lex_errors = 0usize;
    let mut parse_errors = 0usize;
    let mut fmt_non_idempotent = 0usize;
    let mut preserve_non_idempotent = 0usize;
    let mut non_utf8 = 0usize;
    let mut bytes = 0usize;

    for path in &files {
        let Some(source) = load(path) else {
            non_utf8 += 1;
            continue;
        };
        bytes += source.len();
        let tree = sbpl::parse(&source);
        let display = path.display();

        // The lexer must cover every byte exactly once.
        let mut cursor = 0usize;
        for token in tree.tokens() {
            if token.span.start != cursor {
                failures.push(format!(
                    "{display}: token gap at {} (expected {cursor})",
                    token.span.start
                ));
                break;
            }
            cursor = token.span.end;
        }
        if cursor != source.len() {
            failures.push(format!(
                "{display}: token stream ends at {cursor}, source is {}",
                source.len()
            ));
        }
        if tree.to_string() != source {
            failures.push(format!("{display}: to_string() is not byte-identical"));
        }
        lex_errors += tree.diagnostics.len();
        if tree.has_errors() {
            parse_errors += 1;
        }

        // Analysis must never panic and may be partial.
        let analysis = ops::analyze(&tree);

        if !options.skip_fmt {
            let canonical = format(
                &tree,
                FormatOptions {
                    style: Style::Canonical,
                    indent: 2,
                    width: 100,
                },
            );
            let reparsed = sbpl::parse(&canonical);
            let again = format(
                &reparsed,
                FormatOptions {
                    style: Style::Canonical,
                    indent: 2,
                    width: 100,
                },
            );
            if again != canonical {
                fmt_non_idempotent += 1;
                if fmt_non_idempotent <= 5 {
                    failures.push(format!("{display}: canonical fmt is not idempotent"));
                }
            }
            if !canonical.contains("UNSUPPORTED") && canonical.trim().is_empty() {
                failures.push(format!("{display}: canonical fmt produced empty output"));
            }
            // Formatting must not change the token sequence or the rule set.
            let before_tokens = non_trivia_text(&tree);
            let after_tree = sbpl::parse(&canonical);
            let after_tokens = non_trivia_text(&after_tree);
            if before_tokens != after_tokens {
                failures.push(format!("{display}: canonical fmt changed tokens"));
            }
            let after_analysis = ops::analyze(&after_tree);
            if rule_signatures(&analysis) != rule_signatures(&after_analysis) {
                failures.push(format!("{display}: canonical fmt changed rules"));
            }

            let preserved = format(
                &tree,
                FormatOptions {
                    style: Style::Preserve,
                    indent: 2,
                    width: 100,
                },
            );
            let reparsed = sbpl::parse(&preserved);
            let again = format(
                &reparsed,
                FormatOptions {
                    style: Style::Preserve,
                    indent: 2,
                    width: 100,
                },
            );
            if again != preserved {
                preserve_non_idempotent += 1;
                if preserve_non_idempotent <= 5 {
                    failures.push(format!("{display}: preserve fmt is not idempotent"));
                }
            }
        }
    }

    println!("bytes: {bytes}");
    println!("lexer/parser diagnostics: {lex_errors}");
    println!("files with any error diagnostic: {parse_errors}");
    println!("canonical fmt non-idempotent: {fmt_non_idempotent}");
    println!("preserve fmt non-idempotent: {preserve_non_idempotent}");
    println!("non-utf8 files: {non_utf8}");
    println!("elapsed: {:?}", started.elapsed());

    if failures.is_empty() {
        println!("OK");
        ExitCode::SUCCESS
    } else {
        println!("\nFAILURES (showing up to 40):");
        for failure in failures.iter().take(40) {
            println!("  {failure}");
        }
        ExitCode::FAILURE
    }
}

fn mine_corpus(options: &Options) -> ExitCode {
    let files = corpus_files(&options.corpus);
    let files = limit(files, options.limit);
    println!(
        "mining {} files in {}",
        files.len(),
        options.corpus.display()
    );
    let started = Instant::now();

    let mut operations: HashMap<String, usize> = HashMap::new();
    let mut filters: HashMap<String, usize> = HashMap::new();
    let mut modifiers: HashMap<String, usize> = HashMap::new();
    let mut pairs: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut skipped = 0usize;

    for path in &files {
        let Some(source) = load(path) else {
            skipped += 1;
            continue;
        };
        let tree = sbpl::parse(&source);
        let analysis: Analysis = ops::analyze(&tree);
        for rule in &analysis.rules {
            collect_mined_filters(&rule.filters, &mut filters);
            for operation in &rule.operations {
                *operations.entry(operation.name.clone()).or_default() += 1;
            }
            for modifier in &rule.modifiers {
                *modifiers.entry(modifier.name.clone()).or_default() += 1;
            }
            mine_pairs(rule, &mut pairs);
        }
    }
    for name in [
        "no-sandbox",
        "message",
        "report",
        "no-log",
        "kill",
        "send-signal",
    ] {
        modifiers.entry(name.to_string()).or_insert(0);
    }

    let data = render_registry(&operations, &filters, &modifiers, &pairs);
    if let Some(parent) = options.out.parent() {
        fs::create_dir_all(parent).ok();
    }
    if let Err(err) = fs::write(&options.out, &data) {
        eprintln!("cannot write {}: {err}", options.out.display());
        return ExitCode::FAILURE;
    }
    println!(
        "wrote {} ({} operations, {} filters, {} modifiers, {} bytes) in {:?}",
        options.out.display(),
        operations.len(),
        filters.len(),
        modifiers.len(),
        data.len(),
        started.elapsed()
    );
    println!("skipped non-utf8: {skipped}");
    ExitCode::SUCCESS
}

fn mine_pairs(rule: &Rule, pairs: &mut HashMap<String, BTreeSet<String>>) {
    let filter_names = {
        let mut names = Vec::new();
        flatten_filter_names(&rule.filters, &mut names);
        names
    };
    for operation in &rule.operations {
        if operation.name == "default" {
            continue;
        }
        let entry = pairs.entry(operation.name.clone()).or_default();
        for name in &filter_names {
            entry.insert((*name).to_string());
        }
    }
}

fn flatten_filter_names<'a>(filters: &'a [Filter], out: &mut Vec<&'a str>) {
    for filter in filters {
        out.push(filter.name.as_str());
        flatten_filter_names(&filter.nested, out);
    }
}

fn collect_mined_filters(filters: &[Filter], counts: &mut HashMap<String, usize>) {
    for filter in filters {
        *counts.entry(filter.name.clone()).or_default() += 1;
        collect_mined_filters(&filter.nested, counts);
    }
}

fn arg_kind(name: &str) -> &'static str {
    if ops::registry::is_regex_filter(name) {
        "ArgKind::Regex"
    } else if ops::registry::is_combinator(name) {
        "ArgKind::Expr"
    } else if ops::registry::is_path_filter(name) {
        "ArgKind::Path"
    } else if matches!(
        name,
        "extension"
            | "extension-class"
            | "global-name"
            | "local"
            | "remote"
            | "sysctl-name"
            | "sysctl-name-prefix"
            | "preference-domain"
            | "signing-identifier"
            | "process-attribute"
            | "device-name"
            | "vnode-type"
            | "necp-client-action"
    ) {
        "ArgKind::String"
    } else if matches!(name, "entitlement-is-bool-true") {
        "ArgKind::Bool"
    } else if name.ends_with("-number")
        || name.ends_with("-id")
        || name.ends_with("-count")
        || name.ends_with("-flags")
        || matches!(name, "entitlement-load" | "syscall-number" | "target")
    {
        "ArgKind::Int"
    } else {
        "ArgKind::Unknown"
    }
}

fn render_registry(
    operations: &HashMap<String, usize>,
    filters: &HashMap<String, usize>,
    modifiers: &HashMap<String, usize>,
    pairs: &HashMap<String, BTreeSet<String>>,
) -> String {
    let mut out = String::new();
    out.push_str("// @generated by `cargo run -p xtask -- mine-corpus`.\n");
    out.push_str("// Mined from the SBPL corpus; do not edit by hand.\n\n");

    out.push_str("pub static OPERATIONS: &[OperationInfo] = &[\n");
    let mut operation_names: Vec<&String> = operations.keys().collect();
    operation_names.sort();
    for name in operation_names {
        out.push_str("    OperationInfo {\n");
        out.push_str(&format!("        name: {:?},\n", name));
        out.push_str(&format!(
            "        observed: {},\n",
            operations.get(name).copied().unwrap_or(0)
        ));
        out.push_str("        filters: &[");
        if let Some(observed) = pairs.get(name) {
            let mut first = true;
            for filter in observed {
                if !first {
                    out.push_str(", ");
                }
                first = false;
                out.push_str(&format!("{:?}", filter));
            }
        }
        out.push_str("],\n    },\n");
    }
    out.push_str("];\n\n");

    out.push_str("pub static FILTERS: &[FilterInfo] = &[\n");
    let mut filter_names: Vec<&String> = filters.keys().collect();
    filter_names.sort();
    for name in filter_names {
        out.push_str("    FilterInfo {\n");
        out.push_str(&format!("        name: {:?},\n", name));
        out.push_str(&format!(
            "        observed: {},\n",
            filters.get(name).copied().unwrap_or(0)
        ));
        out.push_str(&format!("        kind: {},\n", arg_kind(name)));
        out.push_str("    },\n");
    }
    out.push_str("];\n\n");

    out.push_str("pub static MODIFIERS: &[ModifierInfo] = &[\n");
    let mut modifier_names: Vec<&String> = modifiers.keys().collect();
    modifier_names.sort();
    for name in modifier_names {
        out.push_str("    ModifierInfo {\n");
        out.push_str(&format!("        name: {:?},\n", name));
        out.push_str(&format!(
            "        observed: {},\n",
            modifiers.get(name).copied().unwrap_or(0)
        ));
        out.push_str("    },\n");
    }
    out.push_str("];\n");
    out
}

fn non_trivia_text(tree: &sbpl::SyntaxTree) -> Vec<String> {
    tree.tokens()
        .iter()
        .filter(|token| !token.kind.is_trivia())
        .map(|token| {
            let mut text = String::from(token.kind.as_str());
            text.push('\u{1}');
            text.push_str(token.text(tree.source()));
            text
        })
        .collect()
}

fn rule_signatures(analysis: &Analysis) -> Vec<String> {
    let mut signatures: Vec<String> = analysis.rules.iter().map(Rule::signature).collect();
    signatures.sort();
    signatures
}

fn fmt_debug(options: &Options) -> ExitCode {
    let Some(path) = options.file.as_deref() else {
        eprintln!("usage: xtask fmt-debug FILE");
        return ExitCode::from(2);
    };
    let Some(source) = load(path) else {
        return ExitCode::FAILURE;
    };
    let tree = sbpl::parse(&source);
    let opts = FormatOptions {
        style: Style::Canonical,
        indent: 2,
        width: 100,
    };
    let first = format(&tree, opts);
    let second = format(&sbpl::parse(&first), opts);
    if first == second {
        println!("idempotent");
        return ExitCode::SUCCESS;
    }
    let a: Vec<&str> = first.lines().collect();
    let b: Vec<&str> = second.lines().collect();
    for i in 0..a.len().max(b.len()) {
        let left = a.get(i).copied().unwrap_or("<missing>");
        let right = b.get(i).copied().unwrap_or("<missing>");
        if left != right {
            println!("first difference at line {}", i + 1);
            for j in i.saturating_sub(6)..i {
                println!("  {:>4} | {}", j + 1, a.get(j).copied().unwrap_or(""));
            }
            println!("  {:>4} | {}   (pass 1)", i + 1, left);
            println!("  {:>4} | {}   (pass 2)", i + 1, right);
            for (j, line) in a.iter().enumerate().take((i + 6).min(a.len())).skip(i + 1) {
                println!("  {:>4} | {}", j + 1, line);
            }
            break;
        }
    }
    ExitCode::FAILURE
}

fn limit<T>(mut items: Vec<T>, limit: Option<usize>) -> Vec<T> {
    if let Some(limit) = limit {
        items.truncate(limit);
    }
    items
}

#[allow(dead_code)]
fn effect_name(effect: Effect) -> &'static str {
    effect.as_str()
}
