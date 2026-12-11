//! Developer tasks: corpus census, validation and registry mining.
//!
//! Usage:
//!   cargo run -p xtask -- fmt-debug FILE
//!   cargo run -p xtask -- census        [--corpus DIR] [--limit N]
//!   cargo run -p xtask -- check-corpus  [--corpus DIR] [--skip-fmt] [--limit N]
//!   cargo run -p xtask -- mine-corpus   [--corpus DIR] [--out FILE]
//!   cargo run -p xtask -- fuzz          [--seed S] [--cases N] [--dir DIR]... [--save DIR]
//!
//! `--corpus` defaults to `$SBPL_CORPUS_DIR`, then to the local corpus path.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::string::FromUtf8Error;
use std::time::Instant;

use clap::{Parser, Subcommand};
use sbpl::format::{format, FormatOptions, Style};
use sbpl::ops::{self, Analysis, Filter, Rule};

const DEFAULT_CORPUS: &str = "/home/rafael/sbpl-corpus/files";
const REGISTRY_OUT: &str = "crates/sbpl/src/ops/registry_data.rs";

#[derive(Parser)]
#[command(about = "Developer tasks: corpus census, validation and registry mining")]
struct Cli {
    #[command(subcommand)]
    task: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Corpus statistics: sizes, versions, operation/filter usage.
    Census(CorpusArgs),
    /// Parse, roundtrip and format every corpus file; fail on any regression.
    CheckCorpus {
        #[command(flatten)]
        corpus: CorpusArgs,
        /// Only check the syntax layer.
        #[arg(long)]
        skip_fmt: bool,
    },
    /// Regenerate the operation/filter registry from the corpus.
    MineCorpus {
        #[command(flatten)]
        corpus: CorpusArgs,
        #[arg(long, default_value = REGISTRY_OUT)]
        out: PathBuf,
    },
    /// Show where canonical formatting of one file is not idempotent.
    FmtDebug { file: PathBuf },
    /// Mutation-fuzz the fixtures against every invariant; fail on any break.
    Fuzz(FuzzArgs),
}

#[derive(clap::Args)]
struct FuzzArgs {
    /// Campaign seed; case `n` of a seed is always the same input.
    #[arg(long, default_value_t = 0x5b91)]
    seed: u64,
    /// First case number.
    #[arg(long, default_value_t = 0)]
    start: u32,
    /// Cases per file.
    #[arg(long, default_value_t = 200)]
    cases: u32,
    /// Directories whose files seed the mutations.
    #[arg(long = "dir", default_values = ["fixtures/edge", "fixtures/corpus-lite"])]
    dirs: Vec<PathBuf>,
    /// Shrink each failure and write it to this directory.
    #[arg(long)]
    save: Option<PathBuf>,
}

#[derive(clap::Args)]
struct CorpusArgs {
    #[arg(long, env = "SBPL_CORPUS_DIR", default_value = DEFAULT_CORPUS)]
    corpus: PathBuf,
    /// Only process the first N files (sorted by path).
    #[arg(long)]
    limit: Option<usize>,
}

#[derive(Debug, thiserror::Error)]
enum XtaskError {
    #[error("cannot list {}", path.display())]
    ReadDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot read {}", path.display())]
    ReadFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{} is not UTF-8", path.display())]
    NotUtf8 {
        path: PathBuf,
        #[source]
        source: FromUtf8Error,
    },
    #[error("cannot write {}", path.display())]
    WriteFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// The error and its source chain on one line: `outer: cause: root cause`.
fn report(err: &XtaskError) -> String {
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        out.push_str(": ");
        out.push_str(&cause.to_string());
        source = cause.source();
    }
    out
}

fn main() -> ExitCode {
    let result = match Cli::parse().task {
        Task::Census(corpus) => census(&corpus),
        Task::CheckCorpus { corpus, skip_fmt } => check_corpus(&corpus, skip_fmt),
        Task::MineCorpus { corpus, out } => mine_corpus(&corpus, &out),
        Task::FmtDebug { file } => fmt_debug(&file),
        Task::Fuzz(args) => fuzz(&args),
    };
    result.unwrap_or_else(|err| {
        eprintln!("xtask: {}", report(&err));
        ExitCode::from(2)
    })
}

fn corpus_files(args: &CorpusArgs) -> Result<Vec<PathBuf>, XtaskError> {
    let mut files = Vec::new();
    walk(&args.corpus, &mut files)?;
    files.sort();
    if let Some(limit) = args.limit {
        files.truncate(limit);
    }
    Ok(files)
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), XtaskError> {
    let read_dir_error = |source| XtaskError::ReadDir {
        path: dir.to_path_buf(),
        source,
    };
    for entry in fs::read_dir(dir).map_err(read_dir_error)? {
        let entry = entry.map_err(read_dir_error)?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(read_dir_error)?;
        if file_type.is_dir() {
            walk(&path, out)?;
        } else if file_type.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn load(path: &Path) -> Result<String, XtaskError> {
    let bytes = fs::read(path).map_err(|source| XtaskError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    String::from_utf8(bytes).map_err(|source| XtaskError::NotUtf8 {
        path: path.to_path_buf(),
        source,
    })
}

/// [`load`] for corpus scans: non-UTF-8 files are reported and skipped
/// (`Ok(None)`), any other failure ends the task.
fn load_corpus_file(path: &Path) -> Result<Option<String>, XtaskError> {
    match load(path) {
        Ok(source) => Ok(Some(source)),
        Err(err @ XtaskError::NotUtf8 { .. }) => {
            eprintln!("skip: {}", report(&err));
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

fn census(args: &CorpusArgs) -> Result<ExitCode, XtaskError> {
    let files = corpus_files(args)?;
    println!("corpus: {}", args.corpus.display());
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
        let Some(source) = load_corpus_file(path)? else {
            non_utf8 += 1;
            continue;
        };
        total_bytes += source.len();
        let tree = sbpl::parse(&source);
        max_depth = max_depth.max(tree.depth());
        lex_errors += tree
            .diagnostics
            .iter()
            .filter(|d| d.code.as_str().starts_with("lex."))
            .count();
        if tree.has_errors() {
            parse_errors += 1;
        }
        let analysis = ops::analyze(&tree);
        if !analysis.complete() {
            dynamic_files += 1;
        }
        rules += analysis.rules.len();
        if let Some(version) = analysis.versions.first() {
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
    println!("files with any error diagnostic: {parse_errors}");
    println!("lexer diagnostics: {lex_errors}");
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
    Ok(ExitCode::SUCCESS)
}

fn collect_filters(filters: &[Filter], counts: &mut HashMap<String, usize>) {
    for filter in filters {
        *counts.entry(filter.name.clone()).or_default() += 1;
        collect_filters(&filter.nested, counts);
    }
}

fn check_corpus(args: &CorpusArgs, skip_fmt: bool) -> Result<ExitCode, XtaskError> {
    let files = corpus_files(args)?;
    println!(
        "checking {} files in {}",
        files.len(),
        args.corpus.display()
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
        let Some(source) = load_corpus_file(path)? else {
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

        if !skip_fmt {
            let canonical = format(
                &tree,
                &FormatOptions::default()
                    .with_style(Style::Canonical)
                    .with_indent(2)
                    .with_width(100),
            );
            let reparsed = sbpl::parse(&canonical);
            let again = format(
                &reparsed,
                &FormatOptions::default()
                    .with_style(Style::Canonical)
                    .with_indent(2)
                    .with_width(100),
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
                &FormatOptions::default()
                    .with_style(Style::Preserve)
                    .with_indent(2)
                    .with_width(100),
            );
            let reparsed = sbpl::parse(&preserved);
            let again = format(
                &reparsed,
                &FormatOptions::default()
                    .with_style(Style::Preserve)
                    .with_indent(2)
                    .with_width(100),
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
        Ok(ExitCode::SUCCESS)
    } else {
        println!("\nFAILURES (showing up to 40):");
        for failure in failures.iter().take(40) {
            println!("  {failure}");
        }
        Ok(ExitCode::FAILURE)
    }
}

fn mine_corpus(args: &CorpusArgs, out: &Path) -> Result<ExitCode, XtaskError> {
    let files = corpus_files(args)?;
    println!("mining {} files in {}", files.len(), args.corpus.display());
    let started = Instant::now();

    let mut operations: HashMap<String, usize> = HashMap::new();
    let mut filters: HashMap<String, usize> = HashMap::new();
    let mut modifiers: HashMap<String, usize> = HashMap::new();
    let mut pairs: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut skipped = 0usize;

    for path in &files {
        let Some(source) = load_corpus_file(path)? else {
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
    let write_error = |source| XtaskError::WriteFile {
        path: out.to_path_buf(),
        source,
    };
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).map_err(write_error)?;
    }
    fs::write(out, &data).map_err(write_error)?;
    println!(
        "wrote {} ({} operations, {} filters, {} modifiers, {} bytes) in {:?}",
        out.display(),
        operations.len(),
        filters.len(),
        modifiers.len(),
        data.len(),
        started.elapsed()
    );
    println!("skipped non-utf8: {skipped}");
    Ok(ExitCode::SUCCESS)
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

fn fmt_debug(path: &Path) -> Result<ExitCode, XtaskError> {
    let source = load(path)?;
    let tree = sbpl::parse(&source);
    let opts = FormatOptions::default()
        .with_style(Style::Canonical)
        .with_indent(2)
        .with_width(100);
    let first = format(&tree, &opts);
    let second = format(&sbpl::parse(&first), &opts);
    if first == second {
        println!("idempotent");
        return Ok(ExitCode::SUCCESS);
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
    Ok(ExitCode::FAILURE)
}

fn fuzz(args: &FuzzArgs) -> Result<ExitCode, XtaskError> {
    let mut files = Vec::new();
    for dir in &args.dirs {
        walk(dir, &mut files)?;
    }
    files.retain(|path| path.extension() != Some(std::ffi::OsStr::new("md")));
    files.sort();
    let started = Instant::now();
    let cases = args.start..args.start.saturating_add(args.cases);
    let mut failed = 0usize;
    let mut saved = BTreeSet::new();
    for path in &files {
        let Some(source) = load_corpus_file(path)? else {
            continue;
        };
        for failure in sbpl_check::run(&source, args.seed, cases.clone()) {
            failed += 1;
            let what: Vec<String> = failure.violations.iter().map(ToString::to_string).collect();
            println!(
                "{} seed {} case {}: {}",
                path.display(),
                args.seed,
                failure.case,
                what.join(", ")
            );
            let Some(dir) = &args.save else { continue };
            let invariant = failure.violations[0].invariant;
            let small = sbpl_check::shrink_violation(&failure.input, invariant);
            println!("  shrunk: {small:?}");
            if saved.insert(small.clone()) {
                let out = dir.join(format!("{invariant}-{:016x}.sb", fnv1a(&small)));
                fs::write(&out, &small).map_err(|source| XtaskError::WriteFile {
                    path: out.clone(),
                    source,
                })?;
                println!("  saved: {}", out.display());
            }
        }
    }
    println!(
        "fuzz: {} files x {} cases (seed {}, from {}): {failed} failures in {:.1?}",
        files.len(),
        args.cases,
        args.seed,
        args.start,
        started.elapsed()
    );
    Ok(if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// FNV-1a, for stable file names of saved failures.
fn fnv1a(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}
