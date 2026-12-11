//! `sbpl` command-line interface.
//!
//! Every command reads files (or `-` for stdin) and emits either human text or
//! a stable JSON envelope carrying a `schema` string.

mod error;

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{json, Map, Value as Json};

use crate::error::CliError;
use sbpl::diff::{diff, RuleDiff};
use sbpl::format::{format, FormatOptions, Style};
use sbpl::lint::{lint, LintOptions};
use sbpl::ops::{self, Analysis, Effect, Family};
use sbpl::syntax::{Diagnostic, Severity, Span, SyntaxNode, SyntaxTree};

#[derive(Parser)]
#[command(
    name = "sbpl",
    version,
    about = "Lossless syntax and operation toolkit for Apple Sandbox Profile Language",
    after_help = "Exit codes: 0 clean, 1 diagnostics or changes, 2 usage or I/O error."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Parse a profile and report structure or diagnostics.
    Parse(ParseArgs),
    /// Format a profile.
    Fmt(FmtArgs),
    /// Lint operations in a profile.
    Lint(LintArgs),
    /// Inspect the mined operation registry.
    Ops(OpsArgs),
    /// Compare two profiles structurally.
    Diff(DiffArgs),
    /// Summarize a profile for humans or machines.
    Explain(ExplainArgs),
    /// Process newline-delimited paths from stdin as NDJSON.
    Batch(BatchArgs),
}

#[derive(clap::Args)]
struct ParseArgs {
    /// Emit a JSON envelope.
    #[arg(long)]
    json: bool,
    /// Emit the concrete syntax tree as an s-expression.
    #[arg(long, conflicts_with_all = ["json", "tokens"])]
    sexp: bool,
    /// Emit the lossless token stream as TSV.
    #[arg(long, conflicts_with_all = ["json", "sexp"])]
    tokens: bool,
    /// Files to read; `-` means stdin.
    #[arg(value_name = "FILE")]
    files: Vec<PathBuf>,
}

#[derive(clap::Args)]
struct FmtArgs {
    /// Do not write output; exit 1 if any file is not already formatted.
    #[arg(long, conflicts_with = "write")]
    check: bool,
    /// Rewrite files in place.
    #[arg(long)]
    write: bool,
    #[arg(long, value_enum, default_value_t = StyleArg::Preserve)]
    style: StyleArg,
    /// Spaces per nesting level.
    #[arg(long, default_value_t = 2)]
    indent: usize,
    /// Target width for canonical inline rendering.
    #[arg(long, default_value_t = 100)]
    width: usize,
    #[arg(value_name = "FILE")]
    files: Vec<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum StyleArg {
    Preserve,
    Canonical,
}

impl From<StyleArg> for Style {
    fn from(value: StyleArg) -> Self {
        match value {
            StyleArg::Preserve => Style::Preserve,
            StyleArg::Canonical => Style::Canonical,
        }
    }
}

#[derive(clap::Args)]
struct LintArgs {
    #[arg(long, value_enum, default_value_t = LintFormat::Text)]
    format: LintFormat,
    /// Exit 1 on warnings as well as errors.
    #[arg(long)]
    deny_warnings: bool,
    /// Suppress informational diagnostics.
    #[arg(long)]
    no_info: bool,
    #[arg(value_name = "FILE")]
    files: Vec<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum LintFormat {
    Text,
    Json,
}

#[derive(clap::Args)]
struct OpsArgs {
    /// List every mined operation.
    #[arg(long)]
    list: bool,
    /// Show details for one operation.
    #[arg(long, value_name = "NAME")]
    lookup: Option<String>,
    /// Report operations used by FILE that are not in the registry.
    #[arg(long, value_name = "FILE")]
    unregistered: Option<PathBuf>,
    /// Emit JSON for --list or --lookup.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
struct DiffArgs {
    old: PathBuf,
    new: PathBuf,
    #[arg(long)]
    json: bool,
    /// Exit 0 even when the profiles differ.
    #[arg(long)]
    exit_zero: bool,
}

#[derive(clap::Args)]
struct ExplainArgs {
    #[arg(value_name = "FILE")]
    file: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
struct BatchArgs {
    #[arg(long, value_enum, default_value_t = BatchMode::Lint)]
    mode: BatchMode,
    /// Read paths from this file instead of stdin.
    #[arg(long, value_name = "FILE")]
    paths_from: Option<PathBuf>,
    #[arg(long)]
    deny_warnings: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum BatchMode {
    Parse,
    Lint,
    Analyze,
}

/// The formats of `--json` and `batch`.
mod schema {
    pub const PARSE: &str = "sbpl.parse/1";
    pub const ANALYZE: &str = "sbpl.analyze/1";
    pub const LINT: &str = "sbpl.lint/1";
    pub const DIFF: &str = "sbpl.diff/1";
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("sbpl: {}", err.report());
            ExitCode::from(2)
        }
    }
}

fn run(command: Command) -> Result<u8, CliError> {
    match command {
        Command::Parse(args) => parse_command(args),
        Command::Fmt(args) => fmt_command(args),
        Command::Lint(args) => lint_command(args),
        Command::Ops(args) => ops_command(args),
        Command::Diff(args) => diff_command(args),
        Command::Explain(args) => explain_command(args),
        Command::Batch(args) => batch_command(args),
    }
}

// ---------------------------------------------------------------------------
// parse

fn parse_command(args: ParseArgs) -> Result<u8, CliError> {
    let files = default_files(args.files);
    let mut status = 0u8;
    let mut envelope = Vec::new();

    for file in &files {
        let source = read_input(file)?;
        let tree = sbpl::parse(&source);
        if tree.has_errors() {
            status = 1;
        }
        if args.tokens {
            print!("{}", token_dump(&tree));
        } else if args.sexp {
            print!("{}", sexp_dump(&tree, &tree.root));
            println!();
        } else if args.json {
            envelope.push(parse_json(file, &source, &tree));
        } else {
            println!(
                "{}: {} bytes, depth {}, {} top-level forms, {} diagnostic(s)",
                display_path(file),
                source.len(),
                tree.depth(),
                tree.root.children.len(),
                tree.diagnostics.len()
            );
            print_diagnostics_text(file, &source, &tree.diagnostics);
        }
    }

    if args.json {
        let out = json!({
            "schema": schema::PARSE,
            "version": sbpl::VERSION,
            "files": envelope,
        });
        println!("{out}");
    }
    Ok(status)
}

fn parse_json(path: &Path, source: &str, tree: &SyntaxTree) -> Json {
    json!({
        "path": display_path(path),
        "bytes": source.len(),
        "ok": !tree.has_errors(),
        "depth": tree.depth(),
        "top_level_forms": tree.root.children.len(),
        "tokens": tree.tokens().len(),
        "diagnostics": diagnostics_json(source, &tree.diagnostics),
    })
}

fn token_dump(tree: &SyntaxTree) -> String {
    tree.tokens()
        .iter()
        .map(|token| {
            let Span { start, end } = token.span;
            format!(
                "{}\t{start}\t{end}\t{}\n",
                token.kind,
                token.text(tree.source())
            )
        })
        .collect()
}

fn sexp_dump(tree: &SyntaxTree, node: &SyntaxNode) -> String {
    let source = tree.source();
    match &node.kind {
        sbpl::syntax::NodeKind::Root => {
            let mut out = String::from("(root");
            for child in &node.children {
                out.push(' ');
                out.push_str(&sexp_dump(tree, child));
            }
            out.push(')');
            out
        }
        sbpl::syntax::NodeKind::List(_) => {
            let mut out = String::from("(list");
            for child in &node.children {
                out.push(' ');
                out.push_str(&sexp_dump(tree, child));
            }
            out.push(')');
            out
        }
        sbpl::syntax::NodeKind::Quote(kind) => {
            let child = node
                .children
                .first()
                .map(|c| sexp_dump(tree, c))
                .unwrap_or_default();
            format!("({} {child})", kind.marker())
        }
        sbpl::syntax::NodeKind::Atom => format!("(atom {:?})", node.text(source)),
        sbpl::syntax::NodeKind::Str(_) => format!("(string {:?})", node.text(source)),
        sbpl::syntax::NodeKind::Directive => format!("(directive {:?})", node.text(source)),
        other => format!("({} {:?})", other.as_str(), node.text(source)),
    }
}

// ---------------------------------------------------------------------------
// fmt

fn fmt_command(args: FmtArgs) -> Result<u8, CliError> {
    let files = default_files(args.files);
    let options = FormatOptions::default()
        .with_style(args.style.into())
        .with_indent(args.indent.max(1))
        .with_width(args.width.max(20));
    let mut status = 0u8;
    for file in &files {
        let source = read_input(file)?;
        let tree = sbpl::parse(&source);
        let formatted = format(&tree, &options);
        if args.check {
            if formatted != source {
                eprintln!("{}: not formatted", display_path(file));
                status = 1;
            }
        } else if args.write {
            if file == Path::new("-") {
                return Err(CliError::WriteToStdin);
            }
            std::fs::write(file, formatted.as_bytes()).map_err(|source| CliError::WriteFile {
                path: file.clone(),
                source,
            })?;
        } else {
            print!("{formatted}");
        }
    }
    Ok(status)
}

// ---------------------------------------------------------------------------
// lint

fn lint_command(args: LintArgs) -> Result<u8, CliError> {
    let files = default_files(args.files);
    let mut options = LintOptions::default();
    if args.no_info {
        options = options.without_info();
    }
    let mut status = 0u8;
    let mut envelope = Vec::new();

    for file in &files {
        let source = read_input(file)?;
        let tree = sbpl::parse(&source);
        let analysis = ops::analyze(&tree);
        let diagnostics = all_diagnostics(&tree, &analysis, &options);

        if diagnostics.iter().any(|d| d.severity == Severity::Error)
            || (args.deny_warnings && diagnostics.iter().any(|d| d.severity == Severity::Warning))
        {
            status = 1;
        }

        match args.format {
            LintFormat::Json => envelope.push(json!({
                "path": display_path(file),
                "complete": analysis.complete(),
                "diagnostics": diagnostics_json(&source, &diagnostics),
            })),
            LintFormat::Text => print_diagnostics_text(file, &source, &diagnostics),
        }
    }

    if matches!(args.format, LintFormat::Json) {
        println!(
            "{}",
            json!({
                "schema": schema::LINT,
                "version": sbpl::VERSION,
                "files": envelope,
            })
        );
    }
    Ok(status)
}

// ---------------------------------------------------------------------------
// ops

fn ops_command(args: OpsArgs) -> Result<u8, CliError> {
    if let Some(name) = &args.lookup {
        let Some(info) = ops::registry::lookup_operation(name) else {
            return Err(CliError::UnknownOperation(name.clone()));
        };
        if args.json {
            println!(
                "{}",
                json!({
                    "schema": "sbpl.ops/1",
                    "operation": {
                        "name": info.name,
                        "family": ops::registry::family_of(info.name).as_str(),
                        "wildcard": info.name.ends_with('*'),
                        "observed": info.observed,
                        "filters": info.filters,
                    }
                })
            );
        } else {
            println!("name:      {}", info.name);
            println!(
                "family:    {}",
                ops::registry::family_of(info.name).as_str()
            );
            println!("wildcard:  {}", info.name.ends_with('*'));
            println!("observed:  {}", info.observed);
            println!("filters:   {}", info.filters.join(", "));
        }
        return Ok(0);
    }

    if let Some(file) = &args.unregistered {
        let source = read_input(file)?;
        let tree = sbpl::parse(&source);
        let analysis = ops::analyze(&tree);
        let mut unknown: Vec<String> = Vec::new();
        for operation in analysis.rules.iter().flat_map(|r| r.operations.iter()) {
            if ops::registry::lookup_operation(&operation.name).is_none()
                && !unknown.iter().any(|name| name == &operation.name)
            {
                unknown.push(operation.name.clone());
            }
        }
        if args.json {
            println!(
                "{}",
                json!({
                    "schema": "sbpl.ops/1",
                    "path": display_path(file),
                    "unregistered": unknown,
                })
            );
        } else {
            for name in &unknown {
                println!("{name}");
            }
        }
        return Ok(if unknown.is_empty() { 0 } else { 1 });
    }

    // --list (also the default when neither --lookup nor --unregistered is set)
    if args.json {
        let operations: Vec<Json> = ops::registry::operations()
            .iter()
            .map(|info| {
                json!({
                    "name": info.name,
                    "family": ops::registry::family_of(info.name).as_str(),
                    "wildcard": info.name.ends_with('*'),
                    "observed": info.observed,
                    "filters": info.filters,
                })
            })
            .collect();
        println!(
            "{}",
            json!({
                "schema": "sbpl.ops/1",
                "operations": operations,
                "filters": ops::registry::filters().iter().map(|f| json!({
                    "name": f.name,
                    "kind": f.kind.as_str(),
                    "observed": f.observed,
                })).collect::<Vec<_>>(),
            })
        );
    } else {
        for info in ops::registry::operations() {
            println!(
                "{:<40} {:<8} {:>8}  {}",
                info.name,
                ops::registry::family_of(info.name).as_str(),
                info.observed,
                info.filters.join(",")
            );
        }
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// diff

fn diff_command(args: DiffArgs) -> Result<u8, CliError> {
    let old_source = read_input(&args.old)?;
    let new_source = read_input(&args.new)?;
    let old_analysis = ops::analyze(&sbpl::parse(&old_source));
    let new_analysis = ops::analyze(&sbpl::parse(&new_source));
    let result = diff(&old_analysis, &new_analysis);

    if args.json {
        println!(
            "{}",
            json!({
                "schema": schema::DIFF,
                "version": sbpl::VERSION,
                "old": display_path(&args.old),
                "new": display_path(&args.new),
                "privilege": result.privilege.as_str(),
                "unchanged": result.unchanged,
                "added": result.added.iter().map(|c| c.signature.to_string()).collect::<Vec<_>>(),
                "removed": result.removed.iter().map(|c| c.signature.to_string()).collect::<Vec<_>>(),
                "changed": result.changed.iter().map(|c| json!({
                    "before": c.before.to_string(),
                    "after": c.after.to_string(),
                })).collect::<Vec<_>>(),
                "reordered": result.reordered.iter().map(|r| json!({
                    "overridden": r.overridden.signature.to_string(),
                    "winner": r.winner.signature.to_string(),
                })).collect::<Vec<_>>(),
            })
        );
    } else {
        print_diff(&result);
    }

    if args.exit_zero || result.is_empty() {
        Ok(0)
    } else {
        Ok(1)
    }
}

fn print_diff(result: &RuleDiff) {
    println!(
        "privilege: {}  unchanged: {}  added: {}  removed: {}  changed: {}  reordered: {}",
        result.privilege,
        result.unchanged,
        result.added.len(),
        result.removed.len(),
        result.changed.len(),
        result.reordered.len()
    );
    for added in &result.added {
        println!("+ {}", added.signature);
    }
    for removed in &result.removed {
        println!("- {}", removed.signature);
    }
    for changed in &result.changed {
        println!("~ before: {}", changed.before);
        println!("  after:  {}", changed.after);
    }
    for reordered in &result.reordered {
        println!("> moved after: {}", reordered.overridden.signature);
        println!("  now wins:    {}", reordered.winner.signature);
    }
}

// ---------------------------------------------------------------------------
// explain

fn explain_command(args: ExplainArgs) -> Result<u8, CliError> {
    let source = read_input(&args.file)?;
    let tree = sbpl::parse(&source);
    let analysis = ops::analyze(&tree);
    let diagnostics = all_diagnostics(&tree, &analysis, &LintOptions::default());
    let status = if diagnostics.iter().any(|d| d.severity == Severity::Error) {
        1
    } else {
        0
    };

    let mut family_counts: Vec<(Family, usize)> = Vec::new();
    for family in [
        Family::File,
        Family::Mach,
        Family::Ipc,
        Family::Iokit,
        Family::Sysctl,
        Family::Syscall,
        Family::Process,
        Family::Network,
        Family::System,
        Family::Other,
    ] {
        let count = analysis
            .rules
            .iter()
            .flat_map(|r| r.operations.iter())
            .filter(|op| ops::registry::family_of(&op.name) == family)
            .count();
        if count > 0 {
            family_counts.push((family, count));
        }
    }

    if args.json {
        println!(
            "{}",
            json!({
                "schema": schema::ANALYZE,
                "version": sbpl::VERSION,
                "path": display_path(&args.file),
                "sbpl_version": analysis.versions.first().map(|v| v.value.as_str()),
                "complete": analysis.complete(),
                "rules": analysis.rules.len(),
                "allow": analysis.rules_with_effect(Effect::Allow).count(),
                "deny": analysis.rules_with_effect(Effect::Deny).count(),
                "delegate": analysis.rules_with_effect(Effect::Delegate).count(),
                "defaults": {
                    "allow": analysis.has_rule(Effect::Allow, true),
                    "deny": analysis.has_rule(Effect::Deny, true),
                },
                "operations": analysis.operation_names().count(),
                "families": family_counts.iter().map(|(family, count)| json!({
                    "family": family.as_str(),
                    "operations": count,
                })).collect::<Vec<_>>(),
                "dynamics": analysis.dynamics.iter().map(|d| json!({
                    "kind": d.kind.as_str(),
                    "head": d.head,
                    "start": d.span.start,
                    "end": d.span.end,
                })).collect::<Vec<_>>(),
                "diagnostics": diagnostics_json(&source, &diagnostics),
            })
        );
    } else {
        println!("path:       {}", display_path(&args.file));
        println!(
            "version:    {}",
            analysis
                .versions
                .first()
                .map(|v| v.value.as_str())
                .unwrap_or("(none)")
        );
        println!("complete:   {}", analysis.complete());
        println!("rules:      {}", analysis.rules.len());
        println!(
            "effects:    allow {}  deny {}  delegate {}",
            analysis.rules_with_effect(Effect::Allow).count(),
            analysis.rules_with_effect(Effect::Deny).count(),
            analysis.rules_with_effect(Effect::Delegate).count()
        );
        println!(
            "defaults:   allow {}  deny {}",
            analysis.has_rule(Effect::Allow, true),
            analysis.has_rule(Effect::Deny, true)
        );
        println!("operations: {}", analysis.operation_names().count());
        for (family, count) in &family_counts {
            println!("  {:<8} {count}", family.as_str());
        }
        if !analysis.dynamics.is_empty() {
            println!("dynamic constructs:");
            for dynamic in &analysis.dynamics {
                println!(
                    "  {:<14} bytes {}..{}",
                    dynamic.kind.as_str(),
                    dynamic.span.start,
                    dynamic.span.end
                );
            }
        }
        if !diagnostics.is_empty() {
            println!("diagnostics:");
            print_diagnostics_text(&args.file, &source, &diagnostics);
        }
    }
    Ok(status)
}

// ---------------------------------------------------------------------------
// batch

fn batch_command(args: BatchArgs) -> Result<u8, CliError> {
    let list = match args.paths_from {
        Some(path) => {
            std::fs::read_to_string(&path).map_err(|source| CliError::ReadFile { path, source })?
        }
        None => {
            let mut buffer = String::new();
            io::stdin()
                .read_to_string(&mut buffer)
                .map_err(CliError::ReadStdin)?;
            buffer
        }
    };

    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut status = 0u8;
    for line in list.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let path = PathBuf::from(line);
        let source = match std::fs::read_to_string(&path) {
            Ok(source) => source,
            Err(err) => {
                let record = json!({
                    "schema": "sbpl.batch/1",
                    "path": line,
                    "ok": false,
                    "error": err.to_string(),
                });
                writeln!(out, "{record}").map_err(CliError::WriteOutput)?;
                status = 1;
                continue;
            }
        };
        let tree = sbpl::parse(&source);
        let analysis = ops::analyze(&tree);
        let record = match args.mode {
            BatchMode::Parse => json!({
                "schema": schema::PARSE,
                "path": line,
                "ok": !tree.has_errors(),
                "bytes": source.len(),
                "depth": tree.depth(),
                "top_level_forms": tree.root.children.len(),
                "diagnostics": diagnostics_json(&source, &tree.diagnostics),
            }),
            BatchMode::Lint => {
                let diagnostics = all_diagnostics(&tree, &analysis, &LintOptions::default());
                if diagnostics.iter().any(|d| d.severity == Severity::Error)
                    || (args.deny_warnings
                        && diagnostics.iter().any(|d| d.severity == Severity::Warning))
                {
                    status = 1;
                }
                json!({
                    "schema": schema::LINT,
                    "path": line,
                    "complete": analysis.complete(),
                    "diagnostics": diagnostics_json(&source, &diagnostics),
                })
            }
            BatchMode::Analyze => {
                json!({
                    "schema": schema::ANALYZE,
                    "path": line,
                    "version": analysis.versions.first().map(|v| v.value.as_str()),
                    "complete": analysis.complete(),
                    "rules": analysis.rules.len(),
                    "allow": analysis.rules_with_effect(Effect::Allow).count(),
                    "deny": analysis.rules_with_effect(Effect::Deny).count(),
                    "operations": analysis.operation_names().count(),
                    "dynamics": analysis.dynamics.len(),
                    "diagnostics": diagnostics_json(&source, &tree.diagnostics),
                })
            }
        };
        if tree.has_errors() {
            status = 1;
        }
        writeln!(out, "{record}").map_err(CliError::WriteOutput)?;
    }
    out.flush().map_err(CliError::WriteOutput)?;
    Ok(status)
}

// ---------------------------------------------------------------------------
// shared helpers

fn default_files(files: Vec<PathBuf>) -> Vec<PathBuf> {
    if files.is_empty() {
        vec![PathBuf::from("-")]
    } else {
        files
    }
}

fn read_input(path: &Path) -> Result<String, CliError> {
    if path == Path::new("-") {
        let mut buffer = String::new();
        io::stdin()
            .read_to_string(&mut buffer)
            .map_err(CliError::ReadStdin)?;
        Ok(buffer)
    } else {
        std::fs::read_to_string(path).map_err(|source| CliError::ReadFile {
            path: path.to_path_buf(),
            source,
        })
    }
}

fn display_path(path: &Path) -> String {
    if path == Path::new("-") {
        "<stdin>".to_string()
    } else {
        path.display().to_string()
    }
}

fn sort_diagnostics(diagnostics: &mut [Diagnostic]) {
    diagnostics.sort_by(|a, b| {
        a.span
            .start
            .cmp(&b.span.start)
            .then(a.span.end.cmp(&b.span.end))
            .then(a.code.cmp(&b.code))
    });
}

/// Syntax diagnostics plus operation lints, deduplicated and sorted. Every
/// command that reports diagnostics uses this so parse errors are never hidden.
fn all_diagnostics(
    tree: &SyntaxTree,
    analysis: &Analysis,
    options: &LintOptions,
) -> Vec<Diagnostic> {
    let mut diagnostics = tree.diagnostics.clone();
    diagnostics.extend(lint(tree, analysis, options));
    sort_diagnostics(&mut diagnostics);
    diagnostics.dedup_by(|a, b| a.span == b.span && a.code == b.code && a.message == b.message);
    diagnostics
}

fn print_diagnostics_text(path: &Path, source: &str, diagnostics: &[Diagnostic]) {
    let name = display_path(path);
    for diagnostic in diagnostics {
        let (line, column) = diagnostic.span.line_col(source);
        println!(
            "{}:{}:{}: {}[{}]: {}",
            name, line, column, diagnostic.severity, diagnostic.code, diagnostic.message
        );
    }
}

fn diagnostics_json(source: &str, diagnostics: &[Diagnostic]) -> Vec<Json> {
    diagnostics
        .iter()
        .map(|diagnostic| {
            let (line, column) = diagnostic.span.line_col(source);
            json!({
                "severity": diagnostic.severity.as_str(),
                "code": diagnostic.code.as_str(),
                "message": diagnostic.message,
                "start": diagnostic.span.start,
                "end": diagnostic.span.end,
                "line": line,
                "column": column,
            })
        })
        .collect()
}

#[allow(dead_code)]
fn span_json(span: Span) -> Json {
    let mut map = Map::new();
    map.insert("start".into(), json!(span.start));
    map.insert("end".into(), json!(span.end));
    Json::Object(map)
}
