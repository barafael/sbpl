use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sbpl")
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn edge(name: &str) -> PathBuf {
    fixtures().join("edge").join(name)
}

fn temp_dir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("sbpl-cli-tests")
        .join(format!("{}-{test}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> Output {
    run_with_stdin(args, "")
}

fn run_with_stdin(args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn parse_json(output: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout(output))
        .unwrap_or_else(|err| panic!("invalid json: {err}\n{}", stdout(output)))
}

#[test]
fn parse_json_envelope() {
    let path = edge("minimal.sbpl");
    let output = run(&["parse", "--json", path.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    let json = parse_json(&output);
    assert_eq!(json["schema"], "sbpl.parse/1");
    assert_eq!(json["files"][0]["ok"], true);
    assert_eq!(json["files"][0]["diagnostics"].as_array().unwrap().len(), 0);
    assert!(json["files"][0]["top_level_forms"].as_u64().unwrap() >= 5);
}

#[test]
fn parse_reports_invalid_input() {
    let path = edge("unclosed.sbpl");
    let output = run(&["parse", "--json", path.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    let json = parse_json(&output);
    assert_eq!(json["files"][0]["ok"], false);
    let codes: Vec<&str> = json["files"][0]["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"parse.unclosed-list"), "{codes:?}");
}

#[test]
fn parse_tokens_and_sexp_modes() {
    let path = edge("strings.sbpl");
    let tokens = run(&["parse", "--tokens", path.to_str().unwrap()]);
    assert!(tokens.status.success());
    assert!(stdout(&tokens).contains("regex\t"));
    assert!(stdout(&tokens).contains("string\t"));

    let sexp = run(&["parse", "--sexp", path.to_str().unwrap()]);
    assert!(sexp.status.success());
    assert!(stdout(&sexp).starts_with("(root"));
    assert!(stdout(&sexp).contains("(atom"));
}

#[test]
fn lint_json_reports_paths_and_exit_codes() {
    let path = edge("paths.sbpl");
    let output = run(&["lint", "--format", "json", path.to_str().unwrap()]);
    assert!(output.status.success(), "lint without --deny-warnings");
    let json = parse_json(&output);
    assert_eq!(json["schema"], "sbpl.lint/1");
    let codes: Vec<&str> = json["files"][0]["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"lint.relative-path"), "{codes:?}");
    assert_eq!(
        codes.iter().filter(|c| **c == "lint.home-path").count(),
        2,
        "`~/…` and `$HOME/…` both warn: {codes:?}"
    );

    let denied = run(&["lint", "--deny-warnings", path.to_str().unwrap()]);
    assert_eq!(denied.status.code(), Some(1));
}

#[test]
fn fmt_check_and_write() {
    let dir = temp_dir("fmt");
    let path = dir.join("messy.sbpl");
    fs::write(&path, "(allow file-read*\n      (subpath \"/a\"))\n").unwrap();

    let check = run(&["fmt", "--check", path.to_str().unwrap()]);
    assert_eq!(check.status.code(), Some(1));

    let write = run(&["fmt", "--write", path.to_str().unwrap()]);
    assert!(write.status.success(), "{}", stderr(&write));

    let check = run(&["fmt", "--check", path.to_str().unwrap()]);
    assert!(check.status.success(), "{}", stderr(&check));

    let canonical = run(&[
        "fmt",
        "--style",
        "canonical",
        "--write",
        path.to_str().unwrap(),
    ]);
    assert!(canonical.status.success());
    let first = fs::read_to_string(&path).unwrap();
    let again = run(&[
        "fmt",
        "--style",
        "canonical",
        "--write",
        path.to_str().unwrap(),
    ]);
    assert!(again.status.success());
    assert_eq!(first, fs::read_to_string(&path).unwrap());
}

#[test]
fn fmt_prints_to_stdout_by_default() {
    let path = edge("minimal.sbpl");
    let output = run(&["fmt", "--style", "canonical", path.to_str().unwrap()]);
    assert!(output.status.success());
    assert!(stdout(&output).contains("(deny default)"));
}

#[test]
fn diff_reports_privilege_and_change_exit() {
    let dir = temp_dir("diff");
    let old = dir.join("old.sbpl");
    let new = dir.join("new.sbpl");
    fs::write(
        &old,
        "(deny default)\n(allow file-read* (subpath \"/a\"))\n",
    )
    .unwrap();
    fs::write(
        &new,
        "(deny default)\n(allow file-read* (subpath \"/a\"))\n(allow file-write* (subpath \"/b\"))\n",
    )
    .unwrap();

    let output = run(&[
        "diff",
        "--json",
        old.to_str().unwrap(),
        new.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1));
    let json = parse_json(&output);
    assert_eq!(json["schema"], "sbpl.diff/1");
    assert_eq!(json["privilege"], "increased");
    assert_eq!(json["added"].as_array().unwrap().len(), 1);

    let zero = run(&[
        "diff",
        "--exit-zero",
        old.to_str().unwrap(),
        new.to_str().unwrap(),
    ]);
    assert!(zero.status.success());
}

#[test]
fn diff_reports_filter_change_privilege() {
    let dir = temp_dir("diff-filter");
    let old = dir.join("old.sbpl");
    let new = dir.join("new.sbpl");
    fs::write(
        &old,
        "(deny default)\n(allow file-read* (subpath \"/a\"))\n",
    )
    .unwrap();
    fs::write(
        &new,
        "(deny default)\n(allow file-read* (subpath \"/a\") (subpath \"/b\"))\n",
    )
    .unwrap();

    let output = run(&[
        "diff",
        "--json",
        old.to_str().unwrap(),
        new.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1));
    let json = parse_json(&output);
    assert_eq!(json["changed"].as_array().unwrap().len(), 1);
    assert_eq!(json["privilege"], "increased");
}

#[test]
fn ops_lookup_and_list() {
    let output = run(&["ops", "--lookup", "file-read*"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("family:    file"));

    let json = run(&["ops", "--list", "--json"]);
    assert!(json.status.success());
    let value = parse_json(&json);
    assert_eq!(value["schema"], "sbpl.ops/1");
    assert!(value["operations"].as_array().unwrap().len() > 100);
}

#[test]
fn ops_unregistered_exit_code() {
    let dir = temp_dir("unregistered");
    let path = dir.join("unknown.sbpl");
    fs::write(&path, "(deny default)\n(allow not-a-real-operation)\n").unwrap();
    let output = run(&["ops", "--unregistered", path.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).contains("not-a-real-operation"));
}

#[test]
fn explain_json() {
    let path = edge("dynamic.sbpl");
    let output = run(&["explain", "--json", path.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    let json = parse_json(&output);
    assert_eq!(json["schema"], "sbpl.analyze/1");
    assert_eq!(json["complete"], false);
    assert!(json["dynamics"].as_array().unwrap().len() >= 4);
    assert_eq!(json["sbpl_version"], "1");
}

#[test]
fn batch_emits_valid_ndjson() {
    let a = edge("minimal.sbpl");
    let b = edge("template.sbpl");
    let input = format!("{}\n{}\n", a.display(), b.display());
    let output = run_with_stdin(&["batch", "--mode", "parse"], &input);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    for line in lines {
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(value["schema"], "sbpl.parse/1");
        assert!(!value["path"].as_str().unwrap().is_empty());
    }
}

#[test]
fn explain_reports_syntax_errors_and_exits_one() {
    let path = edge("unclosed.sbpl");
    let output = run(&["explain", path.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stdout(&output).contains("parse.unclosed-list"));

    let json_output = run(&["explain", "--json", path.to_str().unwrap()]);
    let json = parse_json(&json_output);
    assert!(json["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == "parse.unclosed-list"));
}

#[test]
fn batch_reports_syntax_errors_in_every_mode() {
    let path = edge("unclosed.sbpl");
    let input = format!("{}\n", path.display());
    for mode in ["parse", "lint", "analyze"] {
        let output = run_with_stdin(&["batch", "--mode", mode], &input);
        assert_eq!(output.status.code(), Some(1), "mode {mode}");
        let text = stdout(&output);
        let value: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert!(
            value["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "parse.unclosed-list"),
            "mode {mode}: {value}"
        );
    }
}

#[test]
fn missing_file_is_an_io_error() {
    let output = run(&["parse", "/definitely/not/here.sbpl"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("sbpl:"));
}

#[test]
fn stdin_input() {
    let output = run_with_stdin(&["parse", "--json", "-"], "(version 1)\n(deny default)\n");
    assert!(output.status.success());
    let json = parse_json(&output);
    assert_eq!(json["files"][0]["path"], "<stdin>");
}

#[test]
fn io_errors_report_the_source_chain_and_exit_2() {
    let missing = temp_dir("missing").join("nope.sbpl");
    let output = run(&["parse", missing.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    let message = stderr(&output);
    assert!(
        message.starts_with(&format!("sbpl: cannot read {}: ", missing.display())),
        "{message}"
    );

    let output = run(&["ops", "--lookup", "no-such-operation"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        stderr(&output).trim(),
        "sbpl: unknown operation `no-such-operation`"
    );
}

#[test]
fn a_closed_output_ends_quietly() {
    // More output than a pipe holds, to a reader that is already gone.
    let profile = "(allow file-read* (literal \"/a\"))\n".repeat(20_000);
    let mut child = Command::new(bin())
        .args(["fmt", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    child
        .stdin
        .take()
        .unwrap()
        .write_all(profile.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(141), "{}", stderr(&output));
    assert_eq!(stderr(&output), "");
}

#[test]
fn a_file_that_is_not_utf8_is_its_own_error() {
    let file = temp_dir("not-utf8").join("latin1.sb");
    fs::write(&file, b"(allow file-read* (literal \"/caf\xe9\"))\n").unwrap();
    let output = run(&["lint", file.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    let message = stderr(&output);
    assert!(
        message.starts_with(&format!("sbpl: {} is not UTF-8: ", file.display())),
        "{message}"
    );

    let output = run_with_stdin(&["batch"], file.to_str().unwrap());
    let record: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert_eq!(record["ok"], false);
    assert!(
        record["error"].as_str().unwrap().contains("is not UTF-8"),
        "{record}"
    );
}

#[test]
fn every_token_is_one_tsv_row() {
    let source = "(allow\tx \"a\\\\b\nc\")\r\n; \u{1b}[2J\n";
    let tokens = run_with_stdin(&["parse", "--tokens"], source);
    assert!(tokens.status.success());
    let text = stdout(&tokens);
    let rows: Vec<Vec<&str>> = text.lines().map(|row| row.split('\t').collect()).collect();
    assert!(rows.iter().all(|row| row.len() == 4), "{text}");
    assert_eq!(rows.len(), sbpl::parse(source).tokens().len(), "{text}");
    let unescape = |field: &str| {
        let mut out = String::new();
        let mut chars = field.chars();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('u') => {
                    let hex: String = chars.by_ref().skip(1).take_while(|&c| c != '}').collect();
                    out.push(char::from_u32(u32::from_str_radix(&hex, 16).unwrap()).unwrap());
                }
                Some(other) => out.push(other),
                None => {}
            }
        }
        out
    };
    let joined: String = rows.iter().map(|row| unescape(row[3])).collect();
    assert_eq!(joined, source);
}

#[test]
fn text_output_shows_control_characters_escaped() {
    let source = "(allow file-read* (literal \"a\\x1b[31m\\nfake.sb:1:1: error[x]: y\"))\n";
    let lint = run_with_stdin(&["lint"], source);
    let text = stdout(&lint);
    assert!(!text.contains('\u{1b}'), "{text:?}");
    assert_eq!(text.lines().count(), 1, "{text:?}");
    assert!(text.contains("\\u{1b}[31m\\u{a}fake.sb"), "{text:?}");

    let dir = temp_dir("control-characters");
    let old = dir.join("old.sb");
    let new = dir.join("new.sb");
    fs::write(&old, "(version 1)\n").unwrap();
    // `ESC c` resets the terminal.
    fs::write(&new, "(allow \u{1b}c x)\n").unwrap();
    let diff = run(&["diff", old.to_str().unwrap(), new.to_str().unwrap()]);
    assert!(!stdout(&diff).contains('\u{1b}'), "{:?}", stdout(&diff));
}
