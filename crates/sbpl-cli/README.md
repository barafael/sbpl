# sbpl (CLI)

Command-line front end for the `sbpl` library. Every command reads files or
stdin (`-`), and every machine-readable mode emits a stable JSON envelope with
a `schema` field.

```sh
cargo install sbpl-cli
```

## Commands

### `parse`

```sh
sbpl parse profile.sb
sbpl parse --json profile.sb
sbpl parse --sexp profile.sb
sbpl parse --tokens profile.sb
```

Human output reports bytes, depth, top-level forms and diagnostics. `--json`
emits `sbpl.parse/1`; `--sexp` prints the CST; `--tokens` prints one TSV row per
token (`kind`, `start`, `end`, `text`), which is the lossless stream. In `text`,
a backslash, tab, newline and carriage return are written `\\`, `\t`, `\n` and
`\r`, and any other control character `\u{…}`.

Text output shows control characters from a profile as `\u{…}`, so linting
an untrusted profile cannot send escape sequences to the terminal.

### `fmt`

```sh
sbpl fmt profile.sb
sbpl fmt --style canonical profile.sb
sbpl fmt --check --style canonical profile.sb
sbpl fmt --write --indent 4 profile.sb
```

`preserve` keeps line breaks and normalizes leading indentation. `canonical`
renders deterministically and idempotently. `--check` exits `1` when a file
would change. `--write` is refused for stdin.

### `lint`

```sh
sbpl lint profile.sb
sbpl lint --format json profile.sb
sbpl lint --deny-warnings profile.sb
sbpl lint --no-info profile.sb
```

Reports unknown operations/filters/modifiers with suggestions, duplicate
rules/defaults/versions, file operations without filters, relative and
home-relative paths, plain strings where `regex` is expected, control
characters, `(with no-sandbox)`, `[UNSUPPORTED]` markers and dynamic
constructs. JSON mode emits `sbpl.lint/1`.

### `ops`

```sh
sbpl ops --list
sbpl ops --list --json
sbpl ops --lookup file-read*
sbpl ops --unregistered profile.sb
```

`--unregistered` exits `1` when the profile uses operations absent from the
mined registry. Registry data is corpus evidence, not kernel authority.

### `diff`

```sh
sbpl diff old.sb new.sb
sbpl diff --json old.sb new.sb
sbpl diff --exit-zero old.sb new.sb
```

Compares canonical rule signatures. Reports `added`, `removed`, `changed` and
`reordered` rules and a coarse privilege direction. A rule counts as
reordered when it moved past one with another effect that names the same
operation, if both have filters or both have none: only then does the order
decide which one wins. Filter-set changes count toward the direction; a pure
replacement is `mixed`. Exits `1` when the profiles differ unless
`--exit-zero` is set.

### `explain`

```sh
sbpl explain profile.sb
sbpl explain --json profile.sb
```

Summarizes version, completeness, rule/effect counts, defaults, operation
families and dynamic constructs. Diagnostics include lexer/parser errors, and
the command exits `1` when any error diagnostic is present. JSON mode emits
`sbpl.analyze/1`.

### `batch`

```sh
find . -name '*.sb' | sbpl batch --mode parse
find . -name '*.sb' | sbpl batch --mode lint --deny-warnings
sbpl batch --mode analyze --paths-from paths.txt
```

Reads newline-delimited file paths and writes one NDJSON record per path. This
avoids spawning one process per file in system tests. Paths that cannot be read
produce an error record and a non-zero exit. Every mode reports lexer/parser
diagnostics and exits `1` when a file has errors; `--mode lint` also exits `1`
for warnings when `--deny-warnings` is set.

## Exit codes

| code | meaning |
| --- | --- |
| 0 | clean |
| 1 | diagnostics, formatting changes or profile differences |
| 2 | usage or I/O error |
| 141 | the reader of the output went away, as `head` does; nothing is reported |

## Schemas

| command | schema |
| --- | --- |
| `parse --json` | `sbpl.parse/1` |
| `explain --json` | `sbpl.analyze/1` |
| `lint --format json` | `sbpl.lint/1` |
| `diff --json` | `sbpl.diff/1` |
| `ops --json` | `sbpl.ops/1` |
| `batch` | `sbpl.parse/1`, `sbpl.lint/1` or `sbpl.analyze/1` per record |

Envelopes include `"version"` (the CLI crate version) and, where relevant,
`"sbpl_version"` (the profile's `(version …)` value).
