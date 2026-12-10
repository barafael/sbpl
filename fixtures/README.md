# Fixtures

This directory holds the inputs used by the test suite.

## `edge/`

Hand-written files that each isolate one property the syntax layer must
preserve:

| file | covers |
| --- | --- |
| `minimal.sbpl` | a well-formed profile |
| `comments.sbpl` | line comments, block comments, trailing comments |
| `strings.sbpl` | escapes, spaces, non-ASCII, `#"…"` regex literals |
| `brackets.sbpl` | balanced `[...]` and `[UNSUPPORTED]` |
| `template.sbpl` | `#include`, `#if`, `#define`, `{% … %}`, `{{ … }}` |
| `line-directive.sbpl` | a line-oriented `#if` nested inside a form |
| `dynamic.sbpl` | `import`, `define`, `param`, `string-append`, `let`, `lambda` |
| `modifiers.sbpl` | `(with …)` before and after operations, `(version 2)` |
| `quotes.sbpl` | quote, quasiquote, unquote, datum comments, character literals |
| `unicode.sbpl` | non-ASCII comments and paths |
| `paths.sbpl` | relative, `~` and `$HOME` paths (lint targets) |
| `nested.sbpl` | deep ownership/require combinators |
| `no-final-newline.sbpl` | input without a trailing newline |
| `unclosed.sbpl` | an unterminated list |
| `unbalanced.sbpl` | mismatched delimiters |
| `crlf.sbpl` | CRLF line endings |
| `empty.sbpl` | zero-byte input |

These files are small enough to review by hand and are the first line of
defense for the lossless round-trip guarantee.

## `fuzz/`

Minimised inputs that once broke an invariant, found by mutation fuzzing
(`xtask fuzz`, the playground). Most are malformed on purpose. See
`fuzz/README.md`.

## `corpus-lite/`

A 120-file subset of the full corpus. Every file is copied byte-for-byte from
a repository whose declared licence is MIT, Apache-2.0 or BSD-3-Clause.
`SOURCES.tsv` records the repository, original path, SHA-256, licence, size
and the edge-case features present in each file.

Selection is reproducible:

```sh
python3 fixtures/select_corpus_lite.py --corpus /path/to/sbpl-corpus
```

The script requires the full corpus (which is not vendored here) and rewrites
both `corpus-lite/` and `SOURCES.tsv`. It picks the smallest file covering each
required feature first, then fills remaining slots per repository.

## Full corpus tests

Tests that need the full 15k-file corpus are skipped unless `SBPL_CORPUS_DIR`
is set:

```sh
SBPL_CORPUS_DIR=/home/rafael/sbpl-corpus/files cargo test -p sbpl --test corpus
```

The exhaustive gate lives in `xtask check-corpus`; see the workspace README.
