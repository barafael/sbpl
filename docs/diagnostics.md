# Diagnostic codes

Codes are part of the public interface. Adding a code is a minor change;
renaming one is breaking. The `sbpl lint --format json` and `parse --json`
envelopes carry the code plus severity, byte span and 1-based line/column.

## Lexer

| code | severity | meaning |
| --- | --- | --- |
| `lex.unterminated-string` | error | a `"…"` literal reaches end of input |
| `lex.unterminated-block-comment` | error | a `#| … |#` comment reaches end of input |
| `lex.unterminated-directive` | error | a `{% … %}` or `{{ … }}` directive reaches end of input |

Unterminated input still produces a token stream that reproduces the source.

## Parser

| code | severity | meaning |
| --- | --- | --- |
| `parse.unclosed-list` | error | a list or bracket is not closed |
| `parse.unexpected-close` | error | a closer has no matching opener |
| `parse.unexpected-eof` | error | input ends where a form was expected |
| `parse.depth-limit` | error | nesting exceeded the depth cap (256) |

Error recovery creates `Error` nodes; parsing continues.

## Operations

| code | severity | meaning |
| --- | --- | --- |
| `ops.empty-rule` | warning | an `allow`/`deny`/`delegate` rule has no operation and no `default` |
| `ops.missing-operation` | warning | a rule contains a literal or a headless list where an operation was expected |
| `ops.duplicate-default` | warning | more than one `(… default)` rule |
| `ops.duplicate-version` | warning | more than one `(version …)` form |
| `ops.unknown-operation` | warning | operation name is absent from the mined registry |
| `ops.unknown-filter` | warning | filter name is absent from the mined registry and is not a combinator |
| `ops.unknown-modifier` | warning | `(with …)` modifier is absent from the registry |
| `ops.duplicate-rule` | warning | two rules have the same canonical signature |
| `ops.dynamic` | info | `import`, `define`, `param`, `string-append`, `let`, `lambda`, conditionals or macros make analysis partial |

Unknown names are warnings with spelling suggestions, not parse errors.

## Lint

| code | severity | meaning |
| --- | --- | --- |
| `lint.operation-without-filters` | warning | a file operation is allowed with no filters |
| `lint.relative-path` | warning | a path filter value is relative |
| `lint.home-path` | warning | a path starts with `~`, `$HOME` or `${HOME}` |
| `lint.no-sandbox` | warning | `(with no-sandbox)` is used |
| `lint.plain-string-regex` | warning | a regex filter's `"…"` string loses the backslash of an escape like `\.` |
| `lint.long-literal` | warning | a literal stands for more than 1023 bytes, which `libsandbox` rejects |
| `lint.control-character` | warning | a literal value contains a NUL or a C1 control character, which no profile can hold |
| `lint.unsupported-marker` | info | the profile contains `[UNSUPPORTED]` |
| `lint.conflicting-default` | warning | both `(allow default)` and `(deny default)` |
| `lint.empty-profile` | info | no rules and no dynamic constructs |
| `lint.ineffective-order` | warning, or info for an `allow` | a rule does not override an earlier one, which names the operation more closely or has filters (measured on macOS 15 and 26) |
| `lint.unknown-family` | warning | reserved for registry entries with no family |

`--no-info` suppresses informational diagnostics; `--deny-warnings` makes
warnings fail the command.
