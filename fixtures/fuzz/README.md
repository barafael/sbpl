# Fuzz regressions

Minimised inputs that once broke a formatter or parser invariant. Most are
deliberately malformed. `crates/sbpl-check/tests/regressions.rs` checks every
invariant (`sbpl_check::check`) on every file here and in `../edge/`.

`cargo run -p xtask -- fuzz --save fixtures/fuzz` adds new failures here,
shrunk, as `<invariant>-<hash>.sb`; rename them after the bug once fixed.

| File | What broke |
| --- | --- |
| `top-level-if-atom-mid-line.sb`, `top-level-endif-atom-mid-line.sb` | canonical layout moved a mid-line `#if`-like atom to column 0, where it lexes as a directive |
| `bare-char-prefix-at-eof.sb` | a trailing newline after a bare `#\` turned it into the newline character literal |
| `unterminated-*.sb` | layout changes after an unterminated literal's opener changed the literal's text |
| `form-after-commented-form-mid-line.sb`, `form-after-stray-closers.sb` | re-indent depth was wrong for forms starting mid-line or after unbalanced closers |
| `datum-comment-*.sb`, `quote-at-eof.sb` | a `#;` or quote prefix (or unclosed list) at end of input spanned the trailing whitespace, and datum comments were counted as rule arguments, so rule signatures changed with layout |
| `lone-carriage-return*.sb` | a line holding only `\r` was indented, then seen as blank on the second pass |
| `unquote-*-at*.sb` | canonical layout joined `, @x` into `,@x`, which lexes as unquote-splicing |
| `newline-char-literal-then-indented-line.sb` | removing indentation after a `#\` newline character literal glued the next token onto it |
