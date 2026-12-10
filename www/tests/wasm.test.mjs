// The shipped module (www/pkg, built by scripts/build-playground.sh), called
// as the page calls it: JSON in, JSON out, UTF-16 spans.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";

import * as wasm from "../pkg/sbpl_wasm.js";

const www = new URL("..", import.meta.url);
wasm.initSync({ module: readFileSync(new URL("pkg/sbpl_wasm_bg.wasm", www)) });

const example = (name) => readFileSync(new URL(`examples/${name}`, www), "utf8");
const examples = JSON.parse(example("index.json"));

test("every listed example exists and analyzes losslessly", () => {
  const files = readdirSync(new URL("examples", www)).filter((f) => f.endsWith(".sb"));
  assert.deepEqual(examples.map((e) => e.file).sort(), files.sort());
  for (const { file } of examples) {
    const text = example(file);
    const doc = JSON.parse(wasm.analyze(text, true));
    assert.equal(doc.lossless, true, file);
    assert.equal(doc.stats.chars, text.length, file);
    const joined = doc.tokens.map((t) => text.slice(t.span[0], t.span[1])).join("");
    assert.equal(joined, text, `${file}: tokens, sliced as JS strings, rebuild the text`);
  }
});

test("spans are JavaScript string indices, also after astral characters", () => {
  const text = '(allow file-read* (literal "/😀"))\n(allow mach-lokup)';
  const doc = JSON.parse(wasm.analyze(text, false));
  const unknown = doc.diagnostics.find((d) => d.code === "ops.unknown-operation");
  assert.ok(unknown, JSON.stringify(doc.diagnostics));
  assert.equal(text.slice(...unknown.span), "mach-lokup");
  assert.equal(text.slice(...doc.rules[1].span), "(allow mach-lokup)");
});

test("format reports its invariants and rejects unknown styles with the cause", () => {
  const view = JSON.parse(wasm.format(example("formatting-mess.sb"), "canonical", 2, 80));
  assert.equal(view.changed, true);
  assert.equal(view.idempotent && view.tokens_preserved && view.rules_preserved, true);
  const again = JSON.parse(wasm.format(view.output, "canonical", 2, 80));
  assert.equal(again.changed, false);
  assert.throws(
    () => wasm.format("(a)", "pretty", 2, 80),
    (err) => err.message.startsWith("unknown format style `pretty`: ") && err.message.length > 30,
  );
});

test("diff, probe, quote and decode answer like the page expects", () => {
  const diff = JSON.parse(wasm.diff(example("diff-before.sb"), example("diff-after.sb")));
  assert.equal(diff.privilege, "increased");

  const probe = JSON.parse(wasm.probe(example("app-sandbox.sb"), "file-read-data", "/usr/lib/libz.dylib"));
  assert.equal(probe.verdict, "allow");
  assert.equal(probe.trace[probe.deciding].effect, "allow");

  const quote = JSON.parse(wasm.quote('a "b" \\'));
  assert.equal(quote.string.text, '"a \\"b\\" \\\\"');
  assert.match(quote.regex.error, /lone backslash/);
  assert.equal(wasm.decode('tab\\there \\"q\\"', false), 'tab\there "q"');
});

test("registry lists operations with families", () => {
  const registry = JSON.parse(wasm.registry());
  const read = registry.operations.find((o) => o.name === "file-read-data");
  assert.equal(read.family, "file");
  assert.ok(read.observed > 0);
});

test("fuzz batches are deterministic and rebuildable from (seed, case)", () => {
  const source = example("app-sandbox.sb");
  const batch = JSON.parse(wasm.fuzz(source, 7n, 0, 40));
  assert.equal(batch.checked, 40);
  assert.deepEqual(batch.failures, []);
  assert.deepEqual(batch.invariants, ["lossless", "idempotent", "tokens-preserved", "rules-preserved"]);
  const input = wasm.fuzz_input(source, 7n, 3);
  assert.equal(input, wasm.fuzz_input(source, 7n, 3));
  assert.notEqual(input, wasm.fuzz_input(source, 8n, 3));
  assert.deepEqual(JSON.parse(wasm.check(input)), []);
});

test("the module survives hostile input", () => {
  const nasty = ["", "(".repeat(5000), ")".repeat(300), '"\\x', "#|", "\u0000￿", "#\\", ", @x", "\r"];
  for (const text of nasty) {
    const doc = JSON.parse(wasm.analyze(text, true));
    assert.equal(doc.lossless, true);
    assert.deepEqual(JSON.parse(wasm.check(text)), [], JSON.stringify(text));
  }
});
