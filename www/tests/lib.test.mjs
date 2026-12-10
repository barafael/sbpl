// Unit tests of the page's pure helpers: node --test www/tests
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  debounce,
  decodeState,
  encodeState,
  escapeHtml,
  highlightHtml,
  snippetHtml,
  lineCol,
  lineCount,
  matchesOperation,
  probeSuggestions,
  segments,
  summarizeFailures,
} from "../lib.js";

test("escapeHtml escapes markup and quotes", () => {
  assert.equal(escapeHtml(`<a href="x">'&'</a>`), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");
});

test("lineCol counts UTF-16 columns from 1", () => {
  const text = "ab\n😀c\n";
  assert.deepEqual(lineCol(text, 0), { line: 1, col: 1 });
  assert.deepEqual(lineCol(text, 3), { line: 2, col: 1 });
  assert.deepEqual(lineCol(text, 5), { line: 2, col: 3 }); // after the surrogate pair
  assert.deepEqual(lineCol(text, 99), { line: 3, col: 1 });
  assert.equal(lineCount(text), 3);
  assert.equal(lineCount(""), 1);
});

const tokens = [
  { kind: "open-paren", span: [0, 1] },
  { kind: "atom", span: [1, 6] },
  { kind: "whitespace", span: [6, 7] },
  { kind: "atom", span: [7, 11] },
  { kind: "close-paren", span: [11, 12] },
];

test("segments follow tokens when nothing is marked", () => {
  const segs = segments(12, tokens);
  assert.deepEqual(segs.map((s) => [s.start, s.end, s.token]), [
    [0, 1, "open-paren"],
    [1, 6, "atom"],
    [6, 7, "whitespace"],
    [7, 11, "atom"],
    [11, 12, "close-paren"],
  ]);
});

test("segments keep the most severe overlapping diagnostic", () => {
  const segs = segments(12, tokens, [
    { span: [0, 12], severity: "info" },
    { span: [7, 11], severity: "error" },
    { span: [3, 9], severity: "warning" },
  ]);
  const at = (i) => segs.find((s) => s.start <= i && i < s.end);
  assert.equal(at(0).severity, "info");
  assert.equal(at(4).severity, "warning");
  assert.equal(at(8).severity, "error");
  assert.equal(at(10).severity, "error");
  assert.equal(at(11).severity, "info");
  // Segments tile the text.
  let cursor = 0;
  for (const s of segs) {
    assert.equal(s.start, cursor);
    cursor = s.end;
  }
  assert.equal(cursor, 12);
});

test("zero-width marks stay visible", () => {
  const mid = segments(12, tokens, [{ span: [5, 5], severity: "error" }]);
  assert.ok(mid.some((s) => s.start === 5 && s.end === 6 && s.severity === "error"));
  const end = segments(12, tokens, [{ span: [12, 12], severity: "error" }]);
  assert.ok(end.some((s) => s.start === 11 && s.end === 12 && s.severity === "error"));
  assert.deepEqual(segments(0, [], [{ span: [0, 0], severity: "error" }]), []);
});

test("highlight marks merge adjacent equal segments and carry classes", () => {
  const segs = segments(12, tokens, [{ span: [1, 11], cls: "focus" }]);
  assert.ok(segs.every((s) => (s.start >= 1 && s.end <= 11) === s.classes.includes("focus")));
  const html = highlightHtml("(allow <x>)", segments(11, [{ kind: "atom", span: [0, 11] }]));
  assert.equal(html, `<span class="t-atom">(allow &lt;x&gt;)</span>\n`);
});

test("permalink state round-trips unicode and skips junk", () => {
  const state = { tab: "probe", src: "(allow file-read* (literal \"/é/😀\"))\n;; ü & = #" };
  const hash = encodeState(state);
  assert.match(hash, /^[A-Za-z0-9_=&-]+$/);
  assert.deepEqual(decodeState("#" + hash), state);
  assert.deepEqual(decodeState("#src=%%%&tab=" + encodeState({ x: "fuzz" }).slice(2)), { tab: "fuzz" });
  assert.equal(encodeState({ tab: "", src: undefined }), "");
  // Large inputs do not overflow the call stack.
  const big = "(allow file-read*)\n".repeat(20000);
  assert.equal(decodeState(encodeState({ src: big })).src, big);
});

test("debounce runs the last call once, and flush runs it now", () => {
  const timers = fakeTimers();
  const calls = [];
  const d = debounce((x) => calls.push(x), 100, timers);
  d(1);
  d(2);
  timers.advance(99);
  assert.deepEqual(calls, []);
  timers.advance(1);
  assert.deepEqual(calls, [2]);
  d(3);
  d.flush();
  assert.deepEqual(calls, [2, 3]);
  timers.advance(500);
  d.flush();
  assert.deepEqual(calls, [2, 3]);
});

test("operation wildcards match prefixes", () => {
  assert.ok(matchesOperation("file-read*", "file-read-data"));
  assert.ok(matchesOperation("file*", "file-write-data"));
  assert.ok(!matchesOperation("file-read*", "file-write-data"));
  assert.ok(matchesOperation("mach-lookup", "mach-lookup"));
  assert.ok(!matchesOperation("mach-lookup", "mach-lookup2"));
});

test("probe suggestions come from the rules for the operation", () => {
  const doc = {
    rules: [
      { operations: [{ name: "file-read*" }], filters: [{ args: ['"/usr/lib"'], nested: [] }] },
      { operations: [{ name: "mach-lookup" }], filters: [{ args: ['"com.apple.x"'], nested: [] }] },
      {
        operations: [{ name: "file-write*" }],
        filters: [{ args: [], nested: [{ args: ['"/tmp"', "(param \"X\")"], nested: [] }] }],
      },
    ],
  };
  assert.deepEqual(probeSuggestions(doc, "file-read-data"), ["/usr/lib"]);
  assert.deepEqual(probeSuggestions(doc, "file-write-data"), ["/tmp"]);
  assert.deepEqual(probeSuggestions(doc, ""), ["/usr/lib", "com.apple.x", "/tmp"]);
});

test("failures are grouped by invariant set", () => {
  const failures = [
    { violations: [{ invariant: "idempotent" }, { invariant: "idempotent" }] },
    { violations: [{ invariant: "rules-preserved" }, { invariant: "idempotent" }] },
    { violations: [{ invariant: "idempotent" }] },
  ];
  assert.deepEqual(summarizeFailures(failures), [
    ["idempotent", 2],
    ["idempotent + rules-preserved", 1],
  ]);
});

function fakeTimers() {
  let now = 0;
  let next = 1;
  const pending = new Map();
  return {
    setTimeout(fn, ms) {
      pending.set(next, { fn, at: now + ms });
      return next++;
    },
    clearTimeout(id) {
      pending.delete(id);
    },
    advance(ms) {
      now += ms;
      for (const [id, t] of [...pending]) {
        if (t.at <= now) {
          pending.delete(id);
          t.fn();
        }
      }
    },
  };
}

test("snippets show part of a highlighted text", () => {
  const tokens = [
    { kind: "punctuation", span: [0, 1] },
    { kind: "allow", span: [1, 6] },
    { kind: "operation", span: [7, 13] },
    { kind: "punctuation", span: [13, 14] },
  ];
  const text = "(allow <a> &&)";
  assert.equal(snippetHtml("(allow signal)", tokens, 7, 13), `<span class="t-operation">signal</span>`);
  assert.equal(snippetHtml("(allow signal)", tokens, 4, 8),
    `<span class="t-allow">ow</span> <span class="t-operation">s</span>`);
  assert.equal(snippetHtml(text, []), "(allow &lt;a&gt; &amp;&amp;)");
  assert.equal(snippetHtml("", []), "");
});
