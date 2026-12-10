// The playground: an editor over the sbpl WebAssembly module, with one tab
// per capability. Every wasm export returns JSON; spans are UTF-16 offsets,
// i.e. plain JavaScript string indices.

import init, * as wasm from "./pkg/sbpl_wasm.js";
import {
  debounce,
  decodeState,
  encodeState,
  escapeHtml,
  highlightHtml,
  lineCol,
  lineCount,
  probeSuggestions,
  segments,
  snippetHtml,
  summarizeFailures,
} from "./lib.js";

const $ = (id) => document.getElementById(id);
const TABS = ["diagnostics", "rules", "tree", "format", "diff", "probe", "quote", "registry", "fuzz"];

const state = {
  doc: null,
  tab: "diagnostics",
  focus: null, // [start, end] highlighted from a tool
  examples: [],
  registry: null,
  fuzz: null,
};

/** Call a wasm export that returns JSON; errors become `{ error }`. */
function call(fn, ...args) {
  try {
    return JSON.parse(fn(...args));
  } catch (err) {
    return { error: err instanceof Error ? err.message : String(err) };
  }
}

/** Syntax classes of `text`; none if the module fails. */
function syntax(text) {
  const tokens = call(wasm.highlight, text);
  return tokens.error ? [] : tokens;
}

/** Highlighted SBPL, as HTML; `from` and `to` pick a part of it. */
function code(text, from, to) {
  return snippetHtml(text, syntax(text), from, to);
}

function errorBox(message) {
  return `<div class="banner error inline">${escapeHtml(message)}</div>`;
}

// ---------------------------------------------------------------------------
// editor

const source = () => $("source").value;

function setSource(text, { keepScroll = false } = {}) {
  const area = $("source");
  const top = area.scrollTop;
  area.value = text;
  if (!keepScroll) area.scrollTop = 0;
  else area.scrollTop = top;
  refresh();
}

function select(span) {
  const area = $("source");
  area.focus();
  area.setSelectionRange(span[0], Math.max(span[0], span[1]));
  // Scroll the selection into view: put its line a third down the editor.
  const { line } = lineCol(area.value, span[0]);
  const lineHeight = parseFloat(getComputedStyle(area).lineHeight) || 20;
  area.scrollTop = Math.max(0, (line - 1) * lineHeight - area.clientHeight / 3);
  syncScroll();
  updateCursorInfo();
}

function setFocus(span) {
  state.focus = span;
  paint();
}

function paint() {
  const text = source();
  const doc = state.doc;
  const marks = [];
  if (doc && !doc.error) {
    for (const d of doc.diagnostics) marks.push({ span: d.span, severity: d.severity });
  }
  if (state.focus) marks.push({ span: state.focus, cls: "focus" });
  paintOverlay($("highlight"), text, marks);
  const lines = lineCount(text);
  if ($("gutter").childElementCount !== lines) {
    $("gutter").textContent = Array.from({ length: lines }, (_, i) => i + 1).join("\n");
  }
  syncScroll();
}

function paintOverlay(overlay, text, marks = []) {
  overlay.innerHTML = highlightHtml(text, segments(text.length, syntax(text), marks));
}

function paintDiffAfter() {
  paintOverlay($("diff-highlight"), $("diff-after").value);
  syncScroll();
}

function syncScroll() {
  const area = $("source");
  for (const [field, overlay] of [[area, $("highlight")], [$("diff-after"), $("diff-highlight")]]) {
    overlay.style.transform = `translate(${-field.scrollLeft}px, ${-field.scrollTop}px)`;
  }
  $("gutter").style.transform = `translateY(${-area.scrollTop}px)`;
}

function updateCursorInfo() {
  const area = $("source");
  const { line, col } = lineCol(area.value, area.selectionStart);
  let info = `Ln ${line}, Col ${col}`;
  if (state.doc && !state.doc.error) {
    const at = area.selectionStart;
    const token = state.doc.tokens.find((t) => t.span[0] <= at && at < t.span[1]);
    if (token) info += ` · ${token.kind}`;
  }
  $("cursor-info").textContent = info;
}

// ---------------------------------------------------------------------------
// analysis and the tabs

function refresh() {
  state.focus = null;
  state.doc = call(wasm.analyze, source(), $("include-info").checked);
  paint();
  renderSummary();
  renderTab();
  updateCursorInfo();
  saveState();
}

const refreshSoon = debounce(refresh, 120);

function renderSummary() {
  const doc = state.doc;
  if (doc.error) {
    $("status").textContent = "analysis failed";
    $("status").className = "status error";
    return;
  }
  const errors = doc.diagnostics.filter((d) => d.severity === "error").length;
  const warnings = doc.diagnostics.filter((d) => d.severity === "warning").length;
  $("status").textContent = errors
    ? `${errors} error${errors === 1 ? "" : "s"}`
    : warnings
      ? `${warnings} warning${warnings === 1 ? "" : "s"}`
      : "clean";
  $("status").className = "status " + (errors ? "error" : warnings ? "warning" : "ok");
  $("count-diagnostics").textContent = doc.diagnostics.length || "";
  $("count-rules").textContent = doc.rules.length || "";
}

function renderTab() {
  const render = {
    diagnostics: renderDiagnostics,
    rules: renderRules,
    tree: renderTree,
    format: renderFormat,
    diff: renderDiff,
    probe: renderProbe,
    quote: renderQuote,
    registry: renderRegistry,
    fuzz: () => {},
  }[state.tab];
  render();
}

function showTab(tab) {
  if (!TABS.includes(tab)) tab = "diagnostics";
  state.tab = tab;
  for (const button of $("tabs").querySelectorAll("[data-tab]")) {
    button.setAttribute("aria-selected", String(button.dataset.tab === tab));
  }
  for (const panel of document.querySelectorAll("[data-panel]")) {
    panel.hidden = panel.dataset.panel !== tab;
  }
  state.focus = null;
  paint();
  renderTab();
  saveState();
}

function spanLink(span, label) {
  return `<button type="button" class="link" data-span="${span[0]},${span[1]}">${escapeHtml(label)}</button>`;
}

function where(span) {
  const { line, col } = lineCol(source(), span[0]);
  return `${line}:${col}`;
}

function renderDiagnostics() {
  const doc = state.doc;
  if (doc.error) {
    $("diagnostics").innerHTML = errorBox(doc.error);
    return;
  }
  const s = doc.stats;
  const chip = (label, value, cls = "") => `<span class="stat ${cls}"><b>${value}</b> ${label}</span>`;
  $("stats").innerHTML = [
    chip("bytes", s.bytes),
    chip("tokens", s.tokens),
    chip("forms", s.forms),
    chip("rules", s.rules),
    chip("operations", s.operations),
    chip("max depth", s.depth),
    chip("", doc.lossless ? "lossless ✓" : "NOT lossless", doc.lossless ? "ok" : "error"),
    chip("", doc.complete ? "fully static" : "partial analysis", doc.complete ? "ok" : "warning"),
    doc.version ? chip("", `version ${escapeHtml(doc.version)}`) : chip("", "no version", "warning"),
  ].join("");
  if (!doc.diagnostics.length) {
    $("diagnostics").innerHTML = `<li class="empty">No diagnostics. The parser recovers from any input, so try breaking something.</li>`;
    return;
  }
  $("diagnostics").innerHTML = doc.diagnostics
    .map(
      (d) => `<li class="diag ${d.severity}" data-span="${d.span[0]},${d.span[1]}" tabindex="0">
        <span class="sev">${d.severity}</span>
        <span class="loc">${where(d.span)}</span>
        <code class="code">${escapeHtml(d.code)}</code>
        <span class="msg">${escapeHtml(d.message)}</span>
      </li>`,
    )
    .join("");
}

function renderRules() {
  const doc = state.doc;
  if (doc.error) {
    $("rules").innerHTML = errorBox(doc.error);
    return;
  }
  const max = Math.max(1, ...doc.families.map((f) => f.allow + f.deny + f.delegate));
  $("families").innerHTML = doc.families.length
    ? doc.families
        .map((f) => {
          const pct = (n) => `${(100 * n) / max}%`;
          return `<div class="family"><span class="name">${f.family}</span>
            <span class="bar">
              <span class="allow" style="width:${pct(f.allow)}" title="${f.allow} allow"></span><span class="deny" style="width:${pct(f.deny)}" title="${f.deny} deny"></span><span class="delegate" style="width:${pct(f.delegate)}" title="${f.delegate} delegate"></span>
            </span>
            <span class="nums">${f.allow} allow · ${f.deny} deny${f.delegate ? ` · ${f.delegate} delegate` : ""}</span></div>`;
        })
        .join("")
    : `<p class="empty">No rules.</p>`;
  $("rules").innerHTML = doc.rules
    .map((r) => {
      const ops = r.default
        ? `<span class="op default">default</span>`
        : "";
      const names = r.operations
        .map((o) => `<span class="op ${o.known ? "" : "unknown"}" title="${o.family}${o.known ? "" : " · not in the registry"}">${escapeHtml(o.name)}</span>`)
        .join(" ");
      const filters = r.filters.map(renderFilter).join(" ");
      const mods = r.modifiers
        .map((m) => `<span class="mod">${code(`(with ${[m.name, ...m.args].join(" ")})`)}</span>`)
        .join(" ");
      return `<li class="rule" data-span="${r.span[0]},${r.span[1]}" tabindex="0">
        <span class="effect ${r.effect}">${r.effect}</span> ${ops}${names}
        ${filters ? `<div class="filters">${filters}</div>` : ""}${mods ? `<div class="filters">${mods}</div>` : ""}
      </li>`;
    })
    .join("") || `<p class="empty">No rules.</p>`;
  $("dynamics-box").hidden = !doc.dynamics.length;
  $("dynamics").innerHTML = doc.dynamics
    .map((d) => `<li>${spanLink(d.span, `${d.head}`)} <span class="muted">${d.kind}</span></li>`)
    .join("");
}

function renderFilter(f) {
  const nested = f.nested.map(renderFilter).join(" ");
  const args = f.args.map((a) => code(a)).join(" ");
  const title = f.known ? (f.kind ? `argument: ${f.kind}` : "") : "not in the registry";
  return `<span class="filter ${f.known ? "" : "unknown"}" title="${title}">(<span class="t-filter">${escapeHtml(f.name)}</span>${args ? " " + args : ""}${nested ? " " + nested : ""})</span>`;
}

function renderTree() {
  const doc = state.doc;
  if (doc.error) {
    $("tree").innerHTML = errorBox(doc.error);
    return;
  }
  const node = (n, depth) => {
    const label = n.label ? `<span class="label">${escapeHtml(n.label)}</span>` : "";
    const open = n.closed ? "" : `<span class="unclosed" title="not structurally complete">unclosed</span>`;
    const head = `<span class="node" data-span="${n.span[0]},${n.span[1]}"><span class="kind k-${n.kind}">${n.kind}</span>${label}${open}<span class="range">${n.span[0]}..${n.span[1]}</span></span>`;
    if (!n.children.length) return `<div class="leaf">${head}</div>`;
    return `<details ${depth < 2 ? "open" : ""}><summary>${head}</summary>${n.children.map((c) => node(c, depth + 1)).join("")}</details>`;
  };
  $("tree").innerHTML = node(doc.tree, 0);
  const counts = new Map();
  for (const t of doc.tokens) counts.set(t.kind, (counts.get(t.kind) ?? 0) + 1);
  $("token-kinds").innerHTML = [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([kind, n]) => `<span class="chip t-${kind}">${kind} <b>${n}</b></span>`)
    .join("");
}

function formatOptions() {
  return {
    style: $("fmt-style").value,
    indent: Number($("fmt-indent").value) || 2,
    width: Number($("fmt-width").value) || 80,
  };
}

function renderFormat() {
  const o = formatOptions();
  const view = call(wasm.format, source(), o.style, o.indent, o.width);
  if (view.error) {
    $("fmt-output").textContent = "";
    $("fmt-badges").innerHTML = errorBox(view.error);
    return;
  }
  state.formatted = view.output;
  const badge = (ok, yes, no) => `<span class="badge ${ok ? "ok" : "error"}">${ok ? "✓ " + yes : "✗ " + no}</span>`;
  $("fmt-badges").innerHTML = [
    view.changed ? `<span class="badge">changes layout</span>` : `<span class="badge ok">already formatted</span>`,
    badge(view.idempotent, "idempotent", "NOT idempotent"),
    badge(view.tokens_preserved, "tokens preserved", "tokens changed"),
    badge(view.rules_preserved, "rules preserved", "rules changed"),
  ].join("");
  $("fmt-output").innerHTML = code(view.output);
  $("fmt-apply").disabled = !view.changed;
}

function renderDiff() {
  paintDiffAfter();
  const view = call(wasm.diff, source(), $("diff-after").value);
  if (view.error) {
    $("diff-result").innerHTML = errorBox(view.error);
    return;
  }
  const privilege = view.privilege;
  const list = (title, items, cls, fmt) =>
    items.length ? `<h3>${title} <span class="count">${items.length}</span></h3><ul class="changes ${cls}">${items.map(fmt).join("")}</ul>` : "";
  $("diff-result").innerHTML = `
    <div class="verdict privilege-${privilege}">privilege <b>${privilege}</b>
      <span class="muted">· ${view.unchanged} unchanged rule${view.unchanged === 1 ? "" : "s"}</span></div>
    ${list("Added", view.added, "added", (c) => `<li><code><b class="sign">+</b> ${code(c.signature)}</code></li>`)}
    ${list("Removed", view.removed, "removed", (c) => `<li>${c.span ? spanLink(c.span, "↗") : ""}<code><b class="sign">−</b> ${code(c.signature)}</code></li>`)}
    ${list("Changed", view.changed, "changed", (c) => `<li>${c.before_span ? spanLink(c.before_span, "↗") : ""}<code><b class="sign removed">−</b> ${code(c.before)}</code><br><code><b class="sign added">+</b> ${code(c.after)}</code></li>`)}
    ${list("Reordered", view.reordered, "reordered", (r) => `<li><code>${code(r.winner.signature)}</code> <span class="muted">now comes after, and so overrides,</span> <code>${code(r.overridden.signature)}</code></li>`)}
    ${!view.added.length && !view.removed.length && !view.changed.length && !view.reordered.length ? `<p class="empty">The profiles grant the same rules.</p>` : ""}`;
}

function renderProbe() {
  if (state.registry && !$("operations").childElementCount) {
    $("operations").innerHTML = state.registry.operations
      .map((o) => `<option value="${escapeHtml(o.name)}">`)
      .join("");
  }
  const op = $("probe-op").value.trim();
  const subject = $("probe-subject").value;
  if (state.doc && !state.doc.error) {
    $("probe-suggestions").innerHTML = probeSuggestions(state.doc, op)
      .map((s) => `<button type="button" class="chip" data-subject="${escapeHtml(s)}">${escapeHtml(s)}</button>`)
      .join("");
  }
  const view = call(wasm.probe, source(), op, subject);
  if (view.error) {
    $("probe-verdict").innerHTML = errorBox(view.error);
    $("probe-trace").innerHTML = "";
    return;
  }
  const notes = [];
  if (!view.operation_known) notes.push("operation not in the registry");
  if (view.partial) notes.push("profile has dynamic parts the probe cannot see");
  if (view.verdict === "undetermined") notes.push(`if every unknown filter failed: <b>${view.fallback}</b>`);
  $("probe-verdict").className = `verdict v-${view.verdict}`;
  $("probe-verdict").innerHTML = `<span class="big">${view.verdict}</span>
    ${view.deciding !== null && view.deciding !== undefined ? `<span>decided by rule ${view.deciding + 1}</span>` : ""}
    ${notes.length ? `<span class="muted">${notes.join(" · ")}</span>` : ""}`;
  const applicable = view.trace.filter((t) => t.applies);
  const showAll = $("probe-all").checked;
  const skipped = view.trace.length - applicable.length;
  $("probe-all-count").textContent = skipped ? `(${skipped})` : "";
  // The signature starts with the effect, which has its own column.
  const body = (t) => {
    const rule = `(${t.signature})`;
    return code(rule, rule.match(/^\S+\s*/)[0].length, rule.length - 1);
  };
  $("probe-trace").innerHTML = view.trace.length
    ? `<thead><tr><th>#</th><th>rule</th><th>matches</th><th>why</th></tr></thead><tbody>${view.trace
        .map((t, i) => (t.applies || showAll
          ? `<tr class="${i === view.deciding ? "deciding" : ""} ${t.applies ? "" : "skipped"}" data-span="${t.span[0]},${t.span[1]}">
          <td>${i + 1}</td><td><span class="effect ${t.effect}">${t.effect}</span> <code>${body(t)}</code></td>
          <td class="m-${t.matches}">${t.applies ? t.matches : "n/a"}</td>
          <td>${t.reasons.map(escapeHtml).join("<br>")}</td></tr>`
          : ""))
        .join("")}</tbody>`
    : "";
  if (view.deciding !== null && view.deciding !== undefined) {
    setFocus(view.trace[view.deciding].span);
  } else if (applicable.length === 0) {
    setFocus(null);
  }
}

function renderQuote() {
  const view = call(wasm.quote, $("quote-input").value);
  if (view.error) {
    $("quote-out").innerHTML = errorBox(view.error);
  } else {
    const row = (term, value) => `<dt>${term}</dt><dd><code>${value}</code></dd>`;
    $("quote-out").innerHTML = [
      row("string literal", code(view.quoted)),
      row(
        "strict",
        view.strict !== null
          ? code(view.strict)
          : `<span class="error">refused: ${escapeHtml(view.strict_error.message)} (U+${view.strict_error.code_point.toString(16).toUpperCase().padStart(4, "0")} at ${view.strict_error.offset})</span>`,
      ),
      row("regex literal", code(view.regex)),
      row("needs escaping", view.needs_escaping ? "yes" : "no"),
      row("round trip", view.roundtrip ? "✓ decodes back to the input" : "✗ does not round-trip"),
    ].join("");
  }
  $("decode-out").textContent = JSON.stringify(wasm.decode($("decode-input").value, $("decode-regex").checked));
}

function renderRegistry() {
  if (!state.registry) state.registry = call(wasm.registry);
  const reg = state.registry;
  if (reg.error) {
    $("registry").innerHTML = errorBox(reg.error);
    return;
  }
  const q = $("registry-search").value.trim().toLowerCase();
  const hit = (name) => !q || name.toLowerCase().includes(q);
  const ops = reg.operations.filter((o) => hit(o.name) || hit(o.family));
  const filters = reg.filters.filter((f) => hit(f.name));
  const mods = reg.modifiers.filter((m) => hit(m.name));
  const table = (title, head, rows) =>
    `<h3>${title} <span class="count">${rows.length}</span></h3><table><thead><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.slice(0, 400).join("")}</tbody></table>`;
  $("registry").innerHTML = [
    table("Operations", ["name", "family", "seen", "common filters"], ops.map(
      (o) => `<tr><td><button type="button" class="link" data-probe-op="${escapeHtml(o.name)}">${escapeHtml(o.name)}</button></td><td>${o.family}</td><td class="num">${o.observed}</td><td class="muted">${o.filters.slice(0, 6).join(", ")}</td></tr>`,
    )),
    table("Filters", ["name", "argument", "seen"], filters.map(
      (f) => `<tr><td><code class="t-filter">${escapeHtml(f.name)}</code></td><td>${f.kind}</td><td class="num">${f.observed}</td></tr>`,
    )),
    table("Modifiers", ["name", "seen"], mods.map(
      (m) => `<tr><td><code class="t-modifier">${escapeHtml(m.name)}</code></td><td class="num">${m.observed}</td></tr>`,
    )),
  ].join("");
}

// ---------------------------------------------------------------------------
// fuzzing, in a worker

function startFuzz() {
  stopFuzz();
  const seed = Math.max(0, Math.floor(Number($("fuzz-seed").value) || 0));
  const total = Math.max(1, Math.floor(Number($("fuzz-cases").value) || 1));
  const run = {
    seed,
    total,
    next: 0,
    done: 0,
    failures: [],
    crashes: [],
    source: source(),
    started: performance.now(),
    worker: null,
  };
  state.fuzz = run;
  $("fuzz-start").disabled = true;
  $("fuzz-stop").disabled = false;
  $("fuzz-failures").innerHTML = "";
  $("fuzz-summary").innerHTML = "";
  spawnWorker(run);
}

const FUZZ_BATCH = 50;

/** Start a fresh worker; `first` is the message to send once it is ready. */
function spawnWorker(run, first = null) {
  run.worker?.terminate();
  const worker = new Worker(new URL("./fuzz-worker.js", import.meta.url), { type: "module" });
  run.worker = worker;
  worker.onmessage = (event) => {
    const msg = event.data;
    if (state.fuzz !== run || run.finished) return;
    if (msg.type === "ready") {
      if (first) worker.postMessage(first);
      else nextBatch(run);
    } else if (msg.type === "batch") {
      run.done += msg.checked;
      run.failures.push(...msg.failures);
      renderFuzz(run);
      nextBatch(run);
    } else if (msg.type === "trapped") {
      // The instance is dead: isolate the batch's cases in a fresh worker.
      spawnWorker(run, isolate(run, msg.start, msg.count));
    } else if (msg.type === "crash") {
      run.done += msg.checked;
      run.failures.push(...msg.failures);
      run.crashes.push(msg.crash);
      renderFuzz(run);
      const rest = msg.start + msg.count - (msg.crash.case + 1);
      spawnWorker(run, rest > 0 ? isolate(run, msg.crash.case + 1, rest) : null);
    }
  };
  worker.onerror = (event) => {
    event.preventDefault();
    if (state.fuzz === run) finishFuzz(run, `worker failed: ${event.message}`);
  };
}

function isolate(run, start, count) {
  return { type: "isolate", source: run.source, seed: run.seed, start, count };
}

function nextBatch(run) {
  if (run.next >= run.total) {
    finishFuzz(run);
    return;
  }
  const count = Math.min(FUZZ_BATCH, run.total - run.next);
  run.worker.postMessage({ type: "run", source: run.source, seed: run.seed, start: run.next, count });
  run.next += count;
}

function finishFuzz(run, error) {
  run.worker?.terminate();
  run.finished = true;
  $("fuzz-start").disabled = false;
  $("fuzz-stop").disabled = true;
  renderFuzz(run, error);
}

function stopFuzz() {
  const run = state.fuzz;
  if (run && !run.finished) finishFuzz(run, "stopped");
}

function renderFuzz(run, error) {
  $("fuzz-progress").max = run.total;
  $("fuzz-progress").value = run.done;
  const seconds = (performance.now() - run.started) / 1000;
  const rate = seconds > 0 ? Math.round(run.done / seconds) : 0;
  const bad = run.failures.length + run.crashes.length;
  $("fuzz-status").className = "status " + (bad ? "error" : run.finished ? "ok" : "");
  $("fuzz-status").textContent =
    `${run.done} / ${run.total} cases · ${rate}/s · ${run.failures.length} failing · ${run.crashes.length} crashes` +
    (run.finished ? (error ? ` · ${error}` : " · done") : "");
  $("fuzz-summary").innerHTML = summarizeFailures(run.failures)
    .map(([key, n]) => `<span class="chip error">${escapeHtml(key)} <b>${n}</b></span>`)
    .join("");
  const items = [
    ...run.crashes.map((c) => ({ ...c, crash: true })),
    ...run.failures,
  ].slice(0, 100);
  $("fuzz-failures").innerHTML = items
    .map((f, i) => {
      const what = f.crash
        ? `<span class="badge error">crash</span> ${escapeHtml(f.message)}`
        : f.violations.map((v) => `<span class="badge error">${v.invariant}${v.setting ? ` [${v.setting}]` : ""}</span>`).join(" ");
      return `<li><div class="head">case ${f.case} ${what}
        <button type="button" data-fuzz-open="${i}">open in editor</button></div>
        <pre class="output small">${escapeHtml(JSON.stringify(f.input))}</pre></li>`;
    })
    .join("");
  run.listed = items;
}

// ---------------------------------------------------------------------------
// permalinks, examples, wiring

const saveState = debounce(() => {
  const hash = encodeState({ tab: state.tab === "diagnostics" ? "" : state.tab, src: source() });
  history.replaceState(null, "", hash ? `#${hash}` : location.pathname + location.search);
}, 300);

async function loadExample(file) {
  const response = await fetch(`examples/${file}`);
  if (!response.ok) throw new Error(`examples/${file}: HTTP ${response.status}`);
  return response.text();
}

function onSpanClick(event) {
  const el = event.target.closest("[data-span]");
  if (!el) return;
  const [a, b] = el.dataset.span.split(",").map(Number);
  select([a, b]);
}

function wire() {
  const area = $("source");
  area.addEventListener("input", () => {
    paint();
    refreshSoon();
  });
  area.addEventListener("scroll", syncScroll);
  area.addEventListener("keyup", updateCursorInfo);
  area.addEventListener("click", updateCursorInfo);
  area.addEventListener("keydown", (event) => {
    if (event.key === "Tab" && !event.ctrlKey && !event.metaKey && !event.altKey) {
      event.preventDefault();
      document.execCommand("insertText", false, "  ");
    }
  });

  $("tabs").addEventListener("click", (event) => {
    const button = event.target.closest("[data-tab]");
    if (button) showTab(button.dataset.tab);
  });
  $("tabs").addEventListener("keydown", (event) => {
    if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
    const i = TABS.indexOf(state.tab);
    const next = TABS[(i + (event.key === "ArrowRight" ? 1 : TABS.length - 1)) % TABS.length];
    showTab(next);
    $("tabs").querySelector(`[data-tab="${next}"]`).focus();
  });

  for (const id of ["diagnostics", "rules", "dynamics", "diff-result", "probe-trace"]) {
    $(id).addEventListener("click", onSpanClick);
  }
  $("diagnostics").addEventListener("keydown", (e) => e.key === "Enter" && onSpanClick(e));
  $("tree").addEventListener("click", (event) => {
    const node = event.target.closest(".node");
    if (node && event.target.closest(".range")) onSpanClick({ target: node });
  });
  $("tree").addEventListener("mouseover", (event) => {
    const node = event.target.closest(".node");
    if (node) setFocus(node.dataset.span.split(",").map(Number));
  });
  $("tree").addEventListener("mouseleave", () => setFocus(null));
  $("rules").addEventListener("mouseover", (event) => {
    const rule = event.target.closest(".rule");
    if (rule) setFocus(rule.dataset.span.split(",").map(Number));
  });
  $("rules").addEventListener("mouseleave", () => setFocus(null));

  $("include-info").addEventListener("change", refresh);
  for (const id of ["fmt-style", "fmt-indent", "fmt-width"]) $(id).addEventListener("input", renderFormat);
  $("fmt-apply").addEventListener("click", () => {
    if (state.formatted !== undefined) setSource(state.formatted, { keepScroll: true });
  });

  const diffSoon = debounce(renderDiff, 150);
  $("diff-after").addEventListener("input", () => {
    paintDiffAfter();
    diffSoon();
  });
  $("diff-after").addEventListener("scroll", syncScroll);
  $("diff-load").addEventListener("click", async () => {
    const [before, after] = await Promise.all([loadExample("diff-before.sb"), loadExample("diff-after.sb")]);
    $("diff-after").value = after;
    setSource(before);
  });
  $("diff-copy").addEventListener("click", () => {
    $("diff-after").value = source();
    renderDiff();
  });

  const probeSoon = debounce(renderProbe, 100);
  $("probe-op").addEventListener("input", probeSoon);
  $("probe-subject").addEventListener("input", probeSoon);
  $("probe-all").addEventListener("change", renderProbe);
  $("probe-suggestions").addEventListener("click", (event) => {
    const chip = event.target.closest("[data-subject]");
    if (!chip) return;
    $("probe-subject").value = chip.dataset.subject;
    renderProbe();
  });

  $("quote-input").addEventListener("input", renderQuote);
  $("decode-input").addEventListener("input", renderQuote);
  $("decode-regex").addEventListener("change", renderQuote);

  $("registry-search").addEventListener("input", debounce(renderRegistry, 100));
  $("registry").addEventListener("click", (event) => {
    const op = event.target.closest("[data-probe-op]");
    if (!op) return;
    $("probe-op").value = op.dataset.probeOp;
    showTab("probe");
  });

  $("fuzz-start").addEventListener("click", startFuzz);
  $("fuzz-stop").addEventListener("click", stopFuzz);
  $("fuzz-failures").addEventListener("click", (event) => {
    const button = event.target.closest("[data-fuzz-open]");
    if (!button) return;
    const item = state.fuzz?.listed?.[Number(button.dataset.fuzzOpen)];
    if (item) {
      setSource(item.input);
      showTab("format");
    }
  });

  $("example").addEventListener("change", async () => {
    const file = $("example").value;
    if (!file) return;
    setSource(await loadExample(file));
  });

  $("share").addEventListener("click", async () => {
    saveState.flush();
    try {
      await navigator.clipboard.writeText(location.href);
      $("share").textContent = "Link copied";
    } catch {
      $("share").textContent = "Copy the address bar";
    }
    setTimeout(() => ($("share").textContent = "Copy link"), 1600);
  });

  window.addEventListener("hashchange", () => {
    const restored = decodeState(location.hash);
    if (restored.src !== undefined && restored.src !== source()) setSource(restored.src);
    if (restored.tab && restored.tab !== state.tab) showTab(restored.tab);
  });
}

async function main() {
  try {
    await init();
  } catch (err) {
    $("boot").hidden = true;
    $("fatal").hidden = false;
    $("fatal").textContent = `Could not load the WebAssembly module: ${err.message}. Build it with scripts/build-playground.sh.`;
    return;
  }
  $("boot").hidden = true;
  $("version").textContent = `sbpl ${wasm.version()}`;
  wire();

  try {
    state.examples = await (await fetch("examples/index.json")).json();
  } catch {
    state.examples = [];
  }
  $("example").innerHTML =
    `<option value="">choose…</option>` +
    state.examples.map((e) => `<option value="${escapeHtml(e.file)}">${escapeHtml(e.title)}</option>`).join("");

  const restored = decodeState(location.hash);
  let text = restored.src;
  if (text === undefined) {
    const first = state.examples[0];
    text = first ? await loadExample(first.file) : "(version 1)\n(deny default)\n";
    if (first) $("example").value = first.file;
  }
  const diffAfter = state.examples.find((e) => e.file === "diff-after.sb");
  if (diffAfter) $("diff-after").value = await loadExample(diffAfter.file);
  state.registry = call(wasm.registry);

  $("source").value = text;
  refresh();
  showTab(restored.tab ?? "diagnostics");
  updateCursorInfo();
  document.body.dataset.ready = "true";
}

main();
