// Pure helpers for the playground: no DOM, no wasm. Node tests import this
// module directly (www/tests/lib.test.mjs).

/** Escape text for insertion into HTML. */
export function escapeHtml(text) {
  return text.replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[c]);
}

/** 1-based line and column (UTF-16 units) of an offset. */
export function lineCol(text, offset) {
  let line = 1;
  let start = 0;
  const end = Math.min(offset, text.length);
  for (let i = 0; i < end; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      start = i + 1;
    }
  }
  return { line, col: end - start + 1 };
}

/** Number of lines, counting a trailing empty one. */
export function lineCount(text) {
  let n = 1;
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

const SEVERITY_RANK = { info: 1, warning: 2, error: 3 };

/**
 * Split `[0, length)` into segments for the editor overlay.
 *
 * `tokens` are in order and do not overlap ({kind, span: [start, end]}). `marks` are
 * diagnostics or highlights ({span, severity?, cls?}); they may overlap, and a
 * zero-width mark is widened to the next character (or the previous one at
 * the end) so it stays visible. Each segment carries its token kind, the most
 * severe covering diagnostic and the classes of covering highlight marks.
 */
export function segments(length, tokens, marks = []) {
  const widened = marks.map((m) => {
    let [start, end] = m.span;
    start = Math.max(0, Math.min(start, length));
    end = Math.max(start, Math.min(end, length));
    if (start === end) {
      if (end < length) end++;
      else if (start > 0) start--;
    }
    return { ...m, start, end };
  });
  const cuts = new Set([0, length]);
  for (const t of tokens) {
    cuts.add(Math.min(t.span[0], length));
    cuts.add(Math.min(t.span[1], length));
  }
  for (const m of widened) {
    cuts.add(m.start);
    cuts.add(m.end);
  }
  const points = [...cuts].sort((a, b) => a - b);
  const out = [];
  let ti = 0;
  for (let i = 0; i + 1 < points.length; i++) {
    const start = points[i];
    const end = points[i + 1];
    if (start === end) continue;
    while (ti < tokens.length && tokens[ti].span[1] <= start) ti++;
    const token = ti < tokens.length && tokens[ti].span[0] <= start ? tokens[ti].kind : null;
    let severity = null;
    const classes = [];
    for (const m of widened) {
      if (m.start <= start && end <= m.end) {
        if (m.severity && (!severity || SEVERITY_RANK[m.severity] > SEVERITY_RANK[severity])) {
          severity = m.severity;
        }
        if (m.cls && !classes.includes(m.cls)) classes.push(m.cls);
      }
    }
    const last = out[out.length - 1];
    if (last && last.token === token && last.severity === severity &&
        last.classes.join() === classes.join()) {
      last.end = end;
    } else {
      out.push({ start, end, token, severity, classes });
    }
  }
  return out;
}

/** Render segments of `text` as HTML spans. */
export function segmentsHtml(text, segs) {
  let html = "";
  for (const s of segs) {
    const cls = [];
    if (s.token) cls.push("t-" + s.token);
    if (s.severity) cls.push("d-" + s.severity);
    cls.push(...s.classes);
    const body = escapeHtml(text.slice(s.start, s.end));
    html += cls.length ? `<span class="${cls.join(" ")}">${body}</span>` : body;
  }
  return html;
}

/** Segments as the overlay behind a textarea. */
export function highlightHtml(text, segs) {
  // A trailing newline needs a character after it to occupy a line.
  return segmentsHtml(text, segs) + "\n";
}

/** Highlighted `text.slice(from, to)`, given the tokens of all of `text`. */
export function snippetHtml(text, tokens, from = 0, to = text.length) {
  const segs = segments(text.length, tokens)
    .map((s) => ({ ...s, start: Math.max(s.start, from), end: Math.min(s.end, to) }))
    .filter((s) => s.start < s.end);
  return segmentsHtml(text, segs);
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(text) {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(b64 + "===".slice((b64.length + 3) % 4));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** Permalink state → URL hash (without `#`). Values are base64url UTF-8. */
export function encodeState(state) {
  const parts = [];
  for (const [key, value] of Object.entries(state)) {
    if (value === undefined || value === null || value === "") continue;
    const bytes = new TextEncoder().encode(String(value));
    parts.push(`${key}=${bytesToBase64Url(bytes)}`);
  }
  return parts.join("&");
}

/** URL hash → permalink state; malformed entries are skipped. */
export function decodeState(hash) {
  const state = {};
  for (const part of hash.replace(/^#/, "").split("&")) {
    const at = part.indexOf("=");
    if (at <= 0) continue;
    try {
      const bytes = base64UrlToBytes(part.slice(at + 1));
      state[part.slice(0, at)] = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      // A hand-edited or truncated link: ignore that entry.
    }
  }
  return state;
}

/** Call `fn` once calls stop for `ms`. `.flush()` runs a pending call now. */
export function debounce(fn, ms, timers = globalThis) {
  let handle = null;
  let pending = null;
  const debounced = (...args) => {
    pending = args;
    if (handle !== null) timers.clearTimeout(handle);
    handle = timers.setTimeout(() => {
      handle = null;
      const call = pending;
      pending = null;
      fn(...call);
    }, ms);
  };
  debounced.flush = () => {
    if (handle === null) return;
    timers.clearTimeout(handle);
    handle = null;
    const call = pending;
    pending = null;
    fn(...call);
  };
  return debounced;
}

/** Subjects worth probing, taken from the string literals of the profile. */
export function probeSuggestions(doc, operation) {
  const out = [];
  const seen = new Set();
  for (const rule of doc.rules) {
    if (operation && !rule.operations.some((o) => matchesOperation(o.name, operation))) continue;
    const walk = (filters) => {
      for (const f of filters) {
        for (const a of f.args) {
          const m = /^"(.*)"$/.exec(a);
          if (m && !seen.has(m[1])) {
            seen.add(m[1]);
            out.push(m[1]);
          }
        }
        walk(f.nested);
      }
    };
    walk(rule.filters);
  }
  return out.slice(0, 12);
}

/** `file-read*` covers `file-read-data`; exact names cover themselves. */
export function matchesOperation(pattern, operation) {
  return pattern.endsWith("*") ? operation.startsWith(pattern.slice(0, -1)) : pattern === operation;
}

/** Group fuzz failures by violated invariant set, for the summary. */
export function summarizeFailures(failures) {
  const groups = new Map();
  for (const f of failures) {
    const key = [...new Set(f.violations.map((v) => v.invariant))].sort().join(" + ");
    groups.set(key, (groups.get(key) ?? 0) + 1);
  }
  return [...groups.entries()].sort((a, b) => b[1] - a[1]);
}
