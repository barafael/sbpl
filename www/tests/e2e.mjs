// Browser end-to-end tests of the playground, without dependencies: a static
// server from node:http, headless Chromium, and the DevTools protocol over
// Node's built-in WebSocket.
//
//   node www/tests/e2e.mjs            (CHROME=/path/to/chrome to override)
//   SBPL_E2E_SHOTS=DIR node www/tests/e2e.mjs   (also save a PNG per scenario)
//
// Every scenario fails on uncaught exceptions or console errors in the page.

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

import { encodeState } from "../lib.js";

const WWW = fileURLToPath(new URL("..", import.meta.url));
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".wasm": "application/wasm",
  ".sb": "text/plain; charset=utf-8",
};

function serve() {
  const server = createServer((req, res) => {
    const path = normalize(decodeURIComponent(new URL(req.url, "http://x").pathname));
    let file = join(WWW, path);
    if (!file.startsWith(WWW)) {
      res.writeHead(403).end();
      return;
    }
    try {
      if (statSync(file).isDirectory()) file = join(file, "index.html");
      const body = readFileSync(file);
      res.writeHead(200, { "content-type": TYPES[extname(file)] ?? "application/octet-stream" });
      res.end(body);
    } catch {
      res.writeHead(404).end("not found");
    }
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

function findChrome() {
  const candidates = [process.env.CHROME, "chromium", "chromium-browser", "google-chrome", "google-chrome-stable"];
  return candidates.filter(Boolean);
}

async function launch() {
  const profile = mkdtempSync(join(tmpdir(), "sbpl-e2e-"));
  const args = [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-extensions",
    `--user-data-dir=${profile}`,
    "--remote-debugging-port=0",
    "about:blank",
  ];
  for (const bin of findChrome()) {
    // Its own process group, so that closing ends its helpers too.
    const child = spawn(bin, args, { stdio: ["ignore", "ignore", "pipe"], detached: true });
    const url = await new Promise((resolve) => {
      let err = "";
      child.on("error", () => resolve(null));
      child.stderr.on("data", (chunk) => {
        err += chunk;
        const m = /DevTools listening on (ws:\/\/\S+)/.exec(err);
        if (m) resolve(m[1]);
      });
      child.on("exit", () => resolve(null));
    });
    if (url) {
      return {
        url,
        // Chrome and its helpers write the profile while they shut down:
        // end the whole group and wait for it before removing the directory.
        async close() {
          const alive = () => {
            try {
              process.kill(-child.pid, 0);
              return true;
            } catch {
              return false;
            }
          };
          if (alive()) process.kill(-child.pid, "SIGTERM");
          for (let i = 0; i < 50 && alive(); i++) {
            await new Promise((resolve) => setTimeout(resolve, 100));
          }
          if (alive()) process.kill(-child.pid, "SIGKILL");
          rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
        },
      };
    }
  }
  throw new Error("no Chromium found; set CHROME=/path/to/chrome");
}

class Cdp {
  constructor(url) {
    this.ws = new WebSocket(url);
    this.id = 0;
    this.pending = new Map();
    this.listeners = [];
    this.ws.onmessage = (event) => {
      const msg = JSON.parse(event.data);
      if (msg.id !== undefined) {
        const p = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) p.reject(new Error(`${p.method}: ${msg.error.message}`));
        else p.resolve(msg.result);
      } else {
        for (const l of this.listeners) l(msg);
      }
    };
  }

  open() {
    return new Promise((resolve, reject) => {
      this.ws.onopen = resolve;
      this.ws.onerror = reject;
    });
  }

  send(method, params = {}, sessionId) {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params, sessionId }));
    return new Promise((resolve, reject) => this.pending.set(id, { resolve, reject, method }));
  }
}

class Page {
  constructor(cdp, sessionId) {
    this.cdp = cdp;
    this.session = sessionId;
    this.errors = [];
    cdp.listeners.push((msg) => {
      if (msg.sessionId !== sessionId) return;
      if (msg.method === "Runtime.exceptionThrown") {
        const d = msg.params.exceptionDetails;
        this.errors.push(`exception: ${d.exception?.description ?? d.text}`);
      } else if (msg.method === "Runtime.consoleAPICalled" && ["error", "assert"].includes(msg.params.type)) {
        this.errors.push(`console.${msg.params.type}: ${msg.params.args.map((a) => a.value ?? a.description).join(" ")}`);
      } else if (msg.method === "Log.entryAdded" && msg.params.entry.level === "error") {
        this.errors.push(`log: ${msg.params.entry.text} ${msg.params.entry.url ?? ""}`);
      }
    });
  }

  send(method, params) {
    return this.cdp.send(method, params, this.session);
  }

  async eval(expression) {
    const result = await this.send("Runtime.evaluate", {
      expression: `(async () => { ${expression} })()`,
      awaitPromise: true,
      returnByValue: true,
    });
    if (result.exceptionDetails) {
      throw new Error(`eval failed: ${result.exceptionDetails.exception?.description ?? result.exceptionDetails.text}\n${expression}`);
    }
    return result.result.value;
  }

  async waitFor(expression, { timeout = 15000, what = expression } = {}) {
    const deadline = Date.now() + timeout;
    let last;
    while (Date.now() < deadline) {
      last = await this.eval(`return (${expression});`);
      if (last) return last;
      await new Promise((r) => setTimeout(r, 50));
    }
    throw new Error(`timed out waiting for ${what} (last: ${JSON.stringify(last)})`);
  }

  async goto(url) {
    // A URL differing only in its hash would be a same-document navigation;
    // go through about:blank so the page really loads.
    await this.send("Page.navigate", { url: "about:blank" });
    await this.waitFor(`location.href === "about:blank"`, { what: "about:blank" });
    await this.send("Page.navigate", { url });
    await this.waitFor(`document.body && document.body.dataset.ready === "true"`, { what: "page ready" });
  }

  /** Type text at the end of the editor, as keyboard input. */
  async typeAtEnd(text) {
    await this.eval(`const a = document.getElementById("source"); a.focus(); a.setSelectionRange(a.value.length, a.value.length);`);
    await this.send("Input.insertText", { text });
  }
}

// ---------------------------------------------------------------------------
// scenarios

const scenarios = [];
const scenario = (name, fn) => scenarios.push({ name, fn });

const assert = (cond, message) => {
  if (!cond) throw new Error(`assertion failed: ${message}`);
};
const settle = (ms = 400) => new Promise((r) => setTimeout(r, ms));

scenario("loads the first example with its diagnostics", async (page) => {
  const state = await page.eval(`
    const items = [...document.querySelectorAll("#diagnostics .diag")];
    return {
      example: document.getElementById("example").value,
      codes: items.map((li) => li.querySelector(".code").textContent),
      status: document.getElementById("status").textContent,
      version: document.getElementById("version").textContent,
      overlay: document.getElementById("highlight").textContent,
      source: document.getElementById("source").value,
      squiggles: document.querySelectorAll("#highlight .d-warning").length,
    };`);
  assert(state.example === "app-sandbox.sb", `example ${state.example}`);
  for (const code of ["lint.home-path", "lint.plain-string-regex", "ops.unknown-operation"]) {
    assert(state.codes.includes(code), `missing ${code} in ${state.codes}`);
  }
  assert(/^\d+ warnings?$/.test(state.status), `status ${state.status}`);
  assert(/^sbpl \d+\.\d+\.\d+/.test(state.version), `version ${state.version}`);
  assert(state.overlay === state.source + "\n", "overlay text mirrors the editor");
  assert(state.squiggles >= 3, `squiggles ${state.squiggles}`);
});

scenario("clicking a diagnostic selects its span", async (page) => {
  const selected = await page.eval(`
    const li = [...document.querySelectorAll("#diagnostics .diag")]
      .find((li) => li.querySelector(".code").textContent === "ops.unknown-operation");
    li.click();
    const a = document.getElementById("source");
    return a.value.slice(a.selectionStart, a.selectionEnd);`);
  assert(selected === "mach-lokup", `selected ${JSON.stringify(selected)}`);
});

scenario("typing re-analyzes after the debounce", async (page) => {
  await page.typeAtEnd("\n(allow (");
  await page.waitFor(`document.getElementById("status").textContent.includes("error")`, { what: "error status" });
  const codes = await page.eval(`return [...document.querySelectorAll("#diagnostics .code")].map((c) => c.textContent);`);
  assert(codes.includes("parse.unclosed-list"), `codes ${codes}`);
});

scenario("examples load from the picker; broken input recovers", async (page) => {
  await page.eval(`
    const s = document.getElementById("example");
    s.value = "broken.sb";
    s.dispatchEvent(new Event("change"));`);
  await page.waitFor(`document.getElementById("source").value.startsWith(";; Recovery")`);
  const errors = await page.eval(`return document.querySelectorAll("#diagnostics .diag.error").length;`);
  assert(errors >= 3, `errors ${errors}`);
  assert(await page.eval(`return document.getElementById("stats").textContent.includes("lossless ✓");`), "lossless chip");
});

scenario("rules tab shows the permission map and rules", async (page) => {
  await loadExample(page, "app-sandbox.sb");
  await clickTab(page, "rules");
  const state = await page.eval(`return {
    families: [...document.querySelectorAll("#families .family .name")].map((n) => n.textContent),
    rules: document.querySelectorAll("#rules .rule").length,
    unknown: [...document.querySelectorAll("#rules .op.unknown")].map((n) => n.textContent),
  };`);
  assert(state.families.includes("file") && state.families.includes("mach"), `families ${state.families}`);
  assert(state.rules === 11, `rules ${state.rules}`);
  assert(state.unknown.includes("mach-lokup"), `unknown ${state.unknown}`);
});

scenario("tree tab renders the CST and highlights on hover", async (page) => {
  await clickTab(page, "tree");
  const state = await page.eval(`
    const node = [...document.querySelectorAll("#tree .node")].find((n) => n.textContent.startsWith("listdeny"));
    node.dispatchEvent(new MouseEvent("mouseover", { bubbles: true }));
    return {
      nodes: document.querySelectorAll("#tree .node").length,
      focus: [...document.querySelectorAll("#highlight .focus")].map((n) => n.textContent).join(""),
    };`);
  assert(state.nodes > 50, `nodes ${state.nodes}`);
  assert(state.focus.startsWith("(deny default"), `focus ${JSON.stringify(state.focus)}`);
});

scenario("format, then apply: the editor holds the formatted text", async (page) => {
  await loadExample(page, "formatting-mess.sb");
  await clickTab(page, "format");
  const before = await page.eval(`return {
    output: document.getElementById("fmt-output").textContent,
    badges: document.getElementById("fmt-badges").textContent,
  };`);
  assert(before.badges.includes("changes layout"), before.badges);
  assert(!before.badges.includes("✗"), before.badges);
  await page.eval(`document.getElementById("fmt-apply").click();`);
  await page.waitFor(`document.getElementById("fmt-badges").textContent.includes("already formatted")`);
  const after = await page.eval(`return document.getElementById("source").value;`);
  assert(after === before.output, "editor equals formatter output");
});

scenario("probe answers and highlights the deciding rule", async (page) => {
  await loadExample(page, "app-sandbox.sb");
  await clickTab(page, "probe");
  const ask = async (op, subject) => {
    await page.eval(`
      document.getElementById("probe-op").value = ${JSON.stringify(op)};
      const s = document.getElementById("probe-subject");
      s.value = ${JSON.stringify(subject)};
      s.dispatchEvent(new Event("input"));`);
    await settle(250);
    return page.eval(`return {
      verdict: document.querySelector("#probe-verdict .big").textContent,
      focus: [...document.querySelectorAll("#highlight .focus")].map((n) => n.textContent).join(""),
      suggestions: [...document.querySelectorAll("#probe-suggestions [data-subject]")].map((b) => b.dataset.subject),
    };`);
  };
  const read = await ask("file-read-data", "/usr/lib/libz.dylib");
  assert(read.verdict === "allow", `verdict ${read.verdict}`);
  assert(read.focus.startsWith("(allow file-read*"), `focus ${read.focus}`);
  assert(read.suggestions.includes("/usr/lib"), `suggestions ${read.suggestions}`);
  const lookup = await ask("mach-lookup", "com.apple.windowserver.active");
  assert(lookup.verdict === "deny", `verdict ${lookup.verdict}`);
  // Rules that do not apply are hidden until asked for.
  const rows = () => page.eval(`return document.querySelectorAll("#probe-trace tbody tr").length;`);
  const applicable = await rows();
  await page.eval(`const c = document.getElementById("probe-all"); c.checked = true; c.dispatchEvent(new Event("change"));`);
  const all = await rows();
  await page.eval(`const c = document.getElementById("probe-all"); c.checked = false; c.dispatchEvent(new Event("change"));`);
  assert(applicable === 2 && all === 11, `rows ${applicable} of ${all}`);
  const first = await page.eval(`return document.querySelector("#probe-trace tbody code").textContent;`);
  assert(first === "default", `signature without effect: ${first}`);
});

scenario("diff compares the editor with the after profile", async (page) => {
  await clickTab(page, "diff");
  await page.eval(`document.getElementById("diff-load").click();`);
  await page.waitFor(`document.querySelector("#diff-result .verdict b")?.textContent === "increased"`, { what: "privilege increased" });
  const removed = await page.eval(`return document.querySelector("#diff-result .removed code").textContent;`);
  assert(removed.includes("(deny network*)"), removed);
  await page.eval(`document.getElementById("diff-copy").click();`);
  await page.waitFor(`document.querySelector("#diff-result .empty") !== null`, { what: "no changes" });
  // Of two rules on one operation, the last one wins.
  await page.eval(`
    const a = document.getElementById("diff-after");
    const set = (element, value) => {
      element.value = value;
      element.dispatchEvent(new Event("input"));
    };
    set(document.getElementById("source"), a.value + "(deny signal)\\n(allow signal)\\n");
    a.value += "(allow signal)\\n(deny signal)\\n";
    a.dispatchEvent(new Event("input"));`);
  await page.waitFor(`document.querySelector("#diff-result .reordered") !== null`, { what: "reordered rules" });
  const direction = await page.eval(`return document.querySelector("#diff-result .verdict b").textContent;`);
  assert(direction === "decreased", direction);
});

scenario("quote tab escapes, and refuses long text", async (page) => {
  await clickTab(page, "quote");
  const quote = (text) => page.eval(`
    const q = document.getElementById("quote-input");
    q.value = ${JSON.stringify(text)};
    q.dispatchEvent(new Event("input"));
    return document.getElementById("quote-out").textContent;`);
  let out = await quote('a"b');
  assert(out.includes('"a\\"b'), out);
  out = await quote("a".repeat(1024));
  assert(out.includes("refused") && out.includes("1024 bytes"), out);
});

scenario("registry search jumps to the probe", async (page) => {
  await clickTab(page, "registry");
  await page.eval(`
    const s = document.getElementById("registry-search");
    s.value = "mach-look";
    s.dispatchEvent(new Event("input"));`);
  await page.waitFor(`document.querySelector('[data-probe-op="mach-lookup"]')`, { what: "mach-lookup row" });
  await page.eval(`document.querySelector('[data-probe-op="mach-lookup"]').click();`);
  const state = await page.eval(`return {
    tab: document.querySelector('[aria-selected="true"]').dataset.tab,
    op: document.getElementById("probe-op").value,
  };`);
  assert(state.tab === "probe" && state.op === "mach-lookup", JSON.stringify(state));
});

scenario("fuzzing in a worker finds nothing on the examples", async (page) => {
  await loadExample(page, "syntax-tour.sb");
  await clickTab(page, "fuzz");
  await page.eval(`
    document.getElementById("fuzz-cases").value = "300";
    document.getElementById("fuzz-start").click();`);
  const status = await page.waitFor(
    `(() => { const t = document.getElementById("fuzz-status").textContent; return t.includes("done") && t; })()`,
    { timeout: 60000, what: "fuzz done" },
  );
  assert(status.startsWith("300 / 300 cases"), status);
  assert(status.includes("0 failing") && status.includes("0 crashes"), status);
});

scenario("permalinks restore source and tab", async (page, base) => {
  const text = ";; permalink ✓ 😀\n(version 1)\n(allow file-read* (literal \"/x\"))\n";
  await page.eval(`
    const a = document.getElementById("source");
    a.value = ${JSON.stringify(text)};
    a.dispatchEvent(new Event("input"));`);
  await clickTab(page, "rules");
  const hash = "#" + encodeState({ tab: "rules", src: text });
  await page.waitFor(`location.hash === ${JSON.stringify(hash)}`, { what: "the permalink hash" });
  await page.goto(base + hash);
  const state = await page.eval(`return {
    source: document.getElementById("source").value,
    tab: document.querySelector('[aria-selected="true"]').dataset.tab,
    rules: document.querySelectorAll("#rules .rule").length,
  };`);
  assert(state.source === text, JSON.stringify(state.source));
  assert(state.tab === "rules" && state.rules === 1, JSON.stringify(state));
});

scenario("a broken hash falls back to the first example", async (page, base) => {
  await page.goto(base + "#src=%%%&tab=nope");
  const state = await page.eval(`return {
    example: document.getElementById("example").value,
    tab: document.querySelector('[aria-selected="true"]').dataset.tab,
  };`);
  assert(state.example === "app-sandbox.sb" && state.tab === "diagnostics", JSON.stringify(state));
});

scenario("dark mode switches the palette", async (page) => {
  const background = () => page.eval(`return getComputedStyle(document.body).backgroundColor;`);
  const light = await background();
  await page.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
  const dark = await background();
  await page.send("Emulation.setEmulatedMedia", { features: [] });
  assert(light !== dark, `${light} vs ${dark}`);
});

scenario("code is highlighted, in the editor and in the tools", async (page, base) => {
  await page.goto(base);
  const classes = (selector) => page.eval(`
    const out = {};
    for (const n of document.querySelectorAll("${selector} [class*=t-]")) out[n.textContent] = n.className;
    return out;`);
  const colors = await page.eval(`
    const color = (cls) => {
      const n = document.querySelector("#highlight ." + cls);
      return n ? getComputedStyle(n).color : null;
    };
    return ["t-allow", "t-operation", "t-filter", "t-string", "t-comment", "t-punctuation"].map(color);`);
  assert(!colors.includes(null) && new Set(colors).size === colors.length, JSON.stringify(colors));

  // At once, before the debounced analysis; typed text included.
  await page.eval(`const a = document.getElementById("source"); a.value = ""; a.dispatchEvent(new Event("input"));`);
  const text = '(deny signal (subpath "/é😀"))';
  await page.typeAtEnd(text);
  const typed = await classes("#highlight");
  assert(typed.deny === "t-deny" && typed.signal === "t-operation", JSON.stringify(typed));
  assert(typed['"/é😀"']?.startsWith("t-string"), JSON.stringify(typed));

  await page.eval(`document.querySelector('[data-tab="format"]').click();`);
  const formatted = await classes("#fmt-output");
  assert(formatted.subpath === "t-filter", JSON.stringify(formatted));

  await page.eval(`document.querySelector('[data-tab="diff"]').click();`);
  const overlay = await page.eval(`
    const a = document.getElementById("diff-after"), p = document.getElementById("diff-highlight");
    a.value = "(allow signal)\\n" + "; filler\\n".repeat(60) + a.value;
    a.dispatchEvent(new Event("input"));
    a.scrollTop = 300;
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    const x = a.getBoundingClientRect(), y = p.getBoundingClientRect();
    return {
      same: p.textContent === a.value + "\\n",
      offset: x.top + a.clientTop - a.scrollTop - y.top,
      fonts: getComputedStyle(a).font === getComputedStyle(p).font,
      colored: p.querySelectorAll(".t-allow").length,
    };`);
  assert(overlay.same && overlay.fonts && overlay.colored > 0, JSON.stringify(overlay));
  assert(Math.abs(overlay.offset) < 1, JSON.stringify(overlay));
  await page.waitFor(`document.querySelector("#diff-result .added .t-allow") !== null`, { what: "highlighted diff" });
});

scenario("arrow keys move between tabs", async (page) => {
  await clickTab(page, "diagnostics");
  await page.eval(`document.querySelector('[data-tab="diagnostics"]').focus();`);
  await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "ArrowLeft", code: "ArrowLeft", windowsVirtualKeyCode: 37 });
  const tab = await page.eval(`return document.querySelector('[aria-selected="true"]').dataset.tab;`);
  assert(tab === "fuzz", `wrapped to ${tab}`);
});

async function clickTab(page, tab) {
  await page.eval(`document.querySelector('[data-tab="${tab}"]').click();`);
}

async function loadExample(page, file) {
  await page.eval(`
    const s = document.getElementById("example");
    s.value = ${JSON.stringify(file)};
    s.dispatchEvent(new Event("change"));`);
  await page.waitFor(
    `fetch("examples/${file}").then((r) => r.text()).then((t) => t === document.getElementById("source").value)`,
    { what: `example ${file}` },
  );
}

// ---------------------------------------------------------------------------

async function main() {
  const server = await serve();
  const base = `http://127.0.0.1:${server.address().port}/`;
  const browser = await launch();
  const cdp = new Cdp(browser.url);
  await cdp.open();
  let failed = 0;
  try {
    const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
    const page = new Page(cdp, sessionId);
    await page.send("Runtime.enable");
    await page.send("Log.enable");
    await page.send("Page.enable");
    await page.send("Emulation.setDeviceMetricsOverride", { width: 1400, height: 900, deviceScaleFactor: 1, mobile: false });
    await page.goto(base);
    for (const { name, fn } of scenarios) {
      page.errors.length = 0;
      const started = Date.now();
      try {
        await fn(page, base);
        if (page.errors.length) throw new Error(`page reported errors:\n  ${page.errors.join("\n  ")}`);
        console.log(`✔ ${name} (${Date.now() - started} ms)`);
        if (process.env.SBPL_E2E_SHOTS) {
          const dir = process.env.SBPL_E2E_SHOTS;
          mkdirSync(dir, { recursive: true });
          const { data } = await page.send("Page.captureScreenshot", { format: "png" });
          const file = `${String(scenarios.findIndex((s) => s.name === name)).padStart(2, "0")}-${name.replace(/\W+/g, "-").slice(0, 40)}.png`;
          writeFileSync(join(dir, file), Buffer.from(data, "base64"));
        }
      } catch (err) {
        failed++;
        console.log(`✖ ${name}\n  ${err.message.replace(/\n/g, "\n  ")}`);
      }
    }
  } finally {
    cdp.ws.close();
    await browser.close();
    server.close();
  }
  console.log(`${scenarios.length - failed} passed, ${failed} failed`);
  process.exitCode = failed ? 1 : 0;
}

await main();
