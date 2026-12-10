// Fuzz worker: runs batches of cases off the main thread.
//
// A panic aborts the wasm instance, which must not be used afterwards. When a
// batch fails, the page replaces this worker and asks a fresh one to
// `isolate` the batch case by case; at the first crash that worker reports it
// and is replaced again, until the batch is done.

import init, { check, fuzz, fuzz_input } from "./pkg/sbpl_wasm.js";

const ready = init().then(() => self.postMessage({ type: "ready" }));

self.onmessage = async (event) => {
  await ready;
  const { type, source, seed, start, count } = event.data;
  if (type === "run") {
    try {
      const batch = JSON.parse(fuzz(source, BigInt(seed), start, count));
      self.postMessage({ type: "batch", start, checked: batch.checked, failures: batch.failures });
    } catch (err) {
      self.postMessage({ type: "trapped", start, count, message: String(err?.message ?? err) });
    }
  } else if (type === "isolate") {
    const failures = [];
    for (let c = start; c < start + count; c++) {
      const input = fuzz_input(source, BigInt(seed), c);
      try {
        const violations = JSON.parse(check(input));
        if (violations.length) failures.push({ case: c, input, violations });
      } catch (err) {
        self.postMessage({
          type: "crash",
          failures,
          crash: { case: c, input, message: String(err?.message ?? err) },
          checked: c - start + 1,
          start,
          count,
        });
        return;
      }
    }
    self.postMessage({ type: "batch", start, checked: count, failures });
  }
};
