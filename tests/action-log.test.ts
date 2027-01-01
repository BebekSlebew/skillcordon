import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

// The script the GitHub Action runs over captured CLI/summary stderr
// before anything reaches the log. Compiled tests live in
// dist/tests/, the script in scripts/ at the root.
const script = path.join(__dirname, "..", "..", "scripts", "action-log.js");

function runLog(t: { after: (fn: () => void) => void }, text: string) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "skillcordon-log-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, "captured.stderr");
  fs.writeFileSync(file, text);
  return spawnSync(process.execPath, [script, file], { encoding: "utf8" });
}

test("forged workflow commands cannot start a log line", (t) => {
  // A skill name with newlines in it, quoted into an error message:
  // printed raw, the ::stop-commands:: and ::error:: lines would be
  // read by the runner as workflow commands. Every re-emitted line
  // is prefixed, so the forged text stays visible but inert.
  const result = runLog(
    t,
    'skillcordon audit: lockfile is corrupt (duplicate skill name "x\n' +
      "::stop-commands::pwntoken\n" +
      '::error::forged")\n',
  );

  assert.equal(result.status, 0, result.stderr);
  const lines = result.stdout.split("\n").filter((line) => line !== "");
  assert.equal(lines.length, 3, result.stdout);
  for (const line of lines) {
    assert.ok(line.startsWith("skillcordon: "), line);
    assert.ok(!line.startsWith("::"), line);
  }
  assert.ok(result.stdout.includes("skillcordon: ::stop-commands::pwntoken"));
  assert.ok(result.stdout.includes('skillcordon: ::error::forged")'));
});

test("CR, NEL, and LS also split lines instead of smuggling one past", (t) => {
  const result = runLog(
    t,
    "first\r::error::via-cr\u0085::error::via-nel\u2028::error::via-ls\n",
  );

  assert.equal(result.status, 0, result.stderr);
  const lines = result.stdout.split("\n").filter((line) => line !== "");
  assert.deepEqual(lines, [
    "skillcordon: first",
    "skillcordon: ::error::via-cr",
    "skillcordon: ::error::via-nel",
    "skillcordon: ::error::via-ls",
  ]);
});

test("escape sequences and bidi overrides are stripped", (t) => {
  const result = runLog(t, "bad \u001b[31mred\u001b[0m \u202egnp.exe\n");

  assert.equal(result.status, 0, result.stderr);
  assert.ok(!result.stdout.includes("\u001b"), result.stdout);
  assert.ok(!result.stdout.includes("\u202e"), result.stdout);
  assert.ok(result.stdout.includes("[31mred"), result.stdout);
});

test("empty captured output prints nothing", (t) => {
  const result = runLog(t, "");

  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "");
});
