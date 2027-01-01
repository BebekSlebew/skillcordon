import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { test } from "node:test";

import { TOOL_NAME } from "../src/config";

// Compiled output: dist/tests/smoke.test.js -> dist/src/cli.js
const cli = path.join(__dirname, "..", "src", "cli.js");

function run(args: string[]) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });
}

test("--help exits 0 and lists the commands", () => {
  const result = run(["--help"]);
  assert.equal(result.status, 0, result.stderr);
  // Display name comes from src/config.ts, not a literal in cli.ts, so a
  // rename only touches the constant.
  assert.ok(result.stdout.startsWith(`${TOOL_NAME} — `), result.stdout);
  assert.match(result.stdout, new RegExp(`^  ${TOOL_NAME} \\[command\\]`, "m"));
  assert.match(result.stdout, /Usage:/);
  for (const command of ["audit", "lock", "verify", "quarantine", "restore"]) {
    assert.match(result.stdout, new RegExp(`^  ${command}\\s`, "m"));
  }
});

test("--help describes quarantine outside the agent folders accurately", () => {
  const result = run(["--help"]);
  assert.equal(result.status, 0, result.stderr);
  // Collapse the help's line wrapping so the assertions pin the wording,
  // not where lines happen to break.
  const help = result.stdout.replace(/\s+/g, " ");
  assert.match(
    help,
    /moves skills in the agent folders; for one living outside them, removes only the agent links to it, and leaves it in place if no link points at it/,
  );
  assert.match(
    help,
    /dry run that only prints what would move, which links would be removed, and what would be left in place/,
  );
  assert.match(
    help,
    /an --apply that had to leave one in place\), 0 once nothing is flagged or --apply dealt with them all/,
  );
  assert.doesNotMatch(help, /only prints what it would move|--apply moved them/);
});

test("--version exits 0", () => {
  const result = run(["--version"]);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, new RegExp(`^${TOOL_NAME} \\d+\\.\\d+\\.\\d+\\n$`));
});

test("unknown command exits 2", () => {
  const result = run(["frobnicate"]);
  assert.equal(result.status, 2);
  assert.ok(result.stderr.startsWith(`${TOOL_NAME}: unknown command "frobnicate"`), result.stderr);
});
