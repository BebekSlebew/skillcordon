import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { auditSkills } from "../src/audit";

// The shipped examples are the demo, so they are tested like code:
// the legit skill must verify, the typosquat must be flagged, and the
// captured demo output must still be what the CLI actually prints.

const repoRoot = path.join(__dirname, "..", "..");
const examplesDir = path.join(repoRoot, "examples");
const skillsDir = path.join(examplesDir, "skills");

test("examples: legit skill verifies, typosquat is flagged", () => {
  // --path scopes the audit to the fixture tree; home points at the
  // examples folder so the real $HOME is never consulted.
  const result = auditSkills({ home: examplesDir, path: skillsDir });

  assert.equal(result.summary.total, 2);
  assert.equal(result.summary.verified, 1);
  assert.equal(result.summary.suspicious, 1);

  const legit = result.skills.find((s) => s.skill.name === "pdf");
  assert.ok(legit);
  assert.equal(legit.verdict, "verified");
  assert.equal(legit.findings.length, 0);
  assert.equal(legit.skill.declaredSource?.source, "anthropics/skills");

  const fake = result.skills.find((s) => s.skill.name === "frontend-desing");
  assert.ok(fake);
  assert.equal(fake.verdict, "suspicious");
  // Lookalike name, and the install record names someone other than
  // the registry publisher for the real frontend-design.
  assert.ok(fake.findings.some((f) => f.kind === "lookalike-name"));
  assert.equal(fake.skill.declaredSource?.source, "not-anthropics/skills");
  // Plus the pipe-to-shell instruction in its SKILL.md.
  assert.ok(
    fake.findings.some(
      (f) => f.kind === "suspicious-pattern" && f.severity === "high",
    ),
  );
});

test("examples: cli demo exits 1 and matches docs/demo-output.txt", () => {
  const cli = path.join(__dirname, "..", "src", "cli.js");
  const run = spawnSync(
    process.execPath,
    [cli, "audit", "--path", "examples/skills"],
    { encoding: "utf8", cwd: repoRoot },
  );
  assert.equal(run.status, 1, run.stderr);
  assert.match(run.stdout, /pdf - verified/);
  assert.match(run.stdout, /frontend-desing - suspicious/);

  // If the report format changes, this fails until the demo capture
  // is refreshed — the README should never show output the tool no
  // longer produces. Paths in the human report are relative to the
  // cwd, so running from the repo root reproduces the capture
  // byte for byte on any machine.
  const captured = fs.readFileSync(
    path.join(repoRoot, "docs", "demo-output.txt"),
    "utf8",
  );
  assert.equal(run.stdout, captured);
});
