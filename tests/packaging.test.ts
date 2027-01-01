import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

// Packaging invariants the cold-start check (scripts/cold-start-check.js)
// relies on. The full pack/install/run proof is too slow for every test
// run, but these are cheap and catch the regression that shipped the
// whole repo in the tarball: no "files" field at all. Compiled output
// lives in dist/tests/, so the repo root is two levels up.

const root = path.join(__dirname, "..", "..");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));

test("package stays private until the owner publishes", () => {
  assert.equal(pkg.private, true);
});

test("tarball allowlist ships only the built CLI", () => {
  // README, LICENSE and package.json are always included by npm; the
  // "files" list is everything else. dist/tests must stay out.
  assert.deepEqual(pkg.files, ["dist/src"]);
});

test("bin points inside the shipped tree", () => {
  const binPaths = Object.values(pkg.bin) as string[];
  assert.equal(binPaths.length, 1);
  assert.ok(
    binPaths[0].startsWith("dist/src/"),
    `bin ${binPaths[0]} is outside the "files" allowlist`,
  );
});

test("prepack builds, so a clean checkout cannot pack a stale dist", () => {
  assert.match(pkg.scripts.prepack, /build/);
});

test("cold-start check is wired up and present", () => {
  assert.equal(pkg.scripts["cold-start"], "node scripts/cold-start-check.js");
  assert.ok(fs.existsSync(path.join(root, "scripts", "cold-start-check.js")));
});

test("build cleans dist first, so stale orphans cannot ship", () => {
  // tsc never deletes outputs for renamed/deleted sources, and the
  // tarball ships all of dist/src. The clean step is what stands
  // between a renamed module and its orphan riding along in a release.
  assert.match(pkg.scripts.build, /clean-dist/);
  assert.ok(fs.existsSync(path.join(root, "scripts", "clean-dist.js")));
});

test("CI runs the cold-start check", () => {
  const ci = fs.readFileSync(
    path.join(root, ".github", "workflows", "ci.yml"), "utf8");
  assert.match(ci, /run: npm run cold-start/);
});

test("zero runtime dependencies", () => {
  assert.equal(pkg.dependencies, undefined);
});
