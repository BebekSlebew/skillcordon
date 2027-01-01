#!/usr/bin/env node
"use strict";

// Remove dist/ before tsc runs. tsc overwrites outputs for sources that
// still exist but never deletes outputs for renamed or deleted sources,
// and package.json ships all of dist/src — so without this, a stale
// orphan .js from an old module name would ride along in the tarball.
// Plain fs.rmSync instead of `rm -rf` so the build works the same on
// Windows shells.

const fs = require("node:fs");
const path = require("node:path");

const repoRoot = path.join(__dirname, "..");
const dist = path.join(repoRoot, "dist");

// Refuse to delete anything that is not exactly <repo>/dist, in case
// this script is ever copied somewhere the relative path resolves
// differently than intended.
if (path.dirname(dist) !== repoRoot || path.basename(dist) !== "dist") {
  process.stderr.write(`clean-dist: refusing to remove ${dist}\n`);
  process.exit(1);
}

fs.rmSync(dist, { recursive: true, force: true });
