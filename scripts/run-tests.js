#!/usr/bin/env node
"use strict";

// Runs the compiled tests in dist/tests/.
//
// `node --test "dist/tests/**/*.test.js"` only works on Node 21+,
// where the test runner learned glob patterns; on 18 and 20 (both in
// the engines range and the CI matrix) the pattern is a literal path
// that does not exist. Passing explicit file paths works on every
// supported version and does not depend on shell globbing, so walk
// the directory here and hand the runner the list. Finding no tests
// is an error, not a pass: a check that silently runs nothing is how
// a broken build stays green.

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

function collectTestFiles(dir) {
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectTestFiles(full));
    } else if (entry.isFile() && entry.name.endsWith(".test.js")) {
      files.push(full);
    }
  }
  return files;
}

function main() {
  const testsDir = path.join(__dirname, "..", "dist", "tests");
  let files;
  try {
    files = collectTestFiles(testsDir).sort();
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    process.stderr.write(
      `run-tests: cannot read ${testsDir} (${reason}); run the build first\n`,
    );
    return 2;
  }
  if (files.length === 0) {
    process.stderr.write(`run-tests: no *.test.js files under ${testsDir}\n`);
    return 2;
  }
  const result = spawnSync(process.execPath, ["--test", ...files], {
    stdio: "inherit",
  });
  if (result.error) {
    process.stderr.write(`run-tests: could not start node --test: ${result.error.message}\n`);
    return 2;
  }
  // A signal-killed runner has no status; that is a failure too.
  return result.status === null ? 1 : result.status;
}

if (require.main === module) {
  process.exitCode = main();
}
