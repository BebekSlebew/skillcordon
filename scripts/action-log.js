#!/usr/bin/env node
"use strict";

// Re-emits captured stderr for the GitHub Action log, one prefixed
// line at a time.
//
// The CLI's error messages can carry text from the audited tree -- a
// skill name out of a lockfile, say. Printed raw, a name containing
// a newline followed by "::stop-commands::..." or "::error::..."
// lands at the start of a log line, where the runner reads it as a
// workflow command the skill author forged. Prefixing every line
// keeps untrusted text from ever starting one, and stripping control
// and direction-override characters keeps escape sequences and
// bidi tricks (U+202E and friends) out of the log. The same set is
// stripped from the job summary in scripts/action-summary.js.
//
// Usage: node scripts/action-log.js <file>   (or stdin with no file)

const fs = require("node:fs");

const PREFIX = "skillcordon: ";

// Line breaks a log renderer might honour beyond "\n": CR, NEL
// (U+0085), LS/PS (U+2028/U+2029). Split on all of them so each
// piece gets its own prefix instead of smuggling a fresh line past.
const LINE_BREAKS = /\r\n|[\n\r\u0085\u2028\u2029]/;

// C0/C1 controls (ESC included), DEL, and bidi overrides/isolates.
// Tab is in C0; it becomes a space like the rest.
const CONTROL_CHARS =
  /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g;

function sanitizeLog(text) {
  const lines = String(text ?? "").split(LINE_BREAKS);
  // A trailing newline ends the last line; it does not start an
  // extra empty one.
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  return lines
    .map((line) => PREFIX + line.replace(CONTROL_CHARS, " "))
    .join("\n");
}

function main(argv) {
  const [file] = argv;
  let text;
  try {
    text = file ? fs.readFileSync(file, "utf8") : fs.readFileSync(0, "utf8");
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    process.stderr.write(`action-log: could not read captured output: ${reason}\n`);
    return 2;
  }
  const sanitized = sanitizeLog(text);
  if (sanitized !== "") process.stdout.write(`${sanitized}\n`);
  return 0;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { sanitizeLog };
