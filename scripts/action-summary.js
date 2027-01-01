#!/usr/bin/env node
"use strict";

// Turns `skillcordon audit --json` output into the markdown the GitHub
// Action writes to the job summary. Plain Node, no dependencies, so it
// can run straight from the action checkout.
//
// Usage: node scripts/action-summary.js <report.json>
// The audit exit code can be passed as SKILLCORDON_EXIT_CODE so an
// errored audit (no JSON to read) still gets an honest summary.
// When GITHUB_OUTPUT is set, findings=<n> is appended to it.
//
// Exit codes: 0 when a report (or an expected audit error) was
// rendered and every output was written; 2 when the audit claimed
// success/findings but produced no valid report, or when writing the
// summary/output failed. A green step must never hide either.

const fs = require("node:fs");

// A job summary is capped at 1 MiB by GitHub, and a hostile or broken
// skill tree could otherwise flood it. Bound every untrusted string
// and the number of rows; the findings count stays the true total.
//
// The cell bound is on rendered bytes, applied after escaping, not on
// the input: escaping expands text ("&" alone becomes the 5 bytes of
// "&amp;"), so capping the input still lets a summary of nothing but
// ampersands render well past 1 MiB. With at most 200 skill rows
// (1 capped cell each) and 200 finding rows (5 capped cells each,
// snippet included) at 300 bytes a cell, untrusted text contributes
// at most 360,000 bytes; row templates and the headline add a few
// tens of kilobytes on top. That stays far under the limit no matter
// what the report contains.
const MAX_CELL_BYTES = 300;
const MAX_SKILL_ROWS = 200;
const MAX_FINDING_ROWS = 200;

// Control and direction-override characters have no place in a
// summary: ESC starts terminal escape sequences in the log, a bidi
// override (U+202E and friends) makes displayed text read differently
// from the bytes behind it, and NEL/LS/PS are line breaks some
// renderers honour even though they are not "\n". \s already folds
// the usual whitespace; these are the ones it misses. The log
// sanitizer (scripts/action-log.js) strips the same set.
const CONTROL_CHARS =
  /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/g;

function flatten(value) {
  const text = String(value ?? "")
    .replace(CONTROL_CHARS, " ")
    .replace(/\s+/g, " ")
    .trim();
  // Bound the input before escaping too, so a multi-megabyte message
  // is not carried through every replace below. The rendered bound
  // is capBytes, applied to the escaped text.
  return text.length > MAX_CELL_BYTES
    ? `${text.slice(0, MAX_CELL_BYTES - 1)}…`
    : text;
}

// Truncate rendered (already escaped) text to a byte budget. Cuts on
// code-point boundaries so a surrogate pair is never split, and drops
// a trailing partial escape: half an "&amp;" or a lone "\" would
// otherwise show as garbage or escape the character after the cell.
function capBytes(text) {
  if (Buffer.byteLength(text, "utf8") <= MAX_CELL_BYTES) return text;
  let out = "";
  let bytes = 0;
  // Reserve room for the ellipsis that marks the cut.
  const budget = MAX_CELL_BYTES - Buffer.byteLength("…", "utf8");
  for (const char of text) {
    const size = Buffer.byteLength(char, "utf8");
    if (bytes + size > budget) break;
    out += char;
    bytes += size;
  }
  out = out.replace(/&[a-z]*$/, "");
  const trailing = out.match(/\\+$/);
  if (trailing && trailing[0].length % 2 === 1) out = out.slice(0, -1);
  return `${out}…`;
}

// Skill names, messages, and snippets come from files on disk, i.e.
// from whoever wrote the skill. Flatten them before they land in a
// summary page: one line, no table breakers, no raw HTML, no links,
// images, emphasis, or autolinks the skill author did not earn.
// Backslashes go first, so a skill cannot pre-escape our escapes
// (a literal \| in a name must not become a table breaker).
function cell(value) {
  return capBytes(
    flatten(value)
      .replace(/\\/g, "\\\\")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/([|`*_~[\]()!])/g, "\\$1")
      // Bare URLs, www. hosts, @mentions, and #123 references autolink
      // on GitHub even without markdown link syntax.
      .replace(/\b(https?|ftp):\/\//gi, "$1\\://")
      .replace(/\bwww\./gi, "www\\.")
      .replace(/@/g, "\\@")
      .replace(/#(?=\d)/g, "\\#"),
  );
}

// For text inside a code span in a list item. Code spans already make
// HTML, links, and autolinks inert; only backticks (which would end
// the span) and newlines (already flattened) can break out.
function inlineCode(value) {
  return capBytes(flatten(value).replace(/`/g, "'"));
}

const VERDICTS = new Set(["verified", "unverified", "changed", "suspicious"]);
const LOCK_STATUSES = new Set([
  "locked",
  "unlocked",
  "changed",
  "added",
  "removed",
  "unknown",
]);
const SEVERITIES = new Set(["info", "low", "medium", "high", "critical"]);

function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isCount(value) {
  return Number.isInteger(value) && value >= 0;
}

function isFinding(value) {
  if (!isRecord(value)) return false;
  if (typeof value.skill !== "string") return false;
  if (!SEVERITIES.has(value.severity)) return false;
  if (typeof value.kind !== "string") return false;
  if (typeof value.message !== "string") return false;
  if (value.evidence !== undefined) {
    if (!isRecord(value.evidence)) return false;
    if (typeof value.evidence.file !== "string") return false;
    if (
      value.evidence.line !== undefined &&
      !isCount(value.evidence.line)
    ) {
      return false;
    }
    if (
      value.evidence.snippet !== undefined &&
      typeof value.evidence.snippet !== "string"
    ) {
      return false;
    }
  }
  return true;
}

// The summary is only as honest as the report behind it. Anything
// that is not the shape `audit --json` emits (help text, SARIF, a
// truncated file, counts that disagree with the lists) is rejected
// instead of rendered as a clean-looking zero.
function validateReport(report) {
  if (!isRecord(report)) throw new TypeError("report is not an object");
  const { skills, findings, summary } = report;
  if (!Array.isArray(skills)) throw new TypeError("report.skills is not a list");
  if (!Array.isArray(findings)) {
    throw new TypeError("report.findings is not a list");
  }
  if (!isRecord(summary)) throw new TypeError("report.summary is missing");
  for (const key of [
    "total",
    "verified",
    "unverified",
    "changed",
    "suspicious",
    "findings",
  ]) {
    if (!isCount(summary[key])) {
      throw new TypeError(`report.summary.${key} is not a count`);
    }
  }
  if (summary.total !== skills.length) {
    throw new TypeError("report.summary.total disagrees with report.skills");
  }
  if (summary.findings !== findings.length) {
    throw new TypeError(
      "report.summary.findings disagrees with report.findings",
    );
  }
  const verdictTotal =
    summary.verified + summary.unverified + summary.changed + summary.suspicious;
  if (verdictTotal !== summary.total) {
    throw new TypeError("report.summary verdict counts do not add up");
  }
  const verdictCounts = {
    verified: 0,
    unverified: 0,
    changed: 0,
    suspicious: 0,
  };
  let perSkillFindings = 0;
  for (const audit of skills) {
    if (!isRecord(audit) || !isRecord(audit.skill)) {
      throw new TypeError("report.skills entry is malformed");
    }
    if (typeof audit.skill.name !== "string") {
      throw new TypeError("report.skills entry has no name");
    }
    if (!VERDICTS.has(audit.verdict)) {
      throw new TypeError("report.skills entry has an unknown verdict");
    }
    if (!LOCK_STATUSES.has(audit.lockStatus)) {
      throw new TypeError("report.skills entry has an unknown lock status");
    }
    if (!Array.isArray(audit.findings) || !audit.findings.every(isFinding)) {
      throw new TypeError("report.skills entry has malformed findings");
    }
    verdictCounts[audit.verdict] += 1;
    perSkillFindings += audit.findings.length;
  }
  if (!findings.every(isFinding)) {
    throw new TypeError("report.findings entry is malformed");
  }
  // The headline prints the summary counts, so they have to describe
  // the lists under them, not just add up among themselves. A report
  // claiming "1 verified, 0 findings" over a suspicious skill with a
  // high-severity finding passes every check above; only comparing
  // the distribution against the actual verdicts catches it.
  for (const verdict of VERDICTS) {
    if (summary[verdict] !== verdictCounts[verdict]) {
      throw new TypeError(
        `report.summary.${verdict} disagrees with report.skills verdicts`,
      );
    }
  }
  // Every per-skill finding is also in the top-level list. The
  // top-level list can be longer -- a skill removed since the lock
  // has no entry left in report.skills, so its finding exists only
  // there -- but never shorter.
  if (findings.length < perSkillFindings) {
    throw new TypeError(
      "report.findings is missing findings listed under report.skills",
    );
  }
  return report;
}

function renderReport(report) {
  validateReport(report);
  const { summary, skills, findings } = report;
  const total = summary.total;
  const findingCount = summary.findings;

  const lines = ["## skillcordon audit", ""];
  const skillNoun = total === 1 ? "skill" : "skills";
  const findingNoun = findingCount === 1 ? "finding" : "findings";
  lines.push(
    `${total} ${skillNoun}: ${summary.verified} verified, ` +
      `${summary.unverified} unverified, ${summary.changed} changed, ` +
      `${summary.suspicious} suspicious; ${findingCount} ${findingNoun}.`,
    "",
  );

  if (skills.length === 0) {
    lines.push("No skills found in the audited locations.", "");
  } else {
    lines.push("| Skill | Verdict | Lock | Findings |", "| --- | --- | --- | ---: |");
    for (const audit of skills.slice(0, MAX_SKILL_ROWS)) {
      lines.push(
        `| ${cell(audit.skill.name)} | ${cell(audit.verdict)} | ` +
          `${cell(audit.lockStatus)} | ${audit.findings.length} |`,
      );
    }
    if (skills.length > MAX_SKILL_ROWS) {
      lines.push(
        "",
        `…and ${skills.length - MAX_SKILL_ROWS} more skills not shown.`,
      );
    }
    lines.push("");
  }

  if (findings.length > 0) {
    lines.push("### Findings", "");
    for (const finding of findings.slice(0, MAX_FINDING_ROWS)) {
      let line =
        `- **${cell(finding.skill)}** [${cell(finding.severity)}] ` +
        `${cell(finding.kind)}: ${cell(finding.message)}`;
      const evidence = finding.evidence;
      if (evidence?.file) {
        const where =
          evidence.line !== undefined
            ? `${evidence.file}:${evidence.line}`
            : evidence.file;
        line += ` (${cell(where)})`;
      }
      lines.push(line);
      if (evidence?.snippet) {
        lines.push(`  - \`${inlineCode(evidence.snippet)}\``);
      }
    }
    if (findings.length > MAX_FINDING_ROWS) {
      lines.push(
        "",
        `…and ${findings.length - MAX_FINDING_ROWS} more findings not shown.`,
      );
    }
    lines.push("");
  }

  lines.push(
    "Verdicts describe provenance and drift, not whether a skill is harmless.",
    "",
  );
  return { markdown: lines.join("\n"), findings: findingCount };
}

function renderError(exitCode) {
  const lines = ["## skillcordon audit", ""];
  lines.push(
    exitCode
      ? `The audit did not produce a report (exit code ${exitCode}). ` +
          "Check the step log for the error."
      : "The audit did not produce a report. Check the step log for the error.",
    "",
  );
  return { markdown: lines.join("\n"), findings: undefined };
}

function main(argv) {
  const [reportPath] = argv;
  if (!reportPath) {
    process.stderr.write("usage: action-summary.js <report.json>\n");
    return 2;
  }

  const auditExit = process.env.SKILLCORDON_EXIT_CODE;
  let result;
  let status = 0;
  try {
    result = renderReport(JSON.parse(fs.readFileSync(reportPath, "utf8")));
    // The exit code and the report must tell the same story: exit 0
    // with findings (or 1 with none) means one of them is lying, and
    // the step's pass/fail is decided from the code.
    if (
      (auditExit === "0" && result.findings > 0) ||
      (auditExit === "1" && result.findings === 0)
    ) {
      process.stderr.write(
        `action-summary: audit exit code ${auditExit} disagrees with ` +
          `${result.findings} findings in the report\n`,
      );
      status = 2;
    }
  } catch (err) {
    result = renderError(auditExit);
    // An audit that errored (exit 2, or any unexpected code) has no
    // report to read; that summary is expected and the action fails
    // on the audit code itself. But exit 0/1 (or no code given, for
    // standalone use) promises a report: anything else — help text
    // from a stray --help, SARIF, garbage — is an error, not a pass.
    if (auditExit === undefined || auditExit === "0" || auditExit === "1") {
      const reason = err instanceof Error ? err.message : String(err);
      process.stderr.write(
        `action-summary: audit exited ${auditExit ?? "without a code"} ` +
          `but produced no valid report: ${reason}\n`,
      );
      status = 2;
    }
  }

  // Write both outputs even if one fails, but never report success
  // when either did: a missing findings output or a missing summary
  // must fail the step, not slide by as a clean audit.
  if (process.env.GITHUB_OUTPUT) {
    const value = result.findings === undefined ? "" : String(result.findings);
    try {
      fs.appendFileSync(process.env.GITHUB_OUTPUT, `findings=${value}\n`);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      process.stderr.write(
        `action-summary: could not append to GITHUB_OUTPUT: ${reason}\n`,
      );
      status = 2;
    }
  }
  try {
    fs.writeSync(1, result.markdown);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    process.stderr.write(
      `action-summary: could not write the summary: ${reason}\n`,
    );
    status = 2;
  }
  return status;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { renderReport, renderError, validateReport };
