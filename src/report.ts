import { createHash } from "node:crypto";
import path from "node:path";

import { TOOL_NAME } from "./config";
import {
  declaredPublisher,
  declaredSourceMismatch,
  findRegistryEntry,
} from "./registry";
import type { AuditResult, Finding, SkillAudit } from "./types";

// Rendering an AuditResult three ways: for a person, for scripts
// (--json), and for GitHub code scanning (--sarif). Plain text, no
// decoration; every claim points at its evidence.

// Names, descriptions, declared sources, evidence snippets and even
// folder names are skill-controlled text, and the human report is
// exactly where a fake skill wants to look verified. Printed raw, a
// description holding a newline plus "pdf - verified" forges a whole
// report entry, and ESC sequences can erase or recolor the real
// verdict line. So anything a skill controls is flattened to one
// line before it reaches the terminal: newlines and tabs become the
// visible escapes \n, \r, \t, and control, bidi-override and other
// invisible characters become \uXXXX. Ordinary text, including
// non-ASCII, passes through untouched. --json and --sarif keep the
// raw data; JSON string escaping already makes them safe to parse,
// and scripts may legitimately want the original bytes.
export function terminalSafe(text: string): string {
  let out = "";
  for (const ch of text) {
    if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (isInvisible(ch.codePointAt(0)!)) out += escapeCodePoint(ch);
    else out += ch;
  }
  return out;
}

function isInvisible(code: number): boolean {
  return (
    code <= 0x1f || // C0 controls, ESC included
    (code >= 0x7f && code <= 0x9f) || // DEL and the C1 controls
    code === 0x00ad || // soft hyphen
    code === 0x061c || // arabic letter mark
    code === 0x180e || // mongolian vowel separator
    code === 0x200b || // zero-width space
    code === 0x200e ||
    code === 0x200f || // left/right-to-left marks
    code === 0x2028 ||
    code === 0x2029 || // line/paragraph separators: newlines by another name
    (code >= 0x202a && code <= 0x202e) || // bidi embeddings and overrides
    code === 0x2060 || // word joiner
    (code >= 0x2066 && code <= 0x2069) || // bidi isolates
    code === 0xfeff || // byte order mark / zero-width no-break space
    (code >= 0xd800 && code <= 0xdfff) || // lone surrogate, not a character
    code === 0xe0001 || // language tag
    (code >= 0xe0020 && code <= 0xe007f) // tag characters
  );
}

function escapeCodePoint(ch: string): string {
  const code = ch.codePointAt(0)!;
  return code <= 0xffff
    ? `\\u${code.toString(16).padStart(4, "0")}`
    : `\\u{${code.toString(16)}}`;
}

function summaryLine(result: AuditResult): string {
  const s = result.summary;
  const noun = s.total === 1 ? "skill" : "skills";
  const findingNoun = s.findings === 1 ? "finding" : "findings";
  return (
    `${s.total} ${noun}: ${s.verified} verified, ${s.unverified} unverified, ` +
    `${s.changed} changed, ${s.suspicious} suspicious; ${s.findings} ${findingNoun}`
  );
}

function declaredSourceLine(
  audit: SkillAudit,
  hasCorruptRecord: boolean,
): string {
  const declared = audit.skill.declaredSource;
  if (!declared || (!declared.source && !declared.sourceUrl)) {
    // A record that exists but was not applied to this copy, or one
    // that could not be read at all, is not "none recorded"; the
    // finding explains which.
    if (
      audit.findings.some(
        (finding) => finding.kind === "install-record-not-applied",
      )
    ) {
      return "declared source: none applied to this copy (see finding below)";
    }
    return hasCorruptRecord
      ? "declared source: none could be read (install record is corrupt, see below)"
      : "declared source: none recorded";
  }
  const parts = [declared.source || declared.sourceUrl!];
  if (declared.sourceUrl && declared.sourceUrl !== declared.source) {
    parts.push(declared.sourceUrl);
  }
  return `declared source: ${parts.map(terminalSafe).join(" ")}`;
}

function registryLine(audit: SkillAudit): string | undefined {
  const entry = findRegistryEntry(audit.skill.name);
  if (!entry) return undefined;
  const publisher = declaredPublisher(audit.skill);
  const claim = publisher
    ? `declared publisher: ${terminalSafe(publisher)}`
    : declaredSourceMismatch(audit.skill)
      ? "declared publisher: none (source and sourceUrl disagree)"
      : "declared publisher: none";
  return (
    `registry: "${terminalSafe(entry.name)}" by ` +
    `${terminalSafe(entry.publisher)} (${terminalSafe(entry.sourceUrl)}); ${claim}`
  );
}

// Paths a person reads are relative to the cwd, even when that means
// ../ segments: an absolute path leaks the local home layout into
// pasted reports, and a relative one is clickable from where the
// command ran. Spaces stay literal (this is not a URI). A sibling
// literally named "..foo" is a plain relative segment, not parent
// traversal, so no startsWith("..") shortcut here. path.relative only
// hands back an absolute path across Windows drives; keep that rather
// than inventing a relative path that does not exist.
function cwdRelative(target: string): string {
  if (!path.isAbsolute(target)) return target;
  const relative = path.relative(process.cwd(), target);
  return relative === "" ? "." : relative;
}

// Where a finding's evidence actually is, as an absolute path when we
// can tell. Content findings carry a path relative to the skill
// folder; provenance findings carry the skill folder itself, and
// lockfile findings the lockfile. Findings about skills that are no
// longer installed have no owner to resolve against, but their
// evidence (the lockfile) is already absolute.
function evidenceTarget(
  finding: Finding,
  audit: SkillAudit | undefined,
): string {
  const file = finding.evidence?.file;
  if (file && path.isAbsolute(file)) return file;
  if (file && audit) {
    return path.join(audit.skill.realDir || audit.skill.dir, file);
  }
  if (audit) return audit.skill.realDir || audit.skill.dir;
  return file ?? finding.skill;
}

function findingLines(finding: Finding, audit?: SkillAudit): string[] {
  const lines = [
    `  [${finding.severity}] ${terminalSafe(finding.kind)}: ` +
      terminalSafe(finding.message),
  ];
  if (finding.evidence) {
    const where = terminalSafe(cwdRelative(evidenceTarget(finding, audit)));
    lines.push(
      finding.evidence.line !== undefined
        ? `    evidence: ${where}:${finding.evidence.line}`
        : `    evidence: ${where}`,
    );
    if (finding.evidence.snippet) {
      lines.push(`    ${terminalSafe(finding.evidence.snippet)}`);
    }
  }
  return lines;
}

export function formatHumanReport(result: AuditResult): string {
  const lines: string[] = [`${TOOL_NAME} audit`, summaryLine(result), ""];

  if (result.skills.length === 0) {
    lines.push("No skills found.");
  }

  const hasCorruptRecord = result.findings.some(
    (finding) => finding.kind === "corrupt-install-record",
  );
  for (const audit of result.skills) {
    lines.push(`${terminalSafe(audit.skill.name)} - ${audit.verdict}`);
    if (audit.skill.description) {
      lines.push(`  ${terminalSafe(audit.skill.description)}`);
    }
    lines.push(`  agents: ${audit.skill.agents.join(", ")}`);
    for (const location of audit.skill.locations) {
      lines.push(`  location: ${terminalSafe(cwdRelative(location))}`);
    }
    lines.push(`  ${declaredSourceLine(audit, hasCorruptRecord)}`);
    const registry = registryLine(audit);
    if (registry) lines.push(`  ${registry}`);
    lines.push(`  lock: ${audit.lockStatus}`);
    for (const finding of audit.findings) {
      lines.push(...findingLines(finding, audit));
    }
    lines.push("");
  }

  // Findings with no skill section of their own above: skills removed
  // since the lock, malformed entries that never became skills, and
  // an install record that could not be read. Ownership is by
  // identity, not name -- a dangling entry can share a name with a
  // working skill elsewhere, and it still has to show; a corrupt
  // .skill-lock.json is not a skill and gets no skill heading.
  const owned = new Set(result.skills.flatMap((a) => a.findings));
  const orphaned = result.findings.filter((f) => !owned.has(f));
  const removed = orphaned.filter((f) => f.kind === "removed-since-lock");
  const malformed = orphaned.filter(
    (f) => f.kind === "malformed-skill" || f.kind === "unreadable-skill-entry",
  );
  const other = orphaned.filter(
    (f) => !removed.includes(f) && !malformed.includes(f),
  );
  if (malformed.length > 0) {
    lines.push("Malformed or unreadable entries:");
    for (const finding of malformed) {
      lines.push(terminalSafe(finding.skill));
      lines.push(...findingLines(finding));
    }
    lines.push("");
  }
  if (removed.length > 0) {
    lines.push("No longer installed:");
    for (const finding of removed) {
      lines.push(terminalSafe(finding.skill));
      lines.push(...findingLines(finding));
    }
    lines.push("");
  }
  if (other.length > 0) {
    lines.push("Other findings:");
    for (const finding of other) {
      lines.push(...findingLines(finding));
    }
    lines.push("");
  }

  lines.push(
    result.summary.findings === 0
      ? "No findings. That means nothing matched the checks, not that every skill is harmless."
      : "Verdicts describe provenance and drift, not whether a skill is harmless.",
  );
  return `${lines.join("\n")}\n`;
}

export function formatJsonReport(result: AuditResult): string {
  return `${JSON.stringify(result, null, 2)}\n`;
}

// SARIF 2.1.0, one result per finding, for GitHub code scanning.
export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: unknown[];
}

function sarifLevel(severity: Finding["severity"]): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

// SARIF wants URIs, ideally relative to the repo root, so resolve the
// evidence target against the cwd the same way the human report does.
function artifactUri(finding: Finding, audit: SkillAudit | undefined): string {
  const absolute = evidenceTarget(finding, audit);
  // Always relative to the cwd, even when that means ../ segments:
  // an absolute uri leaks the local home layout into uploaded SARIF.
  const relative = path.relative(process.cwd(), absolute);
  const uri =
    relative === ""
      ? "."
      : !path.isAbsolute(relative)
        ? relative
        : absolute;
  // Percent-encode each segment so spaces and friends stay a valid
  // URI; encodeURIComponent leaves "." and ".." alone.
  return uri.split(path.sep).map(encodeURIComponent).join("/");
}

const RULE_DESCRIPTIONS: Record<string, string> = {
  "wrong-publisher": "Skill name matches a registry entry but declares a different publisher",
  "source-mismatch": "Install record source and sourceUrl disagree, so neither vouches for the publisher",
  "lookalike-name": "Skill name is a near-miss of a known registry name",
  "unverified-source": "Known skill name with no declared publisher to check",
  "suspicious-pattern": "Skill content matches a heuristic for fake-skill tricks",
  "changed-since-lock": "Skill content differs from the lockfile",
  "added-since-lock": "Skill was installed after the lockfile was written",
  "removed-since-lock": "Locked skill is no longer installed",
  "missing-lock": "Skill has no lockfile entry",
  "malformed-skill": "SKILL.md cannot be read as skill instructions (binary, empty, no frontmatter or no name in it, or not a file)",
  "unreadable-skill-entry": "Entry in a skills folder looks like an attempted skill but cannot be read as one",
  "oversized-file": "Text file over the 1 MiB content-scan limit was not fully checked",
  "binary-file": "Script or reference file contains binary data, so it was not fully checked",
  "unreadable-file": "Regular file in the skill folder could not be opened, so it was not fully checked",
  "install-record-not-applied": "An install record exists but could not be attributed to this copy",
  "corrupt-install-record": "Install record exists but could not be read, so declared sources in it were not checked",
  "walk-budget-exceeded": "Skill folder has more files than the 500-file content-scan budget, so the rest were not fully checked",
  "unscanned-symlink": "Symlink inside the skill folder points outside it (or at a missing, skipped, unreadable, or non-file target), so what it reaches was not fully checked",
  "remote-instructions": "Skill pulls instructions from a URL outside the locked files, so that content can change without the local hash changing",
  "unpinned-executor": "Skill runs a package executor without an exact version, so the code that executes can change after locking",
};

export function toSarif(result: AuditResult, version = "0.1.0"): SarifLog {
  // Resolve each finding to the skill that produced it by identity,
  // not by name: two installed copies can share a name, and a
  // name-keyed map would point both copies' findings at whichever
  // copy came last. Findings with no owner (removed since the lock)
  // carry the absolute lockfile path as evidence, so they need none.
  const owner = new Map<Finding, SkillAudit>();
  for (const audit of result.skills) {
    for (const finding of audit.findings) {
      owner.set(finding, audit);
    }
  }
  const kinds = [...new Set(result.findings.map((f) => f.kind))].sort();

  const results = result.findings.map((finding) => {
    const audit = owner.get(finding);
    const region: Record<string, unknown> = {};
    if (finding.evidence?.line !== undefined) {
      region.startLine = finding.evidence.line;
    }
    if (finding.evidence?.snippet) {
      region.snippet = { text: finding.evidence.snippet };
    }
    const fingerprint = createHash("sha256")
      .update(
        [
          finding.skill,
          finding.kind,
          finding.evidence?.file ?? "",
          String(finding.evidence?.line ?? ""),
          finding.message,
        ].join("\0"),
      )
      .digest("hex");
    return {
      ruleId: finding.kind,
      level: sarifLevel(finding.severity),
      message: { text: `${finding.skill}: ${finding.message}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri(finding, audit) },
            ...(Object.keys(region).length > 0 ? { region } : {}),
          },
        },
      ],
      partialFingerprints: { [`${TOOL_NAME}/v1`]: fingerprint },
      properties: { skill: finding.skill, severity: finding.severity },
    };
  });

  return {
    $schema:
      "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version,
            rules: kinds.map((kind) => ({
              id: kind,
              name: kind,
              shortDescription: {
                text: RULE_DESCRIPTIONS[kind] ?? `${TOOL_NAME} finding: ${kind}`,
              },
              fullDescription: {
                text: RULE_DESCRIPTIONS[kind] ?? `${TOOL_NAME} finding: ${kind}`,
              },
            })),
          },
        },
        results,
      },
    ],
  };
}

export function formatSarifReport(result: AuditResult, version?: string): string {
  return `${JSON.stringify(toSarif(result, version), null, 2)}\n`;
}
