import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  LEGACY_LOCKFILE_NAME,
  LOCKFILE_NAME,
  TOOL_NAME,
} from "./config";
import {
  discoverSkillsWithFindings,
  malformedSkillFile,
  nonEmptyPath,
} from "./inventory";
import {
  hashSkillDir,
  readLockfile,
  type LockedSkill,
  type LockfileContents,
} from "./lockfile";
import {
  REGISTRY,
  checkSkillDir,
  declaredPublisher,
  findRegistryEntry,
} from "./registry";
import type {
  AuditResult,
  AuditSummary,
  Finding,
  LockStatus,
  RegistryEntry,
  SkillAudit,
  SkillRecord,
  Verdict,
} from "./types";

// Compose inventory + registry checks + the skillcordon lockfile into one
// audit. Read-only: this never writes, moves, or phones home.

export interface AuditOptions {
  // Home directory to inventory. Defaults to the real home; tests and
  // --home pass a fake one.
  home?: string;
  // Audit one skills directory (or a single skill) instead of the agent
  // locations under home.
  path?: string;
  // Project root for project-local installs, when not using `path`.
  projectDir?: string;
  // Lockfile to compare against. Defaults to
  // <home>/skillcordon.lock.json, or beside `path` when auditing one
  // directory (same rule the CLI uses, so a home lockfile cannot leak
  // into a scoped audit), falling back to a pre-rename
  // skillproof.lock.json in the same place when no new one exists.
  // A missing lockfile is not a finding; a corrupt one is an error,
  // because silently ignoring it would hide exactly the drift the
  // lock exists to catch.
  lockPath?: string;
  registry?: RegistryEntry[];
}

// Where `lock` writes: always the current name, never the legacy one.
export function defaultLockPath(home: string): string {
  return path.join(nonEmptyPath(home, "home"), LOCKFILE_NAME);
}

// lstat, not existsSync: a dangling symlink at the lockfile path is
// still a lockfile someone put there, and reading it errors honestly
// instead of falling back past it.
function present(p: string): boolean {
  try {
    fs.lstatSync(p);
    return true;
  } catch {
    return false;
  }
}

// Where audit/verify read from, in a given directory: the current
// lockfile when it exists, else a pre-rename skillproof.lock.json
// left by an older build, else the current name (missing, which
// audit treats as no lock yet and verify reports by that name).
export function resolveLockPath(dir: string): string {
  nonEmptyPath(dir, "dir");
  const current = path.join(dir, LOCKFILE_NAME);
  if (present(current)) return current;
  const legacy = path.join(dir, LEGACY_LOCKFILE_NAME);
  return present(legacy) ? legacy : current;
}

const SEVERITY_RANK: Record<Finding["severity"], number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

function isHigh(finding: Finding): boolean {
  return SEVERITY_RANK[finding.severity] >= SEVERITY_RANK.high;
}

// Verdict precedence, strongest evidence first:
//   suspicious - a high/critical finding (wrong publisher, typosquat,
//                pipe-to-shell, ...)
//   changed    - the lockfile says this is not what was approved
//                (content drift, or appeared after the lock was taken)
//   verified   - known registry name, declared publisher matches, and
//                nothing high-severity turned up
//   unverified - everything else. Unknown local skills land here; that
//                is a statement about provenance, not an accusation.
export function verdictFor(
  skill: SkillRecord,
  findings: Finding[],
  lockStatus: LockStatus,
  registry: RegistryEntry[] = REGISTRY,
): Verdict {
  if (findings.some(isHigh)) return "suspicious";
  if (lockStatus === "changed" || lockStatus === "added") return "changed";
  const entry = findRegistryEntry(skill.name, registry);
  if (
    entry &&
    declaredPublisher(skill) === entry.publisher.toLowerCase()
  ) {
    return "verified";
  }
  return "unverified";
}

interface LockComparison {
  statusBySkill: Map<SkillRecord, LockStatus>;
  // The lock entry each skill claimed, for drift evidence. Kept from
  // the match itself: re-looking-up by name misses dir matches whose
  // frontmatter name has since changed.
  entryBySkill: Map<SkillRecord, LockedSkill>;
  // Findings for skills that are in the lockfile but no longer installed.
  // They have no SkillRecord anymore, so they only exist as findings.
  removedFindings: Finding[];
}

function compareToLock(
  skills: SkillRecord[],
  hashes: Map<SkillRecord, string>,
  lock: LockfileContents,
  lockPath: string,
): LockComparison {
  const statusBySkill = new Map<SkillRecord, LockStatus>();
  const entryBySkill = new Map<SkillRecord, LockedSkill>();
  const matched = new Set<LockedSkill>();

  const claim = (skill: SkillRecord, entry: LockedSkill) => {
    matched.add(entry);
    entryBySkill.set(skill, entry);
    statusBySkill.set(
      skill,
      entry.contentHash === hashes.get(skill) ? "locked" : "changed",
    );
  };

  // Two passes, directory identity before name fallback. In one pass a
  // same-name copy that sorts before the locked directory would claim
  // the entry by name, and the real owner would then dir-match the
  // already-claimed entry too -- both "locked", the copy never flagged.
  for (const skill of skills) {
    const entry = lock.skills.find(
      (s) =>
        !matched.has(s) &&
        path.resolve(s.dir) === path.resolve(skill.realDir || skill.dir),
    );
    if (entry) claim(skill, entry);
  }
  for (const skill of skills) {
    if (statusBySkill.has(skill)) continue;
    // Name is how the lockfile keys skills, so a moved skill still
    // matches; a second copy with the same name does not.
    const entry = lock.skills.find(
      (s) => s.name === skill.name && !matched.has(s),
    );
    if (entry) {
      claim(skill, entry);
    } else {
      statusBySkill.set(skill, "added");
    }
  }

  const removedFindings: Finding[] = lock.skills
    .filter((s) => !matched.has(s))
    .map((s) => ({
      skill: s.name,
      severity: "low" as const,
      kind: "removed-since-lock",
      message:
        `"${s.name}" was in the lockfile but is not installed anymore. ` +
        `If you removed it on purpose, re-run "${TOOL_NAME} lock" to update the record.`,
      evidence: {
        file: lockPath,
        // No locked dir here: snippets are copied into human and
        // SARIF reports, where an absolute path leaks the home
        // layout, and a cwd-relative one would go stale if the
        // report is rendered from somewhere else. The lockfile the
        // evidence points at records the dir.
        snippet: `locked hash: ${s.contentHash.slice(0, 12)}...`,
      },
    }));

  return { statusBySkill, entryBySkill, removedFindings };
}

function driftFinding(
  skill: SkillRecord,
  status: LockStatus,
  lockPath: string,
  entry: LockedSkill | undefined,
  contentHash: string,
): Finding | undefined {
  if (status === "changed" && entry) {
    return {
      skill: skill.name,
      severity: "medium",
      kind: "changed-since-lock",
      message:
        `"${skill.name}" has changed since it was locked. ` +
        `Review the difference before trusting it, then re-run "${TOOL_NAME} lock" if the change is yours.`,
      evidence: {
        file: lockPath,
        snippet:
          `locked hash: ${entry.contentHash.slice(0, 12)}...; ` +
          `current hash: ${contentHash.slice(0, 12)}...`,
      },
    };
  }
  if (status === "added") {
    return {
      skill: skill.name,
      severity: "low",
      kind: "added-since-lock",
      message:
        `"${skill.name}" was installed after the lockfile was written, ` +
        "so it was never part of the set you approved.",
      evidence: {
        file: lockPath,
        snippet: `current hash: ${contentHash.slice(0, 12)}...`,
      },
    };
  }
  return undefined;
}

export function auditSkills(options: AuditOptions = {}): AuditResult {
  if (options.home !== undefined) nonEmptyPath(options.home, "home");
  if (options.path !== undefined) nonEmptyPath(options.path, "path");
  if (options.projectDir !== undefined) {
    nonEmptyPath(options.projectDir, "projectDir");
  }
  if (options.lockPath !== undefined) {
    nonEmptyPath(options.lockPath, "lockPath");
  }
  const home = options.home ?? os.homedir();
  // Same rule as inventory: home is only required when the audit
  // actually looks under it, not for a scoped --path audit.
  if (options.path === undefined) nonEmptyPath(home, "home");
  const registry = options.registry ?? REGISTRY;
  const lockPath =
    options.lockPath ??
    resolveLockPath(
      options.path !== undefined
        ? path.dirname(path.resolve(options.path))
        : home,
    );

  const inventory = discoverSkillsWithFindings({
    // Pass the caller's home, not the resolved default: in --path
    // mode an empty homedir is unused, and handing it over as an
    // explicit "" would trip inventory's guard for no reason.
    home: options.home,
    path: options.path,
    projectDir: options.path === undefined ? options.projectDir : undefined,
  });
  const skills = inventory.skills;
  const problems = inventory.problems;

  // Only compare against a lockfile that exists. No lock yet is the
  // normal first-run state, not a finding.
  const lock = fs.existsSync(lockPath) ? readLockfile(lockPath) : undefined;

  const hashes = new Map<SkillRecord, string>();
  for (const skill of skills) {
    hashes.set(
      skill,
      // Exclude both lockfile names beside the one in use: whichever
      // of them sits inside a skill directory, hashing it would make
      // the lock invalidate itself.
      hashSkillDir(skill.realDir || skill.dir, [
        lockPath,
        path.join(path.dirname(lockPath), LOCKFILE_NAME),
        path.join(path.dirname(lockPath), LEGACY_LOCKFILE_NAME),
      ]).contentHash,
    );
  }

  const comparison = lock
    ? compareToLock(skills, hashes, lock, lockPath)
    : undefined;

  const audits: SkillAudit[] = skills.map((skill) => {
    const lockStatus: LockStatus =
      comparison?.statusBySkill.get(skill) ?? "unlocked";
    const findings = [
      ...checkSkillDir(skill, registry),
      // Inventory findings (a record that exists but could not be
      // applied to this copy) belong to the copy by identity.
      ...inventory.findings
        .filter((item) => item.skill === skill)
        .map((item) => item.finding),
    ];
    const malformed = malformedSkillFile(skill);
    if (malformed) findings.push(malformed);
    if (lock) {
      const drift = driftFinding(
        skill,
        lockStatus,
        lockPath,
        comparison?.entryBySkill.get(skill),
        hashes.get(skill)!,
      );
      if (drift) findings.push(drift);
    }
    findings.sort(
      (a, b) =>
        SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
        a.kind.localeCompare(b.kind),
    );
    return {
      skill,
      verdict: verdictFor(skill, findings, lockStatus, registry),
      lockStatus,
      contentHash: hashes.get(skill),
      findings,
    };
  });

  const findings = [
    ...audits.flatMap((a) => a.findings),
    ...inventory.findings
      .filter((item) => item.skill === undefined)
      .map((item) => item.finding),
    ...(comparison?.removedFindings ?? []),
    // Broken entries with no skill record of their own. They count
    // toward the exit code like any other finding: an audit that
    // reads clean over a dangling install is worse than no audit.
    ...problems,
  ].sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      a.skill.localeCompare(b.skill) ||
      a.kind.localeCompare(b.kind),
  );

  const summary: AuditSummary = {
    total: audits.length,
    verified: audits.filter((a) => a.verdict === "verified").length,
    unverified: audits.filter((a) => a.verdict === "unverified").length,
    changed: audits.filter((a) => a.verdict === "changed").length,
    suspicious: audits.filter((a) => a.verdict === "suspicious").length,
    findings: findings.length,
  };

  return { skills: audits, findings, summary };
}
