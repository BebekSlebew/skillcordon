// Shared shapes for the audit pipeline. Modules pass these around rather
// than inventing their own versions of a skill or a finding.

export type AgentId =
  | "claude-code"
  | "codex"
  | "cursor"
  | "copilot"
  | "opencode"
  | "antigravity"
  | "gemini-cli"
  | "agents"
  | "project"
  | "unknown";

// What an install record (skills-lock.json / .skill-lock.json) or a git
// remote claims about where a skill came from. Fields past `source` are
// optional because not every record carries all of them.
export interface DeclaredSource {
  source: string;
  sourceUrl?: string;
  skillPath?: string;
  hash?: string;
}

export interface SkillRecord {
  name: string;
  description?: string;
  // Directory as found during discovery (may be a symlink).
  dir: string;
  // realpath of `dir`. Inventory dedupes on this: the skills CLI keeps one
  // real copy and symlinks it into each agent folder.
  realDir: string;
  agents: AgentId[];
  // Every path that resolved to this skill, including symlinks.
  locations: string[];
  declaredSource?: DeclaredSource;
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type FindingKind =
  | "wrong-publisher"
  | "lookalike-name"
  | "unverified-source"
  | "suspicious-pattern"
  | "changed-since-lock"
  | "missing-lock"
  | "added-since-lock"
  | "removed-since-lock"
  | "oversized-file"
  | "binary-file"
  | "unreadable-file"
  | "walk-budget-exceeded"
  | "unscanned-symlink"
  | "remote-instructions"
  | "unpinned-executor"
  | (string & {});

export interface Evidence {
  file: string;
  line?: number;
  snippet?: string;
}

export interface Finding {
  // Skill name the finding belongs to.
  skill: string;
  severity: Severity;
  kind: FindingKind;
  message: string;
  evidence?: Evidence;
}

// Deliberately no "safe": we can say where a skill claims to come from and
// whether it changed, not whether it is harmless.
export type Verdict = "verified" | "unverified" | "changed" | "suspicious";

export type LockStatus = "locked" | "unlocked" | "changed" | "added" | "removed" | "unknown";

export interface SkillAudit {
  skill: SkillRecord;
  verdict: Verdict;
  lockStatus: LockStatus;
  contentHash?: string;
  findings: Finding[];
}

export interface AuditSummary {
  total: number;
  verified: number;
  unverified: number;
  changed: number;
  suspicious: number;
  findings: number;
}

export interface AuditResult {
  skills: SkillAudit[];
  findings: Finding[];
  summary: AuditSummary;
}

// Registry entries must be checkable, hence the required sourceUrl.
export interface RegistryEntry {
  name: string;
  publisher: string;
  sourceUrl: string;
  source?: string;
  aliases?: string[];
}

export interface LockFileEntry {
  path: string;
  hash: string;
}

export interface LockEntry {
  name: string;
  dir: string;
  contentHash: string;
  files: LockFileEntry[];
}

export interface Lockfile {
  version: 1;
  generatedAt: string;
  skills: LockEntry[];
}

export interface VerifyResult {
  added: string[];
  removed: string[];
  changed: string[];
  unchanged: string[];
}

export interface QuarantineEntry {
  name: string;
  from: string;
  to: string;
  verdict?: Verdict;
  reason?: string;
}

export interface QuarantineManifest {
  version: 1;
  createdAt: string;
  entries: QuarantineEntry[];
}
