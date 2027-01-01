import fs from "node:fs";
import os from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

import type { AgentId, DeclaredSource, Finding, SkillRecord } from "./types";

export interface InventoryOptions {
  // Home directory to look under. Tests pass a fake home; the CLI passes
  // the real one (or --home).
  home?: string;
  // Project root, for project-local installs (.claude/skills,
  // .agents/skills and a skills-lock.json at the root). Omit to skip
  // project locations entirely rather than guessing at the cwd.
  projectDir?: string;
  // Audit one specific skills directory instead of the agent locations.
  // May also point straight at a single skill directory.
  path?: string;
}

// An empty directory option is a caller bug, never a cue to use the
// cwd: path.join("", ".claude", "skills") and path.resolve("") both
// quietly mean "wherever the process happens to run", which for
// quarantine would move skills out of the caller's working tree. The
// CLI already rejects --home ""/--path ""; library callers get the
// same usage-style error instead of a silent fallback.
export function nonEmptyPath(value: string, name: string): string {
  if (value === "") {
    throw new Error(`${name} must not be an empty path`);
  }
  return value;
}

export interface SkillLocation {
  agent: AgentId;
  dir: string;
  project: boolean;
}

// Where each agent keeps skills, per the conventions in SPEC.md. The
// shared ~/.agents/skills folder is attributed to "agents" rather than
// guessing which of Codex/Cursor put a skill there.
export function skillLocations(home: string, projectDir?: string): SkillLocation[] {
  nonEmptyPath(home, "home");
  if (projectDir !== undefined) nonEmptyPath(projectDir, "projectDir");
  const locations: SkillLocation[] = [
    { agent: "claude-code", dir: join(home, ".claude", "skills"), project: false },
    { agent: "agents", dir: join(home, ".agents", "skills"), project: false },
    { agent: "codex", dir: join(home, ".codex", "skills"), project: false },
    { agent: "cursor", dir: join(home, ".cursor", "skills"), project: false },
    { agent: "copilot", dir: join(home, ".copilot", "skills"), project: false },
    { agent: "opencode", dir: join(home, ".config", "opencode", "skills"), project: false },
    // Antigravity personal skills (antigravity.google/docs/skills);
    // the CLI additionally reads its own folder and ~/.gemini/skills.
    { agent: "antigravity", dir: join(home, ".gemini", "config", "skills"), project: false },
    { agent: "antigravity", dir: join(home, ".gemini", "antigravity-cli", "skills"), project: false },
    // Gemini CLI user skills (geminicli.com/docs/cli/skills); the
    // ~/.agents/skills alias above is shared with Codex/Antigravity.
    { agent: "gemini-cli", dir: join(home, ".gemini", "skills"), project: false },
  ];
  if (projectDir !== undefined) {
    locations.push(
      { agent: "claude-code", dir: join(projectDir, ".claude", "skills"), project: true },
      { agent: "agents", dir: join(projectDir, ".agents", "skills"), project: true },
      { agent: "cursor", dir: join(projectDir, ".cursor", "skills"), project: true },
      { agent: "copilot", dir: join(projectDir, ".github", "skills"), project: true },
      { agent: "opencode", dir: join(projectDir, ".opencode", "skills"), project: true },
      { agent: "gemini-cli", dir: join(projectDir, ".gemini", "skills"), project: true },
      // Antigravity's legacy workspace folder; current docs use
      // .agents/skills (above).
      { agent: "antigravity", dir: join(projectDir, ".agent", "skills"), project: true },
    );
  }
  return locations;
}

const AGENT_ORDER: AgentId[] = [
  "claude-code",
  "codex",
  "cursor",
  "copilot",
  "opencode",
  "antigravity",
  "gemini-cli",
  "agents",
  "project",
  "unknown",
];

// Which install a record belongs to. A global record covers the
// agent folders under home, a project record the project folders,
// and a --path fixture record the tree it was found in. Records do
// not cross scopes: a global record must not vouch for a same-name
// project copy, or the reverse.
type InstallScope = "global" | "project" | "path";

// A finding inventory itself raises (an install record that exists
// but could not be applied to a copy, for instance). `skill` is the
// record it belongs to, by identity: two copies can share a name.
export interface InventoryFinding {
  finding: Finding;
  skill?: SkillRecord;
}

export interface InventoryResult {
  skills: SkillRecord[];
  findings: InventoryFinding[];
  // Entries in a skills folder that look like attempted skills but
  // cannot be audited as one: a dangling symlink, a SKILL.md that is
  // a directory, skills nested too deep to reach. They have no
  // SkillRecord, so they travel as findings. Without this they would
  // vanish and the audit would read clean over a broken install.
  problems: Finding[];
}

export type Inventory = InventoryResult;

export function discoverSkills(options: InventoryOptions = {}): SkillRecord[] {
  return discoverSkillsWithFindings(options).skills;
}

export function discoverInventory(
  options: InventoryOptions = {},
): InventoryResult {
  return discoverSkillsWithFindings(options);
}

export function discoverSkillsWithFindings(
  options: InventoryOptions = {},
): InventoryResult {
  if (options.home !== undefined) nonEmptyPath(options.home, "home");
  if (options.path !== undefined) nonEmptyPath(options.path, "path");
  if (options.projectDir !== undefined) {
    nonEmptyPath(options.projectDir, "projectDir");
  }
  const home = options.home ?? os.homedir();
  // A --path scan never looks under home, so an empty homedir (HOME=""
  // in the environment) must not break it; a home scan with no home
  // to scan is the cwd fallback above, so refuse it.
  if (options.path === undefined) nonEmptyPath(home, "home");
  const lock = readLockEntries(options, home);

  const candidates: {
    agent: AgentId;
    project: boolean;
    scope: InstallScope;
    dir: string;
  }[] = [];
  const problems: Finding[] = [];
  const scan = (
    root: string,
    agent: AgentId,
    project: boolean,
    scope: InstallScope,
  ) => {
    const found = scanSkillsRoot(root);
    for (const dir of found.dirs) candidates.push({ agent, project, scope, dir });
    problems.push(...found.problems);
  };
  if (options.path !== undefined) {
    scan(options.path, "unknown", false, "path");
  } else {
    for (const location of skillLocations(home, options.projectDir)) {
      scan(
        location.dir,
        location.agent,
        location.project,
        location.project ? "project" : "global",
      );
    }
  }

  // The skills CLI keeps one real copy and symlinks it into each agent
  // folder, so group by realpath and merge the agents/locations.
  const byRealDir = new Map<string, SkillRecord>();
  const scopesBySkill = new Map<SkillRecord, Set<InstallScope>>();
  for (const candidate of candidates) {
    let realDir: string;
    try {
      realDir = fs.realpathSync(candidate.dir);
    } catch {
      continue; // broken symlink or vanished mid-scan
    }
    if (!isDirectory(realDir)) continue;

    const agents: AgentId[] = candidate.project
      ? [candidate.agent, "project"]
      : [candidate.agent];

    const existing = byRealDir.get(realDir);
    if (existing) {
      scopesBySkill.get(existing)!.add(candidate.scope);
      for (const agent of agents) {
        if (!existing.agents.includes(agent)) existing.agents.push(agent);
      }
      if (!existing.locations.includes(candidate.dir)) {
        existing.locations.push(candidate.dir);
      }
      // Prefer reporting the real directory over a symlink to it.
      if (candidate.dir === realDir) existing.dir = candidate.dir;
      continue;
    }

    const frontmatter = readFrontmatter(realDir);
    const record: SkillRecord = {
      name: frontmatter.name ?? basename(realDir),
      dir: candidate.dir,
      realDir,
      agents: [...agents],
      locations: [candidate.dir],
    };
    if (frontmatter.description !== undefined) {
      record.description = frontmatter.description;
    }
    byRealDir.set(realDir, record);
    scopesBySkill.set(record, new Set([candidate.scope]));
  }

  const skills = [...byRealDir.values()];
  // The scope the real directory itself sits in, when it sits in one:
  // a copy symlinked across scopes is reachable from both, but it
  // physically lives in one of them, and that scope's record is the
  // one describing it. Longest location wins if locations nest.
  const realDirScopeBySkill = new Map<SkillRecord, InstallScope>();
  for (const skill of skills) {
    skill.agents.sort((a, b) => AGENT_ORDER.indexOf(a) - AGENT_ORDER.indexOf(b));
    // A copy reached only through a symlink from another scope still
    // belongs to the scope its real directory sits in: the project
    // .claude link to a global .agents copy is a global install.
    if (options.path === undefined) {
      let bestLength = -1;
      for (const location of skillLocations(home, options.projectDir)) {
        const root = realPathOrResolve(location.dir);
        if (isUnderDir(skill.realDir, root)) {
          const scope = location.project ? "project" : "global";
          scopesBySkill.get(skill)!.add(scope);
          if (root.length > bestLength) {
            bestLength = root.length;
            realDirScopeBySkill.set(skill, scope);
          }
        }
      }
    }
  }
  skills.sort((a, b) => a.name.localeCompare(b.name) || a.realDir.localeCompare(b.realDir));

  // Install records are applied after grouping, not per candidate:
  // whether a record may claim a copy depends on every copy of that
  // name in its scope, which is only known once dedupe is done.
  const findings = [
    ...lock.findings,
    ...applyLockEntries(
      skills,
      scopesBySkill,
      realDirScopeBySkill,
      lock.entries,
    ),
  ];
  return { skills, findings, problems: dedupeProblems(problems) };
}

// The same physical skills folder can be reached through more than
// one agent location (a symlinked skills dir, ~/.agents/skills seen
// from two agents). Report each broken entry once, keyed by where it
// physically sits rather than by the path we happened to walk in on.
function dedupeProblems(problems: Finding[]): Finding[] {
  const seen = new Set<string>();
  return problems.filter((problem) => {
    const file = problem.evidence?.file ?? "";
    let key = `${problem.kind}\0${file}`;
    try {
      key = `${problem.kind}\0${join(fs.realpathSync(dirname(file)), basename(file))}`;
    } catch {
      // Parent vanished too; the as-found path is the best key left.
    }
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

interface ScanResult {
  dirs: string[];
  problems: Finding[];
}

// Skill directories under one skills folder, or the folder itself if it
// is a skill. A missing/unreadable folder just yields nothing: most
// agent folders won't exist on a given machine.
//
// One level of nesting is followed, so category/skill/SKILL.md is
// found; agents only load direct children, but a skill sitting one
// folder down is still on disk and still worth auditing rather than
// silently missing. Deeper than that is not audited, but a bounded
// search below still reports it as not checked instead of letting
// it vanish.
//
// What counts as a problem is deliberately narrow, because a skills
// folder legitimately holds other things: README files, .DS_Store,
// lockfiles, plain category or asset folders, dotfiles. Those stay
// silent. An entry is only reported when it looks like an attempted
// skill that cannot be read as one.
function scanSkillsRoot(root: string): ScanResult {
  if (skillFileIn(root) !== undefined) return { dirs: [root], problems: [] };
  const result: ScanResult = { dirs: [], problems: [] };
  // --path can point straight at a would-be skill whose SKILL.md is a
  // directory or a dangling link. Report it, but still scan the
  // children: in a real skills folder that entry is one broken thing
  // among working skills, not a reason to hide the rest.
  const own = malformedSkillFileEntry(root, basename(resolve(root)));
  if (own) result.problems.push(own);
  const state: ScanState = {
    visited: new Set<string>(),
    deepDirsLeft: MAX_DEEP_SEARCH_DIRS,
  };
  try {
    state.visited.add(fs.realpathSync(root));
  } catch {
    // Root does not exist; the child scan below yields nothing.
  }
  scanChildren(root, 1, state, result);
  result.dirs.sort();
  return result;
}

interface ScanState {
  // Realpaths of the root and category folders already scanned, so a
  // symlink back into the tree is not rescanned under a second name.
  visited: Set<string>;
  // Shared budget for the deeper-than-audited search below, so a
  // skills folder full of asset trees cannot make discovery walk
  // the whole disk looking for a buried SKILL.md.
  deepDirsLeft: number;
}

function scanChildren(
  dir: string,
  level: number,
  state: ScanState,
  result: ScanResult,
): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const name = entry.name;
    if (name === ".git") continue;
    // A SKILL.md directly in the folder was handled by the parent
    // scan (or is a stray file); it is not a child skill.
    if (name === "SKILL.md" || name === "skill.md") continue;
    const child = join(dir, name);
    let lst: fs.Stats;
    try {
      lst = fs.lstatSync(child);
    } catch {
      continue; // vanished mid-scan
    }
    if (lst.isSymbolicLink()) {
      scanSymlink(child, name, level, state, result);
    } else if (lst.isDirectory()) {
      scanDir(child, name, level, false, state, result);
    }
    // Regular files are not skills and not problems: README.md,
    // .DS_Store, skills-lock.json and friends live here legitimately.
  }
}

function scanSymlink(
  child: string,
  name: string,
  level: number,
  state: ScanState,
  result: ScanResult,
): void {
  let stat: fs.Stats;
  try {
    stat = fs.statSync(child);
  } catch (error) {
    if (name.startsWith(".")) return;
    const loop = (error as NodeJS.ErrnoException).code === "ELOOP";
    result.problems.push({
      skill: name,
      severity: "low",
      kind: "unreadable-skill-entry",
      message: loop
        ? `"${name}" is a symlink loop in a skills folder, so whatever it was meant to install cannot be read or audited.`
        : `"${name}" is a dangling symlink in a skills folder: its target is gone, so the skill it pointed at cannot be read or audited.`,
      evidence: { file: child },
    });
    return;
  }
  if (stat.isDirectory()) {
    scanDir(child, name, level, true, state, result);
    return;
  }
  // A link to a file is only suspicious when it is named like a skill.
  // Links to documents (README, notes.md, a lockfile) are furniture.
  if (stat.isFile() && looksLikeSkillName(name)) {
    result.problems.push({
      skill: name,
      severity: "low",
      kind: "unreadable-skill-entry",
      message:
        `"${name}" is a symlink to a file, not to a skill directory, ` +
        "so there is no SKILL.md here for an agent to load or for this audit to check.",
      evidence: { file: child },
    });
  }
}

// Skill names are bare kebab-case words; anything with an extension or
// a well-known document name is a file that happens to live here.
function looksLikeSkillName(name: string): boolean {
  if (name.startsWith(".") || name.includes(".")) return false;
  return !/^(readme|licen[cs]e|changelog|notice|authors|contributing|makefile|dockerfile)$/i.test(
    name,
  );
}

function scanDir(
  dir: string,
  name: string,
  level: number,
  viaSymlink: boolean,
  state: ScanState,
  result: ScanResult,
): void {
  if (skillFileIn(dir) !== undefined) {
    result.dirs.push(dir);
    return;
  }
  // Dot-directories that are not skills are tooling state, not
  // attempted installs. (A hidden folder with a SKILL.md was caught
  // above and is audited like any other skill.)
  if (name.startsWith(".")) return;

  const malformed = malformedSkillFileEntry(dir, name);
  if (malformed) {
    result.problems.push(malformed);
    return;
  }

  if (level < 2) {
    // Category folder: look one level down. Guard on realpath so a
    // symlink back to the skills folder (or to a sibling category)
    // does not rescan the same entries under a second name.
    let real: string;
    try {
      real = fs.realpathSync(dir);
    } catch {
      return;
    }
    if (!state.visited.has(real)) {
      state.visited.add(real);
      const before = result.dirs.length + result.problems.length;
      scanChildren(dir, level + 1, state, result);
      if (result.dirs.length + result.problems.length > before) return;
    } else {
      return;
    }
  } else if (containsSkillBelow(dir, state)) {
    result.problems.push({
      skill: name,
      severity: "low",
      kind: "unreadable-skill-entry",
      message:
        `"${name}" holds skills nested more than one category level deep, ` +
        "which this audit does not descend into, so those skills were not checked. " +
        "Move them up a level if an agent is meant to load them.",
      evidence: { file: dir },
    });
    return;
  }

  // Nothing skill-shaped inside. A plain folder is how people
  // organise categories and shared assets, so it stays silent; a
  // symlink was put here by an installer expecting a skill at the
  // other end, so a link to a non-skill folder is a broken install.
  if (viaSymlink) {
    result.problems.push({
      skill: name,
      severity: "low",
      kind: "unreadable-skill-entry",
      message:
        `"${name}" links to a folder with no SKILL.md in it, ` +
        "so the skill it was installed as cannot be loaded or audited.",
      evidence: { file: dir },
    });
  }
}

const MAX_DEEP_SEARCH_DEPTH = 16;
const MAX_DEEP_SEARCH_DIRS = 10_000;
const DEEP_SEARCH_SKIP_DIRS = new Set(["node_modules", "__pycache__"]);

// Is there a SKILL.md buried below a folder that sits too deep to
// audit? Checking only direct children let skills/a/b/c/skill audit
// clean and undiscovered, so search the whole subtree -- bounded in
// depth and in total folders walked, and guarded by realpath so a
// symlink cycle cannot loop it. Symlinked folders are checked for a
// SKILL.md of their own but not descended into: whatever they point
// at is either installed at its real location or furniture, and
// following them is how cycles and double reports start. Plain
// asset trees hold no SKILL.md at any depth and stay silent.
function containsSkillBelow(dir: string, state: ScanState): boolean {
  const seen = new Set<string>();
  const stack: { dir: string; depth: number }[] = [{ dir, depth: 0 }];
  while (stack.length > 0) {
    const current = stack.pop() as { dir: string; depth: number };
    if (state.deepDirsLeft-- <= 0) return false;
    let real: string;
    try {
      real = fs.realpathSync(current.dir);
    } catch {
      continue;
    }
    // Already scanned as the root or a category folder (reached
    // again through a symlink), or already walked in this search.
    if (seen.has(real) || state.visited.has(real)) continue;
    seen.add(real);
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current.dir, { withFileTypes: true });
    } catch {
      continue;
    }
    if (entries.some((entry) => entry.name.toLowerCase() === "skill.md")) {
      return true;
    }
    if (current.depth >= MAX_DEEP_SEARCH_DEPTH) continue;
    for (const entry of entries) {
      if (entry.name.startsWith(".") || DEEP_SEARCH_SKIP_DIRS.has(entry.name)) {
        continue;
      }
      const child = join(current.dir, entry.name);
      if (entry.isDirectory()) {
        stack.push({ dir: child, depth: current.depth + 1 });
      } else if (entry.isSymbolicLink() && hasSkillMdEntry(child)) {
        return true;
      }
    }
  }
  return false;
}

function hasSkillMdEntry(dir: string): boolean {
  try {
    return fs
      .readdirSync(dir)
      .some((entry) => entry.toLowerCase() === "skill.md");
  } catch {
    return false; // dangling link, link to a file, loop, unreadable
  }
}

// A folder that was clearly meant to be a skill but whose SKILL.md
// cannot be read as one: it is a directory, a dangling symlink, some
// other non-file, or spelled with the wrong case for a case-sensitive
// filesystem. Returns the finding, or undefined when the folder holds
// nothing skill-shaped at all.
function malformedSkillFileEntry(dir: string, name: string): Finding | undefined {
  for (const fileName of ["SKILL.md", "skill.md"]) {
    const file = join(dir, fileName);
    try {
      fs.lstatSync(file);
    } catch {
      continue;
    }
    let stat: fs.Stats;
    try {
      stat = fs.statSync(file);
    } catch {
      return {
        skill: name,
        severity: "low",
        kind: "malformed-skill",
        message:
          `"${name}" has a ${fileName} that is a dangling symlink, ` +
          "so the skill's instructions cannot be read or audited.",
        evidence: { file },
      };
    }
    if (stat.isFile()) return undefined; // a real skill; caller handles it
    return {
      skill: name,
      severity: "low",
      kind: "malformed-skill",
      message: stat.isDirectory()
        ? `"${name}" has a ${fileName} that is a directory, not a file, so there are no instructions here for an agent to load or for this audit to check.`
        : `"${name}" has a ${fileName} that is not a regular file, so its instructions cannot be read or audited.`,
      evidence: { file },
    };
  }

  // Skill.md and friends: close enough to show intent, wrong enough
  // that agents looking for SKILL.md walk straight past it. On a
  // case-insensitive filesystem the exact-name check above already
  // matched, so this only fires where the case really differs.
  let entries: string[];
  try {
    entries = fs.readdirSync(dir);
  } catch {
    return undefined;
  }
  const variant = entries.find(
    (entry) => entry.toLowerCase() === "skill.md" && entry !== "SKILL.md" && entry !== "skill.md",
  );
  if (variant !== undefined) {
    return {
      skill: name,
      severity: "low",
      kind: "malformed-skill",
      message:
        `"${name}" contains ${variant} but no SKILL.md. ` +
        "Agents look for the exact name, so this skill is invisible to them and was not audited as one.",
      evidence: { file: join(dir, variant) },
    };
  }
  return undefined;
}

function skillFileIn(dir: string): string | undefined {
  for (const name of ["SKILL.md", "skill.md"]) {
    const file = join(dir, name);
    try {
      if (fs.statSync(file).isFile()) return file;
    } catch {
      // not there, or a dangling link
    }
  }
  return undefined;
}

function isDirectory(dir: string): boolean {
  try {
    return fs.statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

export interface SkillFrontmatter {
  name?: string;
  description?: string;
}

function readFrontmatter(dir: string): SkillFrontmatter {
  const file = skillFileIn(dir);
  if (file === undefined) return {};
  try {
    return parseFrontmatter(fs.readFileSync(file, "utf8"));
  } catch {
    return {};
  }
}

// Just enough YAML for the name/description scalars skills actually use:
// plain, quoted, and folded/literal block scalars. Nested keys (metadata:)
// are ignored; anything unparseable leaves the field unset and the caller
// falls back to the directory name.
export function parseFrontmatter(content: string): SkillFrontmatter {
  const text = content.replace(/^\uFEFF/, "");
  const lines = text.split(/\r?\n/);
  if (lines[0]?.trim() !== "---") return {};

  const result: SkillFrontmatter = {};
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim() === "---" || line.trim() === "...") break;

    const match = /^(name|description):[ \t]*(.*)$/.exec(line);
    if (!match) continue;
    const key = match[1] as "name" | "description";
    let value = match[2].trim();

    if (/^[>|][+-]?$/.test(value)) {
      const block: string[] = [];
      while (i + 1 < lines.length && /^[ \t]+\S/.test(lines[i + 1])) {
        block.push(lines[++i].trim());
      }
      value = block.join(" ");
    } else {
      value = unquote(value);
    }
    if (value !== "") result[key] = value;
  }
  return result;
}

const SKILL_HEAD_BYTES = 64 * 1024;

// A discovered skill whose SKILL.md cannot be read the way agents
// read it. Binary content is the serious one: the pattern scan skips
// non-text files, so a payload parked behind NUL bytes would
// otherwise audit with zero findings. Empty, frontmatter-less, and
// nameless-frontmatter files are broken rather than sinister, but
// they still are not the skill their folder claims to be, so they
// do not pass clean either.
export function malformedSkillFile(skill: SkillRecord): Finding | undefined {
  const file = skillFileIn(skill.realDir);
  if (file === undefined) return undefined;
  let head: Buffer;
  let size: number;
  let nul = -1;
  try {
    const fd = fs.openSync(file, "r");
    try {
      size = fs.fstatSync(fd).size;
      head = Buffer.alloc(Math.min(size, SKILL_HEAD_BYTES));
      let headRead = 0;
      while (headRead < head.length) {
        const read = fs.readSync(
          fd,
          head,
          headRead,
          head.length - headRead,
          headRead,
        );
        if (read === 0) break;
        headRead += read;
      }
      head = head.subarray(0, headRead);
      nul = head.indexOf(0);
      // The pattern scan skips a file with a NUL anywhere in it, so
      // checking only the head would let a payload parked past
      // 64 KiB audit clean. Walk the rest in chunks; memory stays
      // bounded however large the file is.
      let offset = headRead;
      const chunk = Buffer.alloc(SKILL_HEAD_BYTES);
      while (nul === -1 && offset < size) {
        const read = fs.readSync(
          fd,
          chunk,
          0,
          Math.min(chunk.length, size - offset),
          offset,
        );
        if (read === 0) break;
        const at = chunk.subarray(0, read).indexOf(0);
        if (at !== -1) nul = offset + at;
        offset += read;
      }
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return undefined; // vanished mid-audit; discovery already saw it
  }
  const evidence = { file: basename(file) };
  if (nul !== -1) {
    return {
      skill: skill.name,
      severity: "medium",
      kind: "malformed-skill",
      message:
        `"${skill.name}" has a ${basename(file)} that is not plain text ` +
        "(it contains NUL bytes), so its contents cannot be checked and " +
        "agents may not load it as written. If it was saved as UTF-16, " +
        "re-save it as UTF-8; otherwise read what is actually in it " +
        "before trusting this skill.",
      evidence: { ...evidence, snippet: `NUL byte at offset ${nul}` },
    };
  }
  const text = head.toString("utf8");
  if (size <= head.length && text.trim() === "") {
    return {
      skill: skill.name,
      severity: "low",
      kind: "malformed-skill",
      message:
        `"${skill.name}" has an empty ${basename(file)}, ` +
        "so the skill has no name, description, or instructions.",
      evidence: { ...evidence, snippet: `${size} bytes` },
    };
  }
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  if (lines[0]?.trim() !== "---") {
    return {
      skill: skill.name,
      severity: "low",
      kind: "malformed-skill",
      message:
        `"${skill.name}" has a ${basename(file)} with no frontmatter ` +
        "(the --- name/description --- block), so agents cannot tell " +
        "what it is for and may not load it.",
      evidence: { ...evidence, snippet: "first line is not ---" },
    };
  }
  // Only call frontmatter unclosed when the whole file was read; a
  // closing --- past the head of a huge file is not evidence of
  // anything.
  const closed = lines
    .slice(1)
    .some((line) => line.trim() === "---" || line.trim() === "...");
  if (!closed) {
    if (size <= head.length) {
      return {
        skill: skill.name,
        severity: "low",
        kind: "malformed-skill",
        message:
          `"${skill.name}" has frontmatter in ${basename(file)} that is ` +
          "never closed with ---, so its name and description may not parse.",
        evidence: { ...evidence, snippet: "no closing ---" },
      };
    }
    return undefined;
  }
  // The closing --- is inside the head, so the whole frontmatter
  // was read and a missing name is a fact, not a guess. (Frontmatter
  // that runs past the head is left alone above: its name may sit
  // further down.) A description alone is not flagged; the name is
  // the field agents key on.
  if (parseFrontmatter(text).name === undefined) {
    return {
      skill: skill.name,
      severity: "low",
      kind: "malformed-skill",
      message:
        `"${skill.name}" has frontmatter in ${basename(file)} with no ` +
        "name, so agents cannot tell what this skill is called and " +
        "may not load it.",
      evidence: { ...evidence, snippet: "frontmatter has no name" },
    };
  }
  return undefined;
}

function unquote(value: string): string {
  if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
    try {
      return JSON.parse(value) as string;
    } catch {
      return value.slice(1, -1);
    }
  }
  if (value.length >= 2 && value.startsWith("'") && value.endsWith("'")) {
    return value.slice(1, -1).replace(/''/g, "'");
  }
  return value;
}

interface LockEntry {
  name: string;
  source: DeclaredSource;
  // The install root this record covers: ~/.agents/skills for the global
  // lock, <project>/.agents/skills for a project lock. The skills CLI
  // keeps the one real copy there and symlinks it into agent folders, so
  // a copy under the root is the one the record describes when several
  // same-name copies exist. A lone copy elsewhere in the same scope
  // (installed straight into an agent folder) is still that install.
  // Unset for --path fixtures, whose tree carries its own record as-is.
  installRoot?: string;
  scope: InstallScope;
  // The file the record came from, for evidence.
  file: string;
}

// Install records: ~/.agents/.skill-lock.json for global installs,
// skills-lock.json at the project root. With --path, look in the given
// directory and its parent so a fixture tree can carry its own record.
function readLockEntries(
  options: InventoryOptions,
  home: string,
): { entries: LockEntry[]; findings: InventoryFinding[] } {
  const files: { file: string; installRoot?: string; scope: InstallScope }[] =
    [];
  if (options.path !== undefined) {
    files.push({ file: join(options.path, "skills-lock.json"), scope: "path" });
    files.push({
      file: join(dirname(resolve(options.path)), "skills-lock.json"),
      scope: "path",
    });
    files.push({ file: join(options.path, ".skill-lock.json"), scope: "path" });
  } else {
    files.push({
      file: join(home, ".agents", ".skill-lock.json"),
      installRoot: realPathOrResolve(join(home, ".agents", "skills")),
      scope: "global",
    });
    if (options.projectDir !== undefined) {
      files.push({
        file: join(options.projectDir, "skills-lock.json"),
        installRoot: realPathOrResolve(join(options.projectDir, ".agents", "skills")),
        scope: "project",
      });
    }
  }

  const entries: LockEntry[] = [];
  const findings: InventoryFinding[] = [];
  const seenFiles = new Set<string>();
  for (const { file, installRoot, scope } of files) {
    // The same file can be reached twice in --path mode; reading it
    // twice would double its entries and its warning.
    const resolved = resolve(file);
    if (seenFiles.has(resolved)) continue;
    seenFiles.add(resolved);

    let raw: string;
    try {
      raw = fs.readFileSync(file, "utf8");
    } catch (error) {
      // No record file is the normal first-run state. A file that
      // exists but cannot be read (a directory in its place, no
      // permission) is a record whose contents are unknown, and
      // saying "none recorded" about it would be a lie.
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "ENOENT" && code !== "ENOTDIR") {
        findings.push(corruptRecordFinding(file, ["the file could not be read"]));
      }
      continue;
    }
    const parsed = parseSkillLockDetailed(raw);
    if (parsed.problems.length > 0) {
      findings.push(corruptRecordFinding(file, parsed.problems));
    }
    for (const entry of parsed.entries) {
      const lockEntry: LockEntry = { ...entry, scope, file };
      if (installRoot !== undefined) lockEntry.installRoot = installRoot;
      entries.push(lockEntry);
    }
  }
  return { entries, findings };
}

// One warning per unreadable record file, naming the file. It is
// not attached to a skill: the record may have covered any of them,
// and repeating it per skill would bury the report. The problem
// strings are ours, never raw file content, so a corrupt file
// cannot smuggle terminal escapes or fake report lines into the
// output through its own error message.
function corruptRecordFinding(
  file: string,
  problems: string[],
): InventoryFinding {
  const shown = problems.slice(0, 3).join("; ");
  const rest =
    problems.length > 3 ? `; and ${problems.length - 3} more` : "";
  return {
    finding: {
      skill: basename(file),
      severity: "medium",
      kind: "corrupt-install-record",
      message:
        `The install record in ${basename(file)} could not be read ` +
        `(${shown}${rest}), so declared sources in it could not be ` +
        "checked. That is not the same as having no install record: " +
        "repair the file, or reinstall the skills it covered, before " +
        "trusting a clean provenance result.",
      evidence: { file, snippet: `${shown}${rest}` },
    },
  };
}

// Skill realDirs come from realpath, so the root they are compared
// against has to be resolved the same way (a symlinked home would
// otherwise never prefix-match). A root that does not exist yet holds
// no skills, so the plain resolved path is fine there.
function realPathOrResolve(dir: string): string {
  try {
    return fs.realpathSync(dir);
  } catch {
    return resolve(dir);
  }
}

function isUnderDir(dir: string, root: string): boolean {
  const rel = relative(root, dir);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

// The lock formats in the wild vary a bit (map vs list, hash field names),
// so accept the shapes that carry the documented fields. A malformed
// file still yields whatever entries could be read, plus the problems
// found: silently treating it as "no record" would report provenance
// as unchecked-by-absence when it is actually unchecked-by-corruption.
export interface SkillLockParse {
  entries: { name: string; source: DeclaredSource }[];
  problems: string[];
}

const SOURCE_FIELDS = [
  "source",
  "sourceUrl",
  "url",
  "repository",
  "skillPath",
  "path",
  "skillFolderHash",
  "folderHash",
  "hash",
  "sha256",
];

export function parseSkillLockDetailed(content: string): SkillLockParse {
  let data: unknown;
  try {
    data = JSON.parse(content);
  } catch {
    return { entries: [], problems: ["not valid JSON"] };
  }
  if (data === null || typeof data !== "object") {
    return {
      entries: [],
      problems: ["the top level is not an object or a list"],
    };
  }

  const root = data as Record<string, unknown>;
  const skills = "skills" in root ? root.skills : root;
  if (skills === null || typeof skills !== "object") {
    return {
      entries: [],
      problems: ['"skills" is not an object or a list'],
    };
  }

  const entries: SkillLockParse["entries"] = [];
  const problems: string[] = [];
  const add = (name: string, value: unknown) => {
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      problems.push("an entry is not an object");
      return;
    }
    const entry = value as Record<string, unknown>;
    for (const field of SOURCE_FIELDS) {
      if (field in entry && typeof entry[field] !== "string") {
        problems.push(`the "${field}" field of an entry is not a string`);
      }
    }
    const str = (...keys: string[]): string | undefined => {
      for (const key of keys) {
        const v = entry[key];
        if (typeof v === "string" && v !== "") return v;
      }
      return undefined;
    };
    const declared = str("source");
    const sourceUrl = str("sourceUrl", "url", "repository");
    const skillPath = str("skillPath", "path");
    const hash = str("skillFolderHash", "folderHash", "hash", "sha256");
    // An object carrying none of the documented fields is not an install
    // record; emitting it would report a declared source built from
    // nothing. A hash-only record still counts: it proves an install
    // was recorded without inventing an origin for it. An entry that
    // is empty apart from its name is corruption worth naming; one
    // carrying fields we do not know is left alone, so a future
    // format does not warn on every audit.
    if (
      declared === undefined &&
      sourceUrl === undefined &&
      skillPath === undefined &&
      hash === undefined
    ) {
      const known = Object.keys(entry).filter((key) => key !== "name");
      if (known.length === 0) {
        problems.push("an entry carries no source fields");
      }
      return;
    }
    const source: DeclaredSource = {
      source: declared ?? sourceUrl ?? "",
    };
    if (sourceUrl !== undefined) source.sourceUrl = sourceUrl;
    if (skillPath !== undefined) source.skillPath = skillPath;
    if (hash !== undefined) source.hash = hash;
    entries.push({ name: str("name") ?? name, source });
  };

  if (Array.isArray(skills)) {
    for (const item of skills) {
      if (item === null || typeof item !== "object" || Array.isArray(item)) {
        problems.push("an entry is not an object");
        continue;
      }
      const name = (item as Record<string, unknown>).name;
      if (typeof name !== "string" || name === "") {
        problems.push("an entry has no name");
        continue;
      }
      add(name, item);
    }
  } else {
    for (const [name, value] of Object.entries(skills)) add(name, value);
  }
  return { entries, problems };
}

export function parseSkillLock(
  content: string,
): { name: string; source: DeclaredSource }[] {
  return parseSkillLockDetailed(content).entries;
}

// How well a record names a copy: exact frontmatter name beats the
// directory name, which beats the folder named in skillPath.
function matchScore(entry: LockEntry, skill: SkillRecord): number {
  if (entry.name === skill.name) return 3;
  if (
    entry.name === basename(skill.dir) ||
    entry.name === basename(skill.realDir)
  ) {
    return 2;
  }
  if (
    entry.source.skillPath !== undefined &&
    skillPathBase(entry.source.skillPath) === basename(skill.realDir)
  ) {
    return 1;
  }
  return 0;
}

interface Claim {
  entry: LockEntry;
  score: number;
  // The copy sits under the record's install root (.agents/skills),
  // where the skills CLI keeps the real copy.
  underRoot: boolean;
  // The copy's real directory sits in this record's scope, even if a
  // symlink also reaches it from the other scope.
  realDirScope: boolean;
  order: number;
}

// Two records for the same copy disagree about its origin. A
// hash-only record claims no origin, so it contradicts nothing; the
// same repo written as owner/repo in one record and as a GitHub URL
// in the other is agreement, not a contradiction.
function sourcesContradict(a: DeclaredSource, b: DeclaredSource): boolean {
  const norm = (value?: string): string =>
    (value ?? "")
      .trim()
      .toLowerCase()
      .replace(/^(https?:\/\/)www\./, "$1")
      .replace(/^https?:\/\/github\.com\//, "")
      .replace(/^git@(?:www\.)?github\.com:/, "")
      .replace(/\/+$/, "")
      .replace(/\.git$/, "");
  const [aSource, bSource] = [norm(a.source), norm(b.source)];
  if (aSource !== "" && bSource !== "" && aSource !== bSource) return true;
  const [aUrl, bUrl] = [norm(a.sourceUrl), norm(b.sourceUrl)];
  return aUrl !== "" && bUrl !== "" && aUrl !== bUrl;
}

// A record names one install, so it may claim at most one copy, and
// only inside its own scope. Within the scope, a lone matching copy
// claims it wherever its real directory is - installed straight
// into ~/.claude/skills is still the global install the record
// names, and ignoring the record there downgraded a wrong-publisher
// to "none recorded". With several matching copies, only the one
// under the install root may claim it; attaching a legit record to
// every same-name copy would vouch for an impostor sitting next to
// the real one. Copies a record matches but does not claim get a
// finding saying why, instead of a misleading "none recorded".
function applyLockEntries(
  skills: SkillRecord[],
  scopesBySkill: Map<SkillRecord, Set<InstallScope>>,
  realDirScopeBySkill: Map<SkillRecord, InstallScope>,
  lockEntries: LockEntry[],
): InventoryFinding[] {
  const claimsBySkill = new Map<SkillRecord, Claim[]>();
  const notes: {
    entry: LockEntry;
    skill: SkillRecord;
    reason: string;
    // The record lost to another record for the same copy that names
    // a different source. Unlike the other notes, this one is not
    // suppressed by the copy having claimed a record: the applied
    // record is exactly what it disagrees with.
    contradiction?: boolean;
  }[] = [];

  lockEntries.forEach((entry, order) => {
    const matches = skills
      .map((skill) => ({ skill, score: matchScore(entry, skill) }))
      .filter((match) => match.score > 0);
    if (matches.length === 0) return;
    const bestScore = Math.max(...matches.map((match) => match.score));
    const inScope = matches.filter((match) =>
      scopesBySkill.get(match.skill)!.has(entry.scope),
    );
    const candidates = inScope.filter(
      (match) =>
        match.score ===
        Math.max(...inScope.map((candidate) => candidate.score), 0),
    );
    const underRoot = candidates.filter(
      (match) =>
        entry.installRoot !== undefined &&
        isUnderDir(match.skill.realDir, entry.installRoot),
    );

    let target: { skill: SkillRecord; score: number } | undefined;
    if (underRoot.length === 1) target = underRoot[0];
    else if (underRoot.length === 0 && candidates.length === 1) {
      target = candidates[0];
    }

    if (target) {
      const claim: Claim = {
        entry,
        score: target.score,
        underRoot: underRoot.length === 1,
        realDirScope: realDirScopeBySkill.get(target.skill) === entry.scope,
        order,
      };
      const claims = claimsBySkill.get(target.skill) ?? [];
      claims.push(claim);
      claimsBySkill.set(target.skill, claims);
    }

    for (const match of matches) {
      if (target && match.skill === target.skill) continue;
      // A weaker name match than the copy the record was attributed
      // to is not a copy the record was ever about.
      if (match.score < bestScore) continue;
      let reason: string;
      if (!scopesBySkill.get(match.skill)!.has(entry.scope)) {
        reason =
          entry.scope === "global"
            ? "it records global installs and this copy was found in project locations"
            : "it records project installs and this copy was found in global locations";
      } else if (target) {
        reason =
          "the copy in .agents/skills is the one it describes, not this one";
      } else {
        reason =
          `more than one copy named "${entry.name}" was found and ` +
          "the record does not say which one it describes";
      }
      notes.push({ entry, skill: match.skill, reason });
    }
  });

  // One record wins each copy: best name match, then the record
  // whose install root holds the copy, then the record from the
  // scope the real directory lives in, then the earlier record.
  // The real-directory tie-break matters when a copy is symlinked
  // across scopes and neither record's root holds it: a project
  // copy linked from home was claimed by the global record purely
  // for being read first, swallowing a contradictory project
  // record and verifying a copy its own scope calls evilcorp.
  const claims = new Map<SkillRecord, Claim>();
  // Copies whose top claims tie on every ranking but read order and
  // contradict each other: no record is authoritative, so none is
  // applied. Letting read order pick verified vs suspicious (a real
  // copy outside both scopes, symlinked into each, with a global
  // anthropics record and a project evilcorp one) would let file
  // order vouch for the copy. The contradiction finding stays, and
  // the copy audits unverified on provenance. A winner that is
  // authoritative - better name match, install root, or the real
  // directory's own scope - still applies, with the losing record's
  // disagreement noted at low severity.
  const disputed = new Set<SkillRecord>();
  for (const [skill, skillClaims] of claimsBySkill) {
    const ranked = [...skillClaims].sort(
      (a, b) =>
        b.score - a.score ||
        Number(b.underRoot) - Number(a.underRoot) ||
        Number(b.realDirScope) - Number(a.realDirScope) ||
        a.order - b.order,
    );
    const tied = ranked.filter(
      (claim) =>
        claim.score === ranked[0].score &&
        claim.underRoot === ranked[0].underRoot &&
        claim.realDirScope === ranked[0].realDirScope,
    );
    let pair: [Claim, Claim] | undefined;
    for (let i = 0; i < tied.length && pair === undefined; i++) {
      for (let j = i + 1; j < tied.length; j++) {
        if (sourcesContradict(tied[i].entry.source, tied[j].entry.source)) {
          pair = [tied[i], tied[j]];
          break;
        }
      }
    }
    if (pair !== undefined) {
      disputed.add(skill);
      const [first, second] = pair;
      notes.push({
        entry: second.entry,
        skill,
        reason:
          `another install record in ${basename(first.entry.file)} ` +
          `names a different source ("${first.entry.source.source}") ` +
          "for the same copy and neither record outranks the other, " +
          "so neither was applied",
        contradiction: true,
      });
      for (const loser of ranked.slice(tied.length)) {
        if (!sourcesContradict(loser.entry.source, first.entry.source)) {
          continue;
        }
        notes.push({
          entry: loser.entry,
          skill,
          reason:
            `another install record in ${basename(first.entry.file)} ` +
            `names a different source ("${first.entry.source.source}") ` +
            "for the same copy and the records at the top disagree, " +
            "so none of them was applied",
          contradiction: true,
        });
      }
      continue;
    }
    const winner = ranked[0];
    claims.set(skill, winner);
    for (const loser of ranked.slice(1)) {
      if (!sourcesContradict(loser.entry.source, winner.entry.source)) {
        continue;
      }
      notes.push({
        entry: loser.entry,
        skill,
        reason:
          `another install record in ${basename(winner.entry.file)} ` +
          `names a different source ("${winner.entry.source.source}") ` +
          "for the same copy and was applied instead",
        contradiction: true,
      });
    }
  }

  for (const skill of skills) {
    // A disputed copy gets no declared source at all: filling one in
    // from the git remote would verify it on a claim the records on
    // file contradict each other about.
    if (disputed.has(skill)) continue;
    const fromLock = claims.get(skill)?.entry.source;
    const fromGit = gitRemoteSource(skill.realDir);
    if (fromLock === undefined) {
      if (fromGit !== undefined) skill.declaredSource = fromGit;
      continue;
    }
    if (fromGit === undefined) {
      skill.declaredSource = fromLock;
      continue;
    }
    // Install record wins; git fills in whatever it didn't carry (e.g. a
    // hash-only lock entry for a skill that is also a checkout).
    const merged: DeclaredSource = { ...fromGit, ...fromLock };
    if (merged.source === "") merged.source = fromGit.source;
    skill.declaredSource = merged;
  }

  const findings: InventoryFinding[] = [];
  for (const note of notes) {
    // A copy that claimed a record from its own scope does not need
    // a note about the other scope's record as well - unless that
    // record contradicts the applied one, which is the finding.
    if (claims.has(note.skill) && !note.contradiction) continue;
    const source = note.entry.source;
    const snippetParts = [
      `record source: ${source.source || "(empty)"}`,
    ];
    if (source.sourceUrl && source.sourceUrl !== source.source) {
      snippetParts.push(`sourceUrl: ${source.sourceUrl}`);
    }
    findings.push({
      skill: note.skill,
      finding: {
        skill: note.skill.name,
        severity: "low",
        kind: "install-record-not-applied",
        message:
          `An install record for "${note.entry.name}" exists in ` +
          `${basename(note.entry.file)} but was not applied to this copy: ` +
          `${note.reason}. ` +
          (note.contradiction
            ? "The two records disagree about where this copy came from."
            : "Its origin is unchecked, which is not the same as no " +
              "record existing."),
        evidence: {
          file: note.entry.file,
          snippet: snippetParts.join("; "),
        },
      },
    });
  }
  return findings;
}

// "skills/foo", "skills/foo/" and "skills/foo/SKILL.md" all mean foo.
function skillPathBase(skillPath: string): string {
  const parts = skillPath.split(/[\\/]/).filter((part) => part !== "" && part !== ".");
  const last = parts[parts.length - 1];
  if (last === undefined) return "";
  if (/^skill\.md$/i.test(last)) return parts[parts.length - 2] ?? "";
  return last;
}

// If the skill directory is itself a git checkout, its origin remote is a
// declared source. Parent repos are deliberately not consulted: a dotfiles
// repo over $HOME would otherwise claim every skill in it.
function gitRemoteSource(dir: string): DeclaredSource | undefined {
  const gitDir = resolveGitDir(dir);
  if (gitDir === undefined) return undefined;
  let config: string;
  try {
    config = fs.readFileSync(join(gitDir, "config"), "utf8");
  } catch {
    return undefined;
  }

  const remotes = new Map<string, string>();
  let current: string | undefined;
  for (const line of config.split(/\r?\n/)) {
    const section = /^\s*\[remote\s+"([^"]+)"\]/.exec(line);
    if (section) {
      current = section[1];
      continue;
    }
    if (/^\s*\[/.test(line)) {
      current = undefined;
      continue;
    }
    const url = /^\s*url\s*=\s*(.+?)\s*$/.exec(line);
    if (current !== undefined && url && !remotes.has(current)) {
      remotes.set(current, url[1]);
    }
  }

  const url = remotes.get("origin") ?? remotes.values().next().value;
  if (url === undefined) return undefined;
  return { source: url, sourceUrl: url };
}

function resolveGitDir(dir: string): string | undefined {
  const dotGit = join(dir, ".git");
  try {
    if (fs.statSync(dotGit).isDirectory()) return dotGit;
    // Worktree/submodule: .git is a file pointing at the real git dir.
    const match = /^gitdir:\s*(.+?)\s*$/m.exec(fs.readFileSync(dotGit, "utf8"));
    if (match) return isAbsolute(match[1]) ? match[1] : resolve(dir, match[1]);
  } catch {
    // no .git here
  }
  return undefined;
}
