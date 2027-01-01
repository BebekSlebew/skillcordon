// Quarantine/restore: move flagged skills out of the agent folders,
// reversibly. Nothing is deleted -- the real directory moves to
// <home>/.skillcordon/quarantine/<timestamp>/ with a manifest recording
// where it came from, and restore moves it back. Runs quarantined by
// a pre-rename build live under <home>/.skillproof/quarantine/;
// restore still finds those, and the safety checks treat both trees
// as ours, but new runs only ever go to the current directory.
//
// A skill counts as flagged when the audit produced a finding for it:
// suspicious verdicts, unverified skills with findings (lookalike name,
// known name with no declared source, ...), and skills that changed
// since the lock. An unknown local skill with clean content is
// unverified but has no findings, so it stays put -- lack of provenance
// alone is not an accusation.
//
// Symlinked installs: inventory dedupes to one real directory plus the
// locations that resolve to it. When the real directory lives in one
// of the home agent folders we move it, note every symlink location
// (path + target as written) in the manifest, remove those links so
// no agent folder keeps a dangling entry, and recreate them verbatim
// on restore. Locations that reach the real directory through a
// symlinked parent are not links themselves; moving the real
// directory already covers them.
//
// A real directory outside the home agent folders -- a shared folder
// other people or tools also use, a repo checkout, a project skill --
// is not ours to move, however it was discovered. If agent links
// point at it, quarantine removes only those links (recorded in the
// manifest, recreated on restore) and leaves the target exactly
// where it was. If no link points at it there is nothing to remove
// short of moving the directory itself, so the skill is skipped and
// reported as left in place rather than yanked out of its checkout.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { auditSkills } from "./audit";
import { LEGACY_STATE_DIR_NAME, STATE_DIR_NAME } from "./config";
import { nonEmptyPath, skillLocations } from "./inventory";
import type {
  QuarantineEntry,
  QuarantineManifest,
  RegistryEntry,
  SkillAudit,
} from "./types";

export interface QuarantineLink {
  // Symlink path in an agent folder, e.g. ~/.claude/skills/foo.
  path: string;
  // Target exactly as written in the link, so restore recreates the
  // same link rather than an equivalent absolute one.
  target: string;
}

// types.ts QuarantineEntry has no room for the symlink locations yet,
// so the written form extends it, same as lockfile.ts does.
export interface QuarantinedSkill extends QuarantineEntry {
  locations: string[];
  links: QuarantineLink[];
  // Set when the real directory lives outside the home agent
  // folders: only the agent links were removed and the target was
  // left exactly where it was. `to` is empty then -- nothing was
  // moved into quarantine -- and restore only recreates the links.
  linkOnly?: true;
}

// A flagged skill quarantine deliberately left alone: its real
// directory is outside the home agent folders and no agent link
// points at it, so removing it would mean moving a directory that
// is not ours to move (a project checkout, say).
export interface SkippedSkill {
  name: string;
  from: string;
  reason: string;
}

export interface QuarantineManifestContents
  extends Omit<QuarantineManifest, "entries"> {
  entries: QuarantinedSkill[];
  // Set once restore has put everything back. The directory and
  // manifest stay on disk as the record; restore skips marked ones.
  restoredAt?: string;
}

export class QuarantineError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "QuarantineError";
  }
}

export interface QuarantineOptions {
  // Home directory; quarantine lives under <home>/.skillcordon (and
  // restore also looks under the pre-rename .skillproof). Tests pass
  // a fake home.
  home?: string;
  // Project root for project-local installs, matching audit's scope.
  projectDir?: string;
  // Actually move files. Without it this is a dry run that only plans.
  apply?: boolean;
  registry?: RegistryEntry[];
  // Injectable for deterministic timestamps in tests.
  now?: Date;
}

export interface QuarantineResult {
  dryRun: boolean;
  // Flagged skills and where they would go (dry run) or went (apply).
  // Link-only entries went nowhere; only their agent links go.
  entries: QuarantinedSkill[];
  // Flagged skills left in place because their real directory is
  // outside the home agent folders with no agent link to remove.
  skipped: SkippedSkill[];
  // Set on apply when at least one skill was moved.
  quarantineDir?: string;
  manifestPath?: string;
}

export interface RestoreResult {
  entries: QuarantinedSkill[];
  quarantineDir: string;
  manifestPath: string;
}

// Skill directories come from realpath, so home has to be resolved the
// same way or a symlinked home would fail every prefix comparison.
function resolveHome(home: string): string {
  try {
    return fs.realpathSync(home);
  } catch {
    return path.resolve(home);
  }
}

export function quarantineRoot(home: string): string {
  return path.join(nonEmptyPath(home, "home"), STATE_DIR_NAME, "quarantine");
}

// Both state trees, current first: where new runs go, and where
// pre-rename runs may still be waiting to be restored.
function stateDirs(home: string): string[] {
  return [
    path.join(home, STATE_DIR_NAME),
    path.join(home, LEGACY_STATE_DIR_NAME),
  ];
}

export function isFlagged(audit: SkillAudit): boolean {
  // Explanatory findings about the install record itself are not a
  // defect in the skill; quarantining a copy because a record could
  // not be attributed to it would punish the wrong thing.
  return audit.findings.some(
    (finding) => finding.kind !== "install-record-not-applied",
  );
}

function reasonFor(audit: SkillAudit): string {
  const kinds = [...new Set(audit.findings.map((f) => f.kind))];
  return `${audit.verdict}: ${kinds.join(", ")}`;
}

// 2027-01-01T07-45-00-123Z -- ISO with the colons/dots swapped out so it
// is a safe directory name everywhere, still sorting chronologically.
function timestampSlug(now: Date): string {
  return now.toISOString().replace(/[:.]/g, "-");
}

function isUnder(dir: string, root: string): boolean {
  const rel = path.relative(root, dir);
  return (
    rel !== "" &&
    rel !== ".." &&
    !rel.startsWith(`..${path.sep}`) &&
    !path.isAbsolute(rel)
  );
}

// Equal, inside, or ancestor of: the three ways two paths can
// interfere when one of them is moved or created. Equality alone is
// not enough -- nested paths strand a multi-entry move halfway,
// because moving the outer one carries (or blocks) the inner one.
function overlaps(a: string, b: string): boolean {
  return a === b || isUnder(a, b) || isUnder(b, a);
}

function linksFor(audit: SkillAudit): QuarantineLink[] {
  const links: QuarantineLink[] = [];
  for (const location of audit.skill.locations) {
    if (location === audit.skill.realDir) continue;
    try {
      if (fs.lstatSync(location).isSymbolicLink()) {
        links.push({ path: location, target: fs.readlinkSync(location) });
      }
    } catch {
      // Vanished between audit and quarantine; nothing to note.
    }
  }
  return links;
}

// The home agent skill folders quarantine is allowed to move real
// directories out of, canonicalized. A folder that resolves outside
// the home (the agent folder itself is a symlink into a shared
// directory) does not count: what lives there is not the home's to
// move, even though discovery spelled it under the home. A folder
// resolving elsewhere inside the home (a dotfiles checkout) does
// count, same as before this distinction existed.
function homeAgentFolders(home: string): string[] {
  const folders: string[] = [];
  for (const location of skillLocations(home)) {
    const canonical = canonicalPath(location.dir);
    if (canonical !== undefined && isUnder(canonical, home)) {
      folders.push(canonical);
    }
  }
  return folders;
}

// Plan the moves without touching anything. Destination names come
// from the real directory's basename, suffixed when two flagged copies
// share one (same skill name installed in two agent folders).
export function planQuarantine(
  audits: SkillAudit[],
  home: string,
  now: Date = new Date(),
): {
  quarantineDir: string;
  entries: QuarantinedSkill[];
  skipped: SkippedSkill[];
} {
  home = resolveHome(nonEmptyPath(home, "home"));
  const root = quarantineRoot(home);
  const ownDirs = stateDirs(home);
  // A symlinked state dir or quarantine root would send the moves
  // outside the home while the plan reports paths inside it. Refuse
  // before planning anything against it; quarantineSkills checks
  // again right before creating the run directory. The legacy tree
  // is checked too: a symlinked .skillproof would hide where a
  // skill inside it really lives from the own-tree checks below.
  checkedQuarantineRoot(home);
  checkedQuarantineRoot(home, LEGACY_STATE_DIR_NAME);
  const quarantineDir = path.join(root, timestampSlug(now));
  const agentFolders = homeAgentFolders(home);
  // Seeded so a skill directory literally named manifest.json cannot
  // collide with the manifest written beside it.
  const used = new Set<string>(["manifest.json"]);
  const entries: QuarantinedSkill[] = [];
  const skipped: SkippedSkill[] = [];

  for (const audit of audits) {
    if (!isFlagged(audit)) continue;
    const from = audit.skill.realDir || audit.skill.dir;
    // Already inside our own tree (reachable only through a stray
    // symlink into it) -- moving it again would bury the record,
    // and restore refuses destinations there.
    if (ownDirs.some((dir) => isUnder(from, dir))) continue;
    // A skill directory that is the home directory, or at/above
    // the quarantine tree, must never be moved out from under itself.
    if (
      from === home ||
      ownDirs.some((dir) => overlaps(from, dir)) ||
      path.dirname(from) === from
    ) {
      throw new QuarantineError(
        `refusing to quarantine "${audit.skill.name}": its directory ${from} ` +
          "contains the quarantine location",
      );
    }

    const links = linksFor(audit);
    // Only a real directory inside a home agent folder is ours to
    // move. Anything else -- shared folder, repo checkout, project
    // skill -- keeps its directory; quarantine takes the agent
    // links pointing at it, or nothing when there are none.
    if (!agentFolders.some((folder) => isUnder(from, folder))) {
      if (links.length === 0) {
        skipped.push({
          name: audit.skill.name,
          from,
          reason:
            "its real directory is outside the agent folders " +
            `under ${home} and no agent link points at it, so ` +
            "there is nothing to remove without moving that " +
            "directory; left in place",
        });
        continue;
      }
      entries.push({
        name: audit.skill.name,
        from,
        to: "",
        verdict: audit.verdict,
        reason: reasonFor(audit),
        locations: [...audit.skill.locations],
        links,
        linkOnly: true,
      });
      continue;
    }

    let base = path.basename(from);
    if (base === "" || base === "." || base === "..") {
      base = audit.skill.name.replace(/[^\w.-]+/g, "-") || "skill";
    }
    let destName = base;
    for (let n = 2; used.has(destName); n++) destName = `${base}-${n}`;
    used.add(destName);

    entries.push({
      name: audit.skill.name,
      from,
      to: path.join(quarantineDir, destName),
      verdict: audit.verdict,
      reason: reasonFor(audit),
      locations: [...audit.skill.locations],
      links,
    });
  }

  // Never create a manifest restore would refuse. Nested skill
  // directories (one flagged skill inside another, reachable through
  // a symlinked agent folder) cannot move in any order without
  // stranding the inner one, and a recorded link that overlaps the
  // state tree, any skill directory, or another link -- or
  // does not point back at its own skill -- would fail restore's
  // preflight with the skills already quarantined. A link-only
  // directory never moves, so it may nest with another link-only
  // one; only a move has to be disjoint from every other move.
  // Destinations need no such check: they are distinct direct
  // children of the run directory by construction. Canonical paths
  // throughout, the same way restore computes them (parent
  // resolved, final component as written), so alias spellings
  // cannot slip past.
  const fromCanonicals: string[] = [];
  entries.forEach((entry, index) => {
    const parent = canonicalPath(path.dirname(entry.from));
    const fromCanonical =
      parent === undefined
        ? undefined
        : path.join(parent, path.basename(entry.from));
    if (
      fromCanonical === undefined ||
      (!entry.linkOnly &&
        entries.some(
          (other, otherIndex) =>
            otherIndex < index &&
            !other.linkOnly &&
            overlaps(fromCanonical, fromCanonicals[otherIndex]),
        ))
    ) {
      throw new QuarantineError(
        `refusing to quarantine "${entry.name}": its directory ` +
          `${entry.from} overlaps another flagged skill's directory`,
      );
    }
    fromCanonicals.push(fromCanonical);
  });
  const linkCanonicals: string[] = [];
  entries.forEach((entry, index) => {
    for (const link of entry.links) {
      const parent = canonicalPath(path.dirname(link.path));
      const linkCanonical =
        parent === undefined
          ? undefined
          : path.join(parent, path.basename(link.path));
      const targetCanonical = canonicalPath(
        path.resolve(path.dirname(link.path), link.target),
      );
      if (
        linkCanonical === undefined ||
        ownDirs.some((dir) => overlaps(linkCanonical, dir)) ||
        fromCanonicals.some((other) => overlaps(linkCanonical, other)) ||
        linkCanonicals.some((other) => overlaps(linkCanonical, other)) ||
        targetCanonical !== fromCanonicals[index]
      ) {
        throw new QuarantineError(
          `refusing to quarantine "${entry.name}": its link ` +
            `${link.path} -> ${link.target} cannot be recreated ` +
            "safely on restore",
        );
      }
      linkCanonicals.push(linkCanonical);
    }
  });
  return { quarantineDir, entries, skipped };
}

// rename, with a copy fallback for cross-device moves (project skills
// or a symlinked real copy on another filesystem). The copy preserves
// symlinks as links, verbatim: without verbatimSymlinks, cpSync
// rewrites a relative link inside the skill to an absolute one pointing
// back at the original location, which the rm below then leaves
// dangling. File and directory modes carry over with the copy. The
// original is removed only after the copy is in place, so a failed
// move never loses the skill. The rename is injectable so tests can
// force the EXDEV path without a second filesystem.
export function moveDir(
  from: string,
  to: string,
  rename: (from: string, to: string) => void = fs.renameSync,
): void {
  nonEmptyPath(from, "from");
  nonEmptyPath(to, "to");
  try {
    rename(from, to);
    return;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EXDEV") throw err;
  }
  fs.cpSync(from, to, {
    recursive: true,
    dereference: false,
    verbatimSymlinks: true,
  });
  // cpSync does not reliably carry directory modes across Node
  // versions (22 widens 0o750 to the umask default), so reapply the
  // source modes explicitly before removing the original.
  const applyModes = (src: string, dst: string): void => {
    const stat = fs.lstatSync(src);
    if (stat.isSymbolicLink()) return;
    if (stat.isDirectory()) {
      for (const name of fs.readdirSync(src)) {
        applyModes(path.join(src, name), path.join(dst, name));
      }
    }
    fs.chmodSync(dst, stat.mode & 0o7777);
  };
  applyModes(from, to);
  fs.rmSync(from, { recursive: true });
}

// lstat, not existsSync: a dangling symlink at a path still occupies
// it, and existsSync (which follows links) would report it missing.
// Returns undefined only when nothing is there; a path blocked by a
// non-directory ancestor is a clean refusal, not a raw ENOTDIR.
function lstatIfPresent(p: string): fs.Stats | undefined {
  try {
    return fs.lstatSync(p);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return undefined;
    if (code === "ENOTDIR") {
      throw new QuarantineError(
        `${p} is blocked by a non-directory in its path`,
      );
    }
    throw err;
  }
}

// The path with symlinks resolved in its deepest existing ancestor,
// the not-yet-existing tail appended as written. Lets containment and
// link-target checks see through a symlinked parent even when the
// final component does not exist yet (the usual restore state).
// Undefined when an existing ancestor is a dangling symlink, which
// resolves nowhere.
function canonicalPath(p: string): string | undefined {
  let current = path.resolve(p);
  const rest: string[] = [];
  for (;;) {
    try {
      fs.lstatSync(current);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "ENOENT" && code !== "ENOTDIR") throw err;
      const parent = path.dirname(current);
      if (parent === current) return undefined;
      rest.unshift(path.basename(current));
      current = parent;
      continue;
    }
    try {
      return path.join(fs.realpathSync(current), ...rest);
    } catch {
      return undefined;
    }
  }
}

// A quarantine root is only trusted when every component below
// the (already resolved) home is a real directory: a symlinked
// state or quarantine directory would let quarantine move
// skills to -- and restore move crafted directories from --
// wherever the link points, while every reported path still reads
// as inside the home. A symlinked home itself is fine: resolveHome
// anchors on where it points, which is the user's explicit choice;
// the escape is symlinks below it. Returns the canonical root, or
// undefined when the quarantine directory does not exist yet.
// Anything present but not a real directory in place is refused.
function checkedQuarantineRoot(
  home: string,
  stateDirName: string = STATE_DIR_NAME,
): string | undefined {
  const stateDir = path.join(home, stateDirName);
  const root = path.join(stateDir, "quarantine");
  for (const dir of [stateDir, root]) {
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(dir);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") return undefined;
      if (code === "ENOTDIR") {
        throw new QuarantineError(
          `${dir} is blocked by a non-directory in its path`,
        );
      }
      throw err;
    }
    if (!stat.isDirectory() || fs.realpathSync(dir) !== dir) {
      throw new QuarantineError(
        `refusing to use ${dir}: it is not a real directory under ` +
          `${home} (a symlink there would move skills outside the ` +
          "home while reporting paths inside it)",
      );
    }
  }
  return root;
}

export function quarantineSkills(
  options: QuarantineOptions = {},
): QuarantineResult {
  if (options.home !== undefined) nonEmptyPath(options.home, "home");
  if (options.projectDir !== undefined) {
    nonEmptyPath(options.projectDir, "projectDir");
  }
  // Quarantine always acts under home, so an empty homedir (HOME="")
  // is refused here rather than resolving to the cwd and moving
  // skills out of wherever the process runs.
  const home = resolveHome(nonEmptyPath(options.home ?? os.homedir(), "home"));
  const now = options.now ?? new Date();
  const audit = auditSkills({
    home,
    projectDir: options.projectDir,
    registry: options.registry,
  });
  const plan = planQuarantine(audit.skills, home, now);

  if (!options.apply || plan.entries.length === 0) {
    return {
      dryRun: !options.apply,
      entries: plan.entries,
      skipped: plan.skipped,
    };
  }

  // The timestamped directory may already exist if two quarantines
  // land in the same millisecond; step aside rather than merge into
  // another run's manifest.
  let quarantineDir = plan.quarantineDir;
  for (let n = 2; lstatIfPresent(quarantineDir) !== undefined; n++) {
    quarantineDir = `${plan.quarantineDir}-${n}`;
  }
  if (quarantineDir !== plan.quarantineDir) {
    for (const entry of plan.entries) {
      if (!entry.linkOnly) {
        entry.to = path.join(quarantineDir, path.basename(entry.to));
      }
    }
  }

  // Re-check the root immediately before creating anything under
  // it, then verify the run directory we got is the real directory
  // at the expected path before the manifest or any skill moves.
  checkedQuarantineRoot(home);
  fs.mkdirSync(quarantineDir, { recursive: true });
  const runStat = lstatIfPresent(quarantineDir);
  if (
    runStat === undefined ||
    !runStat.isDirectory() ||
    fs.realpathSync(quarantineDir) !== quarantineDir
  ) {
    throw new QuarantineError(
      `refusing to quarantine into ${quarantineDir}: it is not a ` +
        "real directory under the quarantine root",
    );
  }
  const manifest: QuarantineManifestContents = {
    version: 1,
    createdAt: now.toISOString(),
    entries: plan.entries,
  };
  const manifestPath = path.join(quarantineDir, "manifest.json");
  // Manifest first: if a move fails halfway, restore can still undo
  // the part that happened, and entries that never moved are skipped
  // because their `from` is still in place. "wx": this directory was
  // just created, so anything already at the manifest path -- a
  // planted symlink included -- is not ours to write through.
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, {
    flag: "wx",
  });

  for (const entry of plan.entries) {
    // A link-only entry's target stays exactly where it is; only
    // the agent links pointing at it are removed below.
    if (!entry.linkOnly) moveDir(entry.from, entry.to);
    // The real copy is gone from the agent folders (or was never
    // ours to move); take the links with it so nothing dangles and
    // no agent still loads the skill. Restore recreates them. A
    // link whose target changed since planning is not the link we
    // recorded, so it is left alone.
    for (const link of entry.links) {
      try {
        if (
          fs.lstatSync(link.path).isSymbolicLink() &&
          fs.readlinkSync(link.path) === link.target
        ) {
          fs.unlinkSync(link.path);
        }
      } catch {
        // Already gone; restore recreates from the manifest either way.
      }
    }
  }

  return {
    dryRun: false,
    entries: plan.entries,
    skipped: plan.skipped,
    quarantineDir,
    manifestPath,
  };
}

interface FoundManifest {
  dir: string;
  // dir with symlinks resolved, verified to be a direct child of the
  // quarantine root. Entry.to containment runs against this.
  dirCanonical: string;
  // The verified quarantine root itself. Entry.from and link
  // containment run against its parent state tree, not just the
  // run directory: a destination inside a different run (or
  // anywhere else under the state dir) is still inside our tree.
  rootCanonical: string;
  manifestPath: string;
  manifest: QuarantineManifestContents;
}

// The manifest must be a plain file inside its run directory, checked
// with lstat so a symlinked manifest.json is refused instead of read
// (or, on restore, rewritten) through to wherever it points. The
// canonical check catches a manifest reached through a symlinked
// parent even if the final component is a regular file. Returns
// false when there is no manifest at all; anything present but not a
// regular file inside the run directory is a QuarantineError, since
// guessing past it could restore the wrong run.
function manifestIsPlainFile(
  manifestPath: string,
  dirCanonical: string,
): boolean {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(manifestPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") return false;
    throw err;
  }
  const canonical = canonicalPath(manifestPath);
  if (
    !stat.isFile() ||
    canonical === undefined ||
    path.dirname(canonical) !== dirCanonical
  ) {
    throw new QuarantineError(
      `quarantine manifest is not a regular file in its quarantine ` +
        `directory: ${manifestPath}`,
    );
  }
  return true;
}

// Most recent quarantine that has not been restored yet, across the
// current and pre-rename roots. Directories without a manifest hold
// nothing we moved (the manifest is written before any move), so
// they are ignored; a manifest that exists but does not parse is an
// error, because guessing past it could restore the wrong run.
function latestManifest(home: string): FoundManifest | undefined {
  const found: FoundManifest[] = [];
  for (const stateDirName of [STATE_DIR_NAME, LEGACY_STATE_DIR_NAME]) {
    collectManifests(home, stateDirName, found);
  }
  found.sort(
    (a, b) =>
      a.manifest.createdAt.localeCompare(b.manifest.createdAt) ||
      a.dir.localeCompare(b.dir),
  );
  return found[found.length - 1];
}

function collectManifests(
  home: string,
  stateDirName: string,
  found: FoundManifest[],
): void {
  const root = path.join(home, stateDirName, "quarantine");
  // Before trusting anything under the root: a symlinked state or
  // quarantine directory means the runs below it are wherever the
  // link points, however in-home their paths read. Absent root is
  // simply nothing to restore from it.
  const rootCanonical = checkedQuarantineRoot(home, stateDirName);
  if (rootCanonical === undefined) return;
  let names: string[];
  try {
    names = fs.readdirSync(root);
  } catch {
    return;
  }
  for (const name of names.sort()) {
    const dir = path.join(root, name);
    const manifestPath = path.join(dir, "manifest.json");
    // A run directory is a real directory directly under the root.
    // A symlinked one would make every containment check below
    // resolve against wherever the link points, outside quarantine,
    // so it is refused outright when it carries a manifest (one
    // without holds nothing we moved and is ignored like any other
    // stray entry).
    let dirStat: fs.Stats;
    try {
      dirStat = fs.lstatSync(dir);
    } catch {
      continue;
    }
    if (!dirStat.isDirectory()) {
      let carriesManifest = false;
      try {
        fs.lstatSync(manifestPath);
        carriesManifest = true;
      } catch {
        // Dangling link or plain file: nothing to restore through it.
      }
      if (carriesManifest) {
        throw new QuarantineError(
          `quarantine directory is not a real directory under ` +
            `${root}: ${dir}`,
        );
      }
      continue;
    }
    const dirCanonical = fs.realpathSync(dir);
    if (path.dirname(dirCanonical) !== rootCanonical) {
      throw new QuarantineError(
        `quarantine directory resolves outside the quarantine ` +
          `root: ${dir}`,
      );
    }
    if (!manifestIsPlainFile(manifestPath, dirCanonical)) continue;
    let raw: string;
    try {
      raw = fs.readFileSync(manifestPath, "utf8");
    } catch {
      continue;
    }
    let manifest: QuarantineManifestContents;
    try {
      manifest = JSON.parse(raw) as QuarantineManifestContents;
    } catch {
      throw new QuarantineError(
        `quarantine manifest is not valid JSON: ${manifestPath}`,
      );
    }
    // Everything restore later trusts is shape-checked here, so a
    // hand-edited or corrupt manifest fails as a QuarantineError
    // instead of a raw TypeError halfway through a restore. createdAt
    // in particular is sorted on below.
    const isDateString = (value: unknown): value is string =>
      typeof value === "string" && !Number.isNaN(Date.parse(value));
    if (
      typeof manifest !== "object" ||
      manifest === null ||
      Array.isArray(manifest) ||
      manifest.version !== 1 ||
      !Array.isArray(manifest.entries) ||
      !isDateString(manifest.createdAt) ||
      (manifest.restoredAt !== undefined &&
        !isDateString(manifest.restoredAt))
    ) {
      throw new QuarantineError(
        `quarantine manifest has an unexpected shape: ${manifestPath}`,
      );
    }
    for (const entry of manifest.entries) {
      if (
        typeof entry?.name !== "string" ||
        typeof entry?.from !== "string" ||
        typeof entry?.to !== "string" ||
        (entry.locations !== undefined &&
          (!Array.isArray(entry.locations) ||
            entry.locations.some((loc) => typeof loc !== "string"))) ||
        (entry.links !== undefined &&
          (!Array.isArray(entry.links) ||
            entry.links.some(
              (link) =>
                typeof link !== "object" ||
                link === null ||
                typeof link.path !== "string" ||
                typeof link.target !== "string",
            )))
      ) {
        throw new QuarantineError(
          `quarantine manifest has a malformed entry: ${manifestPath}`,
        );
      }
      // Manifests written before links were recorded still restore.
      entry.locations ??= [entry.from];
      entry.links ??= [];
      // A link-only entry is only the links it recorded: no links
      // (or a `to` claiming a moved copy) is a malformed entry, not
      // a restore that silently does nothing and marks itself done.
      if (
        entry.linkOnly !== undefined &&
        (entry.linkOnly !== true || entry.to !== "" || entry.links.length === 0)
      ) {
        throw new QuarantineError(
          `quarantine manifest has a malformed entry: ${manifestPath}`,
        );
      }
    }
    if (manifest.restoredAt === undefined) {
      found.push({ dir, dirCanonical, rootCanonical, manifestPath, manifest });
    }
  }
}

// Restore the most recent quarantine. Returns undefined when there is
// nothing to restore. Refuses to overwrite anything that has appeared
// at a skill's original location since quarantine: the quarantined
// copy stays where it is and the manifest stays unrestored, so the
// user can clear the way and run restore again. Entries already back
// in place (an earlier restore got partway) are skipped, which makes
// a retry finish the job instead of failing on its own work.
export function restoreQuarantine(
  options: { home?: string; now?: Date } = {},
): RestoreResult | undefined {
  if (options.home !== undefined) nonEmptyPath(options.home, "home");
  const home = resolveHome(nonEmptyPath(options.home ?? os.homedir(), "home"));
  const latest = latestManifest(home);
  if (latest === undefined) return undefined;
  const { dir, dirCanonical, manifestPath, manifest } = latest;

  // Validate the whole manifest before moving anything, so a tampered
  // entry cannot get earlier entries restored and then strand the run.
  // dirCanonical is already verified as a direct child of the
  // verified quarantine root, so containment against either cannot
  // be redirected by a symlinked root or run directory.
  const quarantineReal = dirCanonical;
  // Both state trees are off-limits as restore destinations, not
  // just the one this run came from. Canonicalized so a symlinked
  // legacy tree is compared by where it points; the tree this run
  // came from is already verified real, so it is its own canonical.
  const ownCanonicals = stateDirs(home).map(
    (dir) => canonicalPath(dir) ?? dir,
  );

  // Pass 1: every entry's two ends. Canonical paths throughout, so
  // duplicates spelled through alias directories or "." segments are
  // still duplicates. Pairwise overlap, not just equality: nested
  // original locations (or nested quarantined copies) restore the
  // first entry and strand the second -- moving the outer copy
  // carries the inner one with it, or the inner one's return
  // blocks the outer one's. Original locations are also checked
  // against the whole quarantine root, not just this run: a `from`
  // inside another run would "restore" the skill back into
  // quarantine and mark it done, and a `from` at or above the root
  // would move a quarantined copy onto the quarantine tree itself.
  // That root disjointness also keeps every `from` clear of every
  // entry's `to`, which lives under the root.
  const checked: Array<{
    entry: QuarantinedSkill;
    fromCanonical: string;
    // Undefined for a link-only entry: nothing was moved in, so
    // there is no quarantined copy to check or move back.
    toCanonical: string | undefined;
  }> = [];
  for (const entry of manifest.entries) {
    // Only ever move things back out of this quarantine directory,
    // whatever a hand-edited manifest claims. The lexical check is not
    // enough: entry.to can reach outside through a symlink planted in
    // the quarantine directory, so the resolved path has to stay
    // inside the resolved quarantine directory too. A dangling
    // symlink at or above entry.to resolves nowhere and is refused
    // the same way. A link-only entry moved nothing in and its `to`
    // was already shape-checked empty, so it has no copy to check.
    let toCanonical: string | undefined;
    if (!entry.linkOnly) {
      toCanonical = canonicalPath(entry.to);
      const toStat = lstatIfPresent(entry.to);
      if (
        !isUnder(path.resolve(entry.to), path.resolve(dir)) ||
        toCanonical === undefined ||
        !isUnder(toCanonical, quarantineReal) ||
        // What quarantine moved in was a real directory; a symlink or
        // file sitting there now is not it, wherever it points.
        (toStat !== undefined && !toStat.isDirectory())
      ) {
        throw new QuarantineError(
          `manifest entry for "${entry.name}" points outside its quarantine ` +
            `directory: ${entry.to}`,
        );
      }
    }
    // The original location has to resolve somewhere usable, outside
    // quarantine itself (quarantine never moves a skill out of its
    // own tree). Canonicalize the parent only, not the location
    // itself: a dangling symlink sitting at the location is occupancy
    // for the preflight below to refuse, not an unusable path, and
    // resolving through a link there would name its target instead
    // of the location. An undefined parent canonical path means a
    // dangling symlink sits in the parent chain; recreating
    // directories through that would fail raw, possibly after
    // earlier entries already moved.
    const fromParentCanonical = canonicalPath(path.dirname(entry.from));
    const fromCanonical =
      fromParentCanonical === undefined
        ? undefined
        : path.join(fromParentCanonical, path.basename(entry.from));
    if (
      !path.isAbsolute(entry.from) ||
      path.dirname(entry.from) === entry.from ||
      fromCanonical === undefined ||
      ownCanonicals.some((dir) => overlaps(fromCanonical, dir))
    ) {
      throw new QuarantineError(
        `manifest entry for "${entry.name}" has no usable original ` +
          `location: ${entry.from}`,
      );
    }
    for (const other of checked) {
      if (
        toCanonical !== undefined &&
        other.toCanonical !== undefined &&
        overlaps(toCanonical, other.toCanonical)
      ) {
        throw new QuarantineError(
          `manifest entries claim overlapping quarantined copies: ` +
            `${other.entry.to} and ${entry.to}`,
        );
      }
      // Original locations only have to be disjoint when both
      // entries move a directory back to them; a link-only target
      // never left, so it may nest with another link-only target,
      // matching what planning allowed.
      if (
        !entry.linkOnly &&
        !other.entry.linkOnly &&
        overlaps(fromCanonical, other.fromCanonical)
      ) {
        throw new QuarantineError(
          `manifest entries claim overlapping original locations: ` +
            `${other.entry.from} and ${entry.from}`,
        );
      }
    }
    checked.push({ entry, fromCanonical, toCanonical });
  }

  // Pass 2: recorded links are recreated verbatim, so each one has to
  // be a link back to its own skill's original location -- anything
  // else is a manifest asking restore to plant an arbitrary symlink.
  // The target is compared after resolving symlinked parents on both
  // sides, so a link written through an alias directory still counts
  // as pointing at the skill. The link's own location is checked
  // against every entry's original location, not just its own: a
  // link planted inside (or on top of, or above) another skill's
  // directory would be created in the middle of that skill's
  // restore, or block it. The link's location is likewise checked
  // against both state trees, not just this run, so no
  // symlink is planted anywhere in our own tree. An
  // undefined link canonical path means a dangling symlink in the
  // link's parent chain, which resolves nowhere and is refused
  // rather than skipped past the checks.
  const linkCanonicals = new Set<string>();
  for (const { entry, fromCanonical } of checked) {
    for (const link of entry.links) {
      const targetCanonical = canonicalPath(
        path.resolve(path.dirname(link.path), link.target),
      );
      // Canonicalize the link's parent only, not the link itself: on
      // a retry after a partial restore the link may already be back,
      // and resolving through it would make its own location look
      // like the skill directory.
      const linkParentCanonical = canonicalPath(path.dirname(link.path));
      const linkCanonical =
        linkParentCanonical === undefined
          ? undefined
          : path.join(linkParentCanonical, path.basename(link.path));
      if (
        !path.isAbsolute(link.path) ||
        path.dirname(link.path) === link.path ||
        linkCanonical === undefined ||
        ownCanonicals.some((dir) => overlaps(linkCanonical, dir)) ||
        checked.some(({ fromCanonical: otherFrom }) =>
          overlaps(linkCanonical, otherFrom),
        ) ||
        [...linkCanonicals].some((otherLink) =>
          overlaps(linkCanonical, otherLink),
        ) ||
        targetCanonical === undefined ||
        targetCanonical !== fromCanonical
      ) {
        throw new QuarantineError(
          `manifest entry for "${entry.name}" has a link that does not ` +
            `point back at its original location: ${link.path} -> ` +
            `${link.target}`,
        );
      }
      linkCanonicals.add(linkCanonical);
    }
  }

  // Pass 3: occupancy, still before anything moves. Every moved
  // entry must be in exactly one of its two places, and every link
  // path must be absent or already hold the exact recorded link --
  // a file sitting where a later entry's link belongs must not be
  // discovered after earlier entries have already been restored. A
  // link-only target was never moved, so its presence (or absence,
  // if it has since been deleted by whoever owns it) is not
  // occupancy to refuse on; recreating the recorded link is the
  // whole restore either way.
  for (const entry of manifest.entries) {
    const quarantinedThere =
      !entry.linkOnly && lstatIfPresent(entry.to) !== undefined;
    const originalThere = lstatIfPresent(entry.from) !== undefined;
    if (!entry.linkOnly && !quarantinedThere && !originalThere) {
      throw new QuarantineError(
        `"${entry.name}" is neither in quarantine (${entry.to}) nor at ` +
          `its original location (${entry.from}); leaving the manifest ` +
          "unrestored so nothing is lost track of",
      );
    }
    if (quarantinedThere && originalThere) {
      throw new QuarantineError(
        `cannot restore "${entry.name}": ${entry.from} exists again. ` +
          `The quarantined copy is untouched at ${entry.to}; move the ` +
          "new one aside and run restore again",
      );
    }
    for (const link of entry.links) {
      const stat = lstatIfPresent(link.path);
      if (
        stat !== undefined &&
        (!stat.isSymbolicLink() ||
          fs.readlinkSync(link.path) !== link.target)
      ) {
        throw new QuarantineError(
          `cannot recreate the link for "${entry.name}" at ${link.path}: ` +
            "something else is there now",
        );
      }
    }
  }

  const restored: QuarantinedSkill[] = [];
  for (const entry of manifest.entries) {
    if (entry.linkOnly) {
      // Nothing to move back; the links below are the restore.
      restored.push(entry);
    } else {
    // lstat-based: a dangling symlink at either end still occupies
    // the path. At the original location that means the overwrite
    // refusal below, not a rename onto the link.
    const quarantinedThere = lstatIfPresent(entry.to) !== undefined;
    const originalThere = lstatIfPresent(entry.from) !== undefined;
    if (!quarantinedThere && originalThere) {
      // Never moved, or already restored by an earlier partial run.
      restored.push(entry);
    } else if (!quarantinedThere) {
      throw new QuarantineError(
        `"${entry.name}" is neither in quarantine (${entry.to}) nor at ` +
          `its original location (${entry.from}); leaving the manifest ` +
          "unrestored so nothing is lost track of",
      );
    } else if (originalThere) {
      throw new QuarantineError(
        `cannot restore "${entry.name}": ${entry.from} exists again. ` +
          `The quarantined copy is untouched at ${entry.to}; move the ` +
          "new one aside and run restore again",
      );
    } else {
      fs.mkdirSync(path.dirname(entry.from), { recursive: true });
      moveDir(entry.to, entry.from);
      restored.push(entry);
    }
    }

    for (const link of entry.links ?? []) {
      const stat = lstatIfPresent(link.path);
      if (stat === undefined) {
        fs.mkdirSync(path.dirname(link.path), { recursive: true });
        fs.symlinkSync(link.target, link.path);
      } else if (
        !stat.isSymbolicLink() ||
        fs.readlinkSync(link.path) !== link.target
      ) {
        throw new QuarantineError(
          `cannot recreate the link for "${entry.name}" at ${link.path}: ` +
            "something else is there now",
        );
      }
    }
  }

  manifest.restoredAt = (options.now ?? new Date()).toISOString();
  // Re-check before writing: if the manifest was swapped for a
  // symlink since it was read, refuse rather than write the restored
  // record through it to wherever it points. A manifest that simply
  // vanished is recreated as a plain file in the verified directory.
  manifestIsPlainFile(manifestPath, dirCanonical);
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  return { entries: restored, quarantineDir: dir, manifestPath };
}
