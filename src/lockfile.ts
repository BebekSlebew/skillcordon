// Lockfile write/verify: pin each skill's content hash so a later verify
// can report what was added, removed, or changed since the lock.
//
// Hashing rules (version 1 lockfiles):
// - A skill's identity is its name; integrity is its content hash. Moving
//   a skill to another directory without touching its files is not drift.
// - The top-level skill directory itself may be a symlink (the skills CLI
//   links one real copy into each agent folder), so it is resolved first.
// - Symlinks *inside* the skill are never followed, whether they point
//   inside or outside the skill. The link itself is hashed (its target
//   string), so retargeting a link counts as a change and hashing can
//   never read files outside the skill directory. There are no cycles
//   to guard against for the same reason.
// - Regular files are hashed over their bytes plus whether any execute
//   bit is set, so a script quietly becoming executable is drift too.
//   A file that cannot be opened (permissions) is hashed as a marker
//   over its size and execute bit instead of failing the whole hash:
//   the audit reports it as not fully checked, and the marker still
//   moves when the file changes size, becomes executable, or becomes
//   readable again. Its contents are not pinned while it is
//   unreadable; the marker only says something of that size is there.
// - Anything else (fifo, socket, device) is hashed as a marker entry
//   rather than opened. Empty directories contribute nothing.
// - The lockfile itself is excluded when it lives inside a skill
//   directory; otherwise writing it would invalidate its own hash.

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { LEGACY_LOCKFILE_NAME, LOCKFILE_NAME, TOOL_NAME } from "./config";
import type {
  DeclaredSource,
  LockEntry,
  LockFileEntry,
  Lockfile,
  SkillRecord,
  VerifyResult,
} from "./types";

// Inventory hands over SkillRecords; plain directory paths are accepted
// too (name = basename) so callers without inventory can still lock.
export type LockableSkill = SkillRecord | string;

// types.ts LockEntry has no room for the declared source yet, so the
// written form extends it. Extra field is omitted when unknown.
export interface LockedSkill extends LockEntry {
  declaredSource?: DeclaredSource;
}

export interface LockfileContents extends Omit<Lockfile, "skills"> {
  skills: LockedSkill[];
}

export class LockfileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LockfileError";
  }
}

export interface SkillHash {
  contentHash: string;
  files: LockFileEntry[];
}

function sha256Hex(parts: (string | Buffer)[]): string {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
}

function isPermissionError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return code === "EACCES" || code === "EPERM";
}

// Marker hash for a file whose contents cannot be read. Size and
// the execute bit are in it when stat could see them, so growing
// the file or chmod +x-ing it while unreadable still counts as
// drift, and so does it becoming readable (the real content hash
// never equals a marker). What it cannot do is pin the contents:
// two different payloads of the same size hash the same until the
// file can be opened again.
function unreadableMarker(
  size: number | undefined,
  executable: boolean | undefined,
): string {
  return sha256Hex([
    `unreadable\0${size ?? "?"}\0${
      executable === undefined ? "?" : executable ? "x" : "-"
    }`,
  ]);
}

function hashRegularFile(
  file: string,
  size: number,
  executable: boolean,
): string {
  const hash = createHash("sha256");
  hash.update(`file\0${executable ? "x" : "-"}\0`);
  let fd: number;
  try {
    fd = fs.openSync(file, "r");
  } catch (err) {
    if (isPermissionError(err)) return unreadableMarker(size, executable);
    throw err;
  }
  try {
    const buffer = Buffer.alloc(64 * 1024);
    let read: number;
    while ((read = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0) {
      hash.update(buffer.subarray(0, read));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

// Resolve a path for exclusion comparison even if the file does not
// exist yet (first lock write): realpath the parent, keep the basename.
function normalizePath(p: string): string {
  const resolved = path.resolve(p);
  try {
    return fs.realpathSync(resolved);
  } catch {
    try {
      return path.join(fs.realpathSync(path.dirname(resolved)), path.basename(resolved));
    } catch {
      return resolved;
    }
  }
}

function collectFiles(
  root: string,
  dir: string,
  excluded: Set<string>,
  out: LockFileEntry[],
): void {
  const entries = fs
    .readdirSync(dir, { withFileTypes: true })
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (excluded.has(normalizePath(full))) continue;
    const rel = path.relative(root, full).split(path.sep).join("/");
    if (entry.isSymbolicLink()) {
      out.push({ path: rel, hash: sha256Hex([`symlink\0${fs.readlinkSync(full)}`]) });
    } else if (entry.isDirectory()) {
      collectFiles(root, full, excluded, out);
    } else if (entry.isFile()) {
      let stat: fs.Stats;
      try {
        stat = fs.lstatSync(full);
      } catch (err) {
        // The folder can be listed but not searched: the file is
        // there, and that is all the hash can honestly say.
        if (!isPermissionError(err)) throw err;
        out.push({ path: rel, hash: unreadableMarker(undefined, undefined) });
        continue;
      }
      const executable = (stat.mode & 0o111) !== 0;
      out.push({
        path: rel,
        hash: hashRegularFile(full, stat.size, executable),
      });
    } else {
      out.push({ path: rel, hash: sha256Hex(["special\0"]) });
    }
  }
}

// Content hash of one skill directory: sha256 over the sorted relative
// paths and per-file hashes, so the result does not depend on the order
// the filesystem happens to list files in. `excludePaths` are files to
// leave out (the lockfile, when it sits inside the skill).
export function hashSkillDir(dir: string, excludePaths: string[] = []): SkillHash {
  let root: string;
  try {
    root = fs.realpathSync(dir);
  } catch {
    throw new LockfileError(`skill directory not found: ${dir}`);
  }
  if (!fs.statSync(root).isDirectory()) {
    throw new LockfileError(`skill path is not a directory: ${dir}`);
  }
  const excluded = new Set(excludePaths.map(normalizePath));
  const files: LockFileEntry[] = [];
  collectFiles(root, root, excluded, files);
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  const hash = createHash("sha256");
  for (const file of files) {
    hash.update(`${file.path}\0${file.hash}\n`);
  }
  return { contentHash: hash.digest("hex"), files };
}

interface NormalizedSkill {
  name: string;
  dir: string;
  declaredSource?: DeclaredSource;
}

// Skill names in error messages go through JSON.stringify, here and
// in readLockfile below. A name comes from a file on disk and can
// contain newlines; quoted raw, it could put a forged line at the
// start of a CI log line, where "::error::..." reads as a workflow
// command. JSON.stringify escapes the newline instead.
function normalizeSkills(skills: LockableSkill[]): NormalizedSkill[] {
  const seen = new Set<string>();
  return skills.map((skill) => {
    const normalized: NormalizedSkill =
      typeof skill === "string"
        ? { name: path.basename(path.resolve(skill)), dir: skill }
        : {
            name: skill.name,
            // realDir is stable across agent-folder symlinks; dir is not.
            dir: skill.realDir || skill.dir,
            declaredSource: skill.declaredSource,
          };
    if (seen.has(normalized.name)) {
      throw new LockfileError(
        `duplicate skill name ${JSON.stringify(normalized.name)}: names must be unique to lock or verify`,
      );
    }
    seen.add(normalized.name);
    return normalized;
  });
}

function lockSkills(skills: LockableSkill[], lockPath: string): LockedSkill[] {
  return normalizeSkills(skills)
    .map((skill) => {
      let hashed: SkillHash;
      try {
        // Exclude both lockfile names in the target directory, so a
        // legacy lockfile inside a skill cannot invalidate the new
        // lock being written beside it (or vice versa).
        hashed = hashSkillDir(skill.dir, [
          lockPath,
          path.join(path.dirname(lockPath), LOCKFILE_NAME),
          path.join(path.dirname(lockPath), LEGACY_LOCKFILE_NAME),
        ]);
      } catch (err) {
        if (err instanceof LockfileError) {
          throw new LockfileError(`skill ${JSON.stringify(skill.name)}: ${err.message}`);
        }
        throw err;
      }
      const entry: LockedSkill = {
        name: skill.name,
        dir: path.resolve(skill.dir),
        contentHash: hashed.contentHash,
        files: hashed.files,
      };
      if (skill.declaredSource) entry.declaredSource = skill.declaredSource;
      return entry;
    })
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

// Write the lockfile (wherever lockPath points) atomically:
// a crash mid-write must not leave a half-written lockfile behind.
export function writeLockfile(skills: LockableSkill[], lockPath: string): LockfileContents {
  const contents: LockfileContents = {
    version: 1,
    generatedAt: new Date().toISOString(),
    skills: lockSkills(skills, lockPath),
  };
  const resolved = path.resolve(lockPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const tmp = `${resolved}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, `${JSON.stringify(contents, null, 2)}\n`, "utf8");
  fs.renameSync(tmp, resolved);
  return contents;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function corrupt(lockPath: string, detail: string): LockfileError {
  return new LockfileError(`lockfile is corrupt: ${lockPath} (${detail})`);
}

export function readLockfile(lockPath: string): LockfileContents {
  let raw: string;
  try {
    raw = fs.readFileSync(lockPath, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      throw new LockfileError(
        `lockfile not found: ${lockPath} (run "${TOOL_NAME} lock" first)`,
      );
    }
    throw err;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw corrupt(lockPath, `not valid JSON: ${(err as Error).message}`);
  }
  if (!isRecord(parsed)) throw corrupt(lockPath, "top level is not an object");
  if (parsed.version !== 1) {
    throw corrupt(lockPath, `unsupported version ${JSON.stringify(parsed.version)}`);
  }
  if (typeof parsed.generatedAt !== "string") {
    throw corrupt(lockPath, "generatedAt is missing");
  }
  if (!Array.isArray(parsed.skills)) throw corrupt(lockPath, "skills is not an array");

  const names = new Set<string>();
  for (const skill of parsed.skills) {
    if (!isRecord(skill)) throw corrupt(lockPath, "a skill entry is not an object");
    for (const field of ["name", "dir", "contentHash"] as const) {
      if (typeof skill[field] !== "string" || skill[field] === "") {
        throw corrupt(lockPath, `skill entry is missing ${field}`);
      }
    }
    if (names.has(skill.name as string)) {
      throw corrupt(lockPath, `duplicate skill name ${JSON.stringify(skill.name)}`);
    }
    names.add(skill.name as string);
    if (!Array.isArray(skill.files)) {
      throw corrupt(lockPath, `skill ${JSON.stringify(skill.name)} has no files list`);
    }
    for (const file of skill.files) {
      if (
        !isRecord(file) ||
        typeof file.path !== "string" ||
        typeof file.hash !== "string"
      ) {
        throw corrupt(lockPath, `skill ${JSON.stringify(skill.name)} has a malformed file entry`);
      }
    }
    if (
      skill.declaredSource !== undefined &&
      (!isRecord(skill.declaredSource) ||
        typeof skill.declaredSource.source !== "string")
    ) {
      throw corrupt(lockPath, `skill ${JSON.stringify(skill.name)} has a malformed declaredSource`);
    }
  }
  return parsed as unknown as LockfileContents;
}

// Compare the skills as they are now against the lockfile. Names only in
// the current set are added, names only in the lockfile are removed, and
// a name in both whose content hash moved is changed. A locked skill
// whose directory has vanished simply will not be in the current set
// (inventory only finds what exists), so it reports as removed; passing
// a stale record for a deleted directory is an error instead.
export function verifyLockfile(skills: LockableSkill[], lockPath: string): VerifyResult {
  const locked = readLockfile(lockPath);
  const current = lockSkills(skills, lockPath);

  const lockedByName = new Map(locked.skills.map((s) => [s.name, s.contentHash]));
  const currentByName = new Map(current.map((s) => [s.name, s.contentHash]));

  const result: VerifyResult = { added: [], removed: [], changed: [], unchanged: [] };
  for (const [name, hash] of currentByName) {
    const lockedHash = lockedByName.get(name);
    if (lockedHash === undefined) result.added.push(name);
    else if (lockedHash !== hash) result.changed.push(name);
    else result.unchanged.push(name);
  }
  for (const name of lockedByName.keys()) {
    if (!currentByName.has(name)) result.removed.push(name);
  }
  for (const list of Object.values(result)) list.sort();
  return result;
}
