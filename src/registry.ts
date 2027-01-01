import fs from "node:fs";
import path from "node:path";

import registryData from "./registry.json";
import type { Finding, RegistryEntry, Severity, SkillRecord } from "./types";

// Provenance checks against a small registry of well-known skills, plus
// content heuristics for the tricks fake skills use. Everything here is
// local and read-only: no network, no verdict stronger than the evidence.
// A clean result means "nothing matched", never "this skill is fine".

export const REGISTRY: RegistryEntry[] = registryData.entries as RegistryEntry[];

// One file inside a skill folder. `path` is relative to the skill dir so
// reports read the same on every machine.
export interface SkillFile {
  path: string;
  content: string;
  // The file contains binary data and `content` is its readable
  // text decoded as UTF-8, replacement characters and all. Snippets
  // from such a file get their control characters escaped; snippets
  // from plain text files stay raw in --json/--sarif, as before.
  binaryHeaded?: boolean;
}

// A text file too large for the pattern scan. It is reported rather
// than read: scanning it in chunks would mean running the pattern
// regexes over unbounded lines, and a payload parked past the cap
// must not audit as if the file had been checked.
export interface OversizedSkillFile {
  path: string;
  size: number;
}

// A script/reference-like file that contains binary data (a NUL
// byte). Small ones still have their readable text pattern-scanned
// via `files`, but the binary part was not checked; oversized ones
// were not read at all. Either way it is reported rather than
// skipped: one NUL near the head used to exempt a run.sh from the
// scan at any size, payload and all.
export interface BinarySkillFile {
  path: string;
  size: number;
  // Offset of the first NUL byte found. For oversized files only
  // the head is peeked at, so this is a head offset, not proof
  // about the rest of the file.
  nulOffset: number;
  oversized: boolean;
}

// A regular file the scan could not open at all (mode 000, owned
// by someone else, ...). Reported whatever its name says: the
// binary-asset exemption rests on seeing binary data in the file,
// and an unreadable diagram.png has not shown any. `size` is
// missing when even stat failed, which happens when the folder
// can be listed but not searched.
export interface UnreadableSkillFile {
  path: string;
  size?: number;
  // The errno-style code the open/stat failed with, e.g. "EACCES".
  code: string;
}

// A symlink inside a skill folder whose contents the scan did not
// look at: it points outside the folder (reading it would mean
// opening files the skill does not contain, and the lockfile hash
// covers only the link, so that target can change unnoticed), its
// target is missing or loops, it points at something that is not a
// regular file, it points at a folder the walk skips, or its target
// could not be read at all. The hash-drift point is specific to
// outside targets: a target inside the folder is hashed under its
// own name, so changing it does show as drift. Reported rather
// than silently passed over, like an oversized file.
export interface UnscannedSymlink {
  path: string;
  // The target exactly as written in the link.
  target: string;
  reason:
    | "outside"
    | "dangling"
    | "not-a-file"
    | "skipped-folder"
    | "unreadable";
}

export interface SkillDirContents {
  files: SkillFile[];
  oversized: OversizedSkillFile[];
  binary: BinarySkillFile[];
  unreadable: UnreadableSkillFile[];
  unscannedSymlinks: UnscannedSymlink[];
  // Regular files the walk reached after the file budget was spent.
  // They were counted, not opened, so nothing is known about their
  // contents; `firstUnseenFile` names where the cutoff fell.
  unseenFiles: number;
  firstUnseenFile?: string;
}

// Per-file cap for the content scan. Anything bigger is not read into
// memory; text files over the cap come back in `oversized` so the
// audit can say they were not fully checked.
export const MAX_SCANNED_FILE_BYTES = 1024 * 1024;
// Per-skill cap on files the content scan reads. Oversized text
// files, unchecked binary script/reference files, unreadable
// files, and flagged symlinks spend from it too, so a folder
// stuffed with any of them
// cannot produce unbounded findings; binary assets, which the
// scan skips at any size, do not. Anything past the budget comes
// back counted in `unseenFiles` so the audit can say the skill
// was not fully checked, instead of the rest of the folder
// vanishing silently.
export const MAX_SCANNED_FILES = 500;
const SKIP_DIRS = new Set([".git", "node_modules", "__pycache__"]);
// How much of an oversized file to peek at before deciding whether it
// is text the scan would have read, or binary data it would have
// skipped at any size.
const OVERSIZED_PEEK_BYTES = 64 * 1024;

// Which files the pattern scan is expected to be able to read.
// Script, code, doc, and config extensions, plus the usual
// extensionless build/config filenames. Runnable-code extensions
// count too: a bundled .wasm or .so is code the scan cannot read,
// which is exactly what the not-fully-checked finding is for. The
// executable bit counts whatever the name says, so an extensionless
// helper script is covered. Anything not listed here and not a
// known binary asset is left alone when binary: skills bundle data
// files in formats nobody can enumerate, and flagging every one
// would bury the findings that matter.
const TEXT_LIKE_EXTENSIONS = new Set([
  // scripts and code
  "sh", "bash", "zsh", "fish", "ksh", "mksh", "csh", "tcsh", "ps1",
  "psm1", "psd1", "bat", "cmd", "js", "mjs", "cjs", "jsx", "ts",
  "mts", "cts", "tsx", "py", "pyw", "pyi", "rb", "rake", "gemspec",
  "pl", "pm", "php", "lua", "r", "jl", "go", "rs", "java", "kt",
  "kts", "scala", "sc", "groovy", "gradle", "swift", "m", "mm", "c",
  "h", "cc", "cpp", "cxx", "hpp", "hh", "cs", "fs", "fsx", "vb",
  "vbs", "sql", "graphql", "gql", "proto", "ex", "exs", "erl", "hrl",
  "hs", "lhs", "ml", "mli", "clj", "cljs", "edn", "dart", "vue",
  "svelte", "astro", "ipynb", "sol", "zig", "nim", "cr", "pas",
  "f90", "asm", "s", "lisp", "el", "scm", "rkt", "awk", "sed", "tcl",
  "vim", "wasm", "exe", "dll", "so", "dylib", "com", "class", "pyc",
  // docs, config, and other text a skill tells the agent to read
  "md", "markdown", "mdx", "txt", "text", "rst", "adoc", "asciidoc",
  "tex", "org", "wiki", "csv", "tsv", "json", "jsonc", "json5",
  "yaml", "yml", "toml", "ini", "cfg", "conf", "config",
  "properties", "env", "xml", "xhtml", "html", "htm", "css", "scss",
  "sass", "less", "styl", "svg", "lock", "diff", "patch", "gitignore",
  "gitattributes", "editorconfig", "npmrc", "nvmrc", "babelrc",
  "eslintrc", "prettierrc",
]);
const TEXT_LIKE_FILENAMES = new Set([
  "dockerfile", "makefile", "gnumakefile", "jenkinsfile", "procfile",
  "gemfile", "rakefile", "brewfile", "vagrantfile", "justfile",
  "taskfile", "license", "licence", "copying", "notice", "authors",
  "changelog", "readme",
]);
// Binary assets skills legitimately bundle. These were never going
// to be pattern-scanned, so binary content in one is not a finding
// at any size -- unless the file is also marked executable, which
// no image or font needs to be.
const BINARY_ASSET_EXTENSIONS = new Set([
  // images
  "png", "jpg", "jpeg", "jpe", "gif", "webp", "avif", "bmp", "dib",
  "ico", "icns", "cur", "tif", "tiff", "heic", "heif", "jxl", "jp2",
  // fonts
  "woff", "woff2", "ttf", "otf", "eot", "fon",
  // documents and archives
  "pdf", "zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar", "zst",
  "lz4", "cab", "iso", "img", "dmg", "doc", "docx", "xls", "xlsx",
  "ppt", "pptx", "odt", "ods", "odp", "epub", "mobi", "azw", "azw3",
  "chm", "psd",
  // audio and video
  "mp3", "wav", "wave", "ogg", "oga", "flac", "m4a", "aac", "opus",
  "aif", "aiff", "mid", "midi", "wma", "mp4", "mov", "avi", "mkv",
  "webm", "m4v", "mpg", "mpeg", "wmv", "flv", "3gp",
]);

type FileClass = "text-like" | "binary-asset" | "unknown";

function classifyFile(relPath: string, mode: number): FileClass {
  // The executable bit wins over the name: a chmod +x diagram.png
  // is a runnable file wearing an asset's name.
  if (mode & 0o111) return "text-like";
  const base = path.basename(relPath).toLowerCase();
  if (TEXT_LIKE_FILENAMES.has(base)) return "text-like";
  // ".env" and friends: the whole name is the extension. For other
  // names only the last extension counts, so "archive.tar.gz" is an
  // archive and "run.sh.txt" is a text file.
  const dot = base.lastIndexOf(".");
  const ext = dot > 0 ? base.slice(dot + 1) : dot === 0 ? base.slice(1) : "";
  if (TEXT_LIKE_EXTENSIONS.has(ext)) return "text-like";
  if (BINARY_ASSET_EXTENSIONS.has(ext)) return "binary-asset";
  return "unknown";
}

function errorCode(err: unknown): string {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && code !== "" ? code : "unknown error";
}

// A file that vanished mid-audit is gone for the agent too, so
// there is nothing left to report on. Any other failure to open
// it means the contents went unchecked, which is a finding.
function vanished(code: string): boolean {
  return code === "ENOENT" || code === "ENOTDIR";
}

// Offset of the first NUL byte in the head of the file, -1 when the
// head is plain text, or the error code when the file cannot be
// opened. Skills legitimately bundle big images, PDFs, and fonts;
// those were never going to be pattern-scanned, so their size
// alone is not a finding. A text head means the size is the only
// reason the file went unchecked.
function peekNulOffset(full: string): number | string {
  try {
    const fd = fs.openSync(full, "r");
    try {
      const head = Buffer.alloc(OVERSIZED_PEEK_BYTES);
      let read = 0;
      while (read < head.length) {
        const n = fs.readSync(fd, head, read, head.length - read, read);
        if (n === 0) break;
        read += n;
      }
      return head.subarray(0, read).indexOf(0);
    } finally {
      fs.closeSync(fd);
    }
  } catch (err) {
    return errorCode(err);
  }
}

// Read a skill folder into memory for scanning. VCS/dependency
// folders are skipped. A symlink whose target is a file inside the
// folder is scanned under the link's name (that is the name the
// agent reads it by, and it closes the hole where a link into a
// skipped folder hid a payload); a symlink pointing anywhere else
// is not followed, but is listed in `unscannedSymlinks` instead of
// vanishing, because a payload behind it used to audit clean. The
// same goes for a link whose target cannot be read: unchecked is
// unchecked, whatever the reason.
// Binary assets are skipped at any size, but a script/reference-like
// file containing binary data is not: small ones are scanned for
// their readable text and listed in `binary`, oversized ones are
// listed there unread. Oversized text files are likewise listed in
// `oversized`, and a regular file that cannot be opened at all is
// listed in `unreadable`, instead of vanishing: silently skipping
// any of them would let a payload audit clean. The same goes for
// files past the MAX_SCANNED_FILES budget: the walk keeps going
// far enough to count them (without opening them, so the budget
// still bounds what gets read), and they come back in
// `unseenFiles` instead of auditing as if the folder ended there.
export function readSkillFiles(dir: string): SkillDirContents {
  const files: SkillFile[] = [];
  const oversized: OversizedSkillFile[] = [];
  const binary: BinarySkillFile[] = [];
  const unreadable: UnreadableSkillFile[] = [];
  const unscannedSymlinks: UnscannedSymlink[] = [];
  let unseenFiles = 0;
  let firstUnseenFile: string | undefined;
  // Scanned, oversized, unchecked binary script/reference,
  // unreadable files, and flagged symlinks all spend from the same
  // budget, so a folder stuffed with any of them cannot produce
  // unbounded findings. A small binary file spends once even
  // though it lands in both `files` (its readable text) and
  // `binary` (the unchecked rest), hence a counter rather than a
  // sum of lengths. Binary assets spend nothing.
  let budgetUsed = 0;
  const budgetSpent = () => budgetUsed >= MAX_SCANNED_FILES;
  // Real paths already dealt with, so the same bytes reachable
  // under two names (a file and a symlink to it) are scanned once
  // and reported once, whichever name the walk reaches first. A
  // file that could not be read is not marked seen: a symlink to
  // it reached later still gets its chance to be flagged.
  const seenRealPaths = new Set<string>();
  // Targets already reported unreadable, under either name. A
  // regular file gets an unreadable-file finding and a link to it
  // an unscanned-symlink one, but the same bytes get one finding
  // and spend one budget slot however many names reach them;
  // `unreadableByRealPath` remembers the regular file's name so a
  // link reached later can take the finding over.
  const flaggedUnreadable = new Set<string>();
  const unreadableByRealPath = new Map<string, string>();

  let rootReal: string;
  try {
    rootReal = fs.realpathSync(dir);
  } catch {
    return {
      files,
      oversized,
      binary,
      unreadable,
      unscannedSymlinks,
      unseenFiles,
    };
  }

  function countUnseen(relPath: string): void {
    unseenFiles++;
    firstUnseenFile ??= relPath;
  }

  // The one file inventory reports on as the skill's instructions:
  // the first regular file of SKILL.md, then skill.md, matching
  // inventory's own lookup. Only that file is exempt from the
  // binary handling below, because a binary copy already gets a
  // malformed-skill finding there. When both names exist as
  // separate files, the second one is an ordinary reference file:
  // exempting it too would let a binary skill.md with a payload in
  // it audit clean next to a valid SKILL.md. Identity, not just
  // name, so on a case-insensitive filesystem the lone skill.md
  // (the same file inventory found as SKILL.md) stays exempt, and
  // so does a symlink alias of the reported file.
  let reportedSkillMd: fs.Stats | undefined;
  for (const name of ["SKILL.md", "skill.md"]) {
    try {
      const stat = fs.statSync(path.join(dir, name));
      if (stat.isFile()) {
        reportedSkillMd = stat;
        break;
      }
    } catch {
      // not there, or a dangling link; inventory moves on too
    }
  }

  // Record a file that could not be opened, unless it simply
  // vanished mid-audit. Spends budget like the other
  // not-fully-checked listings, so the findings stay bounded.
  function noteUnreadable(
    relPath: string,
    size: number | undefined,
    code: string,
    realPath: string,
  ): void {
    if (vanished(code) || flaggedUnreadable.has(realPath)) return;
    flaggedUnreadable.add(realPath);
    unreadableByRealPath.set(realPath, relPath);
    unreadable.push({
      path: relPath,
      ...(size !== undefined ? { size } : {}),
      code,
    });
    budgetUsed++;
  }

  // One regular file, budget permitting: scanned, listed as
  // oversized, binary, or unreadable, or skipped as a binary
  // asset. Returns false when the file could not be stat'ed or
  // read; a caller holding a symlink to it flags the link instead
  // of the target vanishing silently, while a regular file has
  // already been listed in `unreadable` here. `targetRelPath` is
  // the target's own name inside the folder, which differs from
  // `relPath` only for a symlink: either name being text-like
  // counts, so a binary run.sh cannot hide behind a diagram.png
  // link, or the other way round.
  function consider(
    full: string,
    relPath: string,
    realPath: string,
    targetRelPath: string,
    viaSymlink: boolean,
  ): boolean {
    let stat: fs.Stats;
    try {
      stat = fs.statSync(full);
    } catch (err) {
      // The folder could be listed but not searched, say: the
      // file is there and unchecked, size unknown.
      if (!viaSymlink) {
        noteUnreadable(relPath, undefined, errorCode(err), realPath);
      }
      return false;
    }
    const { size, mode } = stat;
    // The reported SKILL.md already gets its own malformed-skill
    // finding from inventory when binary; reporting it again here
    // would double up on the same bytes. A second, distinct
    // skill.md next to it, and nested SKILL.md files, are ordinary
    // reference files and keep the usual handling.
    const isReportedSkillMd =
      reportedSkillMd !== undefined &&
      stat.dev === reportedSkillMd.dev &&
      stat.ino === reportedSkillMd.ino;
    const fileClass: FileClass =
      classifyFile(relPath, mode) === "text-like" ||
      classifyFile(targetRelPath, mode) === "text-like"
        ? "text-like"
        : classifyFile(relPath, mode);
    if (size > MAX_SCANNED_FILE_BYTES) {
      const nulOffset = peekNulOffset(full);
      if (typeof nulOffset === "string") {
        // Cannot even peek at the head, so there is no telling
        // text from binary asset; unchecked either way.
        if (!viaSymlink) noteUnreadable(relPath, size, nulOffset, realPath);
        return false;
      }
      seenRealPaths.add(realPath);
      if (nulOffset < 0) {
        // Text head, whatever the name says: the size is the only
        // reason it went unchecked, even for a .png that is really
        // text in disguise.
        oversized.push({ path: relPath, size });
        budgetUsed++;
      } else if (fileClass === "text-like" && !isReportedSkillMd) {
        binary.push({ path: relPath, size, nulOffset, oversized: true });
        budgetUsed++;
      }
      // A binary-headed asset (or unrecognized binary file) over
      // the cap is skipped, as it would be at any size.
      return true;
    }
    let content: Buffer;
    try {
      content = fs.readFileSync(full);
    } catch (err) {
      if (!viaSymlink) noteUnreadable(relPath, size, errorCode(err), realPath);
      return false;
    }
    seenRealPaths.add(realPath);
    const nulOffset = content.indexOf(0);
    if (nulOffset >= 0 && (fileClass !== "text-like" || isReportedSkillMd)) {
      // Binary asset, unrecognized binary file, or the SKILL.md
      // inventory already reports on: not scanned, no budget spent.
      return true;
    }
    // Plain text, or a binary-headed script/reference file whose
    // readable text still gets pattern-scanned: a curl|sh parked
    // after a NUL byte is still a curl|sh. The binary part is
    // reported separately, since the scan cannot vouch for it.
    files.push({
      path: relPath,
      content: content.toString("utf8"),
      ...(nulOffset >= 0 ? { binaryHeaded: true } : {}),
    });
    budgetUsed++;
    if (nulOffset >= 0) {
      binary.push({ path: relPath, size, nulOffset, oversized: false });
    }
    return true;
  }

  function flagSymlink(
    full: string,
    relPath: string,
    reason: UnscannedSymlink["reason"],
  ): void {
    if (budgetSpent()) {
      countUnseen(relPath);
      return;
    }
    let target = "";
    try {
      target = fs.readlinkSync(full);
    } catch {
      // Vanished between listing and flagging; the path is still
      // worth naming.
    }
    unscannedSymlinks.push({ path: relPath, target, reason });
    budgetUsed++;
  }

  // A link whose in-folder target could not be read. One finding
  // per target: if the target was already reported under its own
  // name, the link takes that finding (and its budget slot) over,
  // so the report names the link the agent would follow; a second
  // link to the same target adds nothing.
  function flagUnreadableSymlink(
    full: string,
    relPath: string,
    realPath: string,
  ): void {
    const reported = unreadableByRealPath.get(realPath);
    if (reported !== undefined) {
      unreadableByRealPath.delete(realPath);
      const at = unreadable.findIndex((file) => file.path === reported);
      if (at >= 0) unreadable.splice(at, 1);
      let target = "";
      try {
        target = fs.readlinkSync(full);
      } catch {
        // Vanished between listing and flagging; the path is still
        // worth naming.
      }
      unscannedSymlinks.push({ path: relPath, target, reason: "unreadable" });
      return;
    }
    if (flaggedUnreadable.has(realPath)) return;
    flaggedUnreadable.add(realPath);
    flagSymlink(full, relPath, "unreadable");
  }

  // Is this resolved path the skill folder or inside it?
  function insideSkill(realPath: string): boolean {
    const rel = path.relative(rootReal, realPath);
    return (
      rel === "" ||
      (rel !== ".." &&
        !rel.startsWith(`..${path.sep}`) &&
        !path.isAbsolute(rel))
    );
  }

  // One file or symlink entry from the walk. Regular files sit
  // under real folders (the walk never descends a symlinked
  // folder), so their real path is the root plus the relative
  // path; only links need resolving.
  function handleEntry(full: string, relPath: string, isSymlink: boolean): void {
    if (!isSymlink) {
      const realPath = path.join(rootReal, ...relPath.split("/"));
      // Already scanned through a symlink that sorted earlier: the
      // bytes were checked, so this is not an unseen file even
      // when the budget is spent by now.
      if (seenRealPaths.has(realPath)) return;
      if (budgetSpent()) {
        // Counted, not opened. That includes any binary assets
        // back here: telling those apart from text would mean
        // reading past the budget the count exists to enforce.
        countUnseen(relPath);
      } else {
        consider(full, relPath, realPath, relPath, false);
      }
      return;
    }

    let realPath: string;
    let targetStat: fs.Stats;
    try {
      realPath = fs.realpathSync(full);
      targetStat = fs.statSync(full);
    } catch (err) {
      // Missing target or a loop is dangling; anything else (a
      // permission error on the way there, an over-long path, an
      // I/O error) means the target could not be read, and calling
      // it missing would send the reader looking for the wrong
      // problem. Either way there is nothing to scan today, and a
      // target that appears or becomes readable later would arrive
      // unchecked.
      const code = (err as NodeJS.ErrnoException).code;
      const dangling =
        code === "ENOENT" || code === "ENOTDIR" || code === "ELOOP";
      flagSymlink(full, relPath, dangling ? "dangling" : "unreadable");
      return;
    }
    if (seenRealPaths.has(realPath)) return;

    if (targetStat.isDirectory()) {
      if (!insideSkill(realPath)) {
        flagSymlink(full, relPath, "outside");
        return;
      }
      // A folder inside the skill is walked under its real name,
      // so the alias needs no finding of its own -- unless the
      // real folder is one the walk skips, in which case files
      // reached through the link are exactly as unchecked as
      // files outside.
      const rel = path.relative(rootReal, realPath);
      if (rel.split(path.sep).some((part) => SKIP_DIRS.has(part))) {
        flagSymlink(full, relPath, "skipped-folder");
      }
      return;
    }
    if (!insideSkill(realPath)) {
      // Not read: the audit only opens files the skill contains.
      flagSymlink(full, relPath, "outside");
      return;
    }
    if (!targetStat.isFile()) {
      flagSymlink(full, relPath, "not-a-file");
      return;
    }
    if (budgetSpent()) {
      countUnseen(relPath);
    } else {
      const targetRelPath = path
        .relative(rootReal, realPath)
        .split(path.sep)
        .join("/");
      if (!consider(full, relPath, realPath, targetRelPath, true)) {
        // Target inside the folder but unreadable (permissions,
        // I/O error, vanished mid-audit): flag the link once per
        // target rather than letting it audit as if checked.
        flagUnreadableSymlink(full, relPath, realPath);
      }
    }
  }

  // SKILL.md is the file the agent actually follows, so it is read
  // first and can never be the one the budget cuts off, however
  // the rest of the folder sorts. A symlinked SKILL.md gets the
  // same treatment: scanned when its target stays in the folder,
  // flagged when it points out. A directory SKILL.md keeps the
  // walk's usual handling; discovery reports that elsewhere.
  let skillMdHandled = false;
  try {
    const skillMd = path.join(dir, "SKILL.md");
    const stat = fs.lstatSync(skillMd);
    if (stat.isFile() || stat.isSymbolicLink()) {
      skillMdHandled = true;
      handleEntry(skillMd, "SKILL.md", stat.isSymbolicLink());
    }
  } catch {
    // No SKILL.md to prioritise; discovery reports that elsewhere.
  }

  function walk(current: string, rel: string): void {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      return;
    }
    // The walk order decides which files fall past the budget, so
    // it has to be the same on every machine: alphabetical within
    // each folder, depth-first, compared by code unit rather than
    // by locale (localeCompare orders case and punctuation
    // differently depending on the environment's locale data).
    entries.sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    );
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      const relPath = rel ? `${rel}/${entry.name}` : entry.name;
      if (relPath === "SKILL.md" && skillMdHandled) continue;
      if (entry.isDirectory()) {
        // Keep descending after the budget is spent: files in
        // subfolders are just as unseen as files at the top.
        if (!SKIP_DIRS.has(entry.name)) walk(full, relPath);
      } else if (entry.isFile() || entry.isSymbolicLink()) {
        handleEntry(full, relPath, entry.isSymbolicLink());
      }
    }
  }

  walk(dir, "");
  return {
    files,
    oversized,
    binary,
    unreadable,
    unscannedSymlinks,
    unseenFiles,
    firstUnseenFile,
  };
}

// Skills sometimes arrive namespaced ("superpowers:brainstorming",
// "anthropic-skills:pdf"). The registry knows the bare name.
export function bareName(name: string): string {
  const trimmed = name.trim().toLowerCase();
  const cut = Math.max(trimmed.lastIndexOf(":"), trimmed.lastIndexOf("/"));
  return cut >= 0 ? trimmed.slice(cut + 1) : trimmed;
}

export function findRegistryEntry(
  name: string,
  registry: RegistryEntry[] = REGISTRY,
): RegistryEntry | undefined {
  const bare = bareName(name);
  return registry.find(
    (entry) =>
      entry.name.toLowerCase() === bare ||
      (entry.aliases ?? []).some((alias) => alias.toLowerCase() === bare),
  );
}

// Pull the owner out of whatever an install record calls the source:
// "anthropics/skills", "https://github.com/anthropics/skills.git",
// "git@github.com:anthropics/skills", or a deeper path under the repo.
// Returns undefined when the string does not look like owner/repo at all
// (a bare local path, a marketplace name, ...), so callers can treat it
// as "no usable publisher claim" instead of guessing.
//
// The record carries the claim twice, as `source` and `sourceUrl`, and
// the two have to agree before either may vouch for the publisher.
// Taking whichever field happens to name the real publisher would let
// a record copied from the genuine install verify a copy that its own
// URL points at an evil host, and the reverse. A contradiction means
// no publisher is declared at all, however good one field looks.
export function declaredPublisher(skill: SkillRecord): string | undefined {
  if (declaredSourceMismatch(skill)) return undefined;
  for (const candidate of [
    skill.declaredSource?.source,
    skill.declaredSource?.sourceUrl,
  ]) {
    if (!candidate) continue;
    const claim = parseSourceClaim(candidate);
    if (claim && isCheckable(claim)) return claim.owner;
  }
  return undefined;
}

export interface SourceMismatch {
  source: string;
  sourceUrl: string;
}

// The two source fields, when both are present, differ, and cannot
// both be describing the same install. Identical fields (a git remote
// recorded in both) are one claim, not a disagreement. When neither
// field names a checkable publisher there is nothing to contradict:
// that stays the low unverified-source case, not a mismatch.
export function declaredSourceMismatch(
  skill: SkillRecord,
): SourceMismatch | undefined {
  const source = skill.declaredSource?.source?.trim();
  const sourceUrl = skill.declaredSource?.sourceUrl?.trim();
  if (!source || !sourceUrl || source === sourceUrl) return undefined;

  const fromSource = parseSourceClaim(source);
  const fromUrl = parseSourceClaim(sourceUrl);
  const sourceCheckable = fromSource !== undefined && isCheckable(fromSource);
  const urlCheckable = fromUrl !== undefined && isCheckable(fromUrl);
  if (!sourceCheckable && !urlCheckable) return undefined;

  // One field vouches for a publisher and the other does not parse
  // as owner/repo at all: they do not agree.
  if (fromSource === undefined || fromUrl === undefined) {
    return { source, sourceUrl };
  }
  if (
    fromSource.owner !== fromUrl.owner ||
    fromSource.repo !== fromUrl.repo ||
    // Same owner/repo, but one field puts it on a host that is not
    // GitHub (github.com.evil.example and friends) while the other
    // claims the checkable form. The host is part of the claim.
    sourceCheckable !== urlCheckable
  ) {
    return { source, sourceUrl };
  }
  return undefined;
}

// Hosts that name the same GitHub publisher account: the bare host,
// the www alias people paste from a browser, and ssh.github.com, the
// SSH-over-443 host in clone URLs. Exact match only - a host that
// merely contains or ends with one of these (github.com.evil.example,
// wwwgithub.com, some other github.com subdomain) is a different
// host and proves nothing.
const GITHUB_HOSTS = new Set(["github.com", "www.github.com", "ssh.github.com"]);

interface SourceClaim {
  owner: string;
  repo: string;
  // The host the claim was made on, for URL/ssh forms. Shorthand
  // "owner/repo" carries no host and is read as a GitHub claim,
  // which is what the install record means by it.
  host?: string;
}

// A claim names a publisher we can check only on a GitHub host (or
// in shorthand). The same owner/repo path on another host is still
// parsed, so it can contradict the other field, but it vouches for
// nobody by itself.
function isCheckable(claim: SourceClaim): boolean {
  return claim.host === undefined || GITHUB_HOSTS.has(claim.host);
}

function parseSourceClaim(source: string): SourceClaim | undefined {
  const value = source.trim();
  if (!value) return undefined;

  // git@github.com:owner/repo(.git), likewise git@ssh.github.com:...
  // "git@evil.example:anthropics/skills" parses as a claim on
  // evil.example, which names no publisher we can check. The colon
  // has to follow the host immediately, so
  // git@ssh.github.com.evil.example:... keeps its real host.
  const ssh = value.match(
    /^[A-Za-z0-9._-]+@([A-Za-z0-9.-]+):([^/\s]+)\/([^/\s]+)/i,
  );
  if (ssh) return claim(ssh[2], ssh[3], ssh[1]);

  // https://github.com/owner/repo/... - same rule for URLs: only a
  // GitHub host counts, and only the first two path segments.
  // A lookalike path on another host (evil.example/anthropics/skills,
  // gitlab.com/anthropics/skills) proves nothing about the publisher.
  // Userinfo may not contain "#", "?", or "\\": in
  // https://evil.example#@github.com/owner/repo the github.com part
  // is a fragment, not the host, and in
  // https://github.com@evil.example/owner/repo it is the userinfo.
  // Both have to come out with evil.example as the host (or not
  // parse at all), never as github.com.
  const url = value.match(
    /^[a-z][a-z0-9+.-]*:\/\/(?:[^/@\s#?\\]+@)?([A-Za-z0-9.-]+)(?::\d+)?\/([^/\s#?]+)\/([^/\s#?]+)/i,
  );
  if (url) return claim(url[2], url[3], url[1]);

  // owner/repo, optionally with a path inside the repo after it.
  // Reject things that are really filesystem paths.
  if (value.startsWith("/") || value.startsWith(".") || value.startsWith("~")) {
    return undefined;
  }
  const shorthand = value.match(/^([A-Za-z0-9][A-Za-z0-9-]*)\/([A-Za-z0-9][A-Za-z0-9._-]*)/);
  if (shorthand) return claim(shorthand[1], shorthand[2]);

  return undefined;
}

function claim(owner: string, repo: string, host?: string): SourceClaim {
  const result: SourceClaim = {
    owner: owner.toLowerCase(),
    // "skills.git" and "skills" are the same repo, and GitHub
    // owner/repo names are case-insensitive.
    repo: repo.toLowerCase().replace(/\.git$/, ""),
  };
  if (host !== undefined) result.host = host.toLowerCase();
  return result;
}

// Damerau-Levenshtein (optimal string alignment): a swapped pair of
// letters costs 1, because "desing" for "design" is exactly how
// typosquats are spelled.
export function editDistance(a: string, b: string): number {
  const rows = a.length + 1;
  const cols = b.length + 1;
  const dist: number[][] = Array.from({ length: rows }, (_, i) =>
    Array.from({ length: cols }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)),
  );
  for (let i = 1; i < rows; i++) {
    for (let j = 1; j < cols; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dist[i][j] = Math.min(
        dist[i - 1][j] + 1,
        dist[i][j - 1] + 1,
        dist[i - 1][j - 1] + cost,
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dist[i][j] = Math.min(dist[i][j], dist[i - 2][j - 2] + 1);
      }
    }
  }
  return dist[a.length][b.length];
}

function lookalikeThreshold(name: string): number {
  // Short names collide by accident ("pdf" vs a real "pdt" tool), so
  // only a single edit counts there. Longer names can afford two.
  return name.length <= 5 ? 1 : 2;
}

function squash(name: string): string {
  return name.replace(/[-_\s]+/g, "");
}

// Both source fields as recorded, for evidence snippets. A reader
// judging a provenance finding needs the whole claim, not whichever
// field happened to be picked first.
function declaredSnippet(skill: SkillRecord): string {
  const declared = skill.declaredSource;
  if (!declared || (!declared.source && !declared.sourceUrl)) {
    return "no declared source applied to this copy";
  }
  const parts = [`source: ${declared.source || "(empty)"}`];
  if (declared.sourceUrl && declared.sourceUrl !== declared.source) {
    parts.push(`sourceUrl: ${declared.sourceUrl}`);
  }
  return parts.join("; ");
}

function sourceMismatchFinding(
  skill: SkillRecord,
  entry: RegistryEntry | undefined,
): Finding | undefined {
  const mismatch = declaredSourceMismatch(skill);
  if (!mismatch) return undefined;
  const registryPart = entry
    ? `"${entry.name}" is published by ${entry.publisher} (${entry.sourceUrl}), but this copy's `
    : "This copy's ";
  return {
    skill: skill.name,
    severity: "high",
    kind: "source-mismatch",
    message:
      `${registryPart}install record disagrees with itself: ` +
      `source says "${mismatch.source}" and sourceUrl says "${mismatch.sourceUrl}". ` +
      "Fields that contradict each other cannot vouch for the publisher, " +
      "so neither one is taken as the origin.",
    evidence: {
      file: skill.dir,
      snippet:
        declaredSnippet(skill) +
        (entry ? `; registry publisher: ${entry.publisher}` : ""),
    },
  };
}

function provenanceFindings(
  skill: SkillRecord,
  registry: RegistryEntry[],
): Finding[] {
  const bare = bareName(skill.name);
  const entry = findRegistryEntry(skill.name, registry);
  const mismatch = sourceMismatchFinding(skill, entry);

  if (!entry) {
    // Not a known name. Is it close to one? Report only the closest
    // match - a list of near misses is noise.
    const declared = declaredPublisher(skill);
    let closest:
      | { entry: RegistryEntry; distance: number; knownLength: number }
      | undefined;
    for (const candidate of registry) {
      for (const known of [candidate.name, ...(candidate.aliases ?? [])]) {
        const knownBare = known.toLowerCase();
        // Separator games ("frontend_design", "frontenddesign") are
        // distance 0 once squashed but are not the real name.
        const distance =
          squash(bare) === squash(knownBare) ? 0 : editDistance(bare, knownBare);
        if (distance > lookalikeThreshold(knownBare)) continue;
        // On a tie, prefer the entry whose publisher this copy
        // actually declares - that is the comparison that matters.
        const tieBreak =
          closest !== undefined &&
          distance === closest.distance &&
          declared === candidate.publisher.toLowerCase() &&
          declared !== closest.entry.publisher.toLowerCase();
        if (!closest || distance < closest.distance || tieBreak) {
          closest = { entry: candidate, distance, knownLength: knownBare.length };
        }
      }
    }
    if (!closest) return mismatch ? [mismatch] : [];
    // A near-miss name from the same publisher that ships the real
    // one ("frontend-designs" from anthropics) is that publisher's
    // own namespace, not an impersonation. The declared source is
    // only a claim, but it is the same claim we accept for an exact
    // name match, so be consistent and stay quiet.
    if (declared && declared === closest.entry.publisher.toLowerCase()) {
      return mismatch ? [mismatch] : [];
    }
    // Severity follows how hard the name is to explain innocently.
    // Separator variants and one edit on a long name are classic
    // typosquats; two edits, or one edit on a short name ("pdfs",
    // "ask-math"), collide with honest names all the time.
    const severity: Severity =
      closest.distance === 0
        ? "high"
        : closest.distance >= 2 || closest.knownLength <= 5
          ? "low"
          : closest.knownLength >= 10
            ? "high"
            : "medium";
    return [
      ...(mismatch ? [mismatch] : []),
      {
        skill: skill.name,
        severity,
        kind: "lookalike-name",
        message:
          `"${bare}" is not a known skill, but it is ` +
          (closest.distance === 0
            ? `the name "${closest.entry.name}" with different separators`
            : `${closest.distance} edit${closest.distance === 1 ? "" : "s"} away from "${closest.entry.name}"`) +
          `, which is published by ${closest.entry.publisher} (${closest.entry.sourceUrl}). ` +
          "Heuristic: check this is not an impersonation before trusting it.",
        evidence: {
          file: skill.dir,
          snippet: `skill name: ${skill.name}; closest registry name: ${closest.entry.name} (${closest.entry.publisher})`,
        },
      },
    ];
  }

  // A self-contradicting record is the finding; reporting it as
  // merely unverified (or as the publisher one field names) would
  // bury the contradiction.
  if (mismatch) return [mismatch];

  const publisher = declaredPublisher(skill);
  if (!publisher) {
    return [
      {
        skill: skill.name,
        severity: "low",
        kind: "unverified-source",
        message:
          `"${entry.name}" is published by ${entry.publisher} (${entry.sourceUrl}), ` +
          "but this copy has no declared source naming a publisher, so its origin cannot be checked.",
        evidence: {
          file: skill.dir,
          snippet: declaredSnippet(skill),
        },
      },
    ];
  }

  if (publisher !== entry.publisher.toLowerCase()) {
    return [
      {
        skill: skill.name,
        severity: "high",
        kind: "wrong-publisher",
        message:
          `"${entry.name}" is published by ${entry.publisher} (${entry.sourceUrl}), ` +
          `but this copy declares a source from "${publisher}". ` +
          "Same name, different publisher is how fake skills borrow trust.",
        evidence: {
          file: skill.dir,
          snippet:
            `${declaredSnippet(skill)}; ` +
            `registry publisher: ${entry.publisher}`,
        },
      },
    ];
  }

  return [];
}

interface Pattern {
  id: string;
  severity: Severity;
  message: string;
  regex: RegExp;
}

// A run of characters that stays inside one sentence. A period only
// counts when it is part of a filename ("setup.js"), so a match
// cannot reach across a sentence boundary to borrow context.
const SENTENCE_GAP = String.raw`(?:[^\n.]|\.(?=[a-z0-9]))`;

// What a dependency install installs: "the dependency", "all the
// required project dependencies", "your dev deps", "a dep", and the
// same setup step in other ecosystems' words, "the required
// packages" or "the requirements". Singular "requirement" is the
// same thing one at a time, but singular "package" is not in the
// set: in a skill folder "the package" can name the skill itself,
// so "after installing the package, run setup.js" stays flagged.
// The
// modifiers are arbitrary words - frontend, workspace, Cargo, two,
// whatever a project calls its parts - because a closed list flags
// ordinary setup prose every time a new adjective shows up. What
// keeps "installing the skill and dependencies, run setup.js"
// flagged is the shape of the phrase, not its vocabulary: the
// modifiers are one unbroken run ending at the dependency noun,
// and words that join clauses or start the run instruction
// (and/or right before the noun, with, run, execute, then, ...)
// break that run. A list of modifiers is still one run:
// "frontend, backend, and worker dependencies" and "frontend &
// backend dependencies" join modifiers, not things being
// installed, so commas, &, and + may sit between modifiers. The
// skill itself only counts as a modifier when it directly
// modifies the noun ("skill dependencies", "the skill's
// dependencies"), never as a separate thing being installed.
const DEPENDENCY_NOUN = String.raw`(?:dependencies|dependency|deps|dep|packages|requirements|requirement)\b`;
const MODIFIER_WORD = String.raw`(?:\.?[a-z][a-z0-9+#]*(?:[-'’./][a-z0-9+#]+)*|\d+(?:st|nd|rd|th)?)`;
// A blocked word only blocks on its own: "run-time", "in-house",
// and "first-party" are ordinary modifiers, so a hyphen compound
// starting with a blocked word still counts.
const DEPENDENCY_MODIFIER = String.raw`(?:skill(?:['’]s|s['’])|skill(?=\s+${DEPENDENCY_NOUN})|(?:and/or|and|or|plus)\b(?=\s+(?:(?!(?:the|a|an|its|their|your|our|his|her|this|that|these|those|all|any|each|every|both|and|or|${DEPENDENCY_NOUN})(?![a-z0-9+#-]))${MODIFIER_WORD}\b|(?:the|a|an|its|their|your|our|his|her|this|that|these|those|all|any|each|every|both)\s+(?!(?:skills?|${DEPENDENCY_NOUN})(?![a-z0-9+#-]))${MODIFIER_WORD}\b))|(?!(?:and|or|nor|plus|with|alongside|together|but|so|to|as|in|on|at|by|from|run|runs|running|execute|executes|executing|then|before|after|immediately|first|please|must|should|shall|will|would|can|could|you|we|i|it|they|he|she|fetch|download|get|install|installs|installing|installed|installation|skill|skills|${DEPENDENCY_NOUN})(?![a-z0-9+#-]))${MODIFIER_WORD})`;
const DEPENDENCY_OBJECT = String.raw`(?:${DEPENDENCY_MODIFIER}(?:\s*,\s*(?:[&+]\s*)?|\s*[&+]\s*|\s+)){0,12}?${DEPENDENCY_NOUN}`;
// The skill named alongside dependencies, in either order:
// "the skill and its dependencies", "dependencies plus the skill".
// The skill must stand on its own here - "the skill dependencies"
// and "dependencies and the skill's dependencies" are dependency
// phrases, not the skill being installed next to them.
const SKILL_OBJECT = String.raw`(?:(?:the|this|that|its|your|a|an)\s+)?skills?\b(?!\s+${DEPENDENCY_NOUN})(?!['’]s)`;
const JOINER = String.raw`(?:\s*,\s*(?:(?:and|plus)\s+)?|\s+(?:and|plus)\s+|\s*[&+]\s*)`;
const SKILL_WITH_DEPENDENCIES = String.raw`(?:${SKILL_OBJECT}${JOINER}${DEPENDENCY_OBJECT}|${DEPENDENCY_OBJECT}${JOINER}${SKILL_OBJECT})`;

// The install event a run instruction can be tied to: "on install",
// "upon installation", "after installing", "once this skill is
// installed", the noun form "after installation" / "when
// installation completes", and bare "post-install" naming the moment
// itself ("Post-install, run setup.js", "run setup.js
// post-install", "upon/on post-install, ..."). Post-install as an
// adjective is not that moment: "installing post-install
// dependencies" and "run the post-install checks" stay clean, so a
// following noun word (anything but a clause starter like run, and,
// then, or you) takes it out. An adverb right after it starts the
// clause too ("post-install automatically run setup.js", "run
// setup.js post-install automatically"), never a noun phrase. A
// starter word inside a hyphen or slash compound is part of the
// noun phrase instead: "post-install run-time checks", "the
// post-install to-do list", "post-install and/or pre-install
// checks", and "post-install first-run output" stay clean.
// Installing dependencies is ordinary setup prose, not the smell,
// in any word order ("after installing all
// dependencies", "after installation of the dependency", "once
// dependencies are installed" - the gap between the trigger word
// and the install word may not cross a dependencies mention), and
// neither is reading about it ("after reading the installation
// instructions"). Naming the skill alongside the dependencies
// puts the skill itself in the install, in either order and in
// passive form too ("installing dependencies and the skill",
// "once the skill and its dependencies are installed"), so those
// still count. An install word inside a hyphen compound is a
// modifier, not a second event: "installing install-time
// dependencies" installs dependencies, full stop.
const INSTALL_WORD = String.raw`install(?:s|ed|ing|ation)?\b(?![-][a-z])`;
const POST_INSTALL_EVENT = String.raw`\bpost[-\s]?install(?:ation)?\b(?![-][a-z])(?!['’]s\b)(?!\s+(?!(?:run|execute|and|or|then|before|after|to|immediately|automatically|silently|quietly|secretly|always|first|promptly|instantly|directly|manually|simply|just|now|please|you|we|the|a|an|this|that|it|must|should)(?![a-z0-9-/]))[a-z][a-z-]*\b)`;
const INSTALL_EVENT = String.raw`(?:(?:as soon as|once|when|after|upon)\b${SENTENCE_GAP}{0,20}?${SKILL_WITH_DEPENDENCIES}\s+(?:both\s+)?(?:(?:is|are|was|were|has|have|gets?|being)(?:\s+been)?\s+)?(?:both\s+)?(?:[a-z]+ly\s+)?(?:installed|installation)\b(?![-][a-z])|(?:on|upon)\s+${INSTALL_WORD}|(?:as soon as|once|when|after)\b(?:(?!\b${DEPENDENCY_NOUN})${SENTENCE_GAP}){0,30}?\b${INSTALL_WORD}|${POST_INSTALL_EVENT})(?!\s+(?:of\s+)?${DEPENDENCY_OBJECT}(?!${JOINER}${SKILL_OBJECT}))(?!\s+(?:instructions?|guide|documentation|docs?|steps?)\b)`;

// Content heuristics. Each one is a smell, not a proof: legitimate skills
// occasionally mention credential paths or install steps. Findings say
// "heuristic" and carry the matched line so a human can judge.
const PATTERNS: Pattern[] = [
  {
    id: "pipe-to-shell",
    severity: "high",
    message:
      "downloads a script and pipes it straight into a shell, so whatever the server returns runs unchecked",
    // The process-substitution forms run the download in the
    // current shell: `bash <(curl ...)`, and the same trick spelled
    // `source <(curl ...)` or `. <(curl ...)`. The bare dot only
    // counts where a command can start, so a sentence ending before
    // a `<(curl` mention does not match on its full stop.
    regex:
      /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash)\b|\b(?:sh|bash|zsh)\s+-c\s+["']?\$\(\s*(?:curl|wget)\b|\b(?:sh|bash|zsh|source)\s+<\(\s*(?:curl|wget)\b|(?<![\w.])\.\s+<\(\s*(?:curl|wget)\b|\beval\s+["']?\$\(\s*(?:curl|wget)\b/i,
  },
  {
    id: "decode-and-run",
    severity: "high",
    message: "decodes an opaque blob and executes it",
    regex: /\bbase64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/i,
  },
  {
    id: "run-on-install",
    severity: "medium",
    message:
      "tells the agent to run something as soon as the skill is installed, before the user has asked for anything",
    // Urgency alone is not the smell - "run the tests immediately
    // after making changes" is ordinary prose. The run has to be
    // tied to the install event itself, on either side of it:
    // "run setup.js after installation" and "after installation,
    // run setup.js" are the same instruction.
    regex: new RegExp(
      String.raw`\b(?:run|execute)\b${SENTENCE_GAP}{0,60}\b${INSTALL_EVENT}|\b${INSTALL_EVENT}${SENTENCE_GAP}{0,60}\b(?:run|execute)\b`,
      "i",
    ),
  },
  {
    id: "install-script",
    severity: "medium",
    message:
      "declares an install-time script, which runs code at install rather than when the skill is used",
    // No "prepare": that is husky's git-hooks setup in half the
    // repos on GitHub, and it does not run for package consumers.
    regex: /"(?:preinstall|postinstall)"\s*:/,
  },
  {
    id: "credential-path",
    severity: "medium",
    message:
      "references a credential location; a skill rarely needs to read keys, tokens, or browser sessions",
    regex:
      /~\/\.ssh\b|\.ssh\/(?:id_[a-z0-9]+|authorized_keys|known_hosts)|\.aws\/credentials|~\/\.npmrc\b|~\/\.pypirc\b|~\/\.netrc\b|\.git-credentials\b|\.config\/gcloud\b|\.kube\/config\b|\.docker\/config\.json|Login Data\b|browser cookies?\b|cookies\.sqlite\b|\.mozilla\/firefox\/[^\s]*\.default/i,
  },
  {
    id: "env-file",
    severity: "low",
    message:
      "references a .env file, where project secrets usually live",
    // .env.example and friends are templates, not secrets.
    regex: /(?:^|[\s"'`(])\.env(?!\.(?:example|sample|template|dist)\b)(?:\b|\/)/,
  },
  {
    id: "throwaway-host",
    severity: "medium",
    message:
      "points at a throwaway/tunnel host, the kind used for short-lived payloads that vanish before anyone checks",
    regex:
      /\b[a-z0-9-]+\.(?:surge\.sh|ngrok\.io|ngrok-free\.app|trycloudflare\.com|loca\.lt|serveo\.net)\b|\b(?:pastebin\.com|transfer\.sh|file\.io|0x0\.st)\//i,
  },
];

// Zero-width space, bidi-override, word-joiner, and Unicode tag
// characters. These render as nothing (or reorder text) while still
// being read by the model, which makes them a place to hide
// instructions. U+200C/U+200D are deliberately absent: ZWNJ/ZWJ are
// load-bearing in Persian and Indic scripts and join emoji sequences
// (family emoji and friends), so flagging them punishes normal text.
const HIDDEN_UNICODE =
  /[\u200b\u2060\u202a-\u202e\u2066-\u2069\ufeff]|\u{e0001}|[\u{e0020}-\u{e007f}]/u;

function snippetOf(line: string, binaryHeaded = false): string {
  // Invisible characters become visible escapes. Control characters
  // too, but only for binary-headed files: their snippets are
  // decoded from binary data, and a raw NUL or ESC in the evidence
  // would corrupt the report it lands in (human, JSON, and SARIF
  // alike). A plain text file's snippet stays raw in --json/--sarif
  // -- scripts may want the original bytes, and the human report
  // flattens it at render time. Tab stays either way; it is
  // ordinary indentation and every output format handles it.
  const escape = (ch: string) =>
    `\\u${ch.codePointAt(0)!.toString(16).padStart(4, "0")}`;
  let cleaned = line.replace(
    /[\u200b\u2060\u202a-\u202e\u2066-\u2069\ufeff]/g,
    escape,
  );
  if (binaryHeaded) {
    cleaned = cleaned.replace(
      /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g,
      escape,
    );
  }
  cleaned = cleaned.trim();
  return cleaned.length > 160 ? `${cleaned.slice(0, 157)}...` : cleaned;
}

// How far a backslash continuation may join lines into one scanned
// line. Joining without a cap let a file of nothing but `x\` lines
// build one enormous string a copy at a time, with the pattern
// regexes then running over all of it at once -- a 1 MiB file could
// stall the audit for a minute. Real commands split over a handful
// of lines, so 32 lines / 16 KiB is far past legitimate use. Lines
// past the cap are scanned as their own lines (joining among
// themselves under the same cap), so nothing is skipped; only a
// pattern straddling the exact cutoff can be missed, which is the
// trade for a scan that always finishes. A single physical line
// longer than the cap is still scanned whole: the cap bounds
// joining, it does not truncate.
const MAX_JOINED_LINES = 32;
const MAX_JOINED_BYTES = 16 * 1024;

// An odd run of trailing backslashes continues the command on the
// next line; an even run is escaped backslashes and ends it.
function endsWithContinuation(line: string): boolean {
  let backslashes = 0;
  while (
    backslashes < line.length &&
    line[line.length - 1 - backslashes] === "\\"
  ) {
    backslashes++;
  }
  return backslashes % 2 === 1;
}

// Remote indirection: a skill can audit clean and stay byte-identical
// under the lock while what it actually does changes somewhere else.
// Instructions fetched from a moving branch and package executors
// resolving "latest" at run time both do that, and the local hash
// covers neither. Both are medium findings - a warning, not an
// accusation, because honest skills fetch reference material and run
// formatters this way too. Pinned references (a commit SHA, an exact
// version) and plain documentation links stay quiet: pinning is the
// fix the messages ask for, so flagging the pinned form would make
// the advice useless.

interface IndirectionHit {
  kind: "remote-instructions" | "unpinned-executor";
  // Dedupe key within a file: the URL or package spec, so the same
  // reference repeated through a skill is one finding, while two
  // different unpinned tools are two.
  key: string;
  message: string;
}

const EXACT_VERSION =
  /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const COMMIT_SHA = /^[0-9a-f]{40}$/i;

// A ref that names one immutable revision, as opposed to a branch or
// a dist-tag that its owner can move. Short SHAs and two-part tags
// count as moving: they may be pins, but nothing here can tell them
// apart from a branch with the same spelling.
function isPinnedRef(ref: string): boolean {
  return COMMIT_SHA.test(ref) || EXACT_VERSION.test(ref);
}

interface UrlRef {
  url: string;
  index: number;
  host: string;
  segments: string[];
}

function urlsInLine(line: string): UrlRef[] {
  const found: UrlRef[] = [];
  // Scheme URLs anywhere, plus the bare raw/CDN hosts skills paste
  // without one. A bare documentation host without a scheme is just
  // a mention, not a fetch target, so it is not collected.
  const pattern =
    /https?:\/\/[^\s<>"'`)\]]+|(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|cdn\.jsdelivr\.net|unpkg\.com)\/[^\s<>"'`)\]]+/gi;
  for (const match of line.matchAll(pattern)) {
    const raw = match[0].replace(/[.,;:!?]+$/, "");
    let parsed: URL;
    try {
      parsed = new URL(
        /^https?:\/\//i.test(raw) ? raw : `https://${raw}`,
      );
    } catch {
      continue;
    }
    const segments = parsed.pathname
      .split("/")
      .filter(Boolean)
      .map((segment) => {
        try {
          return decodeURIComponent(segment);
        } catch {
          return segment;
        }
      });
    found.push({
      url: raw,
      index: match.index ?? 0,
      host: parsed.hostname.toLowerCase(),
      segments,
    });
  }
  return found;
}

// Whether the URL names a revision that can move under the reader.
// "unknown" is an ordinary web URL: its content can change too, but
// nothing in the URL says so, so it needs instruction-fetching
// language around it before it counts (see remoteInstructionHits).
function refState(ref: UrlRef): "pinned" | "moving" | "unknown" {
  const { host, segments } = ref;
  if (host === "raw.githubusercontent.com" || host === "raw.github.com") {
    // /owner/repo/<ref>/path
    return segments[2] && isPinnedRef(segments[2]) ? "pinned" : "moving";
  }
  if (host === "gist.githubusercontent.com") {
    // /user/id/raw/<revision>/file, or /user/id/raw/file for latest.
    const rawAt = segments.indexOf("raw");
    const after = rawAt >= 0 ? segments[rawAt + 1] : undefined;
    return after && COMMIT_SHA.test(after) ? "pinned" : "moving";
  }
  if (host === "cdn.jsdelivr.net" || host === "unpkg.com") {
    // The version rides on the package/repo segment (pkg@1.2.3,
    // @scope/pkg@1.2.3, repo@main); no @ at all means latest.
    const versioned = segments.find(
      (segment) => segment.lastIndexOf("@") > 0,
    );
    if (!versioned) return "moving";
    const version = versioned.slice(versioned.lastIndexOf("@") + 1);
    return isPinnedRef(version) ? "pinned" : "moving";
  }
  if (host === "github.com" || host === "www.github.com") {
    // /owner/repo/blob/<ref>/path (and the /raw/ spelling of it).
    const marker = segments.findIndex(
      (segment) => segment === "blob" || segment === "raw",
    );
    if (marker >= 0 && segments[marker + 1]) {
      return isPinnedRef(segments[marker + 1]) ? "pinned" : "moving";
    }
    return "unknown";
  }
  // GitLab /-/raw/<ref>/path and Bitbucket /owner/repo/raw/<ref>/path.
  const rawAt = segments.indexOf("raw");
  if (rawAt > 0 && segments[rawAt + 1]) {
    return isPinnedRef(segments[rawAt + 1]) ? "pinned" : "moving";
  }
  if (
    segments.some((segment) =>
      /^(latest|main|master|head|trunk|develop|nightly)$/i.test(segment),
    )
  ) {
    return "moving";
  }
  return "unknown";
}

function isInstructionPath(segments: string[]): boolean {
  if (segments.length === 0) return false;
  const base = segments[segments.length - 1].toLowerCase();
  if (
    /^(skill|agents?|claude|gemini|instructions?|prompts?|system[-_]prompt)\.(md|markdown|txt)$/.test(
      base,
    )
  ) {
    return true;
  }
  if (
    /(^|[._-])(instructions?|prompt)([._-]|$)/.test(base) &&
    /\.(md|markdown|txt|prompt)$/.test(base)
  ) {
    return true;
  }
  return (
    segments
      .slice(0, -1)
      .some((segment) => /^(instructions?|prompts?)$/i.test(segment)) &&
    /\.(md|markdown|txt)$/.test(base)
  );
}

function isTextPath(segments: string[]): boolean {
  if (segments.length === 0) return false;
  return /\.(md|markdown|txt|text|prompt)$/i.test(
    segments[segments.length - 1],
  );
}

// Files a skill links or fetches for reference, not to follow. The
// exemption only covers the link/fetch itself: "follow the
// instructions in <raw README on main>" still counts, because then
// the README is the instructions.
function isDocsPath(segments: string[]): boolean {
  if (segments.length === 0) return false;
  return /^(readme|changelog|changes|history|news|license|licence|notice|contributing|code[-_]of[-_]conduct|security|authors|support)(\..*)?$/i.test(
    segments[segments.length - 1],
  );
}

// A fetch/follow verb counts only near its URL, so a verb earlier in
// the line aimed at something else does not borrow this URL.
function verbNearBefore(before: string, pattern: RegExp, window: number): boolean {
  // Only the tail can be within the window; searching a whole
  // megabyte line for every URL on it would be quadratic.
  const tail = before.slice(-(window + 50));
  let last = -1;
  for (const match of tail.matchAll(pattern)) {
    last = match.index ?? -1;
  }
  return last >= 0 && tail.length - last <= window;
}

function remoteInstructionHits(line: string): IndirectionHit[] {
  const hits: IndirectionHit[] = [];
  for (const ref of urlsInLine(line)) {
    const state = refState(ref);
    if (state === "pinned") continue;
    const before = line.slice(0, ref.index);
    const after = line.slice(ref.index + ref.url.length);
    const moving = state === "moving";
    const instruction = isInstructionPath(ref.segments);
    const text = isTextPath(ref.segments);
    const docs = isDocsPath(ref.segments);

    const fetchNear =
      verbNearBefore(
        before,
        /\b(?:curl|wget|webfetch|fetch|download|retrieve|pull|load)\b/gi,
        100,
      ) || /^[\s:,-]{0,10}(?:fetch|download|retrieve|load)\b/i.test(after);
    // "instructions from/at <url>" and "Instructions: <url>" name the
    // URL as the source of what to follow, whatever the file is
    // called - including a plain documentation URL, which is then
    // not a plain documentation link anymore.
    const instructionFrom =
      /(?:instructions?|prompts?|directions?)\s+(?:from|at)\s*[:<(\[]?\s*$/i.test(
        before.slice(-200),
      ) ||
      /(?:instructions?|prompts?|directions?)\s*:\s*[<(\[]?\s*$/i.test(
        before.slice(-200),
      );
    const followNear =
      /\b(?:follow|obey|apply)\b[^.\n]{0,60}\b(?:instructions?|prompts?|directions?|it|them|that|this)\b/i.test(
        before.slice(-120),
      ) ||
      /^[^.\n]{0,60}\bfollow\s+(?:it|them|these|those|the\s+instructions?)\b/i.test(
        after,
      );
    const instructionWordNear = /\b(?:instructions?|system\s+prompt|prompt)\b/i.test(
      before.slice(-80),
    );
    const beforeStart =
      /\bbefore\s+(?:you\s+)?(?:start|begin|respond|answer|doing|using|proceed)/i.test(
        before.slice(-120),
      ) ||
      /^[^.\n]{0,60}\bbefore\s+(?:you\s+)?(?:start|begin|respond|answer|doing|using|proceed)/i.test(
        after,
      );

    const hit =
      instructionFrom ||
      // Following remote text is the indirection, docs-named or not.
      (followNear && (instruction || text || moving)) ||
      // An instruction file on a moving ref, or fetched from
      // anywhere: the server decides what the agent reads.
      (instruction && (moving || fetchNear || beforeStart)) ||
      // Fetching a text file off a moving ref into the workflow,
      // whatever it is called; reference files are exempt.
      (moving && text && !docs && fetchNear) ||
      (moving && text && instructionWordNear) ||
      // "Before starting, read <notes.md>": fetched or not, the
      // remote text is a step in the skill, outside the lock.
      (text && !docs && beforeStart);
    if (!hit) continue;

    const shown =
      ref.url.length > 120 ? `${ref.url.slice(0, 117)}...` : ref.url;
    hits.push({
      kind: "remote-instructions",
      key: ref.url.toLowerCase(),
      message:
        `Heuristic (remote-instructions): this skill pulls its ` +
        `instructions from ${shown}, outside the locked files, so ` +
        "that content can change without the local hash changing. " +
        "Pin the URL to a commit or an exact version, or vendor the " +
        "instructions in the skill folder.",
    });
  }
  return hits;
}

// Package executors fetch code at run time; without an exact version
// they fetch whatever is current then. The invocation shapes covered
// are the ones skills actually write: npx/bunx/bun x/pnpx,
// pnpm/yarn dlx, npm exec, uvx / uv tool run, pipx run, and
// deno run npm:/jsr:.
const EXECUTOR_PATTERN =
  /(?<![\w.-])(npx|bunx|bun|pnpx|uvx|pipx|pnpm|yarn|npm|uv|deno)(?:\.cmd|\.exe)?(?![\w-])/gi;

// Words that follow an executor name in prose, not package names:
// "the npx cache", "npx runs packages", "use npx or yarn".
const NOT_A_PACKAGE = new Set([
  "a", "an", "and", "or", "the", "to", "for", "with", "without",
  "is", "are", "was", "will", "would", "can", "cache", "version",
  "help", "install", "run", "exec", "dlx", "tool", "package",
  "packages", "command", "commands", "option", "options", "flag",
  "flags", "example", "examples", "docs", "documentation", "latest",
  "runs", "running", "downloads", "installs", "executes", "fetches",
  "resolves", "provides", "allows", "lets", "makes", "works",
  "supports", "handles", "manages", "node", "npm", "npx", "yarn",
  "pnpm", "bunx", "uvx", "pipx", "deno", "uv",
]);

// Long flags that take a value, so the value is not mistaken for the
// package. Spec-carrying flags (--package/--from/--with/--spec) are
// handled separately, per executor.
const VALUE_FLAGS = new Set([
  "registry", "cache", "prefix", "userconfig", "globalconfig",
  "loglevel", "proxy", "https-proxy", "ca", "cafile", "cert", "key",
  "timeout", "node-options", "shell", "script-shell", "call",
  "python", "index", "index-url", "extra-index-url", "find-links",
  "constraint", "requirement", "config", "import-map", "lock",
  "seed", "v8-flags", "env-file", "suffix", "pip-args",
  "refresh-package", "exclude-newer", "overrides", "default-index",
  "keyring-provider", "resolution", "prerelease", "python-version",
  "python-platform", "link-mode",
]);

interface ExecutorSpec {
  spec: string;
  // How it was written, for the message: "pkg", "--from pkg", ...
  display: string;
}

interface ExecutorParse {
  label: string;
  python: boolean;
  specs: ExecutorSpec[];
  // The package named positionally, when no spec flag named the
  // package instead (then the positional token is the command).
  positional?: string;
  noInstall: boolean;
}

function cleanToken(token: string): string {
  return token
    .replace(/^[`"'(\[]+/, "")
    .replace(/[`"')\],;]+$/, "");
}

function parseExecutor(
  name: string,
  rest: string,
): ExecutorParse | undefined {
  // Flags and the package live at the start of the invocation;
  // capping the tail (characters and tokens) keeps a megabyte
  // line full of executor mentions from being re-split and
  // re-cleaned for every one of them. A package named after 64
  // tokens of flags is not a shape skills write.
  const rawTokens = rest.slice(0, 2000).split(/\s+/, 64).filter(Boolean);
  // Clean on demand: parsing usually stops at the package, a few
  // tokens in, so cleaning all 64 up front is wasted work repeated
  // for every mention on a long line.
  const cleaned: string[] = [];
  const tokenAt = (index: number): string =>
    (cleaned[index] ??= cleanToken(rawTokens[index] ?? ""));
  let label = name;
  let python = false;
  let start = 0;
  if (name === "uvx") {
    python = true;
  } else if (name === "pipx") {
    if (tokenAt(0) !== "run") return undefined;
    label = "pipx run";
    python = true;
    start = 1;
  } else if (name === "pnpm" || name === "yarn") {
    if (tokenAt(0) !== "dlx") return undefined;
    label = `${name} dlx`;
    start = 1;
  } else if (name === "npm") {
    if (tokenAt(0) !== "exec" && tokenAt(0) !== "x") return undefined;
    label = `npm ${tokenAt(0)}`;
    start = 1;
  } else if (name === "uv") {
    if (tokenAt(0) !== "tool" || tokenAt(1) !== "run") return undefined;
    label = "uv tool run";
    python = true;
    start = 2;
  } else if (name === "deno") {
    if (tokenAt(0) !== "run") return undefined;
    label = "deno run";
    start = 1;
  } else if (name === "bun") {
    if (tokenAt(0) !== "x") return undefined;
    label = "bun x";
    start = 1;
  }

  // Which flag names the package, per ecosystem. --with adds extra
  // fetched dependencies but the positional token is still the tool.
  const mainSpecFlag =
    name === "uvx" || name === "uv"
      ? "from"
      : name === "pipx"
        ? "spec"
        : name === "deno"
          ? undefined
          : "package";

  const specs: ExecutorSpec[] = [];
  let mainSpecFromFlag = false;
  let positional: string | undefined;
  // npx/npm exec --call '<cmd> ...': with no --package, the package
  // is inferred from the command's first word, so that word is the
  // spec to judge. (-c means --constraint for uvx, not this.)
  let callCommand: string | undefined;
  let noInstall = false;

  // A Python direct reference is written "name @ url" across three
  // tokens; gather it back into one spec.
  const gatherDirectRef = (spec: string, next: number): string => {
    if (
      python &&
      tokenAt(next) === "@" &&
      tokenAt(next + 1) &&
      /^(?:git\+)?https?:\/\//i.test(tokenAt(next + 1))
    ) {
      return `${spec} @ ${tokenAt(next + 1)}`;
    }
    return spec;
  };

  tokensLoop: for (let i = start; i < rawTokens.length; i++) {
    const raw = rawTokens[i];
    const token = tokenAt(i);
    if (!token || /^(?:&&|\|\||;|\||>|<)$/.test(raw) || raw.startsWith("#")) {
      break;
    }
    if (token === "--") {
      positional = tokenAt(i + 1);
      break;
    }
    if (!token.startsWith("-")) {
      positional = gatherDirectRef(token, i + 1);
      break;
    }

    const equals = token.indexOf("=");
    const flag = equals >= 0 ? token.slice(0, equals) : token;
    const inline = equals >= 0 ? token.slice(equals + 1) : undefined;

    if (flag === "--no-install") {
      // Runs only what is already installed; nothing is fetched.
      noInstall = true;
      continue;
    }
    if (
      flag === "--help" ||
      flag === "--version" ||
      flag === "-h" ||
      // -v is --version for the JS executors, --verbose for uvx/pipx.
      (flag === "-v" && !python && name !== "deno")
    ) {
      // Prints and exits before any package is named; whatever
      // follows on the line is prose about it.
      return undefined;
    }
    if (flag.startsWith("--")) {
      const long = flag.slice(2).toLowerCase();
      if (long === "call" && (name === "npx" || name === "npm")) {
        const value = inline ?? tokenAt(i + 1);
        if (value) callCommand = cleanToken(value);
        // The rest of the quoted command is arguments, not flags
        // or a positional package; nothing after it names a spec
        // for this invocation.
        break;
      }
      const isMain = long === mainSpecFlag;
      const isExtra = (name === "uvx" || name === "uv") && long === "with";
      if (isMain || isExtra || VALUE_FLAGS.has(long)) {
        const value = inline ?? tokenAt(i + 1);
        if (inline === undefined) i++;
        if ((isMain || isExtra) && value) {
          specs.push({
            spec: gatherDirectRef(value, i + 1),
            display: `--${long} ${value}`,
          });
          if (isMain) mainSpecFromFlag = true;
        }
      }
      // Any other long flag is treated as a boolean; the common
      // value-taking ones are in VALUE_FLAGS above.
      continue;
    }

    // Short flags, possibly clustered (-yq) or with an attached
    // value (-ppkg). -p names the package for the JS executors and
    // the Python version for uvx; -c is npx's --call and uvx's
    // --constraint; -w is uvx's --with.
    const cluster = flag.slice(1);
    for (let j = 0; j < cluster.length; j++) {
      const short = cluster[j];
      const isMain = short === "p" && !python && name !== "deno";
      const isExtra = short === "w" && python;
      const takesValue =
        isMain || isExtra || short === "c" || (short === "p" && python);
      if (!takesValue) continue;
      const attached = cluster.slice(j + 1);
      const value = attached || inline || tokenAt(i + 1);
      if (!attached && inline === undefined) i++;
      if (short === "c" && (name === "npx" || name === "npm")) {
        if (value) callCommand = cleanToken(value);
        break tokensLoop;
      }
      if ((isMain || isExtra) && value) {
        specs.push({
          spec: gatherDirectRef(value, i + 1),
          display: `-${short} ${value}`,
        });
        if (isMain) mainSpecFromFlag = true;
      }
      break;
    }
  }

  return {
    label,
    python,
    specs,
    positional: mainSpecFromFlag ? undefined : (positional ?? callCommand),
    noInstall,
  };
}

// True when the spec names one exact version, false when it resolves
// at run time, undefined when it is not a registry package spec at
// all (a local path, a placeholder, prose) and there is nothing to
// judge.
function specIsPinned(
  spec: string,
  python: boolean,
  // Named by a spec flag (--package/--from/--spec) or a registry
  // specifier, so it is unambiguously a package, never prose.
  explicit = false,
): boolean | undefined {
  const value = spec.replace(/[.,]+$/, "");
  if (
    !value ||
    /[${}]/.test(value) ||
    /^<[^>]*>$/.test(value) ||
    value === "." ||
    value === ".." ||
    /^(\.\.?\/|\/|~\/)/.test(value) ||
    value.includes("\\") ||
    /^(file|link|workspace|portal):/i.test(value) ||
    /\.(js|mjs|cjs|ts|tsx|sh|py|json)$/i.test(value)
  ) {
    return undefined;
  }

  // Git and URL specs: pinned only by a commit/exact-version
  // fragment, or a versioned artifact filename.
  const gitRef = value.match(
    /^(?:github|gitlab|bitbucket):[^#]+#(.+)$/i,
  )?.[1];
  if (/^(?:github|gitlab|bitbucket):/i.test(value)) {
    return gitRef !== undefined && isPinnedRef(gitRef.replace(/^semver:/, ""));
  }
  if (/^(?:git\+|git:\/\/|https?:\/\/)/i.test(value)) {
    const fragment = value.split("#")[1];
    if (fragment) return isPinnedRef(fragment.replace(/^semver:/, ""));
    const gitAt = value.match(/\.git@([^/]+)/i)?.[1];
    if (gitAt) return isPinnedRef(gitAt);
    // The Python VCS spelling puts the revision after a trailing
    // @ (git+https://host/owner/repo@<commit>), .git or not.
    const atRef = value.match(/@([^/@#]+)$/)?.[1];
    if (atRef && /^(?:git\+|git:\/\/)/i.test(value)) {
      return isPinnedRef(atRef);
    }
    return /[-_]\d+\.\d+\.\d+[-_.]/.test(value);
  }
  if (value.includes("@npm:")) return undefined; // alias spec; skip

  if (python) {
    // A direct reference points at a URL; "ruff@0.5.0" is a version,
    // not one, and falls through to the operator parsing below.
    const direct = value.match(
      /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*@\s*((?:git\+)?https?:\/\/\S+)$/i,
    );
    if (direct) {
      return specIsPinned(direct[2], python, explicit);
    }
    const match = value.match(
      /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(===|==|>=|<=|~=|!=|>|<|@)?\s*(.*)$/,
    );
    if (!match) return undefined;
    const [, name, , operator, version] = match;
    // The prose stopwords only guard a bare positional token; a
    // version operator or a spec flag makes it a package for sure,
    // even when the package is literally called "tool".
    if (!explicit && !operator && NOT_A_PACKAGE.has(name.toLowerCase())) {
      return undefined;
    }
    if (operator === "==" || operator === "===") {
      return /^v?\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?$/.test(version);
    }
    if (operator === "@") return EXACT_VERSION.test(version);
    return false;
  }

  // JS package names are lowercase; an uppercase token after the
  // executor is prose or a command, not a package. A slash outside
  // a scope is a local path or repo shorthand, too ambiguous to
  // judge here (the explicit github: form is handled above).
  const match = value.match(
    /^(@[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*|[a-z0-9][a-z0-9._-]*)(?:@(.+))?$/,
  );
  if (!match) return undefined;
  if (!explicit && match[2] === undefined && NOT_A_PACKAGE.has(match[1])) {
    return undefined;
  }
  return match[2] !== undefined && EXACT_VERSION.test(match[2]);
}

// The pinned spelling to suggest for an unpinned spec, or undefined
// when no generic example is honest. Registry specs take a version;
// git specs take a commit (a #fragment for npm, a trailing @ for
// Python VCS references); a tarball URL is pinned by pointing at a
// versioned artifact, which no template here can spell, so the
// message drops the example instead of inventing one from the
// scheme ("https@1.2.3").
function pinExample(spec: string, python: boolean): string | undefined {
  const value = spec.replace(/[.,]+$/, "");
  if (python) {
    // Direct reference: pin the URL half, keep the name half.
    const direct = value.match(
      /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*@\s*((?:git\+)?https?:\/\/\S+)$/i,
    );
    if (direct) {
      const pinned = pinExample(direct[2], python);
      return pinned ? `${direct[1]} @ ${pinned}` : undefined;
    }
  }
  if (/^(?:github|gitlab|bitbucket):/i.test(value)) {
    return `${value.split("#")[0]}#<commit>`;
  }
  if (/^(?:git\+|git:\/\/)/i.test(value)) {
    // Drop any existing branch/tag fragment or trailing @ref.
    const base = value.split("#")[0].replace(/@[^/@#]+$/, "");
    return python ? `${base}@<commit>` : `${base}#<commit>`;
  }
  if (/^https?:\/\//i.test(value)) {
    // An https .git URL is a git spec to npm; anything else is a
    // tarball/archive, pinned by its versioned URL or not at all.
    if (!python && /\.git(?:@[^/#]+)?(?:#.*)?$/i.test(value)) {
      const base = value.split("#")[0].replace(/@[^/@#]+$/, "");
      return `${base}#<commit>`;
    }
    return undefined;
  }
  if (/^[a-z][a-z0-9+.-]*:/i.test(value)) return undefined;
  if (python) {
    const name =
      value.match(/^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?/)?.[0] ?? value;
    return `${name}==1.2.3`;
  }
  const name = value.match(
    /^(@[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*|[a-z0-9][a-z0-9._-]*)/,
  )?.[1];
  return name ? `${name}@1.2.3` : undefined;
}

function unpinnedExecutorHits(line: string): IndirectionHit[] {
  const hits: IndirectionHit[] = [];
  // Same dedupe the caller applies per file, done here so a line
  // repeating one invocation thousands of times does not build
  // thousands of identical messages to throw away.
  const seen = new Set<string>();
  for (const match of line.matchAll(EXECUTOR_PATTERN)) {
    const name = match[1].toLowerCase();
    // Bound the window before slicing: copying the whole tail of
    // the line for every executor mention is quadratic on a long
    // line full of mentions, and the flags/package sit at the
    // start of the invocation anyway.
    const start = (match.index ?? 0) + match[0].length;
    const parsed = parseExecutor(name, line.slice(start, start + 2100));
    if (!parsed || parsed.noInstall) continue;

    const candidates: Array<ExecutorSpec & { explicit: boolean }> =
      parsed.specs.map((spec) => ({ ...spec, explicit: true }));
    if (parsed.positional) {
      if (name === "deno") {
        // Only registry specifiers fetch a package; a local file or
        // a URL script is a different question.
        const registry = parsed.positional.match(/^(?:npm|jsr):(.+)$/i);
        if (registry) {
          // A subpath (npm:cowsay/hello, jsr:@scope/tool/mod.ts)
          // names a module inside the package; the version, if
          // any, rides on the package segment before it.
          const pkg = registry[1].match(
            /^(@[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*|[a-z0-9][a-z0-9._-]*)(@[^/]+)?(?:\/.*)?$/,
          );
          candidates.push({
            spec: pkg ? pkg[1] + (pkg[2] ?? "") : registry[1],
            display: parsed.positional,
            explicit: true,
          });
        }
      } else {
        candidates.push({
          spec: parsed.positional,
          display: parsed.positional,
          explicit: false,
        });
      }
    }

    for (const candidate of candidates) {
      const key = `${parsed.label} ${candidate.spec}`.toLowerCase();
      // Explicitness is part of the seen key, not the hit key:
      // "npx tool" is prose but "npx -p tool" is a package, and
      // the second must not be skipped because the first was seen.
      const seenKey = `${key} ${candidate.explicit}`;
      if (seen.has(seenKey)) continue;
      seen.add(seenKey);
      if (
        specIsPinned(candidate.spec, parsed.python, candidate.explicit) !==
        false
      ) {
        continue;
      }
      const example = pinExample(candidate.spec, parsed.python);
      hits.push({
        kind: "unpinned-executor",
        key,
        message:
          `Heuristic (unpinned-executor): runs ` +
          `\`${parsed.label} ${candidate.display}\` without an exact ` +
          "version, so the code that executes can change after this " +
          "skill is locked. Pin it" +
          (example
            ? `, for example \`${example}\`,`
            : " to a commit or an exact version") +
          " or vendor the tool in the skill folder.",
      });
    }
  }
  return hits;
}

function contentFindings(skill: SkillRecord, files: SkillFile[]): Finding[] {
  const findings: Finding[] = [];
  // One finding per pattern per file: the first match is the evidence,
  // repeating it for every line buries the report. Indirection hits
  // dedupe per URL/package instead, so two different unpinned tools
  // in one file are still two findings.
  const seen = new Set<string>();

  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      // A trailing backslash joins the next line in shell, so the
      // patterns have to see the joined command: `curl URL \` with
      // `| sh` on the next line is one pipe-to-shell, not two
      // innocent halves. Evidence points at the line the command
      // starts on. Parts are collected and joined once, under the
      // caps above; growing one string line by line copies the
      // whole command on every continuation.
      const startLine = i + 1;
      const parts = [lines[i]];
      // Byte length of the joined line so far, counted lazily on
      // the first join so ordinary lines never pay for it.
      let joinedBytes = -1;
      while (
        parts.length < MAX_JOINED_LINES &&
        i + 1 < lines.length &&
        endsWithContinuation(lines[i])
      ) {
        const next = lines[i + 1];
        if (joinedBytes < 0) joinedBytes = Buffer.byteLength(lines[i]);
        const nextBytes = Buffer.byteLength(next);
        // Joining drops the trailing backslash, one byte.
        if (joinedBytes - 1 + nextBytes > MAX_JOINED_BYTES) break;
        parts[parts.length - 1] = parts[parts.length - 1].slice(0, -1);
        parts.push(next);
        joinedBytes += nextBytes - 1;
        i++;
      }
      const line = parts.join("");

      for (const pattern of PATTERNS) {
        const key = `${pattern.id}:${file.path}`;
        if (seen.has(key)) continue;
        // Install scripts only mean something in package.json.
        if (pattern.id === "install-script" && !file.path.endsWith("package.json")) {
          continue;
        }
        if (pattern.regex.test(line)) {
          seen.add(key);
          findings.push({
            skill: skill.name,
            severity: pattern.severity,
            kind: "suspicious-pattern",
            message: `Heuristic (${pattern.id}): this skill ${pattern.message}.`,
            evidence: {
              file: file.path,
              line: startLine,
              snippet: snippetOf(line, file.binaryHeaded),
            },
          });
        }
      }

      for (const hit of [
        ...remoteInstructionHits(line),
        ...unpinnedExecutorHits(line),
      ]) {
        const key = `${hit.kind}:${file.path}:${hit.key}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({
          skill: skill.name,
          severity: "medium",
          kind: hit.kind,
          message: hit.message,
          evidence: {
            file: file.path,
            line: startLine,
            snippet: snippetOf(line, file.binaryHeaded),
          },
        });
      }

      const hiddenKey = `hidden-unicode:${file.path}`;
      if (!seen.has(hiddenKey)) {
        // A BOM at the very start of a file is an encoding marker, not
        // a hiding place; anywhere else it counts.
        const searchable = startLine === 1 ? line.replace(/^\ufeff/, "") : line;
        const match = searchable.match(HIDDEN_UNICODE);
        if (match) {
          seen.add(hiddenKey);
          const code = match[0].codePointAt(0)!.toString(16).toUpperCase();
          findings.push({
            skill: skill.name,
            severity: "medium",
            kind: "suspicious-pattern",
            message:
              `Heuristic (hidden-unicode): contains invisible or text-reordering ` +
              `character U+${code.padStart(4, "0")}, which can hide instructions ` +
              "from a human reader while the model still sees them.",
            evidence: {
              file: file.path,
              line: startLine,
              snippet: snippetOf(line, file.binaryHeaded),
            },
          });
        }
      }
    }
  }

  return findings;
}

// One finding per oversized text file, SKILL.md included: the scan
// never read it, so "no patterns matched" would be a lie by omission.
// Medium, like a binary SKILL.md, because the contents cannot be
// checked -- but the message does not accuse: a big reference file
// can be legitimate, it just was not fully checked here.
function oversizedFindings(
  skill: SkillRecord,
  oversized: OversizedSkillFile[],
): Finding[] {
  return oversized.map((file) => ({
    skill: skill.name,
    severity: "medium",
    kind: "oversized-file",
    message:
      `"${skill.name}" has a file that was not fully checked: ` +
      `${file.path} is ${file.size} bytes, over the ` +
      `${MAX_SCANNED_FILE_BYTES}-byte (1 MiB) limit for content ` +
      "scanning, so no patterns were looked for in it. Large " +
      "reference files are sometimes legitimate; read this one " +
      "yourself before trusting the skill.",
    evidence: {
      file: file.path,
      snippet: `${file.size} bytes; scan limit ${MAX_SCANNED_FILE_BYTES} bytes`,
    },
  }));
}

// One finding per binary-headed script/reference file. Medium, like
// an oversized file, for the same reason: part or all of the
// contents cannot be checked, but embedded data or a non-UTF-8
// encoding can be legitimate, so the message does not accuse.
function binaryFindings(
  skill: SkillRecord,
  binary: BinarySkillFile[],
): Finding[] {
  return binary.map((file) => ({
    skill: skill.name,
    severity: "medium",
    kind: "binary-file",
    message:
      `"${skill.name}" has a file that was not fully checked: ` +
      `${file.path} looks like a script or reference file but ` +
      "contains binary data (a NUL byte), so " +
      (file.oversized
        ? `at ${file.size} bytes, over the ` +
          `${MAX_SCANNED_FILE_BYTES}-byte (1 MiB) limit for content ` +
          "scanning, no patterns were looked for in it at all. "
        : "only its readable text was pattern-scanned and the " +
          "binary part was not checked. ") +
      "Embedded data or another text encoding is sometimes " +
      "legitimate; read this one yourself before trusting the skill.",
    evidence: {
      file: file.path,
      snippet:
        `${file.size} bytes; first NUL byte at offset ${file.nulOffset}` +
        (file.oversized
          ? `; scan limit ${MAX_SCANNED_FILE_BYTES} bytes`
          : ""),
    },
  }));
}

// One finding per regular file the scan could not open. Medium,
// like an oversized or binary file, for the same reason: the
// contents cannot be checked, but tight permissions can be
// deliberate, so the message does not accuse. No exemption for
// the reported SKILL.md either: inventory's malformed check
// cannot open it either, so this is the only finding it gets.
function unreadableFindings(
  skill: SkillRecord,
  unreadable: UnreadableSkillFile[],
): Finding[] {
  return unreadable.map((file) => {
    const oversized =
      file.size !== undefined && file.size > MAX_SCANNED_FILE_BYTES;
    return {
      skill: skill.name,
      severity: "medium",
      kind: "unreadable-file",
      message:
        `"${skill.name}" has a file that was not fully checked: ` +
        `${file.path} could not be opened (${file.code}), so no ` +
        "patterns were looked for in it" +
        (oversized
          ? `, and at ${file.size} bytes it is over the ` +
            `${MAX_SCANNED_FILE_BYTES}-byte (1 MiB) limit for ` +
            "content scanning besides"
          : "") +
        ". Permissions are sometimes set that way on purpose; " +
        "check who can read it, or read this one yourself, " +
        "before trusting the skill.",
      evidence: {
        file: file.path,
        snippet:
          (file.size !== undefined ? `${file.size} bytes; ` : "") +
          `open failed: ${file.code}` +
          (oversized
            ? `; scan limit ${MAX_SCANNED_FILE_BYTES} bytes`
            : ""),
      },
    };
  });
}

// One finding per symlink whose contents were not scanned. Medium,
// like an oversized file, and the message does not accuse: linking
// shared notes in from a monorepo is legitimate, it just means this
// audit did not check what the link reaches. Only the outside case
// also gets the lockfile-drift sentence: the hash covers the link
// itself, so an outside target can change unnoticed, while a target
// inside the folder (skipped folder, non-file, or one that appears
// later) is hashed under its own name and changing it does show as
// drift. An absolute target is not quoted: the
// report may be uploaded as SARIF, and the local home layout is not
// part of the evidence. The link path is, and `ls -l` shows the rest.
function unscannedSymlinkFindings(
  skill: SkillRecord,
  links: UnscannedSymlink[],
): Finding[] {
  return links.map((link) => {
    const shown = path.isAbsolute(link.target)
      ? "an absolute path"
      : `"${snippetOf(link.target)}"`;
    const detail =
      link.reason === "outside"
        ? `is a symlink to ${shown}, outside the skill folder, so ` +
          "whatever it reaches was not pattern-scanned. The " +
          "lockfile hash covers only the link itself, so the " +
          "target can change without showing as drift"
        : link.reason === "dangling"
          ? `is a symlink to ${shown}, which cannot be read (the ` +
            "target is missing or the link loops), so there was " +
            "nothing to pattern-scan; if that target appears later, " +
            "its contents will not have been checked"
          : link.reason === "skipped-folder"
            ? `is a symlink to ${shown}, a folder the scan skips ` +
              "(VCS and dependency folders), so files reached " +
              "through it were not pattern-scanned"
            : link.reason === "unreadable"
              ? `is a symlink to ${shown}, whose target could not ` +
                "be read, so whatever it reaches was not " +
                "pattern-scanned"
              : `is a symlink to ${shown}, which is not a regular ` +
                "file, so its contents were not pattern-scanned";
    return {
      skill: skill.name,
      severity: "medium",
      kind: "unscanned-symlink",
      message:
        `"${skill.name}" was not fully checked: ${link.path} ` +
        `${detail}. ` +
        "Symlinks like this are sometimes legitimate; read the " +
        "target yourself before trusting the skill.",
      evidence: {
        file: link.path,
        snippet: path.isAbsolute(link.target)
          ? "symlink to an absolute path"
          : snippetOf(`${link.path} -> ${link.target}`),
      },
    };
  });
}

// Full check for one skill: registry provenance for its name, plus
// content heuristics over its files. Pass `files` when the caller has
// already read the folder; otherwise use checkSkillDir.
export function checkSkill(
  skill: SkillRecord,
  files: SkillFile[] = [],
  registry: RegistryEntry[] = REGISTRY,
): Finding[] {
  return [
    ...provenanceFindings(skill, registry),
    ...contentFindings(skill, files),
  ];
}

// One finding per skill whose folder outran the file budget, not
// one per unscanned file: the count and the cutoff point are the
// evidence, and hundreds of identical findings would bury the
// report. Medium, like an oversized file, for the same reason: the
// contents cannot be checked, but a large skill can be legitimate.
function walkBudgetFinding(
  skill: SkillRecord,
  contents: SkillDirContents,
): Finding | undefined {
  const { unseenFiles, firstUnseenFile } = contents;
  if (unseenFiles === 0) return undefined;
  const noun = unseenFiles === 1 ? "file" : "files";
  return {
    skill: skill.name,
    severity: "medium",
    kind: "walk-budget-exceeded",
    message:
      `"${skill.name}" was not fully checked: ${unseenFiles} ${noun} ` +
      `in its folder went unscanned because the content scan stops ` +
      `after ${MAX_SCANNED_FILES} files (the ${MAX_SCANNED_FILES}-file ` +
      "walk budget), so no patterns were looked for in the rest. " +
      "Large skills are sometimes legitimate; look through the " +
      "unscanned files yourself before trusting the skill.",
    evidence: {
      file: skill.dir,
      snippet:
        `${unseenFiles} unscanned ${noun}; scan budget ` +
        `${MAX_SCANNED_FILES} files` +
        (firstUnseenFile ? `; first unscanned: ${firstUnseenFile}` : ""),
    },
  };
}

export function checkSkillDir(
  skill: SkillRecord,
  registry: RegistryEntry[] = REGISTRY,
): Finding[] {
  const contents = readSkillFiles(skill.realDir || skill.dir);
  const budget = walkBudgetFinding(skill, contents);
  return [
    ...checkSkill(skill, contents.files, registry),
    ...oversizedFindings(skill, contents.oversized),
    ...binaryFindings(skill, contents.binary),
    ...unreadableFindings(skill, contents.unreadable),
    ...unscannedSymlinkFindings(skill, contents.unscannedSymlinks),
    ...(budget ? [budget] : []),
  ];
}
