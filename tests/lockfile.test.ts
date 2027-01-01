import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import { TOOL_NAME } from "../src/config";
import {
  hashSkillDir,
  LockfileError,
  readLockfile,
  verifyLockfile,
  writeLockfile,
} from "../src/lockfile";
import type { SkillRecord } from "../src/types";

function tempRoot(t: { after: (fn: () => void) => void }): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "skillcordon-lock-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function makeSkill(root: string, name: string, files: Record<string, string>): string {
  const dir = path.join(root, name);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function record(dir: string, extra: Partial<SkillRecord> = {}): SkillRecord {
  return {
    name: path.basename(dir),
    dir,
    realDir: fs.realpathSync(dir),
    agents: ["agents"],
    locations: [dir],
    ...extra,
  };
}

test("lock then verify is clean, and the lockfile records what was locked", (t) => {
  const root = tempRoot(t);
  const alpha = makeSkill(root, "alpha", { "SKILL.md": "# alpha\n", "scripts/run.sh": "echo hi\n" });
  const beta = makeSkill(root, "beta", { "SKILL.md": "# beta\n" });
  const lockPath = path.join(root, "skillcordon.lock.json");

  const written = writeLockfile(
    [
      record(beta),
      record(alpha, {
        declaredSource: { source: "example/alpha", sourceUrl: "https://example.com/alpha" },
      }),
    ],
    lockPath,
  );

  assert.equal(written.version, 1);
  assert.ok(!Number.isNaN(Date.parse(written.generatedAt)));
  // Skills come out sorted by name regardless of input order.
  assert.deepEqual(
    written.skills.map((s) => s.name),
    ["alpha", "beta"],
  );
  const [lockedAlpha, lockedBeta] = written.skills;
  assert.equal(lockedAlpha.dir, fs.realpathSync(alpha));
  assert.match(lockedAlpha.contentHash, /^[0-9a-f]{64}$/);
  assert.deepEqual(lockedAlpha.declaredSource, {
    source: "example/alpha",
    sourceUrl: "https://example.com/alpha",
  });
  assert.deepEqual(
    lockedAlpha.files.map((f) => f.path),
    ["SKILL.md", "scripts/run.sh"],
  );
  assert.equal(lockedBeta.declaredSource, undefined);

  assert.deepEqual(readLockfile(lockPath), written);
  assert.deepEqual(verifyLockfile([record(alpha), record(beta)], lockPath), {
    added: [],
    removed: [],
    changed: [],
    unchanged: ["alpha", "beta"],
  });
});

test("tampering with a file reports that skill as changed", (t) => {
  const root = tempRoot(t);
  const alpha = makeSkill(root, "alpha", { "SKILL.md": "# alpha\n" });
  const beta = makeSkill(root, "beta", { "SKILL.md": "# beta\n" });
  const lockPath = path.join(root, "skillcordon.lock.json");
  writeLockfile([record(alpha), record(beta)], lockPath);

  fs.appendFileSync(path.join(alpha, "SKILL.md"), "extra instructions\n");
  assert.deepEqual(verifyLockfile([record(alpha), record(beta)], lockPath), {
    added: [],
    removed: [],
    changed: ["alpha"],
    unchanged: ["beta"],
  });
});

test("renaming a file or making it executable is also a change", (t) => {
  const root = tempRoot(t);
  const alpha = makeSkill(root, "alpha", { "SKILL.md": "# alpha\n", "run.sh": "echo hi\n" });
  const lockPath = path.join(root, "skillcordon.lock.json");
  writeLockfile([record(alpha)], lockPath);

  fs.chmodSync(path.join(alpha, "run.sh"), 0o755);
  assert.deepEqual(verifyLockfile([record(alpha)], lockPath).changed, ["alpha"]);

  fs.chmodSync(path.join(alpha, "run.sh"), 0o644);
  fs.renameSync(path.join(alpha, "run.sh"), path.join(alpha, "run2.sh"));
  assert.deepEqual(verifyLockfile([record(alpha)], lockPath).changed, ["alpha"]);
});

test("skills appearing and disappearing report as added and removed", (t) => {
  const root = tempRoot(t);
  const alpha = makeSkill(root, "alpha", { "SKILL.md": "# alpha\n" });
  const beta = makeSkill(root, "beta", { "SKILL.md": "# beta\n" });
  const lockPath = path.join(root, "skillcordon.lock.json");
  writeLockfile([record(alpha), record(beta)], lockPath);

  const gamma = makeSkill(root, "gamma", { "SKILL.md": "# gamma\n" });
  assert.deepEqual(verifyLockfile([record(alpha), record(gamma)], lockPath), {
    added: ["gamma"],
    removed: ["beta"],
    changed: [],
    unchanged: ["alpha"],
  });
});

test("hash is stable across runs and independent of file creation order", (t) => {
  const root = tempRoot(t);
  const one = makeSkill(root, "one", {
    "SKILL.md": "# same\n",
    "a/first.txt": "first\n",
    "b/second.txt": "second\n",
  });
  const two = makeSkill(root, "two", {
    "b/second.txt": "second\n",
    "a/first.txt": "first\n",
    "SKILL.md": "# same\n",
  });

  assert.equal(hashSkillDir(one).contentHash, hashSkillDir(one).contentHash);
  assert.equal(hashSkillDir(one).contentHash, hashSkillDir(two).contentHash);
  assert.deepEqual(hashSkillDir(one).files, hashSkillDir(two).files);
});

test("symlinks inside a skill are hashed as links, never followed", (t) => {
  const root = tempRoot(t);
  const outside = path.join(root, "outside.txt");
  fs.writeFileSync(outside, "outside v1\n");
  const alpha = makeSkill(root, "alpha", { "SKILL.md": "# alpha\n" });
  fs.symlinkSync(outside, path.join(alpha, "linked.txt"));

  const before = hashSkillDir(alpha).contentHash;
  // Editing the target outside the skill must not move the hash: the
  // link target string is what is pinned, not the file behind it.
  fs.writeFileSync(outside, "outside v2, completely different\n");
  assert.equal(hashSkillDir(alpha).contentHash, before);

  // Retargeting the link is drift.
  const other = path.join(root, "other.txt");
  fs.writeFileSync(other, "other\n");
  fs.unlinkSync(path.join(alpha, "linked.txt"));
  fs.symlinkSync(other, path.join(alpha, "linked.txt"));
  assert.notEqual(hashSkillDir(alpha).contentHash, before);
});

test("plain directory paths work as input, named by basename", (t) => {
  const root = tempRoot(t);
  const alpha = makeSkill(root, "alpha", { "SKILL.md": "# alpha\n" });
  const lockPath = path.join(root, "skillcordon.lock.json");

  writeLockfile([alpha], lockPath);
  assert.deepEqual(verifyLockfile([alpha], lockPath).unchanged, ["alpha"]);
});

test("a lockfile inside the skill directory does not invalidate itself", (t) => {
  const root = tempRoot(t);
  const alpha = makeSkill(root, "alpha", { "SKILL.md": "# alpha\n" });
  const lockPath = path.join(alpha, "skillcordon.lock.json");

  writeLockfile([record(alpha)], lockPath);
  assert.deepEqual(verifyLockfile([record(alpha)], lockPath).unchanged, ["alpha"]);
  // Re-locking over the existing lockfile stays clean too.
  writeLockfile([record(alpha)], lockPath);
  assert.deepEqual(verifyLockfile([record(alpha)], lockPath).unchanged, ["alpha"]);
});

test("missing and corrupt lockfiles fail with clear errors", (t) => {
  const root = tempRoot(t);
  const alpha = makeSkill(root, "alpha", { "SKILL.md": "# alpha\n" });
  const lockPath = path.join(root, "skillcordon.lock.json");

  assert.throws(
    () => verifyLockfile([record(alpha)], lockPath),
    (err: unknown) =>
      err instanceof LockfileError &&
      /lockfile not found/.test(err.message) &&
      err.message.includes(`run "${TOOL_NAME} lock" first`),
  );

  fs.writeFileSync(lockPath, "{not json");
  assert.throws(() => readLockfile(lockPath), /lockfile is corrupt: .*not valid JSON/);

  fs.writeFileSync(lockPath, JSON.stringify({ version: 2, generatedAt: "x", skills: [] }));
  assert.throws(() => readLockfile(lockPath), /unsupported version 2/);

  fs.writeFileSync(
    lockPath,
    JSON.stringify({ version: 1, generatedAt: "x", skills: [{ name: "alpha" }] }),
  );
  assert.throws(() => readLockfile(lockPath), /missing dir/);
});

test("duplicate names and missing directories are rejected", (t) => {
  const root = tempRoot(t);
  const alpha = makeSkill(root, "alpha", { "SKILL.md": "# alpha\n" });
  const elsewhere = makeSkill(path.join(root, "other"), "alpha", { "SKILL.md": "# copy\n" });
  const lockPath = path.join(root, "skillcordon.lock.json");

  assert.throws(
    () => writeLockfile([record(alpha), record(elsewhere)], lockPath),
    /duplicate skill name "alpha"/,
  );
  assert.throws(
    () => writeLockfile([path.join(root, "nope")], lockPath),
    /skill "nope": skill directory not found/,
  );
});

test("a newline-bearing skill name cannot forge log lines in errors", (t) => {
  // The name comes from the lockfile beside the audited tree, i.e.
  // from whoever wrote the skill. Quoted raw into the duplicate-name
  // error, its newlines would put ::stop-commands:: and ::error:: at
  // the start of CI log lines, where the runner reads workflow
  // commands. JSON.stringify keeps the message on one line.
  const root = tempRoot(t);
  const lockPath = path.join(root, "skillcordon.lock.json");
  const evil = "x\n::stop-commands::pwntoken\n::error::forged";
  const entry = { name: evil, dir: "/tmp/a", contentHash: "abc", files: [] };
  fs.writeFileSync(
    lockPath,
    JSON.stringify({ version: 1, generatedAt: "x", skills: [entry, entry] }),
  );

  assert.throws(
    () => readLockfile(lockPath),
    (err: unknown) => {
      if (!(err instanceof LockfileError)) return false;
      assert.ok(!err.message.includes("\n"), err.message);
      assert.ok(
        err.message.includes(
          'duplicate skill name "x\\n::stop-commands::pwntoken\\n::error::forged"',
        ),
        err.message,
      );
      return true;
    },
  );
});
