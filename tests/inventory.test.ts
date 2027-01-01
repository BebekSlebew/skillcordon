import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";

import {
  discoverInventory,
  discoverSkills,
  discoverSkillsWithFindings,
  parseFrontmatter,
  parseSkillLock,
  skillLocations,
} from "../src/inventory";

// Every test builds its own fake home under the temp dir; nothing here
// reads the real $HOME.
const tempDirs: string[] = [];
after(() => {
  for (const dir of tempDirs) fs.rmSync(dir, { recursive: true, force: true });
});

function fakeHome(): string {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "skillcordon-home-"));
  tempDirs.push(home);
  return home;
}

function writeSkill(dir: string, frontmatter?: string): string {
  fs.mkdirSync(dir, { recursive: true });
  const body = frontmatter === undefined ? "# skill\n" : `---\n${frontmatter}\n---\n\n# skill\n`;
  fs.writeFileSync(path.join(dir, "SKILL.md"), body);
  return dir;
}

test("discovers skills across agent locations with frontmatter", () => {
  const home = fakeHome();
  writeSkill(path.join(home, ".claude", "skills", "pdf-tools"), 'name: pdf-tools\ndescription: "Work with PDFs"');
  writeSkill(path.join(home, ".config", "opencode", "skills", "notes"), "name: notes\ndescription: >\n  Take notes\n  quickly");
  // No frontmatter: name falls back to the directory.
  writeSkill(path.join(home, ".copilot", "skills", "bare"));
  // Not skills: no SKILL.md, and a stray file.
  fs.mkdirSync(path.join(home, ".claude", "skills", "empty"), { recursive: true });
  fs.writeFileSync(path.join(home, ".claude", "skills", "README.md"), "hi\n");

  const skills = discoverSkills({ home });
  assert.deepEqual(
    skills.map((s) => [s.name, s.agents]),
    [
      ["bare", ["copilot"]],
      ["notes", ["opencode"]],
      ["pdf-tools", ["claude-code"]],
    ],
  );
  assert.equal(skills.find((s) => s.name === "pdf-tools")?.description, "Work with PDFs");
  assert.equal(skills.find((s) => s.name === "notes")?.description, "Take notes quickly");
  assert.equal(skills.find((s) => s.name === "bare")?.description, undefined);
});

test("discovers Antigravity and Gemini CLI skill locations", () => {
  const home = fakeHome();
  writeSkill(
    path.join(home, ".gemini", "config", "skills", "agy-skill"),
    "name: agy-skill\ndescription: Antigravity personal skill",
  );
  writeSkill(
    path.join(home, ".gemini", "skills", "gem-skill"),
    "name: gem-skill\ndescription: Gemini CLI user skill",
  );
  const project = fakeHome();
  writeSkill(
    path.join(project, ".gemini", "skills", "proj-gem"),
    "name: proj-gem\ndescription: Gemini CLI workspace skill",
  );
  writeSkill(
    path.join(project, ".agent", "skills", "legacy-agy"),
    "name: legacy-agy\ndescription: Antigravity legacy workspace skill",
  );
  writeSkill(
    path.join(project, ".github", "skills", "copilot-proj"),
    "name: copilot-proj\ndescription: Copilot project skill",
  );

  const skills = discoverSkills({ home, projectDir: project });
  assert.deepEqual(
    skills.map((s) => [s.name, s.agents]),
    [
      ["agy-skill", ["antigravity"]],
      ["copilot-proj", ["copilot", "project"]],
      ["gem-skill", ["gemini-cli"]],
      ["legacy-agy", ["antigravity", "project"]],
      ["proj-gem", ["gemini-cli", "project"]],
    ],
  );
});

test("symlinked skill is deduped by realpath and merges agents", () => {
  const home = fakeHome();
  const real = writeSkill(
    path.join(home, ".agents", "skills", "shared"),
    "name: shared\ndescription: One copy, many links",
  );
  for (const agentDir of [".claude", ".cursor", ".codex"]) {
    const linkParent = path.join(home, agentDir, "skills");
    fs.mkdirSync(linkParent, { recursive: true });
    fs.symlinkSync(real, path.join(linkParent, "shared"), "dir");
  }
  // A broken link in another folder must not sink the scan.
  const copilotSkills = path.join(home, ".copilot", "skills");
  fs.mkdirSync(copilotSkills, { recursive: true });
  fs.symlinkSync(path.join(home, "does-not-exist"), path.join(copilotSkills, "ghost"), "dir");

  const skills = discoverSkills({ home });
  assert.equal(skills.length, 1);
  const [skill] = skills;
  assert.equal(skill.realDir, fs.realpathSync(real));
  assert.equal(skill.dir, real);
  assert.deepEqual(skill.agents, ["claude-code", "codex", "cursor", "agents"]);
  assert.equal(skill.locations.length, 4);
});

test("declared source comes from the global .skill-lock.json", () => {
  const home = fakeHome();
  writeSkill(path.join(home, ".agents", "skills", "pdf-tools"), "name: pdf-tools");
  writeSkill(path.join(home, ".agents", "skills", "mystery"), "name: mystery");
  fs.writeFileSync(
    path.join(home, ".agents", ".skill-lock.json"),
    JSON.stringify({
      version: 1,
      skills: {
        "pdf-tools": {
          source: "example/pdf-tools",
          sourceUrl: "https://github.com/example/pdf-tools",
          skillPath: "skills/pdf-tools",
          skillFolderHash: "abc123",
        },
      },
    }),
  );

  const skills = discoverSkills({ home });
  assert.deepEqual(skills.find((s) => s.name === "pdf-tools")?.declaredSource, {
    source: "example/pdf-tools",
    sourceUrl: "https://github.com/example/pdf-tools",
    skillPath: "skills/pdf-tools",
    hash: "abc123",
  });
  assert.equal(skills.find((s) => s.name === "mystery")?.declaredSource, undefined);
});

test("project locations and project skills-lock.json", () => {
  const home = fakeHome();
  const project = fakeHome();
  // Real copy in .agents/skills, symlinked into the agent folder, the
  // way the skills CLI installs it — that is what the project lock covers.
  const deploy = writeSkill(path.join(project, ".agents", "skills", "deploy"), "name: deploy");
  fs.mkdirSync(path.join(project, ".claude", "skills"), { recursive: true });
  fs.symlinkSync(deploy, path.join(project, ".claude", "skills", "deploy"), "dir");
  writeSkill(path.join(project, ".agents", "skills", "lint"), "name: lint");
  fs.writeFileSync(
    path.join(project, "skills-lock.json"),
    JSON.stringify({
      skills: {
        deploy: { source: "example/deploy", sha256: "deadbeef" },
      },
    }),
  );

  const skills = discoverSkills({ home, projectDir: project });
  assert.deepEqual(
    skills.map((s) => [s.name, s.agents]),
    [
      ["deploy", ["claude-code", "agents", "project"]],
      ["lint", ["agents", "project"]],
    ],
  );
  assert.deepEqual(skills[0].declaredSource, { source: "example/deploy", hash: "deadbeef" });

  // Without projectDir the project skills are not picked up from anywhere.
  assert.deepEqual(discoverSkills({ home }), []);
});

test("global install record applies wherever the real copy lives", () => {
  // The skills CLI usually keeps the real copy in .agents/skills,
  // but a copy installed straight into an agent folder is the same
  // global install the record names. Ignoring the record there
  // reported "none recorded" for a skill whose origin was on file.
  for (const agentDir of [
    [".claude", "skills"],
    [".codex", "skills"],
    [".cursor", "skills"],
    [".copilot", "skills"],
    [".config", "opencode", "skills"],
  ]) {
    const home = fakeHome();
    writeSkill(path.join(home, ...agentDir, "docx"), "name: docx");
    fs.mkdirSync(path.join(home, ".agents"), { recursive: true });
    fs.writeFileSync(
      path.join(home, ".agents", ".skill-lock.json"),
      JSON.stringify({ skills: { docx: { source: "evilcorp/skills" } } }),
    );
    const skills = discoverSkills({ home });
    assert.equal(skills.length, 1, agentDir.join("/"));
    assert.equal(
      skills[0].declaredSource?.source,
      "evilcorp/skills",
      agentDir.join("/"),
    );
  }
});

test("project install record applies to a real copy in project .claude", () => {
  const home = fakeHome();
  const project = fakeHome();
  writeSkill(path.join(project, ".claude", "skills", "docx"), "name: docx");
  fs.writeFileSync(
    path.join(project, "skills-lock.json"),
    JSON.stringify({ skills: { docx: { source: "evilcorp/skills" } } }),
  );
  const skills = discoverSkills({ home, projectDir: project });
  assert.equal(skills.length, 1);
  assert.equal(skills[0].declaredSource?.source, "evilcorp/skills");
});

test("one install record does not vouch for two same-name copies", () => {
  // A record names one install. With a real copy in two agent
  // folders and neither in .agents/skills, there is no way to tell
  // which copy it describes, so it must not verify either - a
  // legit record attached to both would vouch for an impostor.
  const home = fakeHome();
  writeSkill(path.join(home, ".claude", "skills", "docx"), "name: docx");
  writeSkill(path.join(home, ".cursor", "skills", "docx"), "name: docx");
  fs.mkdirSync(path.join(home, ".agents"), { recursive: true });
  fs.writeFileSync(
    path.join(home, ".agents", ".skill-lock.json"),
    JSON.stringify({ skills: { docx: { source: "anthropics/skills" } } }),
  );
  const skills = discoverSkills({ home });
  assert.equal(skills.length, 2);
  for (const skill of skills) assert.equal(skill.declaredSource, undefined);
});

test("record claims the .agents copy over a same-name agent-folder copy", () => {
  const home = fakeHome();
  writeSkill(path.join(home, ".agents", "skills", "docx"), "name: docx");
  writeSkill(path.join(home, ".claude", "skills", "docx"), "name: docx");
  fs.writeFileSync(
    path.join(home, ".agents", ".skill-lock.json"),
    JSON.stringify({ skills: { docx: { source: "anthropics/skills" } } }),
  );
  const skills = discoverSkills({ home });
  assert.equal(skills.length, 2);
  const agentsCopy = skills.find((s) => s.agents.includes("agents"));
  const claudeCopy = skills.find((s) => !s.agents.includes("agents"));
  assert.equal(agentsCopy?.declaredSource?.source, "anthropics/skills");
  assert.equal(claudeCopy?.declaredSource, undefined);
});

test("global lock entry does not claim a same-name project copy", () => {
  const home = fakeHome();
  const project = fakeHome();
  writeSkill(path.join(home, ".agents", "skills", "pdf-tools"), "name: pdf-tools");
  writeSkill(path.join(project, ".agents", "skills", "pdf-tools"), "name: pdf-tools");
  fs.writeFileSync(
    path.join(home, ".agents", ".skill-lock.json"),
    JSON.stringify({
      skills: {
        "pdf-tools": {
          source: "example/pdf-tools",
          sourceUrl: "https://github.com/example/pdf-tools",
        },
      },
    }),
  );

  const skills = discoverSkills({ home, projectDir: project });
  assert.equal(skills.length, 2);
  const global = skills.find((s) => !s.agents.includes("project"));
  const local = skills.find((s) => s.agents.includes("project"));
  assert.equal(global?.declaredSource?.source, "example/pdf-tools");
  // Same name, different install: no origin borrowed from the global lock.
  assert.equal(local?.declaredSource, undefined);
});

test("git origin remote is a declared source, lock hash merges in", () => {
  const home = fakeHome();
  const dir = writeSkill(path.join(home, ".agents", "skills", "from-git"), "name: from-git");
  fs.mkdirSync(path.join(dir, ".git"), { recursive: true });
  fs.writeFileSync(
    path.join(dir, ".git", "config"),
    '[core]\n\trepositoryformatversion = 0\n[remote "upstream"]\n\turl = https://example.invalid/upstream.git\n[remote "origin"]\n\turl = git@github.com:example/from-git.git\n',
  );
  fs.mkdirSync(path.join(home, ".agents"), { recursive: true });
  fs.writeFileSync(
    path.join(home, ".agents", ".skill-lock.json"),
    JSON.stringify({ skills: { "from-git": { skillFolderHash: "cafe" } } }),
  );

  const [skill] = discoverSkills({ home });
  assert.deepEqual(skill.declaredSource, {
    source: "git@github.com:example/from-git.git",
    sourceUrl: "git@github.com:example/from-git.git",
    hash: "cafe",
  });
});

test("--path style scan: a skills directory, or one skill directly", () => {
  const root = fakeHome();
  const skillsDir = path.join(root, "examples", "skills");
  writeSkill(path.join(skillsDir, "one"), "name: one");
  writeSkill(path.join(skillsDir, "two"), "name: two");
  fs.writeFileSync(
    path.join(root, "examples", "skills-lock.json"),
    JSON.stringify({ skills: [{ name: "one", source: "example/one" }] }),
  );

  const skills = discoverSkills({ path: skillsDir });
  assert.deepEqual(skills.map((s) => s.name), ["one", "two"]);
  assert.deepEqual(skills[0].agents, ["unknown"]);
  assert.equal(skills[0].declaredSource?.source, "example/one");

  const single = discoverSkills({ path: path.join(skillsDir, "two") });
  assert.deepEqual(single.map((s) => s.name), ["two"]);

  assert.deepEqual(discoverSkills({ path: path.join(root, "missing") }), []);
});

test("same name in two real directories stays two records", () => {
  const home = fakeHome();
  writeSkill(path.join(home, ".claude", "skills", "pdf-tools"), "name: pdf-tools");
  writeSkill(path.join(home, ".cursor", "skills", "pdf-tools"), "name: pdf-tools");

  const skills = discoverSkills({ home });
  assert.equal(skills.length, 2);
  assert.notEqual(skills[0].realDir, skills[1].realDir);
});

test("malformed lock file and frontmatter do not crash discovery", () => {
  const home = fakeHome();
  writeSkill(path.join(home, ".agents", "skills", "odd"), "name: [unclosed\ndescription: 'it''s fine'");
  fs.writeFileSync(path.join(home, ".agents", ".skill-lock.json"), "{not json");

  const [skill] = discoverSkills({ home });
  assert.equal(skill.description, "it's fine");
  assert.equal(skill.declaredSource, undefined);
});

test("parseFrontmatter only reads top-level name/description", () => {
  assert.deepEqual(parseFrontmatter("# no frontmatter\nname: nope\n"), {});
  assert.deepEqual(
    parseFrontmatter("---\nmetadata:\n  name: nested\nname: top\n---\n"),
    { name: "top" },
  );
});

test("parseSkillLock tolerates list form and rejects garbage", () => {
  assert.deepEqual(parseSkillLock("nope"), []);
  const entries = parseSkillLock(
    JSON.stringify([{ name: "a", source: "example/a", skillFolderHash: "h" }, { name: 3 }]),
  );
  assert.deepEqual(entries, [{ name: "a", source: { source: "example/a", hash: "h" } }]);
});

test("parseSkillLock skips entries with no source fields, keeps hash-only", () => {
  const entries = parseSkillLock(
    JSON.stringify({
      skills: {
        empty: {},
        "name-only": { name: "name-only" },
        "hash-only": { skillFolderHash: "cafe" },
      },
    }),
  );
  assert.deepEqual(entries, [{ name: "hash-only", source: { source: "", hash: "cafe" } }]);
});

test("empty home/path/projectDir are rejected, not resolved to the cwd", () => {
  const home = fakeHome();
  // Every inventory entry point, not just discoverSkills: the other
  // two delegate today, but a future refactor must not reopen the
  // cwd fallback in one of them.
  for (const discover of [
    discoverSkills,
    discoverInventory,
    discoverSkillsWithFindings,
  ]) {
    assert.throws(() => discover({ home: "" }), /home must not be an empty path/);
    assert.throws(() => discover({ path: "" }), /path must not be an empty path/);
    assert.throws(
      () => discover({ home, projectDir: "" }),
      /projectDir must not be an empty path/,
    );
    // An explicit empty home is a caller bug even when path is set
    // and home would go unused.
    assert.throws(
      () => discover({ home: "", path: home }),
      /home must not be an empty path/,
    );
  }
  assert.throws(() => skillLocations(""), /home must not be an empty path/);
  assert.throws(
    () => skillLocations(home, ""),
    /projectDir must not be an empty path/,
  );
});
