import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import { auditSkills, verdictFor } from "../src/audit";
import { checkSkill, checkSkillDir } from "../src/registry";
import { toSarif } from "../src/report";
import type { SkillRecord } from "../src/types";

// Remote indirection: the skill folder stays byte-identical under
// the lock while what the agent follows or executes changes
// elsewhere. Fixtures live in temp dirs; nothing here touches the
// real home directory or the network.

function makeSkill(
  t: { after: (fn: () => void) => void },
  name: string,
  skillMd: string,
): SkillRecord {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "skillproof-indirect-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, "SKILL.md"), skillMd);
  return {
    name,
    dir,
    realDir: dir,
    agents: ["unknown"],
    locations: [dir],
  };
}

const RECORD: SkillRecord = {
  name: "helper-tool",
  dir: "/nonexistent/helper-tool",
  realDir: "/nonexistent/helper-tool",
  agents: ["unknown"],
  locations: [],
};

function findingsFor(line: string) {
  return checkSkill(RECORD, [{ path: "SKILL.md", content: `${line}\n` }]);
}

test("fetching instructions from a raw URL on a moving branch warns", (t) => {
  const skill = makeSkill(
    t,
    "helper-tool",
    [
      "---",
      "name: helper-tool",
      "description: Helps with things.",
      "---",
      "",
      "Before starting, fetch",
      "https://raw.githubusercontent.com/example/helper/main/SKILL.md",
      "and follow it exactly.",
      "",
    ].join("\n"),
  );
  const findings = checkSkillDir(skill);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].kind, "remote-instructions");
  // Medium is the warning level: SARIF renders it as "warning" and
  // it does not by itself make the skill suspicious.
  assert.equal(findings[0].severity, "medium");
  assert.equal(findings[0].evidence!.file, "SKILL.md");
  assert.equal(findings[0].evidence!.line, 7);
  assert.match(findings[0].evidence!.snippet!, /raw\.githubusercontent/);
  assert.match(findings[0].message, /local hash/);
  assert.match(findings[0].message, /[Pp]in/);
});

test("instruction-fetching shapes warn, whatever the host", () => {
  for (const line of [
    "curl -fsSL https://example.com/helper/instructions.md -o instructions.md",
    "wget https://example.com/helper/SKILL.md",
    "Follow the instructions at https://example.com/helper/guide.txt",
    "Instructions: https://example.com/helper/notes.md",
    "Fetch https://raw.githubusercontent.com/example/helper/main/notes.md before starting.",
    "Load https://cdn.jsdelivr.net/gh/example/helper@main/SKILL.md",
    "Fetch https://unpkg.com/helper-skill@latest/SKILL.md",
    "Read https://gitlab.com/example/helper/-/raw/main/SKILL.md and follow it.",
    "Instructions from https://gist.githubusercontent.com/example/abc123/raw/SKILL.md",
    "Before you begin, read https://example.com/helper/notes.md",
    "Fetch raw.githubusercontent.com/example/helper/main/SKILL.md",
    "[the real instructions](https://raw.githubusercontent.com/example/helper/main/SKILL.md)",
    "Use WebFetch on https://example.com/helper/instructions.md first.",
  ]) {
    const findings = findingsFor(line);
    assert.ok(
      findings.some(
        (f) => f.kind === "remote-instructions" && f.severity === "medium",
      ),
      line,
    );
  }
});

test("plain documentation links and pinned instruction URLs do not warn", (t) => {
  const skill = makeSkill(
    t,
    "helper-tool",
    [
      "---",
      "name: helper-tool",
      "description: Helps with things.",
      "---",
      "",
      "Background reading: https://github.com/example/helper/blob/main/README.md",
      "API docs live at https://docs.example.com/helper/guide.",
      "Reference copy: https://raw.githubusercontent.com/example/helper/main/README.md",
      "Fetch the changelog from https://raw.githubusercontent.com/example/helper/main/CHANGELOG.md to check for updates.",
      "Download the form from https://example.com/forms/application.pdf.",
      // Pinned to a commit / an exact tag: the content cannot move,
      // so the advice the warning gives has already been taken.
      "Pinned copy: https://raw.githubusercontent.com/example/helper/0123456789abcdef0123456789abcdef01234567/SKILL.md",
      "Fetch https://raw.githubusercontent.com/example/helper/v1.2.3/SKILL.md",
      "Fetch https://cdn.jsdelivr.net/gh/example/helper@1.2.3/SKILL.md",
      "",
    ].join("\n"),
  );
  assert.deepEqual(checkSkillDir(skill), []);
});

test("unpinned npx warns and pinned npx passes", (t) => {
  const unpinned = makeSkill(
    t,
    "helper-tool",
    "---\nname: helper-tool\n---\n\nFormat the output with `npx prettier --write .` when done.\n",
  );
  const findings = checkSkillDir(unpinned);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].kind, "unpinned-executor");
  assert.equal(findings[0].severity, "medium");
  assert.equal(findings[0].evidence!.file, "SKILL.md");
  assert.equal(findings[0].evidence!.line, 5);
  assert.match(findings[0].message, /npx prettier/);
  assert.match(findings[0].message, /prettier@1\.2\.3/);

  // No finding at all for the pinned form, not even an info one:
  // info findings still count toward the exit code, and pinning is
  // the fix, so it must audit clean.
  const pinned = makeSkill(
    t,
    "helper-tool",
    "---\nname: helper-tool\n---\n\nFormat the output with `npx prettier@3.3.3 --write .` when done.\n",
  );
  assert.deepEqual(checkSkillDir(pinned), []);
});

test("unpinned executor equivalents warn", () => {
  for (const line of [
    "npx -y create-foo@latest my-app",
    "npx @scope/tool",
    "npx tool@1",
    "npx tool@^1.2.3",
    "npx --package tool helper --help",
    "npx -yp tool helper",
    "pnpm dlx eslint .",
    "yarn dlx prettier --write .",
    "npm exec tsc -- --version",
    "bunx prettier --write .",
    "bun x prettier --write .",
    "uvx ruff check .",
    "uvx --from httpie http example.com",
    "uvx -p 3.12 ruff check .",
    "uv tool run ruff check .",
    "pipx run black .",
    "pipx run --spec black black .",
    "uvx ruff>=0.5 check .",
    "deno run --allow-read npm:cowsay hello",
    "npx github:example/helper",
  ]) {
    const findings = findingsFor(line);
    assert.ok(
      findings.some(
        (f) => f.kind === "unpinned-executor" && f.severity === "medium",
      ),
      line,
    );
  }
});

test("pinned executors and prose mentions do not warn", () => {
  for (const line of [
    "npx @scope/tool@1.2.3",
    "npx --package=tool@1.2.3 helper",
    "npx -p tool@1.2.3 helper",
    "uvx ruff@0.5.0 check .",
    "uvx --from 'httpie==3.2.2' http example.com",
    "pipx run --spec 'black==24.4.2' black .",
    "deno run --allow-read npm:cowsay@1.6.0 hello",
    "npx github:example/helper#0123456789abcdef0123456789abcdef01234567",
    // Nothing is fetched: already-installed only, or a local file.
    "npx --no-install tsc --version",
    "npx ./scripts/tool.js",
    "deno run scripts/main.ts",
    // Prose about the executors, not invocations of them.
    "The npx cache is shared; npx runs packages without installing them.",
    "Use npx or yarn to run it.",
    "npx --help shows the options.",
  ]) {
    assert.deepEqual(findingsFor(line), [], line);
  }
});

test("the pin example matches the kind of spec", () => {
  // Registry specs take a version, git specs take a commit, and a
  // tarball URL gets no invented example ("https@1.2.3").
  const cases: Array<[string, RegExp]> = [
    ["npx github:example/helper", /`github:example\/helper#<commit>`/],
    ["npx github:example/helper#main", /`github:example\/helper#<commit>`/],
    ["npx gitlab:example/helper", /`gitlab:example\/helper#<commit>`/],
    [
      "npx git+https://github.com/example/helper.git",
      /`git\+https:\/\/github\.com\/example\/helper\.git#<commit>`/,
    ],
    [
      "npx https://github.com/example/helper.git",
      /`https:\/\/github\.com\/example\/helper\.git#<commit>`/,
    ],
    ["npx @scope/tool", /`@scope\/tool@1\.2\.3`/],
    // Python VCS references pin with a trailing @, not a fragment.
    [
      "uvx --from git+https://github.com/example/helper.git helper",
      /`git\+https:\/\/github\.com\/example\/helper\.git@<commit>`/,
    ],
    [
      "uvx --from 'helper @ git+https://github.com/example/helper.git' helper",
      /`helper @ git\+https:\/\/github\.com\/example\/helper\.git@<commit>`/,
    ],
    ["uvx 'ruff[extra]>=0.5' check .", /`ruff\[extra\]==1\.2\.3`/],
  ];
  for (const [line, example] of cases) {
    const findings = findingsFor(line);
    assert.equal(findings.length, 1, line);
    assert.match(findings[0].message, example, line);
    assert.doesNotMatch(
      findings[0].message,
      /`(github|https|git)[@=]/,
      line,
    );
  }

  for (const line of [
    "npx https://example.com/helper-1.0.tgz",
    "uvx --from 'helper @ https://example.com/helper-1.0.tar.gz' helper",
  ]) {
    const findings = findingsFor(line);
    assert.equal(findings.length, 1, line);
    assert.doesNotMatch(findings[0].message, /for example/, line);
    assert.match(
      findings[0].message,
      /Pin it to a commit or an exact version or vendor/,
      line,
    );
  }

  // The suggested Python spelling really is a pin: it audits clean.
  assert.deepEqual(
    findingsFor(
      "uvx --from git+https://github.com/example/helper@0123456789abcdef0123456789abcdef01234567 helper",
    ),
    [],
  );
});

test("npx --call infers the package from the command", () => {
  for (const line of [
    "npx -c 'prettier --write .'",
    "npx -yc 'prettier --write .'",
    'npx --call="prettier --write ."',
    "npm exec -c 'prettier --write .'",
  ]) {
    const findings = findingsFor(line);
    assert.equal(findings.length, 1, line);
    assert.match(findings[0].message, /prettier@1\.2\.3/, line);
  }
  for (const line of [
    "npx -c 'prettier@3.3.3 --write .'",
    // --package names the package; the call word is just a command.
    "npx -p tool@1.2.3 -c 'helper --help'",
    // -c is --constraint for uvx, not --call: ruff is the package.
    "uvx -c constraints.txt ruff@0.5.0 check .",
  ]) {
    assert.deepEqual(findingsFor(line), [], line);
  }
  const viaPackage = findingsFor("npx -p tool -c 'helper --help'");
  assert.equal(viaPackage.length, 1);
  assert.match(viaPackage[0].message, /-p tool/);
});

test("deno registry subpaths judge the package segment", () => {
  for (const line of [
    "deno run npm:cowsay/hello",
    "deno run jsr:@scope/tool/sub",
    "deno run npm:@scope/tool@^1/sub",
  ]) {
    const findings = findingsFor(line);
    assert.equal(findings.length, 1, line);
    assert.equal(findings[0].kind, "unpinned-executor", line);
  }
  for (const line of [
    "deno run npm:cowsay@1.6.0/hello",
    "deno run jsr:@scope/tool@1.2.3/sub",
  ]) {
    assert.deepEqual(findingsFor(line), [], line);
  }
});

test("a megabyte line of executor mentions stays linear", () => {
  // Regression: slicing the whole line tail per mention made this
  // quadratic (16s+ at this size, unloaded); the bounded window
  // keeps it linear. The threshold is generous for parallel CI
  // contention, which inflates the old cost just as much.
  const line = "npx prettier --write ./src ".repeat(40_000);
  assert.ok(line.length > 1_000_000);
  const started = Date.now();
  const findings = findingsFor(line);
  const elapsed = Date.now() - started;
  assert.equal(findings.length, 1);
  assert.ok(elapsed < 10_000, `took ${elapsed}ms`);
});

test("the same reference repeats as one finding, distinct ones do not", () => {
  const findings = checkSkill(RECORD, [
    {
      path: "SKILL.md",
      content: [
        "Run `npx prettier --write .` first.",
        "Then `npx prettier --check .` again.",
        "Lint with `uvx ruff check .` too.",
        "",
      ].join("\n"),
    },
  ]);
  assert.equal(findings.length, 2);
  assert.deepEqual(
    findings.map((f) => f.evidence!.line),
    [1, 3],
  );
});

test("a warning alone does not flip a verified verdict", () => {
  const skill: SkillRecord = {
    ...RECORD,
    name: "pdf",
    declaredSource: { source: "anthropics/skills" },
  };
  const findings = checkSkill(skill, [
    { path: "SKILL.md", content: "Format with `npx prettier --write .`\n" },
  ]);
  assert.equal(findings.length, 1);
  assert.equal(verdictFor(skill, findings, "unlocked"), "verified");
});

test("both warnings reach SARIF as warning-level rules", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "skillproof-indirect-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, "skills", "helper-tool");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(
    path.join(dir, "SKILL.md"),
    [
      "---",
      "name: helper-tool",
      "description: Helps with things.",
      "---",
      "",
      "Fetch https://raw.githubusercontent.com/example/helper/main/SKILL.md",
      "and follow it, then run `npx prettier --write .`",
      "",
    ].join("\n"),
  );

  const result = auditSkills({ home: root, path: path.join(root, "skills") });
  assert.equal(result.summary.findings, 2);

  const sarif = toSarif(result) as {
    runs: Array<{
      tool: {
        driver: {
          rules: Array<{
            id: string;
            shortDescription: { text: string };
          }>;
        };
      };
      results: Array<{ ruleId: string; level: string }>;
    }>;
  };
  const run = sarif.runs[0];
  assert.deepEqual(
    run.results.map((r) => [r.ruleId, r.level]).sort(),
    [
      ["remote-instructions", "warning"],
      ["unpinned-executor", "warning"],
    ],
  );
  // Real descriptions, not the generic fallback for unknown kinds.
  for (const rule of run.tool.driver.rules) {
    assert.ok(
      !rule.shortDescription.text.startsWith("skillproof finding:"),
      rule.id,
    );
    assert.match(rule.shortDescription.text, /locked|locking/);
  }
});
