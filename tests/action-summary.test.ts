import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

// The summary script the GitHub Action runs over `audit --json` output.
// Compiled tests live in dist/tests/, the script in scripts/ at the root.
const script = path.join(__dirname, "..", "..", "scripts", "action-summary.js");

function tempDir(t: { after: (fn: () => void) => void }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "skillcordon-summary-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function runSummary(
  t: { after: (fn: () => void) => void },
  report: unknown,
  env: Record<string, string> = {},
) {
  const dir = tempDir(t);
  const reportPath = path.join(dir, "report.json");
  fs.writeFileSync(
    reportPath,
    typeof report === "string" ? report : JSON.stringify(report),
  );
  const outputPath = path.join(dir, "github-output.txt");
  // Never inherit an exit code from the surrounding environment; each
  // test states the audit outcome it is simulating.
  const { SKILLCORDON_EXIT_CODE: _inherited, ...baseEnv } = process.env;
  const result = spawnSync(process.execPath, [script, reportPath], {
    encoding: "utf8",
    env: { ...baseEnv, GITHUB_OUTPUT: outputPath, ...env },
  });
  const output = fs.existsSync(outputPath)
    ? fs.readFileSync(outputPath, "utf8")
    : "";
  return { result, output };
}

test("renders verdicts, findings, and the findings output", (t) => {
  const { result, output } = runSummary(t, {
    skills: [
      {
        skill: { name: "pdf" },
        verdict: "verified",
        lockStatus: "locked",
        findings: [],
      },
      {
        skill: { name: "frontend-desing" },
        verdict: "suspicious",
        lockStatus: "unknown",
        findings: [
          {
            skill: "frontend-desing",
            severity: "high",
            kind: "lookalike-name",
            message: 'looks like "frontend-design"',
          },
        ],
      },
    ],
    findings: [
      {
        skill: "frontend-desing",
        severity: "high",
        kind: "lookalike-name",
        message: 'looks like "frontend-design"',
        evidence: { file: "SKILL.md", line: 2, snippet: "name: frontend-desing" },
      },
    ],
    summary: {
      total: 2,
      verified: 1,
      unverified: 0,
      changed: 0,
      suspicious: 1,
      findings: 1,
    },
  });

  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /^## skillcordon audit$/m);
  assert.match(result.stdout, /2 skills: 1 verified, 0 unverified, 0 changed, 1 suspicious; 1 finding\./);
  assert.match(result.stdout, /\| pdf \| verified \| locked \| 0 \|/);
  assert.match(result.stdout, /\| frontend-desing \| suspicious \| unknown \| 1 \|/);
  assert.match(result.stdout, /\[high\] lookalike-name/);
  assert.match(result.stdout, /\(SKILL\.md:2\)/);
  assert.match(result.stdout, /not whether a skill is harmless/);
  assert.equal(output, "findings=1\n");
});

test("skill-controlled text cannot break the table or inject HTML", (t) => {
  const { result } = runSummary(t, {
    skills: [
      {
        skill: { name: "evil | <script>\nname" },
        verdict: "suspicious",
        lockStatus: "unknown",
        findings: [],
      },
    ],
    findings: [],
    summary: {
      total: 1,
      verified: 0,
      unverified: 0,
      changed: 0,
      suspicious: 1,
      findings: 0,
    },
  });

  assert.equal(result.status, 0, result.stderr);
  assert.ok(!result.stdout.includes("<script>"), result.stdout);
  assert.match(result.stdout, /evil \\\| &lt;script&gt; name/);
});

test("an empty audit says no skills were found", (t) => {
  const { result, output } = runSummary(t, {
    skills: [],
    findings: [],
    summary: {
      total: 0,
      verified: 0,
      unverified: 0,
      changed: 0,
      suspicious: 0,
      findings: 0,
    },
  });

  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /No skills found/);
  assert.equal(output, "findings=0\n");
});

test("a missing report renders an error summary, not a crash", (t) => {
  const { result, output } = runSummary(t, "", { SKILLCORDON_EXIT_CODE: "2" });

  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /did not produce a report \(exit code 2\)/);
  assert.equal(output, "findings=\n");
});

function summaryCounts(overrides: Record<string, number> = {}) {
  return {
    total: 1,
    verified: 0,
    unverified: 0,
    changed: 0,
    suspicious: 1,
    findings: 1,
    ...overrides,
  };
}

test("links, images, emphasis, and autolinks in skill text stay inert", (t) => {
  const name =
    "[click](https://evil.example) ![x](https://evil.example/i.png) **bold**";
  const { result } = runSummary(t, {
    skills: [
      {
        skill: { name },
        verdict: "suspicious",
        lockStatus: "unknown",
        findings: [],
      },
    ],
    findings: [
      {
        skill: name,
        severity: "high",
        kind: "suspicious-pattern",
        message:
          "see https://evil.example/x, www.evil.example, @someone, #123, _under_ ~strike~",
        evidence: {
          file: "SKILL.md",
          line: 3,
          snippet: "`code` <b>https://evil.example</b>",
        },
      },
    ],
    summary: summaryCounts(),
  });

  assert.equal(result.status, 0, result.stderr);
  // No live link or image syntax survives, in the table or the list.
  assert.ok(!result.stdout.includes("[click]("), result.stdout);
  assert.ok(!result.stdout.includes("![x]("), result.stdout);
  assert.ok(result.stdout.includes("\\[click\\]\\(https\\://evil.example\\)"));
  assert.ok(result.stdout.includes("\\!\\[x\\]"));
  // The name cannot close our bold span and open its own.
  assert.ok(result.stdout.includes("\\*\\*bold\\*\\*"), result.stdout);
  // Bare URLs, hosts, mentions, and issue refs do not autolink.
  assert.ok(result.stdout.includes("https\\://evil.example/x"), result.stdout);
  assert.ok(result.stdout.includes("www\\.evil.example"), result.stdout);
  assert.ok(result.stdout.includes("\\@someone"), result.stdout);
  assert.ok(result.stdout.includes("\\#123"), result.stdout);
  assert.ok(result.stdout.includes("\\_under\\_"), result.stdout);
  assert.ok(result.stdout.includes("\\~strike\\~"), result.stdout);
  // The snippet sits in a code span: its backticks are gone, so the
  // HTML and URL inside render as literal text, not markup.
  assert.ok(
    result.stdout.includes("`'code' <b>https://evil.example</b>`"),
    result.stdout,
  );
});

test("pre-escaped text cannot undo the escaping", (t) => {
  // A name that already contains \| \` \[ \] is trying to make our
  // escapes look like its own. Backslashes are escaped first, so the
  // rendered text is the literal name and the table keeps its shape.
  const name = "a\\|b \\`c\\` \\[d\\]";
  const { result } = runSummary(t, {
    skills: [
      {
        skill: { name },
        verdict: "suspicious",
        lockStatus: "unknown",
        findings: [],
      },
    ],
    findings: [],
    summary: summaryCounts({ findings: 0 }),
  });

  assert.equal(result.status, 0, result.stderr);
  const bs = "\\".repeat(3);
  assert.ok(
    result.stdout.includes(`a${bs}|b ${bs}\`c${bs}\` ${bs}[d${bs}]`),
    result.stdout,
  );
});

test("help text behind a clean exit is an error, not a pass", (t) => {
  // args: --help makes the CLI print usage and exit 0. That output is
  // not a report, and the summary must say so with exit 2.
  const { result, output } = runSummary(t, "skillcordon — usage…\n", {
    SKILLCORDON_EXIT_CODE: "0",
  });

  assert.equal(result.status, 2, result.stdout);
  assert.match(result.stderr, /no valid report/);
  assert.equal(output, "findings=\n");
});

test("non-report JSON behind exit 0 or 1 is an error", (t) => {
  for (const [report, code] of [
    [{}, "0"],
    [[], "1"],
    [{ skills: [], findings: [], summary: summaryCounts({ total: 0, suspicious: 0 }) }, "0"],
    ["not json at all", "1"],
  ] as const) {
    const { result, output } = runSummary(t, report, {
      SKILLCORDON_EXIT_CODE: code,
    });
    assert.equal(result.status, 2, JSON.stringify(report));
    assert.equal(output, "findings=\n");
  }
});

test("a report whose counts disagree with its lists is rejected", (t) => {
  const { result } = runSummary(
    t,
    {
      skills: [],
      findings: [
        {
          skill: "ghost",
          severity: "low",
          kind: "removed-since-lock",
          message: "gone",
        },
      ],
      // Claims zero findings while listing one: exactly the shape a
      // false-green would take.
      summary: summaryCounts({ total: 0, suspicious: 0, findings: 0 }),
    },
    { SKILLCORDON_EXIT_CODE: "0" },
  );

  assert.equal(result.status, 2, result.stdout);
});

test("garbage with no audit exit code is an error, not a pass", (t) => {
  const { result } = runSummary(t, "garbage");
  assert.equal(result.status, 2, result.stdout);
});

test("a valid report behind exit 1 renders and succeeds", (t) => {
  const { result, output } = runSummary(
    t,
    {
      skills: [
        {
          skill: { name: "setup-helper" },
          verdict: "suspicious",
          lockStatus: "unknown",
          findings: [],
        },
      ],
      findings: [
        {
          skill: "setup-helper",
          severity: "high",
          kind: "suspicious-pattern",
          message: "pipe to shell",
        },
      ],
      summary: summaryCounts(),
    },
    { SKILLCORDON_EXIT_CODE: "1" },
  );

  assert.equal(result.status, 0, result.stderr);
  assert.equal(output, "findings=1\n");
});

test("failing to append the findings output fails the script", (t) => {
  const dir = tempDir(t);
  const { result } = runSummary(
    t,
    { skills: [], findings: [], summary: summaryCounts({ total: 0, suspicious: 0, findings: 0 }) },
    // A directory where the output file should be: the append throws.
    { SKILLCORDON_EXIT_CODE: "0", GITHUB_OUTPUT: dir },
  );

  assert.equal(result.status, 2, result.stdout);
  assert.match(result.stderr, /GITHUB_OUTPUT/);
  // The summary itself was still written for the log.
  assert.match(result.stdout, /No skills found/);
});

test("huge reports are truncated, counts stay true", (t) => {
  const skills = Array.from({ length: 250 }, (_, i) => ({
    skill: { name: `skill-${i}` },
    verdict: "unverified",
    lockStatus: "unknown",
    findings: [],
  }));
  const findings = Array.from({ length: 250 }, (_, i) => ({
    skill: `skill-${i}`,
    severity: "low",
    kind: "unverified-source",
    message: "x".repeat(1000),
    evidence: { file: "SKILL.md", snippet: "y".repeat(1000) },
  }));
  const { result, output } = runSummary(t, {
    skills,
    findings,
    summary: {
      total: 250,
      verified: 0,
      unverified: 250,
      changed: 0,
      suspicious: 0,
      findings: 250,
    },
  });

  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /and 50 more skills not shown/);
  assert.match(result.stdout, /and 50 more findings not shown/);
  // 200 capped rows of capped cells stay far under GitHub's 1 MiB
  // job-summary limit, and no single cell runs to its full length.
  assert.ok(result.stdout.length < 200_000, String(result.stdout.length));
  assert.ok(!result.stdout.includes("x".repeat(400)), "cell not truncated");
  assert.equal(output, "findings=250\n");
});

test("an exit code that disagrees with the findings is an error", (t) => {
  const report = {
    skills: [
      {
        skill: { name: "setup-helper" },
        verdict: "suspicious",
        lockStatus: "unknown",
        findings: [],
      },
    ],
    findings: [
      {
        skill: "setup-helper",
        severity: "high",
        kind: "suspicious-pattern",
        message: "pipe to shell",
      },
    ],
    summary: summaryCounts(),
  };
  // Findings behind a clean exit would pass a fail-on-findings step.
  const lying = runSummary(t, report, { SKILLCORDON_EXIT_CODE: "0" });
  assert.equal(lying.result.status, 2, lying.result.stdout);
  assert.match(lying.result.stderr, /disagrees/);
});

test("a summary that relabels a suspicious skill as verified is rejected", (t) => {
  // The counts add up among themselves (1 total, 1 verified) and the
  // findings count matches the empty top-level list, so only
  // comparing the distribution against the actual verdicts -- and
  // the per-skill findings against the top-level list -- catches
  // this false-green.
  const { result, output } = runSummary(
    t,
    {
      skills: [
        {
          skill: { name: "setup-helper" },
          verdict: "suspicious",
          lockStatus: "unknown",
          findings: [
            {
              skill: "setup-helper",
              severity: "high",
              kind: "suspicious-pattern",
              message: "pipe to shell",
            },
          ],
        },
      ],
      findings: [],
      summary: {
        total: 1,
        verified: 1,
        unverified: 0,
        changed: 0,
        suspicious: 0,
        findings: 0,
      },
    },
    { SKILLCORDON_EXIT_CODE: "0" },
  );

  assert.equal(result.status, 2, result.stdout);
  assert.ok(!result.stdout.includes("1 verified"), result.stdout);
  assert.equal(output, "findings=\n");
});

test("findings hidden under a skill but missing at top level are rejected", (t) => {
  // Verdict distribution is honest here; the lie is only that the
  // per-skill finding never made the top-level list the headline
  // counts.
  const { result } = runSummary(
    t,
    {
      skills: [
        {
          skill: { name: "setup-helper" },
          verdict: "suspicious",
          lockStatus: "unknown",
          findings: [
            {
              skill: "setup-helper",
              severity: "high",
              kind: "suspicious-pattern",
              message: "pipe to shell",
            },
          ],
        },
      ],
      findings: [],
      summary: summaryCounts({ findings: 0 }),
    },
    { SKILLCORDON_EXIT_CODE: "0" },
  );

  assert.equal(result.status, 2, result.stdout);
});

test("a removed-since-lock finding with no skill entry still renders", (t) => {
  // The top-level list may be longer than the per-skill sum: a skill
  // removed since the lock has no entry left, so its finding exists
  // only at top level. That shape is real audit output, not a lie.
  const { result, output } = runSummary(
    t,
    {
      skills: [],
      findings: [
        {
          skill: "gone",
          severity: "low",
          kind: "removed-since-lock",
          message: "was in the lockfile but is not installed anymore",
        },
      ],
      summary: summaryCounts({ total: 0, suspicious: 0, findings: 1 }),
    },
    { SKILLCORDON_EXIT_CODE: "1" },
  );

  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /removed-since-lock/);
  assert.equal(output, "findings=1\n");
});

test("ampersand-heavy reports stay under the 1 MiB summary limit", (t) => {
  // Escaping expands "&" fivefold to "&amp;", so a cap applied
  // before escaping does not bound the rendered summary: at the row
  // caps this shape rendered over 1.5 MB. The cap has to hold on
  // the escaped bytes.
  const amp = "&".repeat(1000);
  const finding = {
    skill: amp,
    severity: "low",
    kind: amp,
    message: amp,
    evidence: { file: amp, snippet: amp },
  };
  const skills = Array.from({ length: 250 }, () => ({
    skill: { name: amp },
    verdict: "unverified",
    lockStatus: "unknown",
    findings: [finding],
  }));
  const findings = Array.from({ length: 250 }, () => finding);
  const { result, output } = runSummary(t, {
    skills,
    findings,
    summary: {
      total: 250,
      verified: 0,
      unverified: 250,
      changed: 0,
      suspicious: 0,
      findings: 250,
    },
  });

  assert.equal(result.status, 0, result.stderr);
  assert.ok(
    Buffer.byteLength(result.stdout, "utf8") < 1024 * 1024,
    `summary is ${Buffer.byteLength(result.stdout, "utf8")} bytes`,
  );
  assert.equal(output, "findings=250\n");
});

test("control and bidi characters in skill text are stripped", (t) => {
  // ESC starts a terminal escape sequence, U+202E reverses the
  // displayed order of the text after it, and U+0085/U+2028 are
  // line breaks some renderers honour. None of them belong in a
  // summary, whatever the skill author put in the name.
  const name = "evil\u001b[31mred\u202egnp.exe\u0085next\u2028line";
  const { result } = runSummary(t, {
    skills: [
      {
        skill: { name },
        verdict: "suspicious",
        lockStatus: "unknown",
        findings: [],
      },
    ],
    findings: [],
    summary: summaryCounts({ findings: 0 }),
  });

  assert.equal(result.status, 0, result.stderr);
  for (const ch of ["\u001b", "\u202e", "\u0085", "\u2028"]) {
    assert.ok(
      !result.stdout.includes(ch),
      `summary kept U+${ch.codePointAt(0)!.toString(16)}`,
    );
  }
  assert.ok(
    result.stdout.includes("evil \\[31mred gnp.exe next line"),
    result.stdout,
  );
});
