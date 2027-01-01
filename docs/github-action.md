# GitHub Action

`action.yml` in the repo root is a composite action that audits agent
skills in a workflow and writes the result to the job summary (the
summary shown on the run and linked from the pull request checks). It
does not post a PR comment, so it needs no token and no extra
permissions.

The package is not published yet. The action builds the CLI from its
own checkout (`npm ci --ignore-scripts` + `npm run build` in the
action directory), so it works today from a git ref:

```yaml
name: skill audit
on: [push, pull_request]

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      # Pin a full commit SHA you have read, not a branch like @main
      # or a mutable tag: the ref decides whose code runs in your CI.
      - uses: BebekSlebew/skillcordon@<full-commit-sha>
        with:
          # Audit one skills directory instead of the runner's home.
          path: .agents/skills
          # fail-on-findings: "false"  # report only, never fail
```

Inputs:

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | empty | Skills directory to audit (`--path`). Empty audits the agent locations under `home`. Single line only. |
| `home` | empty | Home directory to look under (`--home`). Empty uses the runner's home. Single line only. |
| `args` | empty | Extra `audit` arguments, split on whitespace on one line (CR/LF is rejected, not truncated). `--json` is always passed; `--sarif`, `--help`, and `--version` are rejected because the summary is built from the JSON report. `--path`/`--home` here come after the inputs, so they win if both are set. |
| `fail-on-findings` | `"true"` | Fail the step when findings are reported (exit code 1). Audit errors (exit code 2) always fail. |
| `node-version` | `"20"` | Node.js version used to build and run the CLI. |

Outputs: `findings` (count from the report, empty if the audit
errored) and `exit-code` (0 clean, 1 findings, 2 error).

The summary treats everything a skill controls (names, messages,
snippets) as untrusted text: it is flattened to one line and escaped
so it cannot break the table, inject HTML, or plant links, images,
or autolinks in the summary page. Long lists are truncated with a
count of what was left out; the `findings` output is always the true
total. The same goes for the log: the CLI's stderr is captured and
re-emitted line by line with a prefix, so a skill name containing a
newline and `::error::...` cannot forge a workflow command. If the
audit exits 0 or 1 without producing a valid report, or the
summary/outputs cannot be written, the step fails instead of
reporting a clean audit that never happened.

In this repo's own CI, `.github/workflows/ci.yml` runs `npm run check`
on Node 18, 20, 22, and 24, plus a smoke job that runs the action
against an empty skills directory (clean), a flagged skill with
`fail-on-findings` both off and on, a missing directory (error), a
stray `--help` in `args` (rejected), and a lockfile whose duplicate
skill name carries a forged workflow command (error, and the forged
line never reaches the log raw). Actions in both files are
pinned by commit SHA; `.github/dependabot.yml` proposes updates.

## Running without the action

The package is not on npm yet, so `npx skillcordon` does not resolve.
Once it is published, the same audit can run without the action
checkout:

```yaml
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0
        with:
          node-version: 20
      # Pin an exact version once published.
      - run: npx --yes skillcordon@<version> audit --path .agents/skills
```

At that point the action can switch to the published package (pinned
to a version) instead of building from source, or stay as-is for
people who prefer auditing from a git ref they can read.
