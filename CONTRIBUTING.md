# Contributing

Thanks for looking. skillcordon audits installed agent skills for
provenance and drift. The most useful contributions right now are
registry entries, false-positive reports, and pattern checks with a
real example behind them.

## Dev setup

You need Node 18 or newer.

```bash
npm install
npm run check
```

`npm run check` builds with TypeScript and runs the whole test suite
(`node:test` against the compiled output in `dist/`). It must pass with
no network and no credentials — if your change needs either, it's
probably the wrong shape for this tool. Tests never touch your real
home directory; they build fake ones in temp folders and pass `--home`
or `--path`. Keep it that way.

A few house rules:

- Zero runtime dependencies. `typescript` and `@types/node` are
  devDependencies and that's the whole list.
- One feature per module in `src/`. Only `src/cli.ts` wires commands
  together; shared types live in `src/types.ts`.
- The CLI makes no network calls, ever. It reads local files; that's
  the design, not a missing feature.
- Verdicts are verified / unverified / changed / suspicious. Never
  "safe", in code, docs, or test names.
- Heuristic findings label themselves as heuristics and carry evidence
  (file and line, or the matched snippet). A finding a user can't go
  check themselves isn't finished.

## Adding a skill to the registry

The registry is `src/registry.json`. It maps a well-known skill name to
the publisher people expect it from, so audit can flag the same name
arriving from somewhere else. An entry looks like:

```json
{
  "name": "pdf",
  "publisher": "anthropics",
  "source": "anthropics/skills",
  "sourceUrl": "https://github.com/anthropics/skills"
}
```

To claim or add an entry, open a pull request that adds it, and in the
PR description link to where the skill actually lives. The bar:

- `sourceUrl` must be a page a maintainer can open and see the skill
  there — the repo that contains it, not a landing page or a tweet
  about it. Every entry needs one; entries without a checkable source
  get closed, however well-known the skill is.
- `publisher` is the GitHub owner of that source, spelled the way it
  appears in the URL. That's what declared sources get compared
  against, so a mismatch here means false alarms for your own users.
- One name, one publisher. If a name is already registered to someone
  else and you think it should be yours, say so in the PR and bring
  evidence: the repo history, when each project started using the name,
  that kind of thing. Name disputes get decided on evidence, not on
  who filed first, and the losing claim doesn't get a consolation entry
  under a tweaked spelling — that would defeat the point.
- Renames and transfers: if a skill moves to a new owner or repo, open
  a PR updating the entry and link the old and new locations. Until
  that lands, installs from the new home will read as wrong-publisher.
  That's the tool working as intended, just with stale data.
- Small, boring PRs land fastest. A registry addition mixed with a
  refactor will probably be asked to split.

Maintainers check the source URL by hand before merging. If we can't
verify it, we don't merge it, and we'd rather leave a popular skill
unregistered than register a guess.

## Reporting a false positive

Open an issue with the finding, the evidence line it printed, and a
link to the skill (or the relevant snippet) showing why it's fine.
Pattern checks get tuned on real examples; a report with the actual
text that tripped the check is worth more than a description of it.

Please don't paste credentials, tokens, or private skill contents into
issues. Redact first — the finding line and a few surrounding lines are
usually enough.

## Code changes

- Run `npm run check` before opening the PR and note the result there.
  CI runs the same check on Node 18, 20, 22, and 24 for every push
  and pull request, plus a smoke test of the GitHub Action in
  `action.yml` — but a red build is still easier to fix before you
  push than after.
- New behaviour needs a test. Fixture skills under `examples/` and
  temp-dir fake homes in `tests/` are the patterns to copy.
- Keep commit messages plain and specific. Say what changed and why,
  the way you'd explain it to the next person reading `git log`.
