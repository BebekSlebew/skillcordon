# Examples

A small fixture tree for trying the audit without touching your real
skill folders:

- `skills/pdf` — a skill whose name is in the registry and whose
  declared source in `skills-lock.json` matches the registry publisher
  (anthropics). It audits as `verified`.
- `skills/frontend-desing` — a deliberate fake. The name is one
  transposed pair away from `frontend-design`, the install record
  declares a different publisher, and the instructions pipe a download
  straight into a shell. It audits as `suspicious`. The download host
  is `example.invalid`, which never resolves; do not install this
  skill anywhere real.

Run it from the repo root:

```bash
npm run build
node dist/src/cli.js audit --path examples/skills
```

Exit code 1 is expected: the audit found something. The captured output
lives in `docs/demo-output.txt`, exactly as the command prints it from
the repo root.
