#!/usr/bin/env node
"use strict";

// Cold-start check: pack the tarball exactly as a release would, install
// it into an empty directory outside the repo, and run the installed bin
// the way a first-time user would. This is the check that catches the
// classic launch-day failures the test suite cannot see, because the
// tests run against dist/ in the repo: a missing "files" field shipping
// the whole tree, a stale or absent build in the tarball, registry data
// left behind, a CRLF shebang, or a bin that is not executable.
//
// No network: the install source is the local .tgz, the package has zero
// runtime dependencies, and npm runs offline against a throwaway cache.
// Nothing touches the real $HOME: every npm and CLI invocation below
// (pack, install, --version, audit) runs with HOME pointed at a temp dir.
//
// POSIX only, for now: this runs the installed bin directly to prove the
// shebang and executable bit, and npm's bin shim on Windows is a .cmd
// file that spawnSync cannot launch without a shell. Rather than fail
// with a cryptic spawn error there, it says so up front and exits 2.
// CI runs it on Linux across the Node matrix.
//
// Usage: npm run cold-start   (KEEP_COLD_START=1 keeps the temp dir)

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const repoRoot = path.join(__dirname, "..");
const pkg = JSON.parse(
  fs.readFileSync(path.join(repoRoot, "package.json"), "utf8"),
);
const binName = Object.keys(pkg.bin)[0];
const npm = "npm"; // POSIX only; see the header note.

let failures = 0;
function check(label, ok, detail) {
  process.stdout.write(`${ok ? "ok  " : "FAIL"} ${label}${detail ? ` — ${detail}` : ""}\n`);
  if (!ok) failures += 1;
  return ok;
}

function run(command, args, options) {
  const result = spawnSync(command, args, {
    encoding: "utf8",
    ...options,
  });
  if (result.error) throw result.error;
  return result;
}

function main() {
  if (process.platform === "win32") {
    process.stderr.write(
      "cold-start: POSIX only (see scripts/cold-start-check.js header); " +
        "skipping on win32\n");
    return 2;
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "skillcordon-cold-start-"));
  try {
    const npmHome = path.join(tmp, "npm-home");
    const npmCache = path.join(tmp, "npm-cache");
    fs.mkdirSync(npmHome, { recursive: true });
    const npmEnv = { ...process.env, HOME: npmHome, npm_config_cache: npmCache };

    // --- pack -------------------------------------------------------------
    // --json reports the tarball contents; prepack builds dist/ first
    // (cleaning it, so stale orphans cannot ship), so this also proves a
    // clean checkout packs a working CLI.
    const pack = run(
      npm,
      ["pack", "--silent", "--json", "--pack-destination", tmp],
      { cwd: repoRoot, env: npmEnv },
    );
    if (!check("npm pack exits 0", pack.status === 0, pack.stderr.trim().split("\n")[0])) {
      return 1;
    }
    let packed;
    try {
      packed = JSON.parse(pack.stdout)[0];
    } catch {
      check("npm pack --json output parses", false, pack.stdout.slice(0, 200));
      return 1;
    }
    const tarball = path.join(tmp, packed.filename);
    const files = packed.files.map((f) => f.path).sort();
    process.stdout.write(
      `tarball: ${packed.filename} (${packed.size} B packed, ` +
        `${packed.unpackedSize} B unpacked, ${files.length} files)\n`,
    );
    for (const file of files) process.stdout.write(`  ${file}\n`);

    // Exact expected contents, not a pattern: a regex allowlist would
    // wave through a stale dist/src/orphan.js left by a renamed module
    // (the build cleans dist/ first, and this is the second line of
    // defence if that ever regresses). Adding a src/ module means
    // adding its output here — a deliberate decision, reviewed, not an
    // accident of a missing "files" field. Tests, examples, sources,
    // docs and swarm state have no business shipping.
    const expected = [
      "LICENSE",
      "README.md",
      "dist/src/audit.js",
      "dist/src/cli.js",
      "dist/src/config.js",
      "dist/src/inventory.js",
      "dist/src/lockfile.js",
      "dist/src/quarantine.js",
      "dist/src/registry.js",
      "dist/src/registry.json",
      "dist/src/report.js",
      "dist/src/types.js",
      "package.json",
    ].sort();
    const extra = files.filter((f) => !expected.includes(f));
    const missing = expected.filter((f) => !files.includes(f));
    check("tarball contents match the exact expected file list",
      extra.length === 0 && missing.length === 0,
      [
        extra.length ? `extra: ${extra.join(", ")}` : "",
        missing.length ? `missing: ${missing.join(", ")}` : "",
      ].filter(Boolean).join("; ") || undefined);

    // --- install into an empty dir outside the repo -----------------------
    const appDir = path.join(tmp, "app");
    fs.mkdirSync(appDir, { recursive: true });
    fs.writeFileSync(
      path.join(appDir, "package.json"),
      JSON.stringify({ name: "cold-start-app", private: true, version: "0.0.0" }),
    );
    const install = run(
      npm,
      ["install", tarball, "--ignore-scripts", "--no-audit", "--no-fund", "--offline"],
      { cwd: appDir, env: npmEnv },
    );
    if (!check("offline install of local tarball exits 0", install.status === 0,
      install.stderr.trim().split("\n").slice(-1)[0])) {
      return 1;
    }

    const installedPkg = JSON.parse(fs.readFileSync(
      path.join(appDir, "node_modules", pkg.name, "package.json"), "utf8"));
    check("installed version matches package.json",
      installedPkg.version === pkg.version, installedPkg.version);

    // --- installed bin: shebang, executable bit, --version ----------------
    const cliPath = path.join(appDir, "node_modules", pkg.name, pkg.bin[binName]);
    const cliBytes = fs.readFileSync(cliPath);
    const firstLine = cliBytes.subarray(0, cliBytes.indexOf(0x0a)).toString("utf8");
    check("cli shebang is LF-terminated '#!/usr/bin/env node'",
      firstLine === "#!/usr/bin/env node", JSON.stringify(firstLine));

    const binPath = path.join(appDir, "node_modules", ".bin", binName);
    check("installed bin exists", fs.existsSync(binPath), binPath);
    const mode = fs.statSync(binPath).mode;
    check("installed bin is executable", (mode & 0o111) !== 0,
      `mode ${(mode & 0o777).toString(8)}`);

    // Run the bin directly (not `node cli.js`) so the shebang and the
    // executable bit are part of what is being proven.
    const version = run(binPath, ["--version"], {
      cwd: appDir,
      env: { ...process.env, HOME: npmHome },
    });
    check("--version exits 0", version.status === 0, version.stderr.trim());
    check("--version output is exactly '<name> <version>'",
      version.stdout === `${binName} ${pkg.version}\n`,
      JSON.stringify(version.stdout));

    // --- audit --json against a fake home ---------------------------------
    const fakeHome = path.join(tmp, "fake-home");
    const skillDir = path.join(fakeHome, ".claude", "skills", "pdf");
    fs.mkdirSync(skillDir, { recursive: true });
    fs.writeFileSync(path.join(skillDir, "SKILL.md"),
      "---\nname: pdf\ndescription: Read and work with PDF files.\n---\n\n# PDF\n");
    const cwd = path.join(tmp, "cwd");
    fs.mkdirSync(cwd, { recursive: true });

    const audit = run(binPath, ["audit", "--home", fakeHome, "--json"], {
      cwd,
      env: { ...process.env, HOME: fakeHome, NO_COLOR: "1" },
    });
    // One installed skill with no provenance record: findings, exit 1.
    check("audit --json on fake home exits 1 (findings)", audit.status === 1,
      `exit ${audit.status}, stderr: ${audit.stderr.trim()}`);
    check("audit --json stdout has no ANSI escapes",
      !audit.stdout.includes("\x1b"));
    let report;
    try {
      report = JSON.parse(audit.stdout);
      check("audit --json stdout is pure JSON (no banner)", true);
    } catch (err) {
      check("audit --json stdout is pure JSON (no banner)", false,
        `${err.message}; stdout starts: ${JSON.stringify(audit.stdout.slice(0, 120))}`);
      return 1;
    }
    check("audit finds the fake-home skill",
      report.summary && report.summary.total === 1 &&
        report.skills[0] && report.skills[0].skill.name === "pdf",
      JSON.stringify(report.summary));

    // And the empty-home case: clean, exit 0, still pure JSON.
    const emptyHome = path.join(tmp, "empty-home");
    fs.mkdirSync(emptyHome, { recursive: true });
    const empty = run(binPath, ["audit", "--home", emptyHome, "--json"], {
      cwd,
      env: { ...process.env, HOME: emptyHome, NO_COLOR: "1" },
    });
    let emptyReport = null;
    try { emptyReport = JSON.parse(empty.stdout); } catch { /* checked below */ }
    check("audit --json on empty home exits 0 with total 0",
      empty.status === 0 && emptyReport !== null &&
        emptyReport.summary.total === 0,
      `exit ${empty.status}`);

    process.stdout.write(
      failures === 0 ? "cold-start: all checks passed\n"
                     : `cold-start: ${failures} check(s) failed\n`);
    return failures === 0 ? 0 : 1;
  } finally {
    if (process.env.KEEP_COLD_START) {
      process.stdout.write(`kept temp dir: ${tmp}\n`);
    } else {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
}

process.exitCode = main();
