#!/usr/bin/env node

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { auditSkills, defaultLockPath, resolveLockPath } from "./audit";
import { LOCKFILE_NAME, TOOL_NAME } from "./config";
import { discoverSkills } from "./inventory";
import { verifyLockfile, writeLockfile } from "./lockfile";
import { quarantineSkills, restoreQuarantine } from "./quarantine";
import {
  formatHumanReport,
  formatJsonReport,
  formatSarifReport,
  terminalSafe,
} from "./report";

// Entry point. Command implementations live in their own modules and get
// wired up here. Exit codes: 0 clean, 1 findings/drift, 2 error/usage.

const VERSION = "0.1.0";

const COMMANDS = ["audit", "lock", "verify", "quarantine", "restore"] as const;
type Command = (typeof COMMANDS)[number];

const HELP = `${TOOL_NAME} — check where your installed agent skills came from

Usage:
  ${TOOL_NAME} [command] [options]
  ${TOOL_NAME} audit [--json|--sarif] [--path DIR] [--home DIR]
  ${TOOL_NAME} lock [--path DIR] [--home DIR]
  ${TOOL_NAME} verify [--json] [--path DIR] [--home DIR]
  ${TOOL_NAME} quarantine [--apply] [--json] [--home DIR]
  ${TOOL_NAME} restore [--json] [--home DIR]

Commands:
  audit        List installed skills with provenance and findings (default)
  lock         Record content hashes for the skills you have now
  verify       Compare installed skills against the lockfile
  quarantine   Set flagged skills aside (dry run unless --apply):
               moves skills in the agent folders; for one living
               outside them, removes only the agent links to it,
               and leaves it in place if no link points at it
  restore      Put back the most recent quarantine (recreating
               any links quarantine removed)

Options:
  --path DIR   Audit/lock/verify one skills directory instead of the
               agent locations under the home directory
  --home DIR   Home directory to look under (default: your home).
               The lockfile lives at <home>/${LOCKFILE_NAME}, or
               beside the --path directory when no --home is given.
               A pre-rename skillproof.lock.json there is still read
               until the next lock writes the new name
  --json       Machine-readable output (audit, lock, verify,
               quarantine, restore)
  --sarif      SARIF 2.1.0 output for GitHub code scanning (audit)
  --apply      Quarantine for real; without it, quarantine is a
               dry run that only prints what would move, which
               links would be removed, and what would be left
               in place
  --help       Show this help
  --version    Show the version

Exit codes: 0 clean, 1 findings, 2 error or bad usage. Quarantine
exits 1 while flagged skills are still in place (a dry run that found
some, or an --apply that had to leave one in place), 0 once nothing
is flagged or --apply dealt with them all. Restore exits 1 when
there is no quarantine to restore.
`;

interface Options {
  home?: string;
  path?: string;
  json: boolean;
  sarif: boolean;
  apply: boolean;
}

class UsageError extends Error {}

function parseOptions(command: Command, args: string[]): Options {
  const options: Options = { json: false, sarif: false, apply: false };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const eq = arg.startsWith("--") ? arg.indexOf("=") : -1;
    const flag = eq >= 0 ? arg.slice(0, eq) : arg;
    const inline = eq >= 0 ? arg.slice(eq + 1) : undefined;

    const value = (): string => {
      // An empty value (--home= or --home "") is a usage error, never a
      // cue to fall back to the real home or the cwd: scripts that pass
      // an unset variable would otherwise audit (or quarantine from)
      // wherever they happen to run.
      if (inline !== undefined) {
        if (inline === "") {
          throw new UsageError(`${flag} needs a directory argument, got an empty value`);
        }
        return inline;
      }
      const next = args[++i];
      if (next === undefined || next === "" || next.startsWith("--")) {
        throw new UsageError(`${flag} needs a directory argument`);
      }
      return next;
    };

    // Boolean flags accept an explicit =true/=false so that a script
    // passing --apply=false gets a dry run, not a quarantine. Anything
    // else after the = is a usage error rather than a guess.
    const bool = (): boolean => {
      if (inline === undefined || inline === "true") return true;
      if (inline === "false") return false;
      throw new UsageError(`${flag} takes no value, or =true / =false`);
    };

    switch (flag) {
      case "--home":
        options.home = value();
        break;
      case "--path":
        // Quarantine acts on skills under the home directory; a scoped
        // --path tree (examples, fixtures) is never a move target.
        if (command === "quarantine" || command === "restore") {
          throw new UsageError(`--path does not work with ${command}; use --home`);
        }
        options.path = value();
        break;
      case "--apply":
        if (command !== "quarantine") {
          throw new UsageError("--apply only works with quarantine");
        }
        options.apply = bool();
        break;
      case "--json":
        options.json = bool();
        break;
      case "--sarif":
        if (command !== "audit") {
          throw new UsageError("--sarif only works with audit");
        }
        options.sarif = bool();
        break;
      case "--help":
      case "-h":
        if (bool()) throw new UsageError("help");
        break;
      default:
        throw new UsageError(`unknown option "${arg}" for ${command}`);
    }
  }
  if (options.json && options.sarif) {
    throw new UsageError("pick one of --json or --sarif, not both");
  }
  return options;
}

function requireDirectory(dir: string, flag: string): string {
  if (dir === "") {
    throw new UsageError(`${flag} needs a directory argument, got an empty value`);
  }
  const resolved = path.resolve(dir);
  let stat: fs.Stats;
  try {
    stat = fs.statSync(resolved);
  } catch {
    throw new UsageError(`${flag} directory does not exist: ${dir}`);
  }
  if (!stat.isDirectory()) {
    throw new UsageError(`${flag} is not a directory: ${dir}`);
  }
  return resolved;
}

// Shared setup for audit/lock/verify: resolve home/path once, fail on
// directories that do not exist instead of reporting an empty audit.
function resolveScope(options: Options): {
  home: string;
  path?: string;
  // Read side: current lockfile, or the pre-rename one when that is
  // all there is. Write side: always the current name.
  lockPath: string;
  writeLockPath: string;
} {
  const home =
    options.home !== undefined
      ? requireDirectory(options.home, "--home")
      : os.homedir();
  const scopedPath =
    options.path !== undefined
      ? requireDirectory(options.path, "--path")
      : undefined;
  // HOME="" leaves os.homedir() empty. A --path audit/lock/verify
  // never looks under home, so it still runs; anything that would
  // look under home fails here instead of resolving "" to the cwd
  // and auditing (or quarantining from) wherever it was launched.
  if (home === "" && scopedPath === undefined) {
    throw new UsageError("home directory is empty; pass --home DIR");
  }
  // With --path and no explicit --home, the lockfile sits beside the
  // audited tree. Falling back to the real home would let an unrelated
  // home lockfile leak drift findings into a fixture/example audit.
  const lockDir =
    scopedPath !== undefined && options.home === undefined
      ? path.dirname(scopedPath)
      : home;
  return {
    home,
    path: scopedPath,
    lockPath: resolveLockPath(lockDir),
    writeLockPath: defaultLockPath(lockDir),
  };
}

function discover(scope: { home: string; path?: string }) {
  return discoverSkills({
    // scope.home is "" only when HOME="" and no --home was given.
    // A --path scan does not need home; a home scan must fail on the
    // empty homedir instead of scanning the cwd, which is what
    // passing it through as an explicit home would now do anyway --
    // omitting it lets inventory apply that rule itself.
    home: scope.home === "" ? undefined : scope.home,
    path: scope.path,
    // Project-local installs only make sense for a home audit; --path
    // already says exactly what to look at.
    projectDir: scope.path === undefined ? process.cwd() : undefined,
  });
}

function runAudit(options: Options): number {
  const scope = resolveScope(options);
  const result = auditSkills({
    home: scope.home === "" ? undefined : scope.home,
    path: scope.path,
    projectDir: scope.path === undefined ? process.cwd() : undefined,
    lockPath: scope.lockPath,
  });
  if (options.sarif) {
    process.stdout.write(formatSarifReport(result, VERSION));
  } else if (options.json) {
    process.stdout.write(formatJsonReport(result));
  } else {
    process.stdout.write(formatHumanReport(result));
  }
  return result.summary.findings > 0 ? 1 : 0;
}

function runLock(options: Options): number {
  const scope = resolveScope(options);
  const contents = writeLockfile(discover(scope), scope.writeLockPath);
  if (options.json) {
    process.stdout.write(`${JSON.stringify(contents, null, 2)}\n`);
  } else {
    const noun = contents.skills.length === 1 ? "skill" : "skills";
    process.stdout.write(
      `Locked ${contents.skills.length} ${noun} in ${terminalSafe(scope.writeLockPath)}\n`,
    );
  }
  return 0;
}

function runVerify(options: Options): number {
  const scope = resolveScope(options);
  const result = verifyLockfile(discover(scope), scope.lockPath);
  const drift =
    result.added.length + result.removed.length + result.changed.length;

  if (options.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else if (drift === 0) {
    const noun = result.unchanged.length === 1 ? "skill" : "skills";
    process.stdout.write(
      `No drift: ${result.unchanged.length} ${noun} match ` +
        `${terminalSafe(scope.lockPath)}\n`,
    );
  } else {
    const lines = [`Drift against ${terminalSafe(scope.lockPath)}:`];
    for (const name of result.changed) {
      lines.push(`  changed: ${terminalSafe(name)}`);
    }
    for (const name of result.added) {
      lines.push(`  added: ${terminalSafe(name)}`);
    }
    for (const name of result.removed) {
      lines.push(`  removed: ${terminalSafe(name)}`);
    }
    lines.push(
      `Review the changes, then run "${TOOL_NAME} lock" if they are yours.`,
    );
    process.stdout.write(`${lines.join("\n")}\n`);
  }
  return drift > 0 ? 1 : 0;
}

function runQuarantine(options: Options): number {
  const scope = resolveScope(options);
  const result = quarantineSkills({
    home: scope.home,
    projectDir: process.cwd(),
    apply: options.apply,
  });

  if (options.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else if (result.entries.length === 0 && result.skipped.length === 0) {
    process.stdout.write("Nothing flagged; no skills to quarantine.\n");
  } else {
    const lines: string[] = [];
    if (result.entries.length > 0) {
      // The plain "would move" header only when everything really
      // would move; a link-only entry's target stays put, and the
      // per-entry lines below say so.
      const allMove = result.entries.every((entry) => !entry.linkOnly);
      lines.push(
        result.dryRun
          ? allMove
            ? "Dry run: these flagged skills would move to quarantine " +
              "(nothing moved; re-run with --apply):"
            : "Dry run: quarantine would do this " +
              "(nothing changed; re-run with --apply):"
          : `Quarantined ${result.entries.length} ` +
            `${result.entries.length === 1 ? "skill" : "skills"}:`,
      );
    }
    for (const entry of result.entries) {
      lines.push(
        `  ${terminalSafe(entry.name)} (${terminalSafe(entry.reason ?? "")})`,
      );
      if (entry.linkOnly) {
        lines.push(
          result.dryRun
            ? `    stays: ${terminalSafe(entry.from)} (outside the agent folders; ` +
              "would not be moved, only the agent links below would be removed)"
            : `    left in place: ${terminalSafe(entry.from)} (outside the agent ` +
              "folders; not moved, only the agent links below were removed)",
        );
        // Locations that are not removed links still reach the
        // skill after quarantine (a project copy, say); say so
        // rather than implying the skill is fully out of reach.
        const linkPaths = new Set(entry.links.map((link) => link.path));
        for (const location of entry.locations) {
          if (!linkPaths.has(location)) {
            lines.push(`    still reachable via: ${terminalSafe(location)}`);
          }
        }
      } else {
        lines.push(`    from: ${terminalSafe(entry.from)}`);
        lines.push(`    to:   ${terminalSafe(entry.to)}`);
      }
      for (const link of entry.links) {
        lines.push(
          result.dryRun
            ? `    link: ${terminalSafe(link.path)} -> ` +
              `${terminalSafe(link.target)} (would be removed, recreated on restore)`
            : `    link removed: ${terminalSafe(link.path)} -> ` +
              `${terminalSafe(link.target)} (recreated on restore)`,
        );
      }
    }
    if (result.skipped.length > 0) {
      lines.push(
        result.dryRun
          ? "Would not be quarantined:"
          : "Not quarantined:",
      );
      for (const skipped of result.skipped) {
        lines.push(`  ${terminalSafe(skipped.name)}`);
        lines.push(`    at: ${terminalSafe(skipped.from)}`);
        lines.push(`    ${terminalSafe(skipped.reason)}.`);
      }
    }
    if (!result.dryRun && result.entries.length > 0) {
      lines.push(`Manifest: ${terminalSafe(result.manifestPath ?? "")}`);
      lines.push(`Run "${TOOL_NAME} restore" to put them back.`);
    }
    process.stdout.write(`${lines.join("\n")}\n`);
  }
  // Flagged skills still in place is a finding: after a dry run
  // that found some, and after an --apply that had to skip some.
  // Once --apply has dealt with everything flagged, it did its job.
  return (result.dryRun && result.entries.length > 0) ||
    result.skipped.length > 0
    ? 1
    : 0;
}

function runRestore(options: Options): number {
  const scope = resolveScope(options);
  const result = restoreQuarantine({ home: scope.home });

  if (result === undefined) {
    if (options.json) {
      process.stdout.write(
        `${JSON.stringify({ entries: [], quarantineDir: null, manifestPath: null }, null, 2)}\n`,
      );
    } else {
      process.stdout.write("No quarantine to restore.\n");
    }
    return 1;
  }
  if (options.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    const lines = [
      `Restored ${result.entries.length} ` +
        `${result.entries.length === 1 ? "skill" : "skills"} ` +
        `from ${terminalSafe(result.quarantineDir)}:`,
    ];
    for (const entry of result.entries) {
      lines.push(
        entry.linkOnly
          ? `  ${terminalSafe(entry.name)} (never moved; left at ${terminalSafe(entry.from)})`
          : `  ${terminalSafe(entry.name)} -> ${terminalSafe(entry.from)}`,
      );
      for (const link of entry.links) {
        lines.push(
          `    link recreated: ${terminalSafe(link.path)} -> ` +
            terminalSafe(link.target),
        );
      }
    }
    process.stdout.write(`${lines.join("\n")}\n`);
  }
  return 0;
}

export function main(argv: string[]): number {
  const [first, ...rest] = argv;

  if (first === "--help" || first === "-h" || first === "help") {
    process.stdout.write(HELP);
    return 0;
  }
  if (first === "--version" || first === "-v" || first === "version") {
    process.stdout.write(`${TOOL_NAME} ${VERSION}\n`);
    return 0;
  }

  // Bare invocation (optionally with audit flags) is an audit.
  const isBareAudit = first === undefined || first.startsWith("-");
  const command = (isBareAudit ? "audit" : first) as Command;
  const args = isBareAudit ? argv : rest;

  if (!(COMMANDS as readonly string[]).includes(command)) {
    process.stderr.write(
      `${TOOL_NAME}: unknown command "${terminalSafe(first ?? "")}"\n\n${HELP}`,
    );
    return 2;
  }

  try {
    const options = parseOptions(command, args);
    if (command === "audit") return runAudit(options);
    if (command === "lock") return runLock(options);
    if (command === "verify") return runVerify(options);
    if (command === "quarantine") return runQuarantine(options);
    return runRestore(options);
  } catch (err) {
    if (err instanceof UsageError && err.message === "help") {
      process.stdout.write(HELP);
      return 0;
    }
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`${TOOL_NAME} ${command}: ${terminalSafe(message)}\n`);
    return 2;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
