// The tool's name, settled 2027-01-01: skillcordon (free on npm when
// checked that day; the working title skillproof and the runner-up
// skillpatrol were both taken). Every place the name shows up as
// display text -- help, --version, error prefixes, report headers --
// reads it from here, and the on-disk names below derive from it, so
// the rename stayed a one-file change plus the compat fallbacks.
export const TOOL_NAME = "skillcordon";

// On-disk names. New state is always written under these.
export const LOCKFILE_NAME = `${TOOL_NAME}.lock.json`;
export const STATE_DIR_NAME = `.${TOOL_NAME}`;

// Pre-rename names, read-only compat: a lockfile or quarantine left
// by a build from before the rename is still read (audit/verify fall
// back to the old lockfile when no new one exists; restore searches
// both quarantine roots), but nothing new is ever written there.
// `lock` writes LOCKFILE_NAME and leaves a legacy lockfile in place;
// once the new one exists it wins and the old file is ignored.
export const LEGACY_LOCKFILE_NAME = "skillproof.lock.json";
export const LEGACY_STATE_DIR_NAME = ".skillproof";
