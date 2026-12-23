/**
 * Whether a crate at `version` can get one of the `patched` versions (ranges
 * as RustSec writes them) while what it is compatible with stays the same,
 * which is all that a dependency allows as a rule.
 */
export function withinReach(patched, version) {
  return patched.some((range) => {
    // The lower bound of a range is where the fix came. ">=1.13" leaves out
    // the rest, and a fix in a release candidate is in the release after it.
    const from = range.split(",").find((bound) => !bound.trim().startsWith("<")) ?? "";
    const [, major, minor = "0", patch = "0"] = /(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(from) ?? [];
    return major !== undefined && Bun.semver.satisfies(`${major}.${minor}.${patch}`, `^${version.split("+")[0]}`);
  });
}
