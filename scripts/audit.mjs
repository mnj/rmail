// Checks Cargo.lock and both bun.lock files for known vulnerabilities, with
// `cargo audit` (RustSec) and `bun audit` (npm, GitHub advisories).
//
//   bun scripts/audit.mjs
//
// Exits with 1 for a vulnerability that an update would remove, and with 2 when
// an audit could not be made. The rest is only listed: advisories nobody has
// fixed yet, fixes that a dependency does not allow yet, those in ACCEPTED, and
// crates that are unmaintained or yanked.
import { spawnSync } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";

/** Advisories with a fix that rMail cannot take yet, and why. */
const ACCEPTED = {
  "RUSTSEC-2024-0421":
    "idna 0.2 only converts names for trust-dns lookups, and who can send a false one controls the DNS answer anyway; it goes when outbound, queuectl and the ACME check move to hickory-resolver",
  "RUSTSEC-2023-0071":
    "rsa only signs here (DKIM, ARC) and never decrypts; 0.10 needs mail-auth 0.17, whose checks and API differ",
};

const FRONTENDS = ["crates/webui/frontend", "crates/webmail/frontend"];
const root = new URL("..", import.meta.url).pathname;

function run(command, args, cwd) {
  const { status, stdout, stderr, error } = spawnSync(command, args, {
    cwd: root + cwd,
    encoding: "utf8",
    maxBuffer: 64 << 20,
  });
  // Both exit with 1 when they find something, and still print the report.
  if (error || status > 1) throw new Error(`${command}: ${error ?? stderr}`);
  try {
    return JSON.parse(stdout);
  } catch {
    throw new Error(`${command} printed no report: ${stderr}`);
  }
}

const { satisfies } = Bun.semver;

/** The crates in Cargo.lock that depend on `name` at `version`. */
function dependents(lock, name, version) {
  return lock.package.filter((one) =>
    one.dependencies?.some((entry) => entry === name || `${entry} `.startsWith(`${name} ${version} `)),
  );
}

function auditRust() {
  const report = run("cargo-audit", ["audit", "--json"], "");
  const lock = Bun.TOML.parse(readFileSync(`${root}Cargo.lock`, "utf8"));
  // rMail's own crates can move to any version; the others (with a source)
  // take what is compatible with the version they have.
  const allowed = ({ name, version }, patched) => {
    const first = patched.flatMap((range) => range.match(/\d+(\.\d+)*[^\s,]*/) ?? []);
    return first.some((one) => satisfies(one, `^${version}`)) || dependents(lock, name, version).every((one) => !one.source);
  };
  const entry = (kind, { advisory, package: crate, versions }) => {
    const patched = kind === "vulnerable" ? versions.patched : [];
    const fixed = patched.join(" or ");
    const reachable = patched.length > 0 && allowed(crate, patched);
    return {
      where: "Cargo.lock",
      id: advisory?.id ?? kind,
      package: `${crate.name} ${crate.version}`,
      title: advisory?.title ?? `${kind} release`,
      fix: reachable && fixed,
      held: !reachable && fixed,
    };
  };
  return [
    ...report.vulnerabilities.list.map((one) => entry("vulnerable", one)),
    ...Object.entries(report.warnings).flatMap(([kind, list]) => list.map((one) => entry(kind, one))),
  ];
}

/** Released versions of an npm package, the newest release first. */
async function releases(name) {
  const response = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name)}`, {
    headers: { accept: "application/vnd.npm.install-v1+json" },
  });
  if (!response.ok) throw new Error(`npm registry: ${response.status} for ${name}`);
  const { versions, "dist-tags": tags } = await response.json();
  return [tags.latest, ...Object.keys(versions).filter((one) => !one.includes("-")).sort(Bun.semver.order).reverse()];
}

/** What the packages in a bun.lock ask of `name`, where they get an affected version. */
function requirements(lock, name, affected) {
  const found = [];
  for (const [path, [, , info]] of Object.entries(lock.packages)) {
    const range = { ...info?.dependencies, ...info?.optionalDependencies }[name];
    if (!range) continue;
    // Its own copy, or that of the closest package above it.
    let parents = path.match(/(@[^/]+\/)?[^/]+/g);
    while (parents.length && !lock.packages[[...parents, name].join("/")]) parents = parents.slice(0, -1);
    const copy = lock.packages[[...parents, name].join("/")];
    if (copy && satisfies(copy[0].slice(copy[0].lastIndexOf("@") + 1), affected)) found.push(range);
  }
  return found;
}

async function auditFrontend(directory) {
  const report = run("bun", ["audit", "--json"], directory);
  const lock = Bun.JSONC.parse(readFileSync(`${root}${directory}/bun.lock`, "utf8"));
  const found = [];
  for (const [name, advisories] of Object.entries(report)) {
    const versions = await releases(name);
    for (const { url, title, vulnerable_versions: affected } of advisories) {
      // The report names the affected versions, not the first good one.
      const good = versions.filter((one) => !satisfies(one, affected));
      const fixed = good.length > 0 && `${good[0]} is not affected`;
      const reachable = requirements(lock, name, affected).every((range) => good.some((one) => satisfies(one, range)));
      found.push({
        where: `${directory}/bun.lock`,
        id: url.split("/").pop(),
        package: `${name} ${affected}`,
        title,
        fix: reachable && fixed,
        held: !reachable && fixed,
      });
    }
  }
  return found;
}

/** What to say about an advisory after its title. */
function note({ id, fix, held }) {
  if (ACCEPTED[id]) return `accepted: ${ACCEPTED[id]}`;
  if (fix) return `fix: ${fix}`;
  return held ? `a dependency does not allow the fix yet: ${held}` : "no fix, or only a notice";
}

let found;
try {
  found = [auditRust(), ...(await Promise.all(FRONTENDS.map(auditFrontend)))].flat();
} catch (error) {
  console.error(String(error));
  process.exit(2);
}

const lines = found.map((one) => {
  one.fails = Boolean(one.fix) && !(one.id in ACCEPTED);
  // Titles are other people's text: keep each on its line.
  return `${one.fails ? "FAIL" : "note"}  ${one.where}  ${one.package}  ${one.id}  ${one.title} (${note(one)})`.replace(/[\r\n]+/g, " ");
});
const failures = found.filter((one) => one.fails).length;
lines.sort().push(`${failures} to fix, ${found.length - failures} noted`);
console.log(lines.join("\n"));
if (process.env.GITHUB_ACTIONS) {
  // Shown on the run's page: updating the dependency in between may be enough.
  for (const one of found.filter(({ id, held }) => held && !ACCEPTED[id])) {
    console.log(`::warning::${one.package}: ${one.id}, ${note(one)}`);
  }
}
if (process.env.GITHUB_STEP_SUMMARY) {
  appendFileSync(process.env.GITHUB_STEP_SUMMARY, "```\n" + lines.join("\n").replaceAll("```", "'''") + "\n```\n");
}
process.exit(failures ? 1 : 0);
