// Writes what the packages have to say about the work of others in them:
//
//   bun scripts/licences.mjs <out-dir> [<cargo target>]
//
//   copyright                   rMail's own licence, in Debian's format
//   THIRD-PARTY-NOTICES         every library in the programs and the web apps,
//                               with its licence and copyright notices
//   rust-standard-library.html  the same for Rust's standard library, as the
//                               toolchain brings it
//   webmail.txt, webui.txt      the libraries of each web app alone, which go to
//                               every browser: build-deb.sh puts them beside the
//                               app, where a comment in its script says they are
//
// Exits with 1 when a library comes under a licence that is not in
// licence-rules.mjs, or without any text that could be passed on.
//
// The texts are those in the sources that the build uses anyway: the crates in
// Cargo's registry and the packages in node_modules, so `bun install` comes
// first. The same lock files give the same files.
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join } from "node:path";
import { ACCEPTED, EXCEPTIONS, HOLDERS, INSIDE } from "./licence-rules.mjs";

const root = join(import.meta.dir, "..");

/** Members of the workspace that no package contains. */
const NOT_SHIPPED = ["rmail_bench"];

export const APPS = { webui: "admin console", webmail: "webmail" };

const read = (path) => readFileSync(path, "utf8").replace(/\r/g, "").replace(/[ \t]+$/gm, "");
const byName = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function run(command, args) {
  const { status, stdout, stderr, error } = spawnSync(command, args, {
    cwd: root,
    encoding: "utf8",
    maxBuffer: 64 << 20,
    // The toolchain action of the release build asks for colours everywhere.
    env: { ...process.env, CARGO_TERM_COLOR: "never" },
  });
  if (error || status !== 0) throw new Error(`${command} ${args[0]}: ${error ?? stderr}`);
  return stdout;
}

/**
 * The licences to use a package under, given its SPDX expression: all that it
 * asks for, and the first accepted one where it offers a choice. Null when that
 * is not possible with the accepted ones.
 */
export function chosen(expression, accepted = ACCEPTED) {
  // Crates from before SPDX expressions have a slash for "or".
  const words = expression.replace(/\//g, " OR ").match(/[()]|[^\s()]+/g) ?? [];
  let at = 0;
  const one = () => {
    if (words[at] === "(") {
      at++;
      const inner = any();
      if (words[at++] !== ")") throw new Error(`cannot read the licence "${expression}"`);
      return inner;
    }
    let name = words[at++];
    if (!name || /^(AND|OR|WITH|\))$/.test(name)) throw new Error(`cannot read the licence "${expression}"`);
    if (words[at] === "WITH") name += ` WITH ${words[(at += 2) - 1]}`;
    return accepted.includes(name) ? [name] : null;
  };
  const all = () => {
    let needed = one();
    while (words[at] === "AND") {
      at++;
      const more = one();
      needed = needed && more && [...new Set([...needed, ...more])];
    }
    return needed;
  };
  const rank = (names) => Math.max(...names.map((name) => accepted.indexOf(name)));
  const any = () => {
    const offered = [all()];
    while (words[at] === "OR") {
      at++;
      offered.push(all());
    }
    return offered.filter(Boolean).sort((a, b) => rank(a) - rank(b))[0] ?? null;
  };
  const result = any();
  if (at !== words.length) throw new Error(`cannot read the licence "${expression}"`);
  return result;
}

/** The comments in `source`, C++ style lines that follow each other being one. */
export function comments(source) {
  const found = source.match(/\/\*[\s\S]*?\*\/|(?:^[ \t]*\/\/.*\n?)+/gm) ?? [];
  return found.map((comment) =>
    comment
      .replace(/^\s*\/\*+!?|\*+\/$/g, "")
      .replace(/^[ \t]*(?:\/\/+[!/]?|\*+(?!\*)|\\\*+)[ ]?/gm, "")
      .replace(/[ \t]+$/gm, "")
      .replace(/^\n+|\n+$/g, ""),
  );
}

const LICENCE_FILE = /^(un)?licen[cs]es?\b|^copying|^copyright|^notice|^patents/i;
const NOT_TEXT = /\.(rs|c|cc|cpp|h|hpp|cmake|py|js|mjs|ts|json|toml|ya?ml|html|sh|map)$/i;
/** Parts of a source package that are not in what is built from it. */
const NOT_BUILT = /^(\..*|node_modules|tests?|examples|benches|docs|eml)$/;

/** The licence files anywhere in a package, as paths. */
function licenceFiles(dir, inside = "", within = false) {
  return readdirSync(join(dir, inside), { withFileTypes: true })
    .sort((a, b) => byName(a.name, b.name))
    .flatMap((entry) => {
      const path = join(inside, entry.name);
      const named = within || LICENCE_FILE.test(entry.name);
      if (entry.isDirectory()) return NOT_BUILT.test(entry.name) ? [] : licenceFiles(dir, path, named);
      return named && !NOT_TEXT.test(entry.name) ? [path] : [];
    });
}

const PERMISSION = /permission (is hereby granted|to use, copy)|redistribution and use in source/i;
const COPYRIGHT = /^.*copyright.*\d{4}.*$/gim;
const flat = (text) => text.replace(/\s+/g, " ").trim();

/** Licences of others that a crate has only in comments of its sources: code
 *  taken from elsewhere keeps its notice there. */
function inComments(dir, known) {
  const src = join(dir, "src");
  if (!existsSync(src)) return [];
  const own = known.map(flat).join(" ");
  return readdirSync(src, { recursive: true })
    .filter((path) => path.endsWith(".rs"))
    .sort(byName)
    .map((path) => read(join(src, path)))
    .filter((source) => PERMISSION.test(source))
    .flatMap(comments)
    .filter((text) => PERMISSION.test(text) && (text.match(COPYRIGHT) ?? []).some((line) => !own.includes(flat(line))));
}

const standard = (name) => {
  const path = join(root, "packaging/licences", `${name}.txt`);
  return existsSync(path) ? read(path) : null;
};

/** The standard text of the licences, under the names of the holders. */
function standardTexts(what, licences, holders) {
  if (!holders?.length) throw new Error(`${what} does not say whose it is: add it to HOLDERS in scripts/licence-rules.mjs`);
  return licences.map((name) => {
    const text = standard(name);
    if (!text) throw new Error(`${what} brings no licence text, and packaging/licences has none for ${name}`);
    return `${holders.join("\n")}\n\n${text}`;
  });
}

/** What is to be written about a package: `licence` is its expression, `dir`
 *  its sources. More than one entry when it has the work of others inside. */
export function describe({ name, version, licence, dir, authors = [] }) {
  const what = `${name} ${version}`;
  const exception = EXCEPTIONS[name];
  const under = exception && exception.licence === licence ? [licence] : licence && chosen(licence);
  if (!under) {
    throw new Error(
      `${what} is under "${licence || "no licence that it names"}", which is not among the licences that rMail ships: ask the maintainers`,
    );
  }
  const copyleft = under.some((one) => /GPL|MPL/.test(one));
  let texts = licenceFiles(dir)
    .map((path) => read(join(dir, path)))
    // The other choice of a package that also comes under an accepted licence.
    .filter((text) => copyleft || !/^\s*(GNU (LESSER )?GENERAL PUBLIC|Mozilla Public) LICENSE/i.test(text));
  if (name === "vite") texts = texts.map((text) => text.split("\n# Licenses of bundled dependencies")[0]);
  texts = texts.filter((text) => text.trim());
  if (HOLDERS[name] || texts.length === 0) {
    const holders = HOLDERS[name] ?? authors.map((author) => `Copyright (c) ${author}`);
    texts.push(...standardTexts(what, under, holders));
  }
  if (exception) texts.push(standard(exception.standard));
  texts.push(...inComments(dir, texts));
  const parts = (INSIDE[name] ?? []).map((part) => {
    const partOf = `${part.name} (in ${what})`;
    const partUnder = chosen(part.licence);
    if (!partUnder) throw new Error(`${partOf} is under "${part.licence}", which rMail does not ship`);
    if (!part.file) return { what: partOf, licence: part.licence, under: partUnder, texts: standardTexts(partOf, partUnder, part.holders) };
    const path = join(dir, part.file);
    const text = existsSync(path) && comments(read(path)).find((comment) => comment.includes(part.marker));
    if (!text) throw new Error(`the notice of ${partOf} is no longer in ${part.file}: see INSIDE in scripts/licence-rules.mjs`);
    return { what: partOf, licence: part.licence, under: partUnder, texts: [text] };
  });
  return [{ what, licence, under, texts }, ...parts];
}

/** The crates linked into the programs for `target`, without those that only
 *  run during the build. */
export function crates(target) {
  const lines = run("cargo", [
    ...["tree", "--workspace", "--target", target, "--edges", "normal,no-proc-macro"],
    ...["--prefix", "depth", "--format", "|{p}|{l}"],
  ]).split("\n");
  // A crate's dependencies are listed where it comes first, whichever program
  // that is under: first what depends on what, then what the programs reach.
  const needs = new Map();
  const licences = new Map();
  const above = [];
  for (const line of lines) {
    const [depth, id, rest] = line.split("|");
    if (!id) continue;
    licences.set(id, rest.replace(/ \(\*\)$/, ""));
    if (!needs.has(id)) needs.set(id, new Set());
    above.length = Number(depth);
    if (above.length) needs.get(above.at(-1)).add(id);
    above.push(id);
  }
  const roots = [...needs.keys()].filter((id) => id.includes(` (${root}`) && !NOT_SHIPPED.includes(id.split(" ")[0]));
  const linked = new Set(roots);
  for (const id of linked) for (const next of needs.get(id)) linked.add(next);

  const registry = join(process.env.CARGO_HOME || join(homedir(), ".cargo"), "registry/src");
  const sources = readdirSync(registry).sort(byName);
  return [...linked]
    .filter((id) => !id.includes(` (${root}`))
    .map((id) => {
      const [name, v, elsewhere] = id.split(" ");
      const version = v.slice(1);
      const dir = sources.map((source) => join(registry, source, `${name}-${version}`)).find(existsSync);
      if (elsewhere || !dir) throw new Error(`the sources of ${id} are not in ${registry}`);
      const { package: manifest } = Bun.TOML.parse(readFileSync(join(dir, "Cargo.toml"), "utf8"));
      return { name, version, licence: licences.get(id), dir, authors: manifest.authors };
    });
}

/** The npm packages in what `vite build` makes of a web app. */
export function bundled(app) {
  const frontend = join(root, "crates", app, "frontend");
  const modules = join(frontend, "node_modules");
  if (!existsSync(modules)) throw new Error(`${modules} is missing: run "bun install --frozen-lockfile" first`);
  const names = new Set();
  const add = (specifier) => {
    if (/^(\.|\/|node:|bun:|data:|https?:)/.test(specifier)) return;
    names.add(specifier.split("/").slice(0, specifier.startsWith("@") ? 2 : 1).join("/"));
  };
  const src = join(frontend, "src");
  for (const path of readdirSync(src, { recursive: true })) {
    if (/\.test\.\w+$/.test(path)) continue;
    const loader = path.match(/\.(tsx?|jsx?)$/)?.[1];
    if (loader) for (const { path: from } of new Bun.Transpiler({ loader }).scanImports(readFileSync(join(src, path), "utf8"))) add(from);
    if (path.endsWith(".css")) for (const [, from] of read(join(src, path)).matchAll(/@import\s+(?:url\()?["']([^"']+)/g)) add(from);
  }
  // Vite puts a little code of its own in, to load the parts of an app.
  names.add("vite");
  const packages = [];
  for (const name of names) {
    const dir = join(modules, name);
    const { version, license: licence, author, dependencies = {} } = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
    const holder = author?.name ?? author;
    packages.push({ name, version, licence, dir, authors: holder ? [holder] : [] });
    if (name !== "vite") for (const next of Object.keys(dependencies)) names.add(next);
  }
  return packages;
}

const RULE = "=".repeat(78);

const IN_PACKAGES = `rMail contains the libraries listed here, each under its own licence. After the
list come the texts of the licences with the copyright notices, equal ones once,
each with the libraries that it belongs to. Rust's standard library is in every
program too: its notices are in rust-standard-library.html beside this file.`;

/** The notices of the libraries that a web app takes to the browser. */
export const noticesOf = (app, packages) =>
  notices(
    packages.filter(({ where }) => where === APPS[app]),
    `rMail's ${APPS[app]} contains the libraries listed here, each under its own
licence. After the list come the texts of the licences with the copyright
notices, equal ones once, each with the libraries that it belongs to.`,
  );

/** The text of THIRD-PARTY-NOTICES for packages with a `where` each. */
export function notices(packages, about = IN_PACKAGES) {
  const entries = new Map();
  for (const { where, ...one } of packages) {
    for (const entry of describe(one)) {
      const known = entries.get(entry.what) ?? { ...entry, texts: [], where: new Set() };
      known.where.add(where);
      known.texts.push(...entry.texts);
      entries.set(entry.what, known);
    }
  }
  const sorted = [...entries.values()].sort((a, b) => byName(a.what, b.what));
  // Two texts are the same when only their line breaks differ.
  const texts = new Map();
  for (const { what, texts: own } of sorted) {
    for (const text of own) {
      const same = texts.get(flat(text)) ?? { text: text.replace(/^\n+|\s+$/g, ""), of: new Set() };
      same.of.add(what);
      texts.set(flat(text), same);
    }
  }
  const list = sorted.map(({ what, licence, under, where }) => {
    const choice = under.join(" AND ");
    return `${what}\n    ${licence}${choice === licence ? "" : `, used under ${choice}`}; in the ${[...where].sort(byName).join(", ")}`;
  });
  const said = Object.keys(EXCEPTIONS).flatMap((name) =>
    packages.filter((one) => one.name === name).map(({ version }) => EXCEPTIONS[name].say(version)),
  );
  return `${[
    about,
    ...said,
    list.join("\n"),
    ...[...texts.values()].map(({ text, of }) => `${RULE}\n${[...of].join("\n")}\n${RULE}\n\n${text}`),
  ].join("\n\n")}\n`;
}

/** rMail's own licence in the format of Debian's copyright files. */
export function copyright(licence = read(join(root, "LICENSE"))) {
  const [, holder, text] = licence.match(/^MIT License\n\nCopyright \(c\) (.+)\n\n([\s\S]+)$/) ?? [];
  if (!holder) throw new Error("LICENSE is no longer rMail's MIT licence: see copyright() in scripts/licences.mjs");
  return `Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: rMail
Source: https://github.com/mnj/rmail
Comment:
 The programs and the web apps contain libraries by others under licences of
 their own: see THIRD-PARTY-NOTICES and rust-standard-library.html beside this
 file.

Files: *
Copyright: ${holder}
License: Expat
${text
  .trimEnd()
  .split("\n")
  .map((line) => ` ${line || "."}`)
  .join("\n")}
`;
}

/** Everything in the packages for `target`. */
export function shipped(target) {
  return [
    ...crates(target).map((one) => ({ ...one, where: "programs" })),
    ...Object.keys(APPS).flatMap((app) => bundled(app).map((one) => ({ ...one, where: APPS[app] }))),
  ];
}

if (import.meta.main) {
  const [out, target = run("rustc", ["-vV"]).match(/^host: (.+)$/m)[1]] = process.argv.slice(2);
  if (!out) {
    console.error("usage: bun scripts/licences.mjs <out-dir> [<cargo target>]");
    process.exit(2);
  }
  try {
    const packages = shipped(target);
    mkdirSync(out, { recursive: true });
    writeFileSync(join(out, "copyright"), copyright());
    writeFileSync(join(out, "THIRD-PARTY-NOTICES"), notices(packages));
    for (const app of Object.keys(APPS)) writeFileSync(join(out, `${app}.txt`), noticesOf(app, packages));
    const std = join(run("rustc", ["--print", "sysroot"]).trim(), "share/doc/rust/COPYRIGHT-library.html");
    if (!existsSync(std)) throw new Error(`${std} is missing: build with a toolchain from rustup, which brings it`);
    copyFileSync(std, join(out, "rust-standard-library.html"));
    console.log(`licences of ${packages.length} libraries for ${target}: ${basename(out)}`);
  } catch (error) {
    console.error(`licences: ${error.message}`);
    process.exit(1);
  }
}
