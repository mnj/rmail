import { afterAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { EXCEPTIONS, INSIDE } from "./licence-rules.mjs";
import { APPS, bundled, chosen, comments, copyright, crates, describe, notices, noticesOf, shipped } from "./licences.mjs";

const root = join(import.meta.dir, "..");
const scratch = mkdtempSync(join(tmpdir(), "rmail-licences-"));
afterAll(() => rmSync(scratch, { recursive: true }));

let made = 0;
/** A package with these files, given as path: text. */
function pack(licence, files = {}, more = {}) {
  const dir = join(scratch, String(made++));
  for (const [path, text] of Object.entries({ "src/lib.rs": "", ...files })) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return { name: "some", version: "1.0.0", licence, dir, where: "programs", ...more };
}

test("a package is used under an accepted licence that it offers", () => {
  for (const [expression, ...under] of [
    ["MIT", "MIT"],
    ["Apache-2.0/MIT", "MIT"],
    ["Apache-2.0 / MIT", "MIT"],
    ["MPL-2.0 OR Apache-2.0", "Apache-2.0"],
    ["(BSD-3-Clause OR GPL-2.0)", "BSD-3-Clause"],
    ["Apache-2.0 AND ISC", "Apache-2.0", "ISC"],
    ["ISC AND (Apache-2.0 OR ISC)", "ISC", "Apache-2.0"],
    ["(MIT OR Apache-2.0) AND Unicode-3.0", "MIT", "Unicode-3.0"],
    ["GPL-3.0 AND MIT OR ISC", "ISC"],
    ["Apache-2.0 WITH LLVM-exception OR Apache-2.0", "Apache-2.0"],
  ]) {
    expect([expression, chosen(expression)?.sort()]).toEqual([expression, under.sort()]);
  }
});

test("a licence that is not accepted, or not readable, is none", () => {
  for (const expression of [
    "GPL-3.0",
    "MPL-2.0",
    "OpenSSL",
    "MIT AND GPL-2.0",
    "MIT AND (OpenSSL OR SSPL-1.0)",
    "Apache-2.0 WITH some-exception",
    "mit",
  ]) {
    expect([expression, chosen(expression)]).toEqual([expression, null]);
  }
  for (const expression of ["", "MIT OR", "(MIT", "MIT ISC", "AND MIT", "MIT)"]) {
    expect(() => chosen(expression)).toThrow("cannot read the licence");
  }
});

test("the build stops for a package that may not be shipped or says too little", () => {
  const text = { LICENSE: "Some text" };
  expect(() => describe(pack("GPL-3.0", text))).toThrow('some 1.0.0 is under "GPL-3.0"');
  expect(() => describe(pack("", text))).toThrow("no licence that it names");
  expect(() => describe(pack(undefined, text))).toThrow("no licence that it names");
  // The exception for one library is for the licence it had, and for no other library.
  expect(() => describe(pack("LGPL-3.0+", text))).toThrow("ask the maintainers");
  expect(() => describe(pack("AGPL-3.0", text, { name: "openpgp" }))).toThrow("ask the maintainers");
  expect(() => describe(pack("MIT"))).toThrow("does not say whose it is");
  expect(() => describe(pack("Zlib", {}, { authors: ["Ann"] }))).toThrow("none for Zlib");
  // An update that moves a notice is not taken for one without it.
  expect(() => describe(pack("MIT", text, { name: "libsqlite3-sys" }))).toThrow("no longer in sqlite3/sqlite3.c");
});

test("a package without a text gets the standard one with its authors", () => {
  const [{ texts }] = describe(pack("MIT OR Apache-2.0", {}, { authors: ["Ann", "Bob"] }));
  expect(texts).toHaveLength(1);
  expect(texts[0]).toStartWith("Copyright (c) Ann\nCopyright (c) Bob\n\nPermission is hereby granted");
});

test("notices in subfolders and in the sources go along, those of tests do not", () => {
  const grant = "Permission is hereby granted, free of charge, to any person";
  const [{ texts }] = describe(
    pack("MIT", {
      "LICENSE-MIT": "The licence\r\nCopyright 2020 Ann  \n",
      "vendor/part/COPYING.txt": "Of a part",
      "LICENSES/MIT.txt": "Listed",
      "tests/data/LICENSE": "Of test data",
      "src/license.rs": "// code",
      "src/deep/taken.rs": `// Copyright 2011 Cleo\n//\n// ${grant}\nfn a() {}\n`,
      "src/own.rs": `/* Copyright 2020 Ann\n * ${grant}\n */\n`,
    }),
  );
  expect(texts).toEqual(["The licence\nCopyright 2020 Ann\n", "Listed", "Of a part", `Copyright 2011 Cleo\n\n${grant}`]);
});

test("comments are read without their marks", () => {
  expect(comments("/**\n * One\n *\n * two\n */\nint a; // no\n// Three\n// four\n\n//! Five\n")).toEqual([
    "One\n\ntwo",
    "Three\nfour",
    "Five",
  ]);
});

test("equal texts are written once, with all that they belong to", () => {
  const one = pack("MIT", { LICENSE: "The same\n  text" }, { name: "b" });
  const two = pack("MIT", { LICENSE: "The same text\n" }, { name: "a", where: "webmail" });
  const text = notices([one, two, { ...one, where: "admin console" }]);
  expect(text.match(/The same/g)).toHaveLength(1);
  expect(text).toContain("\na 1.0.0\nb 1.0.0\n=");
  expect(text).toContain("b 1.0.0\n    MIT; in the admin console, programs\n");
});

test("rMail's own licence is in Debian's format", () => {
  const text = copyright();
  expect(text).toStartWith("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n");
  expect(text).toContain("\nFiles: *\nCopyright: 2026 rMail contributors\nLicense: Expat\n Permission is hereby granted");
  // Every line of the licence is a continuation line.
  expect(text.split("License: Expat\n")[1].trimEnd().split("\n").every((line) => /^ \S/.test(line))).toBe(true);
  expect(() => copyright("Another licence")).toThrow("no longer rMail's MIT licence");
});

// These read the crates and packages that the lock files name.
for (const target of ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"]) {
  test(`every library in the packages for ${target} has its notices`, () => {
    const packages = shipped(target);
    const text = notices(packages);
    const [list, ...texts] = text.split(/\n={78}\n(?=.+ \S*\d)/);
    for (const { name, version } of packages) {
      expect(list).toContain(`\n${name} ${version}\n`);
      expect(texts.some((one) => `\n${one.split("\n=")[0]}\n`.includes(`\n${name} ${version}\n`))).toBe(true);
    }
    for (const name of ["rusqlite", "tokio", "SQLite", "react-dom", "openpgp"]) expect(list).toContain(`\n${name} `);
    // Not in the packages: rmail_bench, what only runs in a build, and tests.
    for (const name of ["rmail_", "cc ", "bindgen ", "syn ", "tempfile ", "typescript ", "rollup "]) {
      expect(list).not.toContain(`\n${name}`);
    }
    expect(notices(packages.toReversed())).toBe(text);
  }, 300_000);
}

test("each web app has the notices of its own libraries for the browsers", () => {
  const packages = Object.keys(APPS).flatMap((app) => bundled(app).map((one) => ({ ...one, where: APPS[app] })));
  const [webmail, webui] = ["webmail", "webui"].map((app) => noticesOf(app, [...packages, pack("MIT", { LICENSE: "x" }, { name: "tokio" })]));
  for (const name of ["node-forge", "postal-mime", "squire-rte", "dompurify", "openpgp", "react-dom"]) {
    expect(webmail).toContain(`\n${name} `);
  }
  expect(webui).toContain("\nreact-dom ");
  for (const text of [webmail, webui]) expect(text).not.toMatch(/\ntokio |rust-standard-library/);
  expect(webui).not.toMatch(/openpgp|GNU/i);

  // Which version, where its source is, and that it is unchanged.
  const { version } = packages.find(({ name }) => name === "openpgp");
  expect(webmail).toContain(`OpenPGP.js ${version} for`);
  expect(webmail).toContain(`openpgpjs/tree/v${version}\n`);
  for (const app of Object.keys(APPS)) {
    const manifest = JSON.parse(readFileSync(join(root, "crates", app, "frontend/package.json"), "utf8"));
    for (const field of ["patchedDependencies", "overrides", "resolutions"]) expect([app, manifest[field]]).toEqual([app, undefined]);
  }
  const lock = readFileSync(join(root, "crates/webmail/frontend/bun.lock"), "utf8");
  for (const name of Object.keys(EXCEPTIONS)) expect(lock).toMatch(new RegExp(`"${name}": \\["${name}@[\\d.]+", "", .*"sha512-`));
});

test("Cargo's output is read when the environment asks for colours", () => {
  const before = process.env.CARGO_TERM_COLOR;
  process.env.CARGO_TERM_COLOR = "always";
  try {
    expect(shipped("x86_64-unknown-linux-gnu").length).toBeGreaterThan(200);
  } finally {
    if (before === undefined) delete process.env.CARGO_TERM_COLOR;
    else process.env.CARGO_TERM_COLOR = before;
  }
}, 300_000);

test("holders that only the headers of sources name are in the notices", () => {
  const all = shipped("x86_64-unknown-linux-gnu");
  const files = [notices(all), noticesOf("webmail", all)];
  for (const text of files) {
    for (const holder of [
      "Copyright (c) 2012 Kenji Urushima",
      "Copyright (C) Ellis Pritchard, Guardian Unlimited 2003.",
      "Distributed under the BSD License.",
      "Copyright (c) 2014 Lautaro Cozzani",
      "(c) Cure53 and other contributors",
    ]) {
      expect(text).toContain(holder);
    }
  }
  for (const holder of ["Fortanix, Inc.", "John Nagle", "Alexander Huszagh", "Stalwart Labs LLC"]) expect(files[0]).toContain(holder);
}, 300_000);

test("the work of others inside a library is all named", () => {
  const openpgp = bundled("webmail").find(({ name }) => name === "openpgp");
  const { sources } = JSON.parse(readFileSync(join(openpgp.dir, "dist/openpgp.min.mjs.map"), "utf8"));
  const inside = sources.flatMap((path) => path.match(/.*node_modules\/((?:@[^/]+\/)?[^/]+)/)?.[1] ?? []);
  expect(inside.length).toBeGreaterThan(0);
  expect(INSIDE.openpgp.map(({ name }) => name)).toEqual(expect.arrayContaining([...new Set(inside)]));

  // miniaudio and stb are for sound and pictures, which rMail builds without.
  const llama = crates("x86_64-unknown-linux-gnu").find(({ name }) => name === "llama-cpp-sys-2");
  const vendored = readdirSync(join(llama.dir, "llama.cpp/vendor"), { withFileTypes: true });
  expect(vendored.filter((one) => one.isDirectory()).map(({ name }) => name).sort()).toEqual(
    ["cpp-httplib", "hash", "miniaudio", "nlohmann", "sheredom", "stb"],
  );
}, 60_000);

test("the packages contain all programs of the workspace but the benchmark", () => {
  const script = readFileSync(join(root, "packaging/debian/build-deb.sh"), "utf8");
  const packed = [...script.matchAll(/\$\{RELEASE_DIR\}\/(\w+)"/g)].map(([, name]) => name);
  const programs = readdirSync(join(root, "crates")).flatMap((crate) => {
    const { package: manifest, bin } = Bun.TOML.parse(readFileSync(join(root, "crates", crate, "Cargo.toml"), "utf8"));
    const main = readdirSync(join(root, "crates", crate, "src")).includes("main.rs");
    return bin?.map(({ name }) => name) ?? (main ? [manifest.name] : []);
  });
  expect(packed.sort()).toEqual(programs.filter((name) => name !== "rmail_bench").sort());
});
