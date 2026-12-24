// What scripts/licences.mjs goes by: which licences rMail may ship, and what
// the packages do not say about themselves.

/**
 * The licences that rMail, itself under the MIT licence, may be shipped with:
 * they ask for their text and the copyright notice to go along, and nothing of
 * the program around them. Where a package offers a choice, the first one here
 * that it offers is taken. Anything else stops the build: whether it fits is
 * for the maintainers to decide, not for whoever updates a dependency.
 */
export const ACCEPTED = [
  "MIT",
  "Apache-2.0",
  "BSD-3-Clause",
  "BSD-2-Clause",
  "ISC",
  "MIT-0",
  "Zlib",
  "Unlicense",
  "Unicode-3.0",
  "CDLA-Permissive-2.0",
  // Public domain: SQLite's own dedication, and others in words of their own.
  "blessing",
  "LicenseRef-public-domain",
  // Any use, as long as the notice is in the documentation.
  "LicenseRef-hanewin",
  // "Distributed under the BSD License", and the source does not say which one.
  "LicenseRef-BSD",
];

/** Packages under another licence that rMail ships all the same, each with the
 *  licence it had when that was accepted, and what is to be said about it. That
 *  it is unchanged is so as long as nothing patches it: a test looks. */
export const EXCEPTIONS = {
  openpgp: {
    licence: "LGPL-3.0+",
    standard: "GPL-3.0",
    say: (version) => `The webmail uses OpenPGP.js ${version} for OpenPGP mail. The library and its use
are covered by the GNU Lesser General Public License, version 3 or later; that
licence and the GNU General Public License it builds on are below. rMail uses
the library unchanged; the build of the webmail only packs it, as it does its own
scripts. It is this one:
    https://registry.npmjs.org/openpgp/-/openpgp-${version}.tgz
The source of exactly that version:
    https://github.com/openpgpjs/openpgpjs/tree/v${version}
The source of the webmail, from which it can be built with another version of
the library:
    https://github.com/mnj/rmail`,
  },
};

/** Whose the packages are that do not say it in a licence file; taken from the
 *  headers of their sources, or else from their repositories. */
export const HOLDERS = {
  "llama-cpp-2": ["Copyright (c) Dial AI"],
  "llama-cpp-sys-2": ["Copyright (c) Dial AI"],
  rrule: ["Copyright (c) 2021 Fredrik Meringdal", "Copyright (c) 2021 Ralph Bisschops"],
  yasna: ["Copyright (c) 2016 Masaki Hara", "Copyright 2017, 2019 Fortanix, Inc."],
  "mail-auth": ["Copyright (C) 2020, Stalwart Labs LLC"],
  "mail-builder": ["Copyright (C) 2020, Stalwart Labs LLC"],
  "mail-parser": ["Copyright (C) 2020, Stalwart Labs LLC"],
};

/**
 * Work by others inside a package, which its licence files do not mention.
 * `file` and `marker` name the comment that holds the notice, so that the text
 * is always the one in the source used; `holders` is for a notice without the
 * text of its licence, which is then added.
 */
export const INSIDE = {
  "libsqlite3-sys": [
    { name: "SQLite", licence: "blessing", file: "sqlite3/sqlite3.c", marker: "The author disclaims copyright" },
  ],
  "llama-cpp-sys-2": [
    {
      name: "JSON for Modern C++",
      licence: "MIT",
      holders: [
        "Copyright (c) 2013-2025 Niels Lohmann",
        "Copyright (c) 2008-2009 Björn Hoehrmann",
        "Copyright (c) 2009 Florian Loitsch",
      ],
    },
    { name: "subprocess.h", licence: "Unlicense", file: "llama.cpp/vendor/sheredom/subprocess.h", marker: "unencumbered software" },
    { name: "SHA-1 in C", licence: "LicenseRef-public-domain", file: "llama.cpp/vendor/hash/sha1/sha1.c", marker: "Public Domain" },
    { name: "llamafile (sgemm)", licence: "MIT", file: "llama.cpp/ggml/src/ggml-cpu/llamafile/sgemm.cpp", marker: "Mozilla Foundation" },
    { name: "YaRN", licence: "MIT", holders: ["Copyright (c) 2023 Jeffrey Quesnelle and Bowen Peng"] },
  ],
  chrono: [{ name: "date and time parsing", licence: "MIT", file: "src/format/parse.rs", marker: "John Nagle" }],
  serde_json: [{ name: "lexical", licence: "MIT", file: "src/lexical/mod.rs", marker: "Alexander Huszagh" }],
  "zstd-sys": [
    { name: "libdivsufsort-lite", licence: "MIT", file: "zstd/lib/dictBuilder/divsufsort.c", marker: "Yuta Mori" },
    { name: "zstdmt", licence: "BSD-3-Clause", holders: ["Copyright (c) 2016 Tino Reichardt"] },
  ],
  "mail-parser": [
    { name: "stringencoders", licence: "BSD-3-Clause", holders: ["Copyright 2005, 2006, 2007 Nick Galbreath"] },
  ],
  "mail-builder": [
    { name: "stringencoders", licence: "BSD-3-Clause", holders: ["Copyright 2005, 2006, 2007 Nick Galbreath"] },
  ],
  dompurify: [
    // Its licence file does not say whose it is.
    { name: "DOMPurify", licence: "Apache-2.0", file: "dist/purify.es.mjs", marker: "(c) Cure53" },
    { name: "regenerator-runtime", licence: "MIT", holders: ["Copyright (c) 2014-present, Facebook, Inc."] },
  ],
  "node-forge": [
    { name: "jsbn", licence: "MIT", file: "lib/jsbn.js", marker: "2003-2005  Tom Wu" },
    { name: "base-x", licence: "MIT", file: "lib/baseN.js", marker: "base-x contributors" },
    { name: "DES", licence: "BSD-3-Clause", file: "lib/des.js", marker: "Paul Tero" },
    // One comment has the notices of both.
    { name: "jsjws", licence: "MIT", file: "lib/pkcs1.js", marker: "Kenji Urushima" },
    { name: "RSAES-OAEP.js", licence: "LicenseRef-BSD", file: "lib/pkcs1.js", marker: "Ellis Pritchard" },
    { name: "RSA-KEM", licence: "BSD-3-Clause", file: "lib/kem.js", marker: "Lautaro Cozzani" },
  ],
  openpgp: [
    { name: "@noble/ciphers", licence: "MIT", holders: ["Copyright (c) 2023 Paul Miller (paulmillr.com)"] },
    { name: "@noble/curves", licence: "MIT", holders: ["Copyright (c) 2022 Paul Miller (paulmillr.com)"] },
    { name: "@noble/hashes", licence: "MIT", holders: ["Copyright (c) 2022 Paul Miller (paulmillr.com)"] },
    { name: "@openpgp/tweetnacl", licence: "Unlicense", file: "dist/openpgp.mjs", marker: "TweetNaCl version" },
    { name: "@openpgp/unbzip2-stream", licence: "MIT", file: "dist/openpgp.mjs", marker: "antimatter15" },
    { name: "@openpgp/unbzip2-stream", licence: "MIT", holders: ["Copyright (c) 2017 by Jan Boelsche"] },
    { name: "@openpgp/web-stream-tools", licence: "MIT", holders: ["Copyright (c) 2018 Proton Technologies A.G."] },
    { name: "argon2id", licence: "MIT", holders: ["Copyright (c) 2022, Proton AG", "Copyright (c) 2017, Emil Bay"] },
    { name: "fflate", licence: "MIT", holders: ["Copyright (c) 2023 Arjun Barrett"] },
    { name: "Miller-Rabin", licence: "MIT", file: "dist/openpgp.mjs", marker: "Fedor Indutny" },
    { name: "OpenPGP radix-64", licence: "LicenseRef-hanewin", file: "dist/openpgp.mjs", marker: "Copyright 2005 Herbert Hanewinkel" },
    { name: "OpenPGP encryption", licence: "LicenseRef-hanewin", file: "dist/openpgp.mjs", marker: "Copyright 2005-2006 Herbert Hanewinkel" },
    { name: "DES", licence: "BSD-3-Clause", file: "dist/openpgp.mjs", marker: "Paul Tero" },
    { name: "CAST5", licence: "BSD-3-Clause", holders: ["Copyright 2010 pjacobs@xeekr.com. All rights reserved."] },
  ],
};
