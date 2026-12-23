import { expect, test } from "bun:test";
import { withinReach } from "./audit-versions.mjs";

test("a fix counts when the version in use can be updated to it", () => {
  for (const [version, ...patched] of [
    ["1.12.3", ">=1.13"],
    ["1.12.3", ">=1.12.4"],
    ["1.2.3", ">= 1.3.0, <2.0.0-alpha"],
    ["1.12.3", "<2.0.0, >=1.13.0"],
    ["0.3.55", ">=0.3.56-rc.1"],
    ["1.0.0-rc.1", ">=1.0.0-rc.2"],
    ["0.1.0+wasi", "^0.1.1"],
    ["0.21.10", ">=0.23.5", ">=0.22.4, <0.23.0", ">=0.21.11, <0.22.0"],
  ]) {
    expect([version, withinReach(patched, version)]).toEqual([version, true]);
  }
});

test("a fix in an incompatible version is out of reach", () => {
  for (const [version, ...patched] of [
    ["1.12.3", ">=2"],
    ["0.2.3", ">=1.0.0"],
    ["0.26.0", ">=0.39"],
    ["0.103.9", ">=0.104.0-alpha.6"],
    ["0.0.3", ">=0.0.4"],
    ["1.0.0"],
    ["1.0.0", "*"],
    ["1.12.3", "<3.0.0, >=2.1.0"],
    ["1.12.3", "<1.13.0"],
  ]) {
    expect([version, withinReach(patched, version)]).toEqual([version, false]);
  }
});
