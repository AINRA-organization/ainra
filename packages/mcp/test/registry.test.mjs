// SPDX-License-Identifier: Apache-2.0 OR MIT
// The MCP registry refuses a listing whose name differs from the package's `mcpName`, and lists whatever version
// server.json names. server.json said 0.3.0 while the package was at 0.10.1, because nothing read the two together.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (f) => JSON.parse(readFileSync(new URL(`../${f}`, import.meta.url), "utf8"));
const server = read("server.json"), pkg = read("package.json");

test("server.json names the package it ships with, at its version", () => {
  assert.equal(server.name, "org.ainra/ainra");
  assert.equal(pkg.mcpName, server.name);
  assert.equal(server.version, pkg.version);
  assert.equal(server.packages.length, 1);
  assert.equal(server.packages[0].identifier, pkg.name);
  assert.equal(server.packages[0].version, pkg.version);
});

test("server.json stays inside the registry's length limits", () => {
  assert.ok(server.description.length <= 100, `description is ${server.description.length} characters`);
  assert.ok(server.title.length <= 100);
});
