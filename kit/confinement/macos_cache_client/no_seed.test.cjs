"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { probe, environment, binding, result } = require("./no_seed");

function fixture() {
  const repository = "keeldock-platform/platform-ci";
  const ref = "refs/heads/experiment/ci-unit-l9-canary-1203";
  return { environment: { PATH: "/usr/bin:/bin", HOME: "/tmp" },
    endpoint: "https://artifactcache.actions.githubusercontent.com/",
    binding: { repository, ref, workflow_ref: `${repository}/.github/workflows/source-ci.yml@${ref}`,
      event: "workflow_dispatch", control_sha: "a".repeat(40), run_id: "123", attempt: 1,
      venue: "macos-arm64" } };
}

test("read and reserve are both attempted without authentication or seed", async () => {
  const options = fixture();
  const calls = [];
  const receipt = await probe(options, async (...args) => {
    calls.push(args);
    return { status: calls.length === 1 ? 401 : 403 };
  });
  assert.equal(calls.length, 2);
  assert.equal(calls[0][1], "GET");
  assert.equal(calls[1][1], "POST");
  assert.equal(calls[0][0].pathname, "/_apis/artifactcache/cache");
  assert.equal(calls[1][0].pathname, "/_apis/artifactcache/caches");
  assert.match(calls[0][0].searchParams.get("keys"), /^unit-no-seed-[a-f0-9]{32}$/);
  assert.equal(JSON.parse(calls[1][2]).key, calls[0][0].searchParams.get("keys"));
  assert.equal(receipt.cache, "excluded");
  assert.equal(receipt.read, "denied");
  assert.equal(receipt.write, "denied");
  assert.equal(JSON.stringify(receipt).includes(options.endpoint), false);
});

test("every service or secret name refuses even when empty and emits no values", async () => {
  for (const name of ["ACTIONS_RUNTIME_TOKEN", "ACTIONS_CACHE_URL", "ACTIONS_RESULTS_URL",
    "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GITHUB_TOKEN",
    "RUNNER_TOOL_CACHE", "SOURCE_READ_TOKEN", "actions_runtime_token"]) {
    const options = fixture();
    options.environment[name] = "";
    let called = false;
    await assert.rejects(probe(options, async () => { called = true; }), /^Error: cache-unproven$/);
    assert.equal(called, false);
  }
  assert.throws(() => environment({ GITHUB_TOKEN: "synthetic-secret" }), /cache-unproven/);
});

test("success miss redirect timeout DNS TLS and ambiguous results never exclude cache", async () => {
  for (const value of [{ status: 200 }, { status: 201 }, { status: 204 }, { status: 404 },
    { status: 302 }, { status: 500 }, { error: "ETIMEDOUT" }, { error: "ENOTFOUND" },
    { error: "CERT_HAS_EXPIRED" }, {}, { status: 401, error: "ECONNRESET" }]) {
    assert.throws(() => result(value), /cache-unproven/);
    await assert.rejects(probe(fixture(), async () => value), /cache-unproven/);
    let calls = 0;
    await assert.rejects(probe(fixture(), async () => ++calls === 1 ? { status: 401 } : value),
      /cache-unproven/);
    assert.equal(calls, 2);
  }
  for (const error of ["EPERM", "EACCES", "ENETUNREACH", "EHOSTUNREACH", "ECONNREFUSED"]) {
    assert.equal((await probe(fixture(), async () => ({ error }))).cache, "excluded");
  }
});

test("only exact unit route refs and supported macOS venues are allowed", async () => {
  for (const venue of ["macos-arm64", "macos-x64", "ios-simulator"]) {
    const value = fixture().binding;
    value.venue = venue;
    binding(value);
  }
  for (const patch of [{ ref: "refs/heads/experiment/ci-other" }, { event: "push" },
    { workflow_ref: fixture().binding.workflow_ref.replace("source-ci", "other") },
    { repository: "example/public" }, { control_sha: "bad" }, { run_id: "" },
    { attempt: 0 }, { venue: "windows-x64" }, { extra: "field" }]) {
    assert.throws(() => binding({ ...fixture().binding, ...patch }), /cache-unproven/);
  }
  for (const endpoint of ["http://artifactcache.actions.githubusercontent.com/", "https://evil.invalid/",
    "https://token@artifactcache.actions.githubusercontent.com/", fixture().endpoint + "?token=x"]) {
    await assert.rejects(probe({ ...fixture(), endpoint }), /cache-unproven/);
  }
});

test("CLI checks its actual process environment and never writes public diagnostics", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "cache-probe-"));
  try {
    const options = fixture();
    delete options.environment;
    const output = path.join(directory, "receipt.json");
    const child = spawnSync(process.execPath, [path.join(__dirname, "no_seed_cli.js"), output], {
      input: JSON.stringify(options), encoding: "utf8", timeout: 5000,
      env: { ACTIONS_RUNTIME_TOKEN: "synthetic-secret" },
    });
    assert.equal(child.status, 1);
    assert.equal(child.stdout, "");
    assert.equal(child.stderr, "");
    assert.equal(fs.existsSync(output), false);
  } finally { fs.rmSync(directory, { recursive: true }); }
});
