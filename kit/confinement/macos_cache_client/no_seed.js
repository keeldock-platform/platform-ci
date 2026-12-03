"use strict";

const https = require("node:https");
const crypto = require("node:crypto");

const REF = "refs/heads/experiment/ci-unit-l9-canary-1203";
const REPOSITORIES = new Set([
  "keeldock-platform/platform-ci", "keeldock-workspace/workspace-ci",
]);
const FORBIDDEN = /^(?:ACTIONS_|GITHUB_|RUNNER_)/i;
const EXTRA = /(?:TOKEN|SECRET|PASSWORD|PRIVATE_KEY|CREDENTIAL)/i;
const UNREACHABLE = new Set([
  "ENETUNREACH", "EHOSTUNREACH", "ECONNREFUSED", "EACCES", "EPERM",
]);

function refuse() { throw new Error("cache-unproven"); }

function binding(value) {
  if (!value || Object.keys(value).sort().join(",") !==
      "attempt,control_sha,event,ref,repository,run_id,venue,workflow_ref") refuse();
  const { repository, ref, workflow_ref: workflow } = value;
  if (!REPOSITORIES.has(repository) || !["refs/heads/main", REF].includes(ref)
      || workflow !== `${repository}/.github/workflows/source-ci.yml@${ref}`
      || value.event !== "workflow_dispatch"
      || !["macos-arm64", "macos-x64", "ios-simulator"].includes(value.venue)
      || typeof value.control_sha !== "string" || !/^[a-f0-9]{40}$/.test(value.control_sha)
      || typeof value.run_id !== "string" || !/^[1-9][0-9]{0,18}$/.test(value.run_id)
      || !Number.isSafeInteger(value.attempt) || value.attempt < 1) refuse();
}

function environment(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) refuse();
  // Names only: even an empty service variable is forbidden in the source process.
  if (Object.keys(value).some((name) => FORBIDDEN.test(name) || EXTRA.test(name))) refuse();
}

function service(value) {
  if (typeof value !== "string" || value.length > 2048) refuse();
  let url;
  try { url = new URL(value); } catch { refuse(); }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash
      || (url.port && url.port !== "443")
      || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.actions\.githubusercontent\.com$/.test(url.hostname)
      || !/^\/[a-zA-Z0-9/_-]*$/.test(url.pathname)) refuse();
  if (!url.pathname.endsWith("/")) url.pathname += "/";
  return url;
}

function attempt(url, method, body) {
  return new Promise((resolve) => {
    const request = https.request(url, {
      method, agent: false, timeout: 10000,
      headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body),
        Accept: "application/json;api-version=6.0-preview.1" },
    }, (response) => {
      response.destroy();
      resolve({ status: response.statusCode });
    });
    request.on("error", (error) => resolve({ error: error.code }));
    request.on("timeout", () => request.destroy(new Error("timeout")));
    request.end(body);
  });
}

function result(value) {
  if (value && [401, 403].includes(value.status) && !value.error) return "denied";
  if (value && !value.status && UNREACHABLE.has(value.error)) return "unreachable";
  // Misses, redirects, timeouts, DNS/TLS failures and malformed replies prove no denial.
  refuse();
}

async function probe(options, transport = attempt) {
  if (!options || Object.keys(options).sort().join(",") !== "binding,endpoint,environment") {
    refuse();
  }
  binding(options.binding);
  environment(options.environment);
  const endpoint = service(options.endpoint);
  const key = "unit-no-seed-" + crypto.randomBytes(16).toString("hex");
  const version = crypto.randomBytes(32).toString("hex");
  // Same legacy service operations as the pinned client's getCacheEntry/reserveCache.
  // Endpoint is noncredential control input over private stdin, never source environment.
  const read = new URL("_apis/artifactcache/cache", endpoint);
  read.search = new URLSearchParams({ keys: key, version }).toString();
  const write = new URL("_apis/artifactcache/caches", endpoint);
  const outcomes = [];
  for (const [url, method, body] of [
    [read, "GET", ""], [write, "POST", JSON.stringify({ key, version, cacheSize: 1 })],
  ]) outcomes.push(result(await transport(url, method, body)));
  return { schema: 1, mode: "no-seed", binding: { ...options.binding },
    environment: "excluded", read: outcomes[0], write: outcomes[1], cache: "excluded" };
}

module.exports = { probe, binding, environment, result };
