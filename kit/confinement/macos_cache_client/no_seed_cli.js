"use strict";

const fs = require("node:fs");
const { probe } = require("./no_seed");

async function main() {
  if (process.argv.length !== 3 || !process.argv[2].startsWith("/")) throw new Error("output");
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > 8192) throw new Error("input");
    chunks.push(chunk);
  }
  const options = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  if (!options || Object.keys(options).sort().join(",") !== "binding,endpoint") {
    throw new Error("input");
  }
  const receipt = await probe({ ...options, environment: process.env });
  // A trusted parent captures this file into the sealed export; never a job output.
  const fd = fs.openSync(process.argv[2],
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW,
    0o600);
  try { fs.writeFileSync(fd, JSON.stringify(receipt) + "\n"); } finally { fs.closeSync(fd); }
}

module.exports = { main };

if (require.main === module) main().catch(() => { process.exitCode = 1; });
