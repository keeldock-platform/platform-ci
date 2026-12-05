// Independent YAML-level assertion parity; use the already provisioned YAML parser, no install.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const YAML = require('yaml');

const root = path.resolve(__dirname, '../../..');
const inventory = require('./inventory.json');
const target = '.github/workflows/windows-confinement-diagnostic.yml';
const read = name => fs.readFileSync(path.join(root, name), 'utf8');
const actual = YAML.parse(read(target), { uniqueKeys: true });

function normalize(value, row, original = false) {
  if (typeof value === 'string') {
    const prefix = row.mode + '--';
    value = value.split(prefix).join('');
    value = value.split(target).join(row.old);
    if (original) value = value.replace('$/kit/confinement/', './kit/confinement/');
    return value;
  }
  if (Array.isArray(value)) return value.map(item => normalize(item, row, original));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, child]) =>
      [key, normalize(child, row, original)]));
  }
  return value;
}

assert.deepEqual(Object.keys(actual.on), ['workflow_dispatch']);
assert.deepEqual(actual.permissions, {});
assert.equal(actual.concurrency['cancel-in-progress'], false);
assert.equal(actual.concurrency.group,
  'diagnostics-${{ github.run_id }}-${{ github.run_attempt }}');
assert.deepEqual(new Set(actual.on.workflow_dispatch.inputs.diagnostic.options),
  new Set(inventory.map(row => row.mode)));

let jobs = 0, steps = 0;
for (const row of inventory) {
  const raw = read(row.archive);
  assert.equal(crypto.createHash('sha256').update(raw).digest('hex'), row.sha256);
  const old = YAML.parse(raw, { uniqueKeys: true });
  for (const [id, previous] of Object.entries(old.jobs)) {
    const current = actual.jobs[row.mode + '--' + id];
    assert.ok(current);
    const normalized = normalize(current, row);
    assert.deepEqual(normalized.steps, normalize(previous.steps, row, true), id + ': steps');
    assert.deepEqual(normalized.env || {}, { ...old.env, ...previous.env }, id + ': env');
    const needed = previous.needs ? [].concat(previous.needs) : [];
    assert.deepEqual([].concat(normalized.needs || []),
      ['diagnostic-selection', ...needed], id + ': dependencies');
    const condition = current.if;
    assert.ok(condition.includes("inputs.diagnostic == '" + row.mode + "'"));
    assert.ok(condition.includes("needs.diagnostic-selection.result == 'success'"));
    const prior = previous.if || 'success()';
    const expression = prior.replace(/^\$\{\{\s*/, '').replace(/\s*\}\}$/, '');
    assert.ok(normalize(condition, row).includes(expression), id + ': original condition');
    if (old.concurrency) assert.deepEqual(normalized.concurrency, old.concurrency);
    const unchanged = key => !['name', 'if', 'needs', 'env', 'steps', 'concurrency'].includes(key);
    assert.deepEqual(Object.fromEntries(Object.entries(normalized).filter(([key]) => unchanged(key))),
      Object.fromEntries(Object.entries(previous).filter(([key]) => unchanged(key))),
      id + ': runner, timeout, strategy, permissions, outputs and defaults');
    jobs += 1;
    steps += previous.steps.length;
  }
}
assert.equal(Object.keys(actual.jobs).length, jobs + 1);
assert.equal(actual.jobs['diagnostic-selection']['runs-on'], 'ubuntu-24.04');
assert.deepEqual(actual.jobs['diagnostic-selection'].permissions, {});
assert.ok(actual.jobs['diagnostic-selection'].steps[0].run.includes('*) exit 1 ;;'));
for (const [name, digest] of Object.entries(require('./legacy.json'))) {
  assert.equal(crypto.createHash('sha256').update(read(name)).digest('hex'), digest, name);
}
console.log(`diagnostic parity PASS: ${inventory.length} modes, ${jobs} jobs, ${steps} steps`);
