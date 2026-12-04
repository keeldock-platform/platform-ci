// Installed route policy, parsed with the already maintained YAML owner.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const YAML = require('yaml');
const source = YAML.parse(fs.readFileSync('.github/workflows/source-ci.yml', 'utf8'));
const prior = YAML.parse(fs.readFileSync('kit/ci/callers/templates/source-ci.yml', 'utf8'));
assert.deepEqual(Object.keys(source.on), ['workflow_dispatch']);
assert.equal(Object.keys(source.on.workflow_dispatch.inputs).length, 10);
assert.equal(source.concurrency['cancel-in-progress'], false);
assert.ok(source.concurrency.group.includes('github.run_id'));
assert.ok(source.concurrency.group.includes('github.run_attempt'));
const legacy = { ...source.jobs.validate };
delete legacy.if;
assert.deepEqual(legacy, prior.jobs.validate, 'legacy transport job changed');
assert.ok(source.jobs.validate.if.includes('inputs.mode'));
const decide = (condition, inputs, ref) => Function('inputs', 'github',
  'return ' + condition.trim().slice(3, -2))(inputs, { ref });
for (const [concern, ref, mode, unit] of [
  ['core', 'refs/heads/main', 'full', true],
  ['canary', 'refs/heads/experiment/ci-unit-l9-1203', 'full', true],
  ['canary', 'refs/heads/main', 'full', false],
  ['sample', 'refs/heads/main', 'full', false],
  ['core', 'refs/heads/main', 'candidate', false],
]) {
  const inputs = { concern, mode, purpose: 'admission' };
  assert.equal(decide(source.jobs.preflight.if, inputs, ref), unit);
  assert.equal(decide(source.jobs.validate.if, inputs, ref), !unit);
}
assert.deepEqual(source.jobs.execute.needs, ['preflight', 'plan', 'shared']);
assert.deepEqual(source.jobs.shared.needs, ['preflight', 'plan']);
assert.equal(source.jobs.rollup.if, "${{ always() && needs.preflight.result != 'skipped' }}");
for (const name of ['preflight', 'plan', 'shared', 'execute']) {
  const job = source.jobs[name];
  const route = job.steps.filter(step => step.id === 'route');
  assert.equal(route.length, 1);
  assert.equal(route[0].run, 'python -B -m kit.ci.unit_route.cli ' + name);
  assert.equal(route[0].env.SOURCE_MAP !== undefined, name !== 'preflight');
  assert.equal(route[0].env.SOURCE_READ_01 !== undefined, name !== 'preflight');
  assert.ok(!job.secrets);
  assert.ok(!job.env?.SOURCE_READ_01);
  assert.ok(!source.env.SOURCE_READ_01);
  for (const step of job.steps) {
    if (step.uses) {
      assert.match(step.uses, /^actions\/[a-z-]+@[a-f0-9]{40}$/);
      assert.ok(!step.uses.startsWith('actions/cache'));
    }
    if (step.uses?.startsWith('actions/setup-go')) assert.equal(step.with.cache, false);
    if (step.uses?.startsWith('actions/setup-node')) {
      assert.equal(step.with['package-manager-cache'], false);
    }
    if (step.uses?.startsWith('actions/upload-artifact')) {
      assert.ok(['unit-output/diagnostics.age', 'unit-output/receipt.json'].includes(step.with.path));
      assert.equal(step.with['if-no-files-found'], 'error');
    }
  }
}
for (const name of ['shared', 'execute']) {
  const job = source.jobs[name];
  assert.ok(job.strategy.matrix.includes('fromJSON(needs.plan.outputs.'));
  assert.equal(job.strategy['max-parallel'], 4);
  assert.equal(job.container, '${{ matrix.container }}');
  assert.equal(job.name, 'unit-${{ matrix.work.slot }}');
}
console.log('installed unit workflow policy PASS');
