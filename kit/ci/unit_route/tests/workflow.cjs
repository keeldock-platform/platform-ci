// Installed route policy, parsed with the already maintained YAML owner.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const YAML = require('yaml');
const source = YAML.parse(fs.readFileSync('.github/workflows/source-ci.yml', 'utf8'));
const prior = YAML.parse(fs.readFileSync('kit/ci/callers/templates/source-ci.yml', 'utf8'));
assert.deepEqual(Object.keys(source.on), ['workflow_dispatch', 'schedule']);
assert.equal(Object.keys(source.on.workflow_dispatch.inputs).length, 10);
assert.deepEqual(source.on.schedule, [{ cron: '17 2 * * *' }]);
assert.equal(source.concurrency['cancel-in-progress'], false);
assert.ok(source.concurrency.group.includes('unit-core-nightly'));
assert.ok(source.concurrency.group.includes('github.run_id'));
assert.ok(source.concurrency.group.includes('github.run_attempt'));
assert.equal(source.jobs['release-freeze']['runs-on'], 'ubuntu-24.04');
assert.deepEqual(source.jobs['release-freeze'].permissions, {});
const legacy = { ...source.jobs.validate };
delete legacy.if;
assert.deepEqual(legacy, prior.jobs.validate, 'legacy transport job changed');
assert.ok(source.jobs.validate.if.includes('inputs.mode'));
const decide = (condition, inputs, ref, eventName = 'workflow_dispatch', vars = {}) => {
  const proxy = new Proxy(vars, { get: (target, key) => (key in target ? target[key] : '') });
  return Function('inputs', 'github', 'vars', 'return ' + condition.trim().slice(3, -2))(
    inputs, { ref, event_name: eventName }, proxy);
};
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
  assert.equal(decide(source.jobs['release-freeze'].if, inputs, ref), false);
}
assert.equal(decide(source.jobs.preflight.if, {}, 'refs/heads/main', 'schedule', {}), true);
assert.equal(decide(source.jobs.validate.if, {}, 'refs/heads/main', 'schedule', {}), false);
assert.equal(decide(source.jobs['release-freeze'].if, {}, 'refs/heads/main', 'schedule',
  { UNIT_RELEASE_FREEZE: 'true' }), false);
assert.equal(decide(source.jobs.preflight.if, {}, 'refs/heads/main', 'schedule',
  { UNIT_NIGHTLY_ENABLED: 'false' }), false);
const frozen = { UNIT_RELEASE_FREEZE: 'true', UNIT_RELEASE_SHA: 'a'.repeat(40) };
const ordinary = { concern: 'core', mode: 'full', purpose: 'admission', platforms: 'all',
  selector: 'all', source_sha: 'b'.repeat(40) };
assert.equal(decide(source.jobs['release-freeze'].if, ordinary, 'refs/heads/main',
  'workflow_dispatch', frozen), true);
assert.equal(decide(source.jobs.preflight.if, ordinary, 'refs/heads/main',
  'workflow_dispatch', frozen), false);
assert.equal(decide(source.jobs.validate.if, ordinary, 'refs/heads/main',
  'workflow_dispatch', frozen), false);
const releaseFull = { ...ordinary, source_sha: 'a'.repeat(40) };
assert.equal(decide(source.jobs['release-freeze'].if, releaseFull, 'refs/heads/main',
  'workflow_dispatch', frozen), false);
assert.equal(decide(source.jobs.preflight.if, releaseFull, 'refs/heads/main',
  'workflow_dispatch', frozen), true);
const releaseCandidate = { concern: 'core', mode: 'candidate', purpose: 'admission' };
assert.equal(decide(source.jobs['release-freeze'].if, releaseCandidate, 'refs/heads/main',
  'workflow_dispatch', frozen), false);
assert.equal(decide(source.jobs.validate.if, releaseCandidate, 'refs/heads/main',
  'workflow_dispatch', frozen), true);
for (const flag of ['1', 'TRUE', 'yes']) {
  const envVars = { UNIT_RELEASE_FREEZE: flag, UNIT_RELEASE_SHA: 'a'.repeat(40) };
  for (const req of [ordinary, { ...ordinary, mode: 'quick' }]) {
    assert.equal(decide(source.jobs['release-freeze'].if, req, 'refs/heads/main',
      'workflow_dispatch', envVars), true);
    assert.equal(decide(source.jobs.validate.if, req, 'refs/heads/main',
      'workflow_dispatch', envVars), false);
    assert.equal(decide(source.jobs.preflight.if, req, 'refs/heads/main',
      'workflow_dispatch', envVars), false);
  }
}
assert.equal(source.env.SOURCE_SHA, undefined);
assert.equal(source.env.BASE_SHA, undefined);
assert.equal(source.jobs.plan.outputs.source_sha, '${{ steps.route.outputs.source_sha }}');
assert.equal(source.jobs.plan.outputs.base_sha, '${{ steps.route.outputs.base_sha }}');
const rollupStep = source.jobs.rollup.steps.find(step => step.env?.UNIT_NEEDS);
assert.ok(rollupStep.env.SOURCE_SHA.includes('needs.plan.outputs.source_sha'));
assert.ok(rollupStep.env.BASE_SHA.includes('needs.plan.outputs.base_sha'));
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
      assert.match(step.uses, /^actions\/[a-z-]+(?:\/restore)?@[a-f0-9]{40}$/);
      if (step.uses.startsWith('actions/cache')) {
        assert.ok(['shared', 'execute'].includes(name));
        assert.equal(step.uses, 'actions/cache/restore@3edfce9056124e459a23f683a21433670d47daca');
        assert.equal(step.if, "steps.seed.outputs.eligible == 'true'");
        assert.equal(step.with.path, '${{ runner.temp }}/unit-seed/opaque');
        assert.equal(step.with['restore-keys'], '');
        assert.equal(step.with.enableCrossOsArchive, false);
      }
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
  assert.equal(job.strategy['max-parallel'], 20);
  assert.equal(job.container, '${{ matrix.container }}');
  assert.equal(job.name, 'unit-${{ matrix.work.slot }}');
}
const producer = YAML.parse(fs.readFileSync('.github/workflows/core-seed-cache.yml', 'utf8'));
assert.deepEqual(Object.keys(producer.on), ['workflow_dispatch']);
assert.deepEqual(Object.keys(producer.jobs), ['package-seed']);
const job = producer.jobs['package-seed'];
assert.equal(job.environment, 'core-seed-cache-produce');
assert.deepEqual(job.permissions, { contents: 'read' });
assert.ok(job.if.includes("github.ref == 'refs/heads/main'"));
assert.ok(job.if.includes('github.run_attempt == 1'));
assert.equal(job.steps.filter(s => s.uses?.startsWith('actions/cache/')).length, 1);
assert.ok(job.steps.find(s => s.uses?.startsWith('actions/cache/')).uses.includes('/save@'));
assert.ok(!JSON.stringify(producer).includes('SOURCE_READ'));
assert.ok(!JSON.stringify(producer).includes('SOURCE_MAP'));
assert.equal(fs.readdirSync('.github/workflows').length, 25);
console.log('installed unit workflow policy PASS');
