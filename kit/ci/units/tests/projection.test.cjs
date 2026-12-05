'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

test('existing Nx plugin consumes the synthetic projection without unrelated targets', async () => {
  assert.ok(process.env.CI_KIT_ROOT, 'exact kit checkout required');
  // Missing maintained dependencies fail this test; no substitute graph algorithm is used.
  const plugin = require(path.join(process.env.CI_KIT_ROOT, 'planner/adapter.cjs'));
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'unit-projection-'));
  try {
    fs.copyFileSync(path.join(__dirname, 'fixtures/projection.json'),
      path.join(root, 'catalogue.json'));
    const context = { workspaceRoot: root };
    const results = await plugin.createNodes[1](['catalogue.json'], {}, context);
    assert.equal(results[0][0], 'catalogue.json');
    const projects = results[0][1].projects;
    assert.deepEqual(Object.keys(projects).sort(), ['consumer', 'sample']);
    assert.deepEqual(Object.keys(projects.sample.targets), ['unit']);
    assert.deepEqual(projects.sample.namedInputs.default, ['{workspaceRoot}/sample/**']);
    const edges = plugin.createDependencies({}, context);
    assert.equal(edges.length, 1);
    assert.equal(edges[0].source, 'consumer');
    assert.equal(edges[0].target, 'sample');
    assert.equal(edges[0].sourceFile, 'consumer/ci-unit.json');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
