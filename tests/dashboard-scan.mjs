import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const source = readFileSync(new URL('../gui/backend.cpp', import.meta.url), 'utf8');
function body(name) {
  const start = source.indexOf('json Backend::' + name + '(');
  assert.ok(start >= 0);
  return source.slice(start, source.indexOf('\n}', start));
}

test('dashboard and target cards share one filtered inventory', () => {
  const dashboard = body('BuildDashboardState');
  const cards = body('BuildTargetsJson');
  assert.equal((dashboard + cards).match(/EnumerateProcessesDetailed\(\)/g)?.length ?? 0, 0);
  assert.equal(dashboard.match(/DashboardProcesses\(/g)?.length, 1);
  assert.match(dashboard, /BuildTargetsJson\(running\)/);
});

test('the on-demand process picker still gets the full list', () => {
  assert.match(body('BuildProcessListJson'), /EnumerateProcessesDetailed\(\)/);
});

test('hidden windows skip the dashboard after throughput sampling', () => {
  const loop = source.slice(source.indexOf('void Backend::TelemetryLoop()'), source.indexOf('void Backend::WatcherLoop()'));
  assert.ok(loop.indexOf('SampleThroughput();') >= 0);
  const guard = loop.indexOf('!IsWindowVisible(m_mainHwnd) || IsIconic(m_mainHwnd))) continue;');
  assert.ok(guard > loop.indexOf('SampleThroughput();'));
  assert.ok(loop.indexOf('BuildDashboardState()') > guard);
});
