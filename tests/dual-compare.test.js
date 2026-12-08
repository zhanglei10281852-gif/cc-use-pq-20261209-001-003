import assert from 'node:assert/strict';
import { test } from 'node:test';
import { compareReports } from '../src/dossier/compare.js';

function dualReport(mapsCollector, probesCollector) {
  return {
    report: {
      run: 'r',
      policy: { id: 'rules', sha256: 'a'.repeat(64) },
      capture: {
        machine: 'x86_64',
        clock: 'monotonic-ns',
        architecture: 'dual-collector',
        collectors: {
          maps: { collector: mapsCollector, events: 1, sha256: '1'.repeat(64) },
          probes: { collector: probesCollector, events: 1, sha256: '2'.repeat(64) },
          sync: { events: 1, sha256: '3'.repeat(64) },
        },
      },
      stages: [{
        process: 'w', phase: 's', minimumEpisodes: 1, observedEpisodes: 1,
        verdict: 'pass', episodes: [], witnesses: [],
      }],
    },
  };
}

test('dual compare rejects a single-clock report and a different collector set', () => {
  const single = {
    report: {
      policy: { sha256: 'a'.repeat(64) },
      capture: { machine: 'x86_64', clock: 'monotonic-ns' },
      stages: [],
    },
  };
  assert.throws(() => compareReports(single, dualReport('m', 'p')), /采集架构不一致/);
  assert.throws(
    () => compareReports(dualReport('m', 'p'), dualReport('x', 'y')),
    /采集器集合不一致/,
  );
});

test('dual compare accepts the same architecture and collector set', () => {
  const result = compareReports(dualReport('m', 'p'), dualReport('m', 'p'));
  assert.equal(result.architecture, 'dual-collector');
  assert.equal(result.stages[0].disposition, 'stable');
});
