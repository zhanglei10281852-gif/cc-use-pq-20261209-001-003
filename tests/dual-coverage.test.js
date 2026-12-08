import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AuditPolicy } from '../src/audit/policy.js';
import { DualCoverage } from '../src/audit/dual-coverage.js';

function policy() {
  return new AuditPolicy({
    id: 'dual-rules',
    stages: [{
      process: 'worker', phase: 'seal', episodes: 1, minimum: 1,
      required: [{ role: 'candidate', symbol: 'provider_digest' }],
      forbidden: [{ role: 'legacy', symbol: 'provider_digest' }],
      context: [{ role: 'shim', symbol: 'provider_digest' }],
    }],
  });
}

function harness() {
  const audit = new DualCoverage(policy());
  const instance = { key: '7.1', role: 'worker' };
  let seq = 1;
  const send = (kind, extra = {}, resolution) =>
    audit.observe({ kind, seq: seq++, ns: BigInt(seq) * 1000n, pid: 7n, ...extra }, instance, resolution);
  send('phase-enter', { tid: 9n, phase: 'seal', episode: 'e1' });
  return {
    send,
    probe: (tid, resolution) => send('probe', { tid, pc: 0x1000n }, resolution),
    close() {
      send('phase-leave', { tid: 9n, episode: 'e1' });
      return audit.report([]);
    },
  };
}

const candidateHit = {
  status: 'attributed', mapId: 'm', image: 'bb', fileOffset: '1', role: 'candidate',
  virtual: '1', symbols: ['provider_digest'],
};
const legacyHit = {
  status: 'attributed', mapId: 'm', image: 'aa', fileOffset: '1', role: 'legacy',
  virtual: '1', symbols: ['provider_digest'],
};
const shimHit = {
  status: 'attributed', mapId: 'm', image: 'cc', fileOffset: '1', role: 'shim',
  virtual: '1', symbols: ['provider_digest'],
};

test('an independently certain probe still counts while other evidence is pending', () => {
  const h = harness();
  h.probe(9n, candidateHit);
  const result = h.close();
  const episode = result.stages[0].episodes[0];
  assert.equal(episode.verdict, 'pass');
  assert.equal(episode.counts.required, 1);
  assert.equal(result.pendingClockProbes, 0);
});

test('uncertain candidates that would change the verdict leave the build identity pending', () => {
  const h = harness();
  h.probe(9n, {
    status: 'clock-uncertain',
    reason: 'clock-window-crosses-reload',
    window: { low: '100', high: '200' },
    candidates: [legacyHit, candidateHit],
  });
  const result = h.close();
  const episode = result.stages[0].episodes[0];
  assert.equal(episode.verdict, 'incomplete');
  assert.equal(result.pendingClockProbes, 1);
  assert.equal(result.robustClockProbes, 0);
  assert.deepEqual(episode.reasons, ['clock-uncertain']);
});

test('multiple time explanations sharing one business conclusion keep that conclusion', () => {
  const h = harness();
  // 两个候选都落到 context 类（shim 角色），无论换装哪一侧结论都相同。
  h.probe(9n, {
    status: 'clock-uncertain',
    reason: 'clock-window-crosses-reload',
    window: { low: '100', high: '200' },
    candidates: [shimHit, { ...shimHit, mapId: 'm2', image: 'dd' }],
  });
  const result = h.close();
  const episode = result.stages[0].episodes[0];
  assert.equal(result.robustClockProbes, 1);
  assert.equal(result.pendingClockProbes, 0);
  assert.equal(episode.counts.context, 1);
  // 仅 required 不足导致违规，而不是时钟缺口导致 incomplete。
  assert.equal(episode.verdict, 'violation');
  assert.deepEqual(episode.reasons, ['required-path-shortfall']);
});

test('held or absent sync evidence is distinguished from missing symbols', () => {
  const h = harness();
  h.probe(9n, { status: 'sync-unresolved', reason: 'sync-evidence-held', sync: 'held' });
  const result = h.close();
  const episode = result.stages[0].episodes[0];
  assert.equal(episode.verdict, 'incomplete');
  assert.deepEqual(episode.reasons, ['sync-unresolved']);
  assert.equal(result.pendingClockProbes, 1);
});

test('a mapped image without symbols reports symbol-unavailable, not clock uncertainty', () => {
  const h = harness();
  h.probe(9n, {
    status: 'symbol-unavailable', mapId: 'm', image: 'bb', role: 'candidate', virtual: '1',
  });
  const result = h.close();
  const episode = result.stages[0].episodes[0];
  assert.equal(episode.verdict, 'incomplete');
  assert.deepEqual(episode.reasons, ['symbol-unavailable']);
  assert.equal(result.pendingClockProbes, 0);
});

test('an independently certain probe stays usable while another probe in the same phase is pending', () => {
  const h = harness();
  // 第一条探针归属已独立确定，照常计入 required。
  h.probe(9n, candidateHit);
  // 第二条探针横跨换装两侧、可能改变结论，留待确认。
  h.probe(9n, {
    status: 'clock-uncertain',
    reason: 'clock-window-crosses-reload',
    window: { low: '100', high: '200' },
    candidates: [legacyHit, candidateHit],
  });
  const result = h.close();
  const episode = result.stages[0].episodes[0];
  // 确定的 required 命中保留，未决探针单独挂缺口，不抹掉已有证据。
  assert.equal(episode.counts.required, 1);
  assert.equal(episode.counts['clock-uncertain'], 1);
  assert.equal(result.pendingClockProbes, 1);
  assert.deepEqual(episode.reasons, ['clock-uncertain']);
});
