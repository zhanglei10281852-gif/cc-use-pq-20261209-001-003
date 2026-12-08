import assert from 'node:assert/strict';
import { join } from 'node:path';
import { cli, compile, prepare, temporary } from './rehearsal.js';
import { compileDual, prepareDual, SCENARIOS } from './dual-rehearsal.js';

await temporary(async root => {
  compile(root);
  const archive = join(root, 'archive');
  const findings = {};
  for (const mode of ['baseline', 'candidate', 'loss']) {
    const input = await prepare(root, mode);
    const saved = cli('analyze', input.manifest, archive);
    const again = cli('analyze', input.manifest, archive);
    assert.equal(saved.created, true);
    assert.deepEqual(again, { ...saved, created: false });
    findings[mode] = cli('show', archive, mode);
    const firstProbe = findings[mode].report.stages[0].episodes[0].evidence.required[0];
    const explanation = cli('explain', input.manifest, archive, mode, String(firstProbe.seq));
    assert.equal(explanation.events[0].attribution.status, 'attributed');
    assert.equal(explanation.events[0].attribution.symbols[0], 'provider_digest');
  }
  const improvement = cli('compare', archive, 'baseline', 'candidate');
  const missing = cli('compare', archive, 'candidate', 'loss');
  assert.equal(findings.baseline.report.verdict, 'violation');
  assert.equal(findings.candidate.report.verdict, 'pass');
  assert.equal(findings.loss.report.verdict, 'incomplete');
  assert.equal(improvement.stages.find(stage => stage.stage === 'worker/seal').disposition, 'resolved');
  assert.equal(missing.stages.find(stage => stage.stage === 'worker/seal').disposition, 'not-comparable');

  // 双路采集：两个采集器各自按本机单调时钟报告，跨采集器仅有同步观测与误差范围。
  compileDual(root);
  const dualArchive = join(root, 'dual-archive');
  const dual = {};
  for (const name of Object.keys(SCENARIOS)) {
    const prep = await prepareDual(root, name);
    const bundle = join(root, name + '-dual-bundle');
    cli('assemble', prep.session, bundle);
    const manifest = join(bundle, 'manifest.json');
    const saved = cli('analyze', manifest, dualArchive);
    assert.equal(saved.created, true);
    dual[name] = { manifest, report: cli('show', dualArchive, name).report };
  }
  // 收紧误差：换装附近探针也能确定构建。
  assert.equal(dual.tight.report.verdict, 'pass');
  assert.equal(dual.tight.report.pendingClockProbes, 0);
  // 放宽误差：换装间隔之外仍确定，换装附近保留无法确定构建身份的原因。
  assert.equal(dual.wide.report.verdict, 'incomplete');
  assert.equal(dual.wide.report.pendingClockProbes, 2);
  const uncertain = dual.wide.report.stages[0].episodes[0].evidence['clock-uncertain'][0];
  assert.equal(uncertain.reason, 'clock-window-crosses-reload');
  assert.equal(uncertain.candidates.length, 2);
  // 后续收紧的同步观测解决原未决范围，但需要新演练编号，不静默改写归档。
  assert.equal(dual.tightened.report.verdict, 'pass');
  // 互不相容的同步观测整批挂起等待复核。
  assert.equal(dual.conflict.report.synchronization.status, 'held');
  assert.equal(dual.conflict.report.verdict, 'incomplete');
  // 复核可见当时同步证据及其对探针结论的影响。
  const review = cli('explain', dual.wide.manifest, dualArchive, 'wide', String(uncertain.seq));
  assert.equal(review.architecture, 'dual-collector');
  assert.equal(review.synchronization.status, 'bounded');
  assert.equal(review.events[0].attribution.status, 'clock-uncertain');
  const dualCompare = cli('compare', dualArchive, 'tight', 'tightened');
  assert.equal(dualCompare.architecture, 'dual-collector');

  console.log(JSON.stringify({
    runs: Object.fromEntries(Object.entries(findings).map(([name, data]) => [name, data.report.verdict])),
    dual: Object.fromEntries(Object.entries(dual).map(([name, data]) => [name, data.report.verdict])),
    improvedStage: 'worker/seal',
    verifiedProbeSymbol: 'provider_digest',
    widePendingProbes: dual.wide.report.pendingClockProbes,
    conflictSync: dual.conflict.report.synchronization.status,
  }, null, 2));
});
