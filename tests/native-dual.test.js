import assert from 'node:assert/strict';
import { test } from 'node:test';
import { join } from 'node:path';
import { cli, temporary } from '../scripts/rehearsal.js';
import { compileDual, prepareDual, SCENARIOS } from '../scripts/dual-rehearsal.js';
import { analyze } from '../src/dossier/analyze.js';
import { saveReport, readReport } from '../src/dossier/archive.js';
import { explain } from '../src/dossier/explain.js';
import { compareReports } from '../src/dossier/compare.js';

async function build(root, name, runId = name, bundleId = runId) {
  const prep = await prepareDual(root, name, runId);
  const bundle = join(root, bundleId + '-bundle');
  const assembled = cli('assemble', prep.session, bundle);
  const manifest = join(bundle, 'manifest.json');
  return { prep, bundle, manifest, assembled };
}
test('native dual workload: tight error attributes every build, including near-reload probes', async () => {
  await temporary(async root => {
    compileDual(root);
    const { manifest } = await build(root, 'tight');
    const report = await analyze(manifest);
    assert.equal(report.schema, 2);
    assert.equal(report.capture.architecture, 'dual-collector');
    assert.equal(report.synchronization.status, 'bounded');
    assert.equal(report.verdict, 'pass');
    assert.equal(report.pendingClockProbes, 0);
    for (const stage of report.stages) {
      assert.equal(stage.verdict, 'pass');
      assert.equal(stage.episodes[0].counts.required, 1);
    }
  });
});

test('native dual workload: wide error keeps far probes certain but holds same-page reload probes', async () => {
  await temporary(async root => {
    compileDual(root);
    const { manifest } = await build(root, 'wide');
    const report = await analyze(manifest);
    assert.equal(report.verdict, 'incomplete');
    // 换装附近的两条探针（negotiate、seal）无法判定构建身份。
    assert.equal(report.pendingClockProbes, 2);
    const pending = report.stages
      .filter(stage => stage.verdict === 'incomplete')
      .map(stage => stage.phase);
    assert.deepEqual(pending.sort(), ['negotiate', 'seal']);
    // 未决记录公开两侧候选与时钟窗口，而不是任选一份构建。
    const row = report.stages[0].episodes[0].evidence['clock-uncertain'][0];
    assert.equal(row.status, 'clock-uncertain');
    assert.equal(row.reason, 'clock-window-crosses-reload');
    assert.equal(row.candidates.length, 2);
    assert.equal(row.robust, false);
    // 换装间隔之外的 audit 探针仍可独立确定归属，照常支持阶段判断。
    const audit = report.stages.find(stage => stage.phase === 'audit');
    assert.equal(audit.verdict, 'pass');
    assert.equal(audit.episodes[0].counts.required, 1);
  });
});

test('native dual workload: a later tight sync observation resolves what was previously undecidable', async () => {
  await temporary(async root => {
    compileDual(root);
    const wide = await build(root, 'wide');
    const tightened = await build(root, 'tightened');
    const wideReport = await analyze(wide.manifest);
    const tightReport = await analyze(tightened.manifest);
    assert.ok(wideReport.pendingClockProbes > 0);
    assert.equal(tightReport.pendingClockProbes, 0);
    assert.equal(tightReport.verdict, 'pass');
    // 收紧后的时差区间宽度严格小于宽松区间。
    const width = interval => BigInt('0x' + interval.high) - BigInt('0x' + interval.low);
    assert.ok(width(tightReport.synchronization.interval) < width(wideReport.synchronization.interval));
  });
});

test('native dual workload: mutually inconsistent sync observations hold the batch and block cross-clock attribution', async () => {
  await temporary(async root => {
    compileDual(root);
    const { manifest } = await build(root, 'conflict');
    const report = await analyze(manifest);
    assert.equal(report.synchronization.status, 'held');
    assert.equal(report.synchronization.conflict.at, 2);
    assert.equal(report.verdict, 'incomplete');
    // 所有跨采集器探针都因同步证据挂起而无法定位，但区别于无符号。
    for (const stage of report.stages) {
      assert.deepEqual(stage.episodes[0].reasons, ['sync-unresolved']);
      const row = stage.episodes[0].evidence['sync-unresolved'][0];
      assert.equal(row.reason, 'sync-evidence-held');
    }
  });
});

test('archived dual runs are immutable; conflicting evidence needs a new run id and review shows the basis', async () => {
  await temporary(async root => {
    compileDual(root);
    const archive = join(root, 'archive');
    const wide = await build(root, 'wide');
    const first = await saveReport(archive, await analyze(wide.manifest));
    const second = await saveReport(archive, await analyze(wide.manifest));
    assert.equal(first.created, true);
    assert.equal(second.created, false);
    assert.equal(first.digest, second.digest);

    // 复核可回查当时使用的同步证据及其对探针结论的影响。
    const envelope = await readReport(archive, 'wide');
    const seq = envelope.report.stages[0].episodes[0].evidence['clock-uncertain'][0].seq;
    const explanation = await explain(wide.manifest, envelope, String(seq));
    assert.equal(explanation.architecture, 'dual-collector');
    assert.equal(explanation.synchronization.status, 'bounded');
    assert.equal(explanation.events[0].attribution.status, 'clock-uncertain');
    assert.equal(explanation.events[0].robust, false);
    assert.ok(explanation.events[0].clockWindow);

    // 新同步观测（收紧）若套用旧演练编号会被拒绝，不能静默改写已归档演练。
    const tightened = await build(root, 'tightened', 'wide', 'tightened-as-wide');
    await assert.rejects(saveReport(archive, await analyze(tightened.manifest)), /演练编号已归档其他内容/);
    const renamed = await build(root, 'tightened', 'tightened-2', 'tightened-2');
    const saved = await saveReport(archive, await analyze(renamed.manifest));
    assert.equal(saved.created, true);
  });
});

test('dual compare requires the same collector set and preserves incomplete states', async () => {
  await temporary(async root => {
    compileDual(root);
    const archive = join(root, 'archive');
    for (const name of Object.keys(SCENARIOS)) {
      const item = await build(root, name);
      await saveReport(archive, await analyze(item.manifest));
    }
    const cmp = compareReports(await readReport(archive, 'tight'), await readReport(archive, 'tightened'));
    assert.equal(cmp.architecture, 'dual-collector');
    assert.ok(cmp.stages.every(stage => stage.disposition === 'stable'));
    const wide = await readReport(archive, 'wide');
    const uncertain = cmp.stages[0];
    assert.equal(wide.report.pendingClockProbes, 2);
    assert.ok(uncertain);
  });
});
