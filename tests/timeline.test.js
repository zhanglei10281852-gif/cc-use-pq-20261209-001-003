import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MappingTimeline } from '../src/runtime/mapping-timeline.js';

const PID = 7n;
const legacy = 'aaaaaaaaaaaaaaaa';
const candidate = 'bbbbbbbbbbbbbbbb';
const page = { start: 0x700000n, end: 0x701000n, offset: 0x1000n };

function open() {
  return { kind: 'process-open', seq: 1, ns: 0n, pid: PID, process: 'worker' };
}
function mapEvent(seq, ns, id, image) {
  return { kind: 'map', seq, ns, pid: PID, map: { id, ...page, image } };
}
function unmapEvent(seq, ns, id) {
  return { kind: 'unmap', seq, ns, pid: PID, id };
}
function close(seq, ns) {
  return { kind: 'process-close', seq, ns, pid: PID };
}

function built() {
  const timeline = new MappingTimeline();
  // 旧映射 [100, 500)，同页换装后新映射 [600, 1000)。
  timeline.apply(open());
  timeline.apply(mapEvent(2, 100n, 'old', legacy));
  timeline.apply(unmapEvent(3, 500n, 'old'));
  timeline.apply(mapEvent(4, 600n, 'new', candidate));
  return timeline;
}

test('a probe window fully inside one mapping is attributed to that build', () => {
  const timeline = built();
  const result = timeline.locate(PID, { low: 200n, high: 250n }, 0x700400n);
  assert.equal(result.status, 'mapped');
  assert.equal(result.image, legacy);
  assert.equal(result.mapId, 'old');
});

test('a probe window crossing the same-page reload stays clock-uncertain with both candidates', () => {
  const timeline = built();
  const result = timeline.locate(PID, { low: 450n, high: 650n }, 0x700400n);
  assert.equal(result.status, 'clock-uncertain');
  assert.equal(result.reason, 'clock-window-crosses-reload');
  assert.equal(result.candidates.length, 2);
  const images = result.candidates.map(item => item.image).sort();
  assert.deepEqual(images, [candidate, legacy].sort());
  // 候选按映射生效时间排序，旧构建在前、新构建在后。
  assert.equal(result.candidates[0].image, legacy);
  assert.equal(result.candidates[1].image, candidate);
  // 公开无法确定构建身份的时钟窗口。
  assert.equal(BigInt('0x' + result.window.low), 450n);
  assert.equal(BigInt('0x' + result.window.high), 650n);
});

test('a window fully on either side of the boundary resolves to that build', () => {
  const timeline = built();
  // 区间完全落在旧映射窗 [100,500) 内。
  const before = timeline.locate(PID, { low: 400n, high: 450n }, 0x700400n);
  assert.equal(before.status, 'mapped');
  assert.equal(before.image, legacy);
  // 区间完全落在新映射窗 [600,1000) 内。
  const after = timeline.locate(PID, { low: 600n, high: 610n }, 0x700400n);
  assert.equal(after.image, candidate);
});

test('an address with no covering mapping is unmapped', () => {
  const timeline = built();
  const result = timeline.locate(PID, { low: 200n, high: 250n }, 0x709999n);
  assert.equal(result.status, 'unmapped');
});

test('mapping loss suspends attribution until a reset restores confidence', () => {
  const timeline = built();
  timeline.apply({ kind: 'loss', seq: 5, ns: 700n, pid: PID, scope: 'maps', lost: 1 });
  // 丢失后映射状态不再可信，RESET 之前的定位都保留证据缺口。
  assert.equal(timeline.locate(PID, { low: 750n, high: 760n }, 0x700400n).status, 'mapping-loss');
  assert.equal(timeline.locate(PID, { low: 200n, high: 210n }, 0x700400n).status, 'mapping-loss');
  timeline.apply({
    kind: 'map-reset', seq: 6, ns: 800n, pid: PID,
    maps: [{ id: 'restored', ...page, image: candidate }],
  });
  const restored = timeline.locate(PID, { low: 850n, high: 860n }, 0x700400n);
  assert.equal(restored.status, 'mapped');
  assert.equal(restored.image, candidate);
});

test('process identity is retained after close for probe-side lookup but not reported open', () => {
  const timeline = built();
  timeline.apply(close(9, 1100n));
  const owner = timeline.ownerOf(PID);
  assert.equal(owner.role, 'worker');
  assert.deepEqual(timeline.openInstances(), []);
});

test('the same collector ordering rejects duplicate and out-of-lifecycle events', () => {
  const timeline = new MappingTimeline();
  timeline.apply(open());
  timeline.apply(mapEvent(2, 100n, 'old', legacy));
  assert.throws(() => timeline.apply(mapEvent(3, 200n, 'old', candidate)), /映射编号重复/);
  assert.throws(() => timeline.apply(unmapEvent(4, 50n, 'old')), /时钟回退|卸载/);
});
