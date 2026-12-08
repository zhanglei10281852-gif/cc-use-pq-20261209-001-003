import assert from 'node:assert/strict';
import { test } from 'node:test';
import { SyncModel } from '../src/clock/sync-model.js';

function parseHex(text) {
  return text.startsWith('-') ? -BigInt('0x' + text.slice(1)) : BigInt('0x' + text);
}

function obs(seq, p, m, epsilon) {
  return { seq, p: p.toString(16), m: m.toString(16), epsilon: epsilon.toString(16) };
}

test('a single sync observation expands delta into its feasible interval', () => {
  const model = new SyncModel([obs(1, 1000n, 5000n, 200n)]);
  const status = model.status();
  assert.equal(status.status, 'bounded');
  // delta = m - p = 4000，误差展开 2*epsilon = 400。
  assert.equal(parseHex(status.interval.low), 3600n);
  assert.equal(parseHex(status.interval.high), 4400n);
  assert.deepEqual(status.support, [1]);
  // 探针 P 读数翻译到 M 时钟可行区间。
  const translated = model.translate(2000n);
  assert.equal(translated.low, 5600n);
  assert.equal(translated.high, 6400n);
});

test('multiple compatible observations tighten the interval by intersection', () => {
  const model = new SyncModel([
    obs(1, 1000n, 5000n, 500n),   // delta in [3000, 5000]
    obs(2, 8000n, 12500n, 250n),  // delta in [4000, 5000]
  ]);
  const status = model.status();
  assert.equal(status.status, 'bounded');
  assert.equal(parseHex(status.interval.low), 4000n);
  assert.equal(parseHex(status.interval.high), 5000n);
  assert.deepEqual(status.support, [1, 2]);
});

test('observations that cannot share one real run hold the whole batch', () => {
  const model = new SyncModel([
    obs(1, 1000n, 5000n, 100n),  // delta around 4000
    obs(2, 1000n, 9000n, 100n),  // delta around 8000, disjoint
  ]);
  const status = model.status();
  assert.equal(status.status, 'held');
  assert.equal(status.conflict.at, 2);
  assert.equal(status.interval, null);
  assert.deepEqual(status.support, []);
  // 挂起后拒绝跨采集器定位，而不是静默挑选一种解释。
  assert.equal(model.translate(1234n), null);
  assert.equal(model.held, true);
});

test('missing sync evidence cannot locate a probe across collectors', () => {
  const model = new SyncModel([]);
  assert.equal(model.status().status, 'absent');
  assert.equal(model.translate(42n), null);
  assert.equal(model.held, false);
});

test('sequence gaps and non-canonical readings are rejected', () => {
  assert.throws(() => new SyncModel([obs(2, 1n, 2n, 1n)]), /序号不连续/);
  assert.throws(
    () => new SyncModel([{ seq: 1, p: '-1', m: '2', epsilon: '1' }]),
    /同步观测时钟读数或误差范围无效/,
  );
});

test('a later tighter observation narrows a previously wide uncertainty window', () => {
  function width(interval) {
    const parse = text => (text.startsWith('-') ? -BigInt('0x' + text.slice(1)) : BigInt('0x' + text));
    return parse(interval.high) - parse(interval.low);
  }
  const wide = new SyncModel([obs(1, 1000n, 5000n, 60000n)]);
  const before = wide.status().interval;
  assert.equal(width(before), 240000n);
  const tightened = new SyncModel([
    obs(1, 1000n, 5000n, 60000n),
    obs(2, 700000n, 704000n, 2000n),
  ]);
  const after = tightened.status().interval;
  assert.ok(width(after) < 240000n);
  assert.equal(tightened.status().status, 'bounded');
});
