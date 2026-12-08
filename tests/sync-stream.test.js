import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { encodeSync, readSync } from '../src/clock/sync-stream.js';

const rows = [{ p: '1000', m: '2000', epsilon: '10' }, { p: '8000', m: '9000', epsilon: '20' }];

test('sync round trip preserves readings and seals every preceding byte', () => {
  const bytes = encodeSync('run-x', ['maps-c', 'probes-c'], rows);
  const result = readSync(bytes);
  assert.equal(result.header.run, 'run-x');
  assert.deepEqual(result.header.collectors, ['maps-c', 'probes-c']);
  assert.equal(result.observations.length, 2);
  assert.equal(result.observations[0].m, 0x2000n);
  assert.match(result.digest, /^[a-f0-9]{64}$/);
});

test('tampering with an observation or the header breaks the seal', () => {
  const bytes = encodeSync('run-x', ['maps-c', 'probes-c'], rows);
  const lines = bytes.toString().trim().split('\n');
  const observationTamper = Buffer.from(lines
    .map((line, index) => (index === 1 ? line.replace('"m":"2000"', '"m":"2001"') : line))
    .join('\n') + '\n');
  assert.throws(() => readSync(observationTamper), /封存校验失败/);
  const headerTamper = Buffer.from(lines
    .map((line, index) => (index === 0 ? line.replace('"run":"run-x"', '"run":"run-y"') : line))
    .join('\n') + '\n');
  assert.throws(() => readSync(headerTamper), /封存校验失败/);
});

test('truncated streams and data after the seal are rejected', () => {
  const bytes = encodeSync('run-x', ['maps-c', 'probes-c'], rows);
  const lines = bytes.toString().trim().split('\n');
  assert.throws(() => readSync(Buffer.from(lines.slice(0, 2).join('\n') + '\n')), /缺少封存/);
  assert.throws(() => readSync(Buffer.concat([bytes, Buffer.from('{}\n')])), /封存记录后/);
});

test('seal count mismatch and non-monotonic readings fail validation', () => {
  const bytes = encodeSync('run-x', ['maps-c', 'probes-c'], rows);
  const lines = bytes.toString().trim().split('\n');
  const seal = JSON.parse(lines.at(-1));
  const wrongCount = Buffer.from([...lines.slice(0, -1), JSON.stringify({ ...seal, events: 99 })].join('\n') + '\n');
  assert.throws(() => readSync(wrongCount), /封存校验失败|events/);
  assert.throws(
    () => encodeSync('run-x', ['a', 'b'], [{ p: '5000', m: '1000', epsilon: '1' }, { p: '1000', m: '2000', epsilon: '1' }]),
    /非递减/,
  );
});

test('the seal hash covers exactly the bytes before the seal line', () => {
  const bytes = encodeSync('run-x', ['maps-c', 'probes-c'], rows);
  const lines = bytes.toString().trim().split('\n');
  const hasher = createHash('sha256');
  for (const line of lines.slice(0, -1)) {
    hasher.update(line + '\n');
  }
  assert.equal(JSON.parse(lines.at(-1)).sha256, hasher.digest('hex'));
});
