import { createHash } from 'node:crypto';
import { TextDecoder } from 'node:util';
import {
  address, check, digest, fields, identifier, InputError, parseJson, sha256,
} from '../contracts.js';
import { MAX_SYNC_OBSERVATIONS, MAX_UNCERTAINTY_NS } from './sync-model.js';

const SYNC_LIMIT = 4 * 1024 * 1024;
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function observation(row, expectedSeq) {
  fields(row, ['kind', 'seq', 'p', 'm', 'epsilon']);
  check(row.kind === 'sync', '同步流记录类型无效');
  check(row.seq === expectedSeq, '同步流序号不连续：' + expectedSeq);
  const p = address(row.p, '同步观测探针时钟');
  const m = address(row.m, '同步观测装载时钟');
  const epsilon = address(row.epsilon, '同步误差范围');
  check(epsilon <= MAX_UNCERTAINTY_NS, '同步误差范围超出上限');
  return { seq: row.seq, p, m, epsilon };
}

export function encodeSync(run, collectors, rows) {
  check(rows.length <= MAX_SYNC_OBSERVATIONS, '同步观测数量超出范围');
  const header = {
    kind: 'header', version: 1, run, machine: 'x86_64',
    clock: 'monotonic-ns', pageSize: 4096, stream: 'sync',
    collectors,
  };
  const lines = [header];
  let previousP = 0n;
  let previousM = 0n;
  rows.forEach((row, index) => {
    const p = address(row.p, '同步观测探针时钟');
    const m = address(row.m, '同步观测装载时钟');
    const epsilon = address(row.epsilon, '同步误差范围');
    check(p >= previousP && m >= previousM, '同步观测时钟需要非递减');
    previousP = p;
    previousM = m;
    lines.push({
      kind: 'sync', seq: index + 1,
      p: p.toString(16), m: m.toString(16), epsilon: epsilon.toString(16),
    });
  });
  const hasher = createHash('sha256');
  const chunks = [];
  let size = 0;
  for (const line of lines) {
    const bytes = Buffer.from(JSON.stringify(line) + '\n');
    size += bytes.length;
    check(size <= SYNC_LIMIT, '同步采集超限');
    hasher.update(bytes);
    chunks.push(bytes);
  }
  chunks.push(Buffer.from(JSON.stringify({
    kind: 'seal', events: rows.length, sha256: hasher.digest('hex'),
  }) + '\n'));
  return Buffer.concat(chunks);
}

export function readSync(bytes) {
  check(Buffer.isBuffer(bytes) && bytes.length <= SYNC_LIMIT && bytes.at(-1) === 10, '同步采集超限或末行不完整');
  const body = createHash('sha256');
  const observations = [];
  let header;
  let sealed = false;
  let offset = 0;
  let lineNumber = 0;
  while (offset < bytes.length) {
    lineNumber += 1;
    const end = bytes.indexOf(10, offset);
    let row;
    try {
      row = parseJson(decoder.decode(bytes.subarray(offset, end)), '同步采集第 ' + lineNumber + ' 行');
    } catch (cause) {
      throw new InputError('同步采集第 ' + lineNumber + ' 行编码或记录无效', { cause });
    }
    if (lineNumber === 1) {
      fields(row, ['kind', 'version', 'run', 'machine', 'clock', 'pageSize', 'stream', 'collectors']);
      check(row.kind === 'header' && row.version === 1 && row.stream === 'sync', '不支持的同步采集格式');
      check(row.machine === 'x86_64' && row.clock === 'monotonic-ns' && row.pageSize === 4096, '同步采集环境无效');
      identifier(row.run, '演练编号');
      check(Array.isArray(row.collectors) && row.collectors.length === 2, '同步采集需要两个采集器标识');
      for (const collector of row.collectors) {
        identifier(collector, '采集器标识');
      }
      check(new Set(row.collectors).size === 2, '两个采集器标识不能相同');
      header = row;
    } else if (row.kind === 'seal') {
      fields(row, ['kind', 'events', 'sha256']);
      check(row.events === observations.length && digest(row.sha256) === body.digest('hex'), '同步采集封存校验失败');
      check(end === bytes.length - 1, '封存记录后还有数据');
      sealed = true;
      break;
    } else {
      observations.push(observation(row, observations.length + 1));
    }
    body.update(bytes.subarray(offset, end + 1));
    offset = end + 1;
  }
  check(sealed, '同步采集缺少封存记录');
  return { header, observations, digest: sha256(bytes) };
}
