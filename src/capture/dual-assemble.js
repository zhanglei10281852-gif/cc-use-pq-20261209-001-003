import { createHash } from 'node:crypto';
import { mkdir, realpath, rmdir, unlink, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { AuditPolicy } from '../audit/policy.js';
import {
  check, enclosedFile, fields, identifier, list, parseJson, readBounded, sha256, unique,
} from '../contracts.js';
import { loadElf } from '../runtime/elf-image.js';
import { unpackMarkers, MARKER_LIMIT } from '../capture/markers.js';
import { readTrace, TRACE_LIMIT } from '../capture/stream.js';
import { encodeSync, readSync } from '../clock/sync-stream.js';

const MAX_IMAGE = 32 * 1024 * 1024;
const MAX_TOTAL_IMAGES = 96 * 1024 * 1024;

function imageSpec(row) {
  fields(row, ['alias', 'role', 'path']);
  identifier(row.alias, '执行件别名');
  identifier(row.role, '执行件角色');
  return row;
}

async function inspectImages(root, specs) {
  unique(specs, item => item.alias, '执行件别名');
  const images = [];
  let total = 0;
  for (const spec of specs) {
    const source = await enclosedFile(root, spec.path);
    const bytes = await readBounded(source, Math.min(MAX_IMAGE, MAX_TOTAL_IMAGES - total));
    total += bytes.length;
    const { identity } = loadElf(bytes);
    const record = {
      identity,
      role: spec.role,
      path: identity + '.elf',
      sha256: sha256(bytes),
    };
    images.push({ alias: spec.alias, record, bytes });
  }
  unique(images, item => item.record.identity, 'build ID');
  return images;
}

function encodeTrace(run, collector, stream, events) {
  const lines = [
    {
      kind: 'header', version: 1, run, machine: 'x86_64',
      clock: 'monotonic-ns', pageSize: 4096, collector, stream,
    },
    ...events,
  ];
  const hasher = createHash('sha256');
  const binary = [];
  let size = 0;
  for (const event of lines) {
    const line = Buffer.from(JSON.stringify(event) + '\n');
    size += line.length;
    check(size <= TRACE_LIMIT, '规范化采集超限');
    hasher.update(line);
    binary.push(line);
  }
  binary.push(Buffer.from(JSON.stringify({
    kind: 'seal', events: events.length, sha256: hasher.digest('hex'),
  }) + '\n'));
  const bytes = Buffer.concat(binary);
  // 双路采集的进程生命周期只在装载流出现，这里仅做密封与结构回读，
  // 跨流的进程与映射一致性由分析器的 MappingTimeline 统一校验。
  readTrace(bytes);
  return bytes;
}

function syncMarkers(bytes) {
  check(bytes.length <= MARKER_LIMIT && bytes.at(-1) === 10, '同步标记超限或末行不完整');
  const text = bytes.toString('utf8');
  const rows = text.slice(0, -1).split('\n');
  check(rows[0] === 'CIPHER-SYNC\t1', '不支持的同步标记格式');
  const observations = [];
  let completed = false;
  for (let index = 1; index < rows.length; index += 1) {
    const row = rows[index];
    check(row.length > 0 && row.length <= 1024, '同步标记长度无效');
    const columns = row.split('\t');
    if (columns[0] === 'COMPLETE') {
      check(index === rows.length - 1 && columns.length === 2, '完成标记后存在多余数据');
      check(Number(columns[1]) === observations.length, '同步标记计数不匹配');
      completed = true;
      continue;
    }
    check(columns.length === 4, '同步标记第 ' + (index + 1) + ' 行列数无效');
    const [op, p, m, epsilon] = columns;
    check(op === 'SYNC', '未知同步标记 ' + op);
    for (const [value, name] of [[p, '探针时钟'], [m, '装载时钟'], [epsilon, '同步误差']]) {
      check(/^(0|[1-9a-f][0-9a-f]{0,15})$/.test(value), name + ' 需要规范十六进制');
    }
    observations.push({ p, m, epsilon });
  }
  check(completed, '同步标记未正常结束');
  return observations;
}

async function readCollector(root, row, stream, run, aliases) {
  fields(row, ['collector', 'markers'], ['stream']);
  identifier(row.collector, '采集器标识');
  check(row.stream === undefined || row.stream === stream, '采集器流角色与清单不一致');
  const markerBytes = await readBounded(await enclosedFile(root, row.markers), MARKER_LIMIT);
  const header = { collector: row.collector, stream };
  const events = unpackMarkers(markerBytes, aliases, header);
  const trace = encodeTrace(run, row.collector, stream, events);
  return { collector: row.collector, stream, trace, events: events.length };
}

export async function assembleDual(sessionPath, output) {
  const request = resolve(sessionPath);
  const destination = resolve(output);
  const source = dirname(request);
  const raw = await readBounded(request, 512 * 1024);
  const session = parseJson(raw.toString('utf8'), '双路执行标记清单');
  fields(session, ['schema', 'run', 'collectors', 'sync', 'images', 'policy']);
  check(session.schema === 2, '双路执行标记清单版本无效');
  identifier(session.run, '演练编号');
  new AuditPolicy(session.policy);
  const images = await inspectImages(source, list(session.images, '执行件清单', imageSpec, 64));
  const aliases = new Map(images.map(({ alias, record }) => [alias, record.identity]));
  fields(session.collectors, ['maps', 'probes']);
  const maps = await readCollector(source, session.collectors.maps, 'maps', session.run, aliases);
  const probes = await readCollector(source, session.collectors.probes, 'probes', session.run, aliases);
  check(maps.collector !== probes.collector, '两个采集器标识不能相同');

  const syncRaw = await readBounded(await enclosedFile(source, session.sync), MARKER_LIMIT);
  const observations = syncMarkers(syncRaw);
  const syncTrace = encodeSync(session.run, [maps.collector, probes.collector], observations);
  readSync(syncTrace);

  const manifest = {
    schema: 2,
    run: session.run,
    collectors: {
      maps: { collector: maps.collector, markers: 'maps.ndjson', stream: 'maps' },
      probes: { collector: probes.collector, markers: 'probes.ndjson', stream: 'probes' },
    },
    sync: 'sync.ndjson',
    artifacts: images.map(({ record }) => record),
    policy: session.policy,
  };

  const parent = await realpath(dirname(destination));
  check(parent === dirname(destination), '材料输出的父路径指向链接');
  await mkdir(destination);
  const staged = [];
  async function write(name, bytes) {
    const path = join(destination, name);
    staged.push(path);
    await writeFile(path, bytes, { flag: 'wx', mode: 0o600 });
  }
  try {
    for (const { record, bytes } of images) {
      await write(record.path, bytes);
    }
    await write('maps.ndjson', maps.trace);
    await write('probes.ndjson', probes.trace);
    await write('sync.ndjson', syncTrace);
    await write('manifest.json', JSON.stringify(manifest, null, 2) + '\n');
    return {
      run: session.run,
      manifest: join(destination, 'manifest.json'),
      events: maps.events + probes.events,
      syncEvents: observations.length,
    };
  } catch (error) {
    await Promise.all(staged.map(path => unlink(path).catch(cleanup => {
      if (cleanup.code !== 'ENOENT') {
        throw cleanup;
      }
    })));
    await rmdir(destination);
    throw error;
  }
}
