import { execFileSync } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SOURCE = fileURLToPath(new URL('../fixtures/native/', import.meta.url));

// 确定性时钟布局（纳秒）：装载采集器 M 与探针采集器 P 各自单调。
// 同一进程内 map/unmap 属于装载流，enter/leave/probe 属于探针流。
const LAYOUT = {
  // 事件之间在 M 时钟上的固定间隔。
  step: 10000n,
  // NEAR 探针距离最近换装边界的 M 时钟距离；须大于 step 以落在 LEAVE 之前。
  nearGap: 15000n,
  // FAR 探针距离 MAP 起点的 M 时钟距离；远离换装间隔（远大于宽松误差 60000）。
  farGap: 12000n,
  // 段长度，保证 FAR 探针距下一次换装足够远。
  span: 200000n,
};

// 四种可重复的同步工况：真值时差 deltaTrue = M - P。
export const SCENARIOS = {
  // 误差收紧：所有探针（含换装附近）都能确定归属。
  tight: { deltaTrue: 1000000n, observations: [{ epsilon: 2000n }] },
  // 误差放宽：换装间隔之外仍确定，换装附近的探针无法判定构建身份。
  wide: { deltaTrue: 1000000n, observations: [{ epsilon: 60000n }] },
  // 先宽后紧：后续同步观测收紧原无法判断的范围。
  tightened: {
    deltaTrue: 1000000n,
    observations: [{ epsilon: 60000n, at: 'late' }, { epsilon: 2000n, at: 'late' }],
  },
  // 观测彼此冲突：合起来无法对应同一真实运行，整批等待复核。
  conflict: {
    deltaTrue: 1000000n,
    observations: [{ epsilon: 1000n, shift: 0n }, { epsilon: 1000n, shift: 500000n }],
  },
};

function run(file, args, cwd) {
  return execFileSync(file, args, { cwd, encoding: 'utf8', timeout: 15000, maxBuffer: 2 * 1024 * 1024 });
}

function parseRoster(text) {
  const trimmed = text.endsWith('\n') ? text.slice(0, -1) : text;
  const lines = trimmed.split('\n');
  if (lines[0] !== 'ROSTER\t1') {
    throw new Error('工况名册格式无效');
  }
  const maps = [];
  const phases = [];
  const probes = [];
  let role = null;
  const pid = '4242';
  for (const line of lines.slice(1)) {
    const [prefix, tag, ...rest] = line.split('\t');
    if (prefix !== 'ROSTER') {
      throw new Error('工况名册缺少 ROSTER 前缀：' + line);
    }
    if (tag === 'OPEN') {
      role = rest[0];
    } else if (tag === 'MAP') {
      maps.push({ mapId: rest[0], start: rest[1], end: rest[2], offset: rest[3], alias: rest[4] });
    } else if (tag === 'UNMAP') {
      maps.find(item => item.mapId === rest[0]).unmap = true;
    } else if (tag === 'ENTER') {
      phases.push({ phase: rest[0], tid: rest[1], episode: rest[2], enter: true });
    } else if (tag === 'LEAVE') {
      phases.push({ phase: rest[0], tid: rest[1], episode: rest[2], enter: false });
    } else if (tag === 'PROBE') {
      probes.push({ closeness: rest[0], tid: rest[1], pc: rest[2] });
    } else if (tag === 'EXIT' || tag === 'END') {
      // 结束标记由生成器统一写出。
    }
  }
  return { pid, role, maps, phases, probes };
}

// 给语义事件安排 M 时钟，再用时差真值反推 P 时钟。
function schedule(roster, scenario) {
  const { step, nearGap, farGap, span } = LAYOUT;
  let cursor = 1_000_000_000n;
  const mapEvents = [];
  const probeEvents = [];
  const boundaries = [];
  let probeIndex = 0;
  let phaseIndex = 0;
  const mapById = new Map(roster.maps.map(item => [item.mapId, item]));
  const toP = value => value - scenario.deltaTrue;

  // 顺序重建：每个 exercise 段 = MAP, ENTER, PROBE, LEAVE, UNMAP，段间留一个 step。
  for (const map of roster.maps) {
    const mapM = cursor;
    const enterM = mapM + step;
    const unmapM = mapM + span;
    const leaveM = unmapM - step;
    const enter = roster.phases[phaseIndex++];
    const leave = roster.phases[phaseIndex++];
    const probe = roster.probes[probeIndex++];
    // NEAR 探针贴近本映射结束（换装）边界；FAR 探针贴近 MAP 起点、远离两侧换装。
    const probeM = probe.closeness === 'NEAR' ? unmapM - nearGap : mapM + farGap;
    mapEvents.push({ kind: 'map', ns: mapM, map });
    probeEvents.push({ kind: 'phase-enter', ns: toP(enterM), tid: enter.tid, phase: enter.phase, episode: enter.episode });
    probeEvents.push({ kind: 'probe', ns: toP(probeM), tid: probe.tid, pc: probe.pc, closeness: probe.closeness, trueM: probeM });
    probeEvents.push({ kind: 'phase-leave', ns: toP(leaveM), tid: leave.tid, episode: leave.episode });
    mapEvents.push({ kind: 'unmap', ns: unmapM, id: map.mapId });
    boundaries.push({ mapId: map.mapId, unmapM });
    cursor = unmapM + step;
  }
  return { mapEvents, probeEvents, boundaries, mapById };
}

function buildSync(scenario, scheduled) {
  const firstProbe = scheduled.probeEvents.find(event => event.kind === 'probe');
  const lastProbe = [...scheduled.probeEvents].reverse().find(event => event.kind === 'probe');
  const observations = [];
  scenario.observations.forEach((spec, index) => {
    const anchorM = spec.at === 'late' ? lastProbe.trueM : firstProbe.trueM;
    const shift = spec.shift ?? 0n;
    // 冲突观测只平移装载采集器读数 M，探针读数 P 仍按时差真值给出，
    // 从而该观测声称的时差与既有观测无法对应同一次真实运行。
    const m = anchorM + shift;
    const p = anchorM - scenario.deltaTrue;
    observations.push({ p, m, epsilon: spec.epsilon, index: index + 1 });
  });
  return observations;
}

function mapMarker(event, pid, aliases) {
  const { map } = event;
  return ['MAP', event.ns.toString(16), pid, map.mapId, map.start, map.end, map.offset, aliases.get(map.alias)].join('\t');
}

function probeMarker(event, pid) {
  if (event.kind === 'phase-enter') {
    return ['ENTER', event.ns.toString(16), pid, event.tid, event.phase, event.episode].join('\t');
  }
  if (event.kind === 'phase-leave') {
    return ['LEAVE', event.ns.toString(16), pid, event.tid, event.episode].join('\t');
  }
  return ['PROBE', event.ns.toString(16), pid, event.tid, event.pc].join('\t');
}

function toMarkers(roster, scheduled, collector, stream, aliases) {
  const pid = roster.pid;
  const header = `CIPHER-MARKERS\t2\t${collector}\t${stream}`;
  const rows = [header];
  let count = 0;
  if (stream === 'maps') {
    rows.push(`OPEN\t${(1_000_000_000n - 5000n).toString(16)}\t${pid}\t${roster.role}`);
    count += 1;
    for (const event of scheduled.mapEvents) {
      rows.push(event.kind === 'map' ? mapMarker(event, pid, aliases) : `UNMAP\t${event.ns.toString(16)}\t${pid}\t${event.id}`);
      count += 1;
    }
    rows.push(`EXIT\t${(9_000_000_000n).toString(16)}\t${pid}`);
    count += 1;
  } else {
    // 探针流只持有阶段与探针事件，进程生命周期由装载流单方权威记录。
    for (const event of scheduled.probeEvents) {
      rows.push(probeMarker(event, pid));
      count += 1;
    }
  }
  rows.push(`COMPLETE\t${count}`);
  return rows.join('\n') + '\n';
}

function toSyncMarkers(sync) {
  const rows = ['CIPHER-SYNC\t1'];
  for (const observation of sync) {
    rows.push(['SYNC', observation.p.toString(16), observation.m.toString(16), observation.epsilon.toString(16)].join('\t'));
  }
  rows.push(`COMPLETE\t${sync.length}`);
  return rows.join('\n') + '\n';
}

export function compileDual(root) {
  const common = ['-O0', '-Wall', '-Wextra', '-Werror', '-fPIC', '-shared', '-Wl,--build-id=sha1'];
  run('gcc', [...common, join(SOURCE, 'provider.c'), '-lcrypto', '-o', 'legacy.so'], root);
  run('gcc', [...common, '-DCANDIDATE', join(SOURCE, 'provider.c'), '-lcrypto', '-o', 'candidate.so'], root);
  run('gcc', ['-O0', '-Wall', '-Wextra', '-Werror', join(SOURCE, 'dual-rehearsal.c'), '-ldl', '-o', 'dual-rehearsal'], root);
}

export async function prepareDual(root, scenarioName, runId = scenarioName) {
  const scenario = SCENARIOS[scenarioName];
  if (!scenario) {
    throw new Error('未知双路工况：' + scenarioName);
  }
  const source = join(root, runId + '-dual');
  await mkdir(source, { recursive: true });
  const rosterText = run(join(root, 'dual-rehearsal'), ['dual'], root);
  const roster = parseRoster(rosterText);
  const scheduled = schedule(roster, scenario);
  const sync = buildSync(scenario, scheduled);

  const aliases = new Map([['legacy', 'legacy'], ['candidate', 'candidate']]);
  const mapsMarkers = toMarkers(roster, scheduled, 'loader-collector', 'maps', aliases);
  const probesMarkers = toMarkers(roster, scheduled, 'probe-collector', 'probes', aliases);
  const syncMarkers = toSyncMarkers(sync);
  await writeFile(join(source, 'maps.tsv'), mapsMarkers);
  await writeFile(join(source, 'probes.tsv'), probesMarkers);
  await writeFile(join(source, 'sync.tsv'), syncMarkers);

  const policy = JSON.parse(await readFile(join(SOURCE, 'dual-policy.json'), 'utf8'));
  const images = [];
  for (const alias of ['legacy', 'candidate']) {
    const path = alias + '.so';
    const bytes = await readFile(join(root, path));
    await writeFile(join(source, path), bytes);
    images.push({ alias, role: alias, path });
  }
  const session = {
    schema: 2,
    run: runId,
    collectors: {
      maps: { collector: 'loader-collector', markers: 'maps.tsv' },
      probes: { collector: 'probe-collector', markers: 'probes.tsv' },
    },
    sync: 'sync.tsv',
    images,
    policy,
  };
  await writeFile(join(source, 'session.json'), JSON.stringify(session, null, 2) + '\n');
  return { source, session: join(source, 'session.json'), roster, scheduled, sync };
}
