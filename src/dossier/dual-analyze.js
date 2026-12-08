import { dirname, resolve } from 'node:path';
import { check, enclosedFile, fields, identifier, parseJson, readBounded } from '../contracts.js';
import { readTrace, TRACE_LIMIT } from '../capture/stream.js';
import { readSync } from '../clock/sync-stream.js';
import { SyncModel } from '../clock/sync-model.js';
import { ArtifactCatalog } from '../runtime/catalog.js';
import { MappingTimeline } from '../runtime/mapping-timeline.js';
import { AuditPolicy } from '../audit/policy.js';
import { DualCoverage } from '../audit/dual-coverage.js';

const PHASE_KINDS = new Set(['phase-enter', 'phase-leave', 'probe', 'loss']);

function collectorRef(row, stream) {
  fields(row, ['collector', 'markers'], ['stream']);
  identifier(row.collector, '采集器标识');
  check(typeof row.markers === 'string' && row.markers.length > 0, '采集器标记路径无效');
  check(row.stream === undefined || row.stream === stream, '采集器流角色与清单不一致');
  return { collector: row.collector, markers: row.markers };
}

async function readCollector(root, row, stream, run) {
  const ref = collectorRef(row, stream);
  const trace = readTrace(await readBounded(await enclosedFile(root, ref.markers), TRACE_LIMIT));
  check(trace.header.collector === ref.collector && trace.header.stream === stream, '采集流标识或角色与密封头不一致');
  check(trace.header.run === run, '采集流演练编号不一致');
  return { ...ref, trace };
}

// 映射身份成立后补充执行件角色与符号；时钟未决时对每个候选分别解析。
function resolveCandidates(catalog, attribution) {
  if (attribution.status !== 'clock-uncertain') {
    return catalog.observe(attribution);
  }
  return {
    ...attribution,
    candidates: attribution.candidates.map(candidate => catalog.observe(candidate)),
  };
}

// 单个探针的跨采集器时间归属：同步缺失/挂起 -> sync-unresolved；
// 可行区间横跨换装两侧 -> clock-uncertain 并保留全部候选；否则确定。
function resolveProbe(event, model, timeline, catalog) {
  const interval = model.translate(event.ns);
  if (interval === null) {
    return resolveCandidates(catalog, {
      status: 'sync-unresolved',
      reason: model.held ? 'sync-evidence-held' : 'sync-evidence-absent',
      sync: model.status().status,
    });
  }
  return resolveCandidates(catalog, timeline.locate(event.pid, interval, event.pc));
}

export async function analyzeDual(manifestPath, observe) {
  const path = resolve(manifestPath);
  const raw = await readBounded(path, 512 * 1024);
  const manifest = parseJson(raw.toString('utf8'), '双路演练清单');
  fields(manifest, ['schema', 'run', 'collectors', 'sync', 'artifacts', 'policy']);
  check(manifest.schema === 2, '不支持的双路演练清单版本');
  identifier(manifest.run, '演练编号');
  const root = dirname(path);
  const policy = new AuditPolicy(manifest.policy);
  const images = await ArtifactCatalog.from(manifest.artifacts, root);

  fields(manifest.collectors, ['maps', 'probes']);
  const maps = await readCollector(root, manifest.collectors.maps, 'maps', manifest.run);
  const probes = await readCollector(root, manifest.collectors.probes, 'probes', manifest.run);
  check(maps.collector !== probes.collector, '两个采集器标识不能相同');
  const syncBytes = await readBounded(await enclosedFile(root, manifest.sync), 4 * 1024 * 1024);
  const sync = readSync(syncBytes);
  check(sync.header.run === manifest.run, '同步流演练编号不一致');
  check(sync.header.collectors.length === 2
    && sync.header.collectors.includes(maps.collector)
    && sync.header.collectors.includes(probes.collector), '同步流采集器与两路采集不一致');

  const model = new SyncModel(sync.observations);
  const syncStatus = model.status();
  const timeline = new MappingTimeline();
  for (const event of maps.trace.events) {
    timeline.apply(event);
  }

  const coverage = new DualCoverage(policy);
  for (const event of probes.trace.events) {
    const instance = PHASE_KINDS.has(event.kind)
      ? (() => { const owner = timeline.ownerOf(event.pid); return { key: owner.key, role: owner.role }; })()
      : timeline.ownerOf(event.pid);
    const resolution = event.kind === 'probe' ? resolveProbe(event, model, timeline, images) : undefined;
    const detail = coverage.observe(event, instance, resolution);
    observe?.(event, instance, resolution, detail, syncStatus);
  }

  return {
    schema: 2,
    run: manifest.run,
    capture: {
      machine: 'x86_64',
      clock: 'monotonic-ns',
      architecture: 'dual-collector',
      events: maps.trace.events.length + probes.trace.events.length,
      collectors: {
        maps: { collector: maps.collector, events: maps.trace.events.length, sha256: maps.trace.traceDigest },
        probes: { collector: probes.collector, events: probes.trace.events.length, sha256: probes.trace.traceDigest },
        sync: { events: sync.observations.length, sha256: sync.digest },
      },
    },
    synchronization: syncStatus,
    images: images.identities(),
    policy: policy.identity(),
    ...coverage.report(timeline.openInstances().map(owner => ({ key: owner.key, role: owner.role }))),
  };
}
