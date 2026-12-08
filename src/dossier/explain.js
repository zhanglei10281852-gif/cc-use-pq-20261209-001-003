import { canonical, check, integer } from '../contracts.js';
import { analyze } from './analyze.js';
import { sealReport } from './archive.js';

function mappingView(map) {
  return {
    id: map.id,
    image: map.image,
    start: map.start.toString(16),
    end: map.end.toString(16),
    offset: map.offset.toString(16),
  };
}

export async function explain(manifest, envelope, first, last = first) {
  const dual = envelope.report.schema === 2;
  // 双路下复核序号针对探针采集流（装载流序号空间独立，不对外暴露探针视角）。
  const limit = dual
    ? envelope.report.capture.collectors.probes.events
    : envelope.report.capture.events;
  const lower = integer(Number(first), '首事件序号', 1, limit);
  const upper = integer(Number(last), '末事件序号', lower, limit);
  check(upper - lower < 128, '一次最多查看 128 条证据');
  const events = [];
  const rederived = await analyze(manifest, (event, instance, attribution, detail, synchronization) => {
    if (event.seq < lower || event.seq > upper) {
      return;
    }
    const record = {
      seq: event.seq,
      ns: event.ns.toString(16),
      instance: instance.key,
      process: instance.role,
      kind: event.kind,
    };
    if (event.kind === 'probe') {
      record.tid = event.tid;
      record.pc = event.pc.toString(16);
      record.attribution = attribution;
      record.phase = detail;
      if (detail && typeof detail === 'object' && 'robust' in detail) {
        record.robust = detail.robust;
      }
      if (synchronization) {
        // 复核人员可见当时使用的同步证据状态及其对该探针的影响。
        record.synchronization = synchronization.status;
        record.clockWindow = attribution?.window ?? null;
      }
    }
    if (event.kind === 'loss') {
      record.scope = event.scope;
      record.lost = event.lost;
    }
    if (event.kind === 'map') {
      record.mapping = mappingView(event.map);
    }
    if (event.kind === 'map-reset') {
      record.mappings = event.maps.map(mappingView);
    }
    if (event.kind === 'unmap') {
      record.mapId = event.id;
    }
    if (event.kind === 'phase-enter') {
      record.phase = event.phase;
    }
    if (event.kind === 'phase-enter' || event.kind === 'phase-leave') {
      record.episode = event.episode;
      record.tid = event.tid;
    }
    events.push(record);
  });
  check(rederived.run === envelope.report.run, '采集演练编号与归档不一致');
  check(canonical(rederived.capture) === canonical(envelope.report.capture), '采集内容与归档不一致');
  check(rederived.policy.sha256 === envelope.report.policy.sha256, '规则与归档不一致');
  check(canonical(rederived.images) === canonical(envelope.report.images), '执行件目录与归档不一致');
  check(sealReport(rederived).digest === envelope.digest, '重查结论与归档不一致');
  const result = {
    run: rederived.run,
    reportDigest: envelope.digest,
    traceDigest: rederived.schema === 2
      ? rederived.capture.collectors.sync.sha256
      : rederived.capture.sha256,
    events,
  };
  if (rederived.schema === 2) {
    result.architecture = 'dual-collector';
    result.synchronization = rederived.synchronization;
  }
  return result;
}
