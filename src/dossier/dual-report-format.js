import {
  address, buildId, check, digest, fields, identifier, integer, list, unique,
} from '../contracts.js';

const verdicts = new Set(['pass', 'violation', 'incomplete']);
const MAX_EVENTS = 75000;

function verdict(value) {
  check(verdicts.has(value), '归档结论无效');
}

function hexClock(value, name) {
  check(typeof value === 'string' && /^-?(0|[1-9a-f][0-9a-f]{0,15})$/.test(value), name + ' 需要规范十六进制时钟');
  return value.startsWith('-') ? -BigInt('0x' + value.slice(1)) : BigInt('0x' + value);
}

function nonNegativeClock(value, name) {
  const parsed = hexClock(value, name);
  check(parsed >= 0n, name + ' 不能为负');
  return parsed;
}

function imageRecord(row) {
  fields(row, ['identity', 'role', 'sha256']);
  buildId(row.identity);
  identifier(row.role, '执行件角色');
  digest(row.sha256);
  return row;
}

function symbolList(symbols) {
  const names = list(symbols, '归属符号', name => {
    check(typeof name === 'string' && name.length > 0 && name.length <= 4096, '归属符号无效');
    return name;
  }, 128, 1);
  unique(names, name => name, '归属符号');
}

function candidate(item) {
  // 候选已通过执行件目录解析，形态与确定归属的 attributed 证据一致。
  fields(item, ['status', 'mapId', 'image', 'fileOffset'], ['to', 'role', 'virtual', 'symbols', 'from']);
  identifier(item.mapId, '候选映射');
  buildId(item.image);
  address(item.fileOffset, '执行件偏移');
  if (item.from !== undefined) {
    hexClock(item.from, '映射生效时钟');
  }
  if (item.to !== null && item.to !== undefined) {
    hexClock(item.to, '映射失效时钟');
  }
  if (item.role !== undefined) {
    identifier(item.role, '执行件角色');
  }
  if (item.virtual !== undefined) {
    address(item.virtual, 'ELF 虚拟地址');
  }
  if (item.symbols !== undefined) {
    symbolList(item.symbols);
  }
  return item;
}

function probe(item, category, first, end) {
  fields(item, ['seq', 'pc', 'status'],
    ['mapId', 'image', 'fileOffset', 'role', 'virtual', 'symbols', 'reason', 'window', 'candidates', 'robust', 'sync', 'from', 'to']);
  integer(item.seq, '探针序号', first + 1, end - 1);
  address(item.pc, '探针地址');
  identifier(item.status, '地址归属结果');
  if (item.status === 'clock-uncertain') {
    check(item.reason === 'clock-window-crosses-reload', '时钟未决原因无效');
    fields(item.window, ['low', 'high']);
    const low = hexClock(item.window.low, '可行区间下界');
    const high = hexClock(item.window.high, '可行区间上界');
    check(low <= high, '时钟可行区间上下界颠倒');
    list(item.candidates, '换装候选', candidate, 8, 2);
    check(item.robust === true || item.robust === false, '稳健标记无效');
    if (item.robust) {
      check(category !== 'clock-uncertain', '稳健探针不应保留未决类别');
    } else {
      check(category === 'clock-uncertain', '未决探针类别与稳健标记不一致');
    }
  } else if (item.status === 'sync-unresolved') {
    check(item.reason === 'sync-evidence-held' || item.reason === 'sync-evidence-absent', '同步未决原因无效');
    check(item.sync === 'held' || item.sync === 'absent', '同步状态无效');
    check(category === 'sync-unresolved', '同步未决探针类别不一致');
  } else if (item.status === 'attributed') {
    check(item.image && item.role && item.virtual, '命中证据缺少执行件身份');
    symbolList(item.symbols);
  } else {
    check(item.symbols === undefined && item.status === category, '未知证据与归属不一致');
  }
  return item;
}

function episode(value, stage, maxSeq) {
  fields(value, [
    'process', 'instance', 'tid', 'phase', 'episode', 'firstSeq', 'finalSeq', 'verdict', 'reasons', 'counts', 'evidence',
  ]);
  check(value.process === stage.process && value.phase === stage.phase, '执行阶段不属于其归档范围');
  identifier(value.instance, '进程实例');
  identifier(value.episode, '阶段实例');
  integer(value.tid, '线程号', 1, 0x7fffffff);
  const first = integer(value.firstSeq, '阶段起始序号', 1, maxSeq);
  const end = value.finalSeq === null ? maxSeq + 1 : integer(value.finalSeq, '阶段结束序号', first + 1, maxSeq);
  verdict(value.verdict);
  list(value.reasons, '判定原因', reason => identifier(reason, '判定原因'), 32);
  check(value.counts && typeof value.counts === 'object' && !Array.isArray(value.counts), '证据计数需要对象');
  const categories = Object.keys(value.counts);
  fields(value.evidence, categories);
  for (const category of categories) {
    identifier(category, '证据类别');
    const occurrences = integer(value.counts[category], '证据计数', 1, end - value.firstSeq - 1);
    const rows = list(
      value.evidence[category], '观察证据',
      row => probe(row, category, value.firstSeq, end),
      Math.min(occurrences, 20), 1,
    );
    unique(rows, item => item.seq, '探针序号');
  }
  return value;
}

function stageRecord(row, maxSeq) {
  fields(row, ['process', 'phase', 'minimumEpisodes', 'observedEpisodes', 'verdict', 'episodes', 'witnesses']);
  identifier(row.process, '进程角色');
  identifier(row.phase, '业务阶段');
  integer(row.minimumEpisodes, '约定阶段数', 1, 10000);
  verdict(row.verdict);
  const episodes = list(row.episodes, '阶段观察', item => episode(item, row, maxSeq), maxSeq);
  unique(episodes, item => item.instance + '/' + item.episode, '阶段编号');
  const observed = episodes.filter(item =>
    item.finalSeq !== null && !item.reasons.includes('process-ended-with-open-phase')).length;
  check(row.observedEpisodes === observed, '完整观察次数与阶段明细不一致');
  const witnesses = list(row.witnesses, '路径观察', witness => {
    fields(witness, ['role', 'symbol', 'category']);
    identifier(witness.role, '执行件角色');
    identifier(witness.category, '证据类别');
    symbolList([witness.symbol]);
    return witness;
  }, maxSeq * 128);
  unique(witnesses, item => JSON.stringify([item.role, item.symbol, item.category]), '路径观察');
  return row;
}

function syncRecord(row) {
  fields(row, ['status', 'observations', 'interval', 'support', 'conflict']);
  check(['absent', 'bounded', 'held'].includes(row.status), '同步证据状态无效');
  list(row.observations, '同步观测', item => {
    fields(item, ['seq', 'p', 'm', 'epsilon', 'deltaLow', 'deltaHigh']);
    integer(item.seq, '同步序号', 1, 10000);
    nonNegativeClock(item.p, '探针时钟读数');
    nonNegativeClock(item.m, '装载时钟读数');
    nonNegativeClock(item.epsilon, '同步误差');
    hexClock(item.deltaLow, '时差下界');
    hexClock(item.deltaHigh, '时差上界');
    return item;
  }, 10000);
  if (row.status === 'bounded') {
    fields(row.interval, ['low', 'high']);
    const low = hexClock(row.interval.low, '时差下界');
    const high = hexClock(row.interval.high, '时差上界');
    check(low <= high, '时差区间上下界颠倒');
    check(row.support.length > 0 && row.conflict === null, '有界同步证据缺少支撑观测');
  } else {
    check(row.interval === null && row.support.length === 0, '无界同步证据不应携带时差区间');
    if (row.status === 'held') {
      check(row.conflict !== null, '挂起同步证据缺少冲突说明');
      fields(row.conflict, ['at', 'previousLow', 'previousHigh', 'incomingLow', 'incomingHigh']);
      integer(row.conflict.at, '冲突观测序号', 1, 10000);
    } else {
      check(row.conflict === null, '缺失同步证据不应携带冲突说明');
    }
  }
  return row;
}

export function validateDualReportShape(report) {
  fields(report, [
    'schema', 'run', 'capture', 'synchronization', 'images', 'policy', 'verdict',
    'outsidePolicyProbes', 'lostRecords', 'pendingClockProbes', 'robustClockProbes', 'stages',
  ]);
  check(report.schema === 2, '双路归档报告版本无效');
  identifier(report.run, '演练编号');
  fields(report.capture, ['machine', 'clock', 'architecture', 'events', 'collectors']);
  check(report.capture.machine === 'x86_64' && report.capture.clock === 'monotonic-ns', '归档采集环境无效');
  check(report.capture.architecture === 'dual-collector', '归档采集架构无效');
  const maxSeq = integer(report.capture.events, '采集事件数', 0, MAX_EVENTS);
  fields(report.capture.collectors, ['maps', 'probes', 'sync']);
  for (const [stream, row] of Object.entries(report.capture.collectors)) {
    fields(row, stream === 'sync' ? ['events', 'sha256'] : ['collector', 'events', 'sha256']);
    integer(row.events, stream + ' 事件数', 0, MAX_EVENTS);
    digest(row.sha256);
    if (stream !== 'sync') {
      identifier(row.collector, '采集器标识');
    }
  }
  syncRecord(report.synchronization);
  fields(report.policy, ['id', 'sha256']);
  identifier(report.policy.id, '审计规则编号');
  digest(report.policy.sha256);
  const images = list(report.images, '归档执行件', imageRecord, 64);
  unique(images, item => item.identity, '执行件 build ID');
  verdict(report.verdict);
  integer(report.outsidePolicyProbes, '范围外探针数', 0, maxSeq);
  integer(report.lostRecords, '丢失记录数');
  integer(report.pendingClockProbes, '时钟未决探针数');
  integer(report.robustClockProbes, '稳健时钟探针数');
  const stages = list(report.stages, '归档阶段', row => stageRecord(row, maxSeq), 128, 1);
  unique(stages, row => row.process + '/' + row.phase, '覆盖阶段');
  return report;
}
