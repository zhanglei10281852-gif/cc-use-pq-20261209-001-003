import { check, InputError } from '../contracts.js';
import { mergeVerdicts } from '../audit/policy.js';

const EVENTS_PER_EPISODE = 20;
// 映射归属已经成立、但跨采集器时钟不足以判定落在换装哪一侧。
const CLOCK_UNCERTAIN = 'clock-uncertain';
// 同步观测本身缺失或与已知时钟关系冲突，跨采集器定位无法进行。
const SYNC_UNRESOLVED = 'sync-unresolved';

class DualPhaseEvidence {
  constructor(contract, instance, event) {
    this.contract = contract;
    this.identity = {
      process: instance.role,
      instance: instance.key,
      tid: event.tid,
      phase: event.phase,
      episode: event.episode,
    };
    this.firstSeq = event.seq;
    this.finalSeq = null;
    this.gaps = new Set();
    this.counts = new Map();
    this.support = new Map();
  }

  mark(event, attribution, finding) {
    this.counts.set(finding, (this.counts.get(finding) ?? 0) + 1);
    if (finding === CLOCK_UNCERTAIN || finding === SYNC_UNRESOLVED
      || !['forbidden', 'required', 'context'].includes(finding)) {
      this.gaps.add(finding);
    }
    if (!this.support.has(finding)) {
      this.support.set(finding, []);
    }
    const records = this.support.get(finding);
    if (records.length < EVENTS_PER_EPISODE) {
      records.push({ seq: event.seq, pc: event.pc.toString(16), ...attribution });
    }
  }

  close(reason, seq) {
    this.finalSeq = seq;
    if (reason) {
      this.gaps.add(reason);
    }
  }

  finish() {
    const required = this.counts.get('required') ?? 0;
    const forbidden = this.counts.get('forbidden') ?? 0;
    let verdict = 'pass';
    const reasons = [...this.gaps];
    if (forbidden > 0) {
      verdict = 'violation';
      reasons.push('forbidden-path-observed');
    } else if (this.gaps.size > 0) {
      verdict = 'incomplete';
    } else if (required < this.contract.minimum) {
      verdict = 'violation';
      reasons.push('required-path-shortfall');
    }
    return {
      ...this.identity,
      firstSeq: this.firstSeq,
      finalSeq: this.finalSeq,
      verdict,
      reasons: reasons.sort(),
      counts: Object.fromEntries(this.counts),
      evidence: Object.fromEntries(this.support),
    };
  }
}

export class DualCoverage {
  #policy;
  #stages = new Map();
  #open = new Map();
  #used = new Map();
  #witnesses = new Map();
  #unscoped = 0;
  #loss = 0;
  #pendingProbes = 0;
  #robustProbes = 0;

  constructor(policy) {
    this.#policy = policy;
    for (const stage of policy.stages()) {
      this.#stages.set(stage, []);
      this.#witnesses.set(stage, new Map());
    }
  }

  observe(event, instance, resolution) {
    try {
      return this.transition(event, instance, resolution);
    } catch (cause) {
      if (!(cause instanceof InputError)) {
        throw cause;
      }
      throw new InputError('阶段记录序号 ' + event.seq + '：' + cause.message, { cause });
    }
  }

  transition(event, instance, resolution) {
    switch (event.kind) {
      case 'process-open':
        this.#open.set(instance.key, new Map());
        this.#used.set(instance.key, new Set());
        break;
      case 'phase-enter':
        this.enter(event, instance);
        break;
      case 'phase-leave':
        this.leave(event, instance);
        break;
      case 'probe':
        return this.record(event, instance, resolution);
      case 'loss':
        this.#loss += event.lost;
        for (const current of this.#open.get(instance.key)?.values() ?? []) {
          current.evidence?.gaps.add('loss-' + event.scope);
        }
        break;
      case 'process-close':
        this.closeInstance(instance, 'process-ended-with-open-phase', event.seq);
        break;
    }
  }

  enter(event, instance) {
    if (!this.#open.has(instance.key)) {
      this.#open.set(instance.key, new Map());
      this.#used.set(instance.key, new Set());
    }
    const open = this.#open.get(instance.key);
    const used = this.#used.get(instance.key);
    check(!open.has(event.tid), '同一线程已有进行中的阶段');
    check(!used.has(event.episode), '同一进程实例中阶段编号重复');
    used.add(event.episode);
    const rule = this.#policy.match(instance.role, event.phase);
    const evidence = rule ? new DualPhaseEvidence(rule, instance, event) : null;
    open.set(event.tid, { episode: event.episode, evidence });
    if (evidence) {
      this.#stages.get(rule).push(evidence);
    }
  }

  leave(event, instance) {
    const open = this.#open.get(instance.key);
    const current = open.get(event.tid);
    check(current?.episode === event.episode, '找不到正在结束的阶段');
    current.evidence?.close(null, event.seq);
    open.delete(event.tid);
  }

  // 对时钟未决探针评估每一种可行时间解释：所有解释给出同一策略类别时，
  // 该业务结论稳健，可继续支持阶段判断；只有能改变结论的归属才挂起。
  // 同步证据缺失或整批挂起时没有候选，直接保留 sync-unresolved 缺口。
  classifyUncertain(contract, resolution) {
    if (resolution.status === SYNC_UNRESOLVED || !Array.isArray(resolution.candidates) || resolution.candidates.length === 0) {
      this.#pendingProbes += 1;
      return { category: SYNC_UNRESOLVED, robust: false };
    }
    const categories = new Set();
    for (const candidate of resolution.candidates) {
      categories.add(this.#policy.classify(contract, candidate));
    }
    if (categories.size === 1) {
      const category = categories.values().next().value;
      this.#robustProbes += 1;
      return { category, robust: true };
    }
    this.#pendingProbes += 1;
    return { category: CLOCK_UNCERTAIN, robust: false };
  }

  record(event, instance, resolution) {
    const current = this.#open.get(instance.key)?.get(event.tid);
    if (!current?.evidence) {
      this.#unscoped += 1;
      return null;
    }
    const evidence = current.evidence;
    let category;
    let recorded = resolution;
    if (resolution.status === CLOCK_UNCERTAIN || resolution.status === SYNC_UNRESOLVED) {
      const result = this.classifyUncertain(evidence.contract, resolution);
      category = result.category;
      recorded = { ...resolution, robust: result.robust };
    } else {
      category = this.#policy.classify(evidence.contract, resolution);
    }
    evidence.mark(event, recorded, category);
    if (recorded.robust) {
      for (const candidate of resolution.candidates) {
        this.collectWitness(evidence.contract, candidate, category);
      }
    } else if (resolution.status === 'attributed') {
      this.collectWitness(evidence.contract, resolution, category);
    }
    return { ...evidence.identity, category, robust: recorded.robust === true };
  }

  collectWitness(contract, attribution, category) {
    const witnesses = this.#witnesses.get(contract);
    for (const symbol of attribution.symbols ?? []) {
      const key = JSON.stringify([attribution.role, symbol, category]);
      if (!witnesses.has(key)) {
        witnesses.set(key, { role: attribution.role, symbol, category });
      }
    }
  }

  closeInstance(instance, reason, seq) {
    const open = this.#open.get(instance.key);
    if (!open) {
      return;
    }
    for (const current of open.values()) {
      current.evidence?.close(reason, seq);
    }
    this.#open.delete(instance.key);
    this.#used.delete(instance.key);
  }

  report(openInstances) {
    for (const instance of openInstances) {
      this.closeInstance(instance, 'capture-ended-with-open-phase', null);
    }
    const stages = [];
    for (const [contract, evidenceList] of this.#stages) {
      const episodes = evidenceList.map(item => item.finish());
      const observed = episodes.filter(item =>
        item.finalSeq !== null && !item.reasons.includes('process-ended-with-open-phase')).length;
      const minimum = observed >= contract.episodes ? 'pass' : 'incomplete';
      stages.push({
        process: contract.process,
        phase: contract.phase,
        minimumEpisodes: contract.episodes,
        observedEpisodes: observed,
        verdict: mergeVerdicts([minimum, ...episodes.map(item => item.verdict)]),
        episodes,
        witnesses: Array.from(this.#witnesses.get(contract).values()),
      });
    }
    return {
      verdict: mergeVerdicts(stages.map(stage => stage.verdict)),
      outsidePolicyProbes: this.#unscoped,
      lostRecords: this.#loss,
      pendingClockProbes: this.#pendingProbes,
      robustClockProbes: this.#robustProbes,
      stages,
    };
  }
}
