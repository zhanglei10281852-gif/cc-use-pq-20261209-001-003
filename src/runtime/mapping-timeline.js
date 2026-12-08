import { check, InputError } from '../contracts.js';

// 映射时间线在装载采集器自身的单调时钟上工作：同一采集器内的原始先后
// 关系始终可信。每条映射有一个 [from, to) 生效区间（to 为空表示仍生效）。
// 探针先由同步模型展开为装载时钟上的可行区间，再在此判定时间归属。
function spanFrom(event) {
  return {
    mapId: event.map.id,
    start: event.map.start,
    end: event.map.end,
    offset: event.map.offset,
    image: event.map.image,
    from: event.ns,
    to: null,
  };
}

class ProcessTimeline {
  #byId = new Map();
  #spans = [];
  #uncertainFrom = null;

  apply(event) {
    switch (event.kind) {
      case 'map': {
        const span = spanFrom(event);
        check(!this.#byId.has(span.mapId), '同一进程中的映射编号重复：' + span.mapId);
        this.checkRange(span);
        this.#byId.set(span.mapId, span);
        this.#spans.push(span);
        break;
      }
      case 'unmap': {
        const span = this.#byId.get(event.id);
        check(span, '卸载了未观察到的映射：' + event.id);
        check(span.to === null, '映射已被卸载：' + event.id);
        span.to = event.ns;
        check(span.to >= span.from, '装载采集器时钟回退');
        this.#byId.delete(event.id);
        break;
      }
      case 'map-reset': {
        const replacement = new ProcessTimeline();
        for (const map of event.maps) {
          replacement.apply({ kind: 'map', ns: event.ns, map });
        }
        this.#byId = replacement.#byId;
        this.#spans = replacement.#spans;
        this.#uncertainFrom = null;
        break;
      }
      case 'loss':
        if (event.scope !== 'probes') {
          this.#uncertainFrom = event.ns;
          this.#byId.clear();
          this.#spans = [];
        }
        break;
      default:
    }
  }

  checkRange(candidate) {
    for (const span of this.#spans) {
      if (span.to !== null && span.to <= candidate.from) {
        continue;
      }
      const overlapTime = span.from < (candidate.to ?? candidate.from) && (span.to ?? 1n << 64n) > candidate.from;
      if (overlapTime && candidate.start < span.end && candidate.end > span.start) {
        throw new InputError('同时生效的执行映射范围冲突：' + candidate.mapId);
      }
    }
  }

  locate(interval) {
    // 映射丢失后、RESET 之前，任何定位都不可信，优先报告证据缺口。
    if (this.#uncertainFrom !== null) {
      return { status: 'mapping-loss' };
    }
    const covering = [];
    for (const span of this.#spans) {
      // 半开时间窗 [from, to) 与探针可行区间 [low, high) 相交：
      // span.from < high 且 span.to > low，边界点不相交。
      if (span.from < interval.high && (span.to === null || span.to > interval.low)) {
        if (span.start <= interval.pc && span.end > interval.pc) {
          covering.push(span);
        }
      }
    }
    if (covering.length === 0) {
      return { status: 'unmapped' };
    }
    if (covering.length > 1) {
      // 同一虚拟地址在换装两侧的映射都与可行区间相交：时钟证据不足以
      // 判定构建身份，公开两侧候选而不是任选其一。
      return {
        status: 'clock-uncertain',
        reason: 'clock-window-crosses-reload',
        window: { low: interval.low.toString(16), high: interval.high.toString(16) },
        candidates: covering.map(span => this.describe(span, interval.pc)).sort((a, b) =>
          a.from === b.from ? 0 : (BigInt('0x' + a.from) < BigInt('0x' + b.from) ? -1 : 1)),
      };
    }
    const span = covering[0];
    if (span.image === null) {
      return { status: 'anonymous', mapId: span.mapId };
    }
    return this.describe(span, interval.pc);
  }

  describe(span, pc) {
    return {
      status: 'mapped',
      mapId: span.mapId,
      image: span.image,
      fileOffset: span.offset + pc - span.start,
      from: span.from.toString(16),
      to: span.to === null ? null : span.to.toString(16),
    };
  }
}

export class MappingTimeline {
  #processes = new Map();
  #closed = new Map();

  apply(event) {
    if (event.kind === 'process-open') {
      check(!this.#processes.has(event.pid), '进程号已在使用：' + event.pid);
      const epoch = (this.#closed.get(event.pid) ?? 0) + 1;
      this.#closed.set(event.pid, epoch);
      // 进程实例在关闭后仍保留，供探针流在同一进程生命周期内回查。
      this.#processes.set(event.pid, {
        key: event.pid + '.' + epoch,
        role: event.process,
        timeline: new ProcessTimeline(),
        closed: false,
      });
      return;
    }
    const owner = this.require(event.pid);
    if (event.kind === 'process-close') {
      owner.closed = true;
      return;
    }
    check(!owner.closed, '进程关闭后仍收到装载事件：' + event.pid);
    owner.timeline.apply(event);
  }

  require(pid) {
    const owner = this.#processes.get(pid);
    check(owner, '装载事件需要已打开的进程：' + pid);
    return owner;
  }

  ownerOf(pid) {
    const owner = this.#processes.get(pid);
    check(owner, '探针引用了未在装载采集中打开的进程：' + pid);
    return owner;
  }

  openInstances() {
    // 仅仍处于打开状态的进程才在报告末尾追缴未闭合阶段。
    return Array.from(this.#processes.values()).filter(owner => !owner.closed);
  }

  // interval 为探针在装载时钟上的可行区间，pc 为探针地址。
  locate(pid, interval, pc) {
    const owner = this.ownerOf(pid);
    return owner.timeline.locate({ ...interval, pc });
  }
}
