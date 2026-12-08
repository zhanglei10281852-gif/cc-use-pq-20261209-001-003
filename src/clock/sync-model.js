import { check, integer } from '../contracts.js';

export const MAX_SYNC_OBSERVATIONS = 10000;
export const MAX_UNCERTAINTY_NS = 1n << 62n;

// 时差可能为负，十六进制文本允许前导负号；读数与误差本身非负。
// 输入既接受密封流回读得到的 BigInt，也接受十六进制文本。
function signedHex(value) {
  if (typeof value === 'bigint') {
    return value;
  }
  const text = String(value);
  if (text.startsWith('-')) {
    return -BigInt('0x' + text.slice(1));
  }
  return BigInt('0x' + text);
}

function toHex(value) {
  return value < 0n ? '-' + (-value).toString(16) : value.toString(16);
}

// 同步观测：同一物理时刻，探针采集器读到 p，装载采集器读到 m，
// 双方读数与真实时刻的偏差均不超过 epsilon。由此时差 delta = m - p 的
// 可行区间为 [m - p - 2*epsilon, m - p + 2*epsilon]。
function intervalOf(observation) {
  const p = signedHex(observation.p);
  const m = signedHex(observation.m);
  const epsilon = signedHex(observation.epsilon);
  check(p >= 0n && m >= 0n && epsilon >= 0n && epsilon <= MAX_UNCERTAINTY_NS, '同步观测时钟读数或误差范围无效');
  return { low: m - p - 2n * epsilon, high: m - p + 2n * epsilon };
}

export class SyncModel {
  #observations = [];
  #low = null;
  #high = null;
  #conflict = null;

  constructor(rows = []) {
    check(Array.isArray(rows) && rows.length <= MAX_SYNC_OBSERVATIONS, '同步观测数量超出范围');
    for (const row of rows) {
      this.observe(row);
    }
  }

  observe(row) {
    integer(row.seq, '同步观测序号', 1, MAX_SYNC_OBSERVATIONS);
    check(row.seq === this.#observations.length + 1, '同步观测序号不连续：' + row.seq);
    const interval = intervalOf(row);
    const record = {
      seq: row.seq,
      p: row.p,
      m: row.m,
      epsilon: row.epsilon,
      deltaLow: toHex(interval.low),
      deltaHigh: toHex(interval.high),
    };
    this.#observations.push(record);
    if (this.#conflict !== null) {
      return record;
    }
    if (this.#low === null) {
      this.#low = interval.low;
      this.#high = interval.high;
    } else {
      const nextLow = interval.low > this.#low ? interval.low : this.#low;
      const nextHigh = interval.high < this.#high ? interval.high : this.#high;
      if (nextLow > nextHigh) {
        // 与已知时钟关系冲突：不静默改写，整批同步证据挂起等待复核。
        this.#conflict = {
          at: row.seq,
          previousLow: toHex(this.#low),
          previousHigh: toHex(this.#high),
          incomingLow: toHex(interval.low),
          incomingHigh: toHex(interval.high),
        };
      } else {
        this.#low = nextLow;
        this.#high = nextHigh;
      }
    }
    return record;
  }

  get empty() {
    return this.#observations.length === 0;
  }

  get held() {
    return this.#conflict !== null;
  }

  // 把探针采集器时钟读数 p 展开为装载采集器时钟上的可行区间；
  // 同步缺失或挂起时无法跨采集器定位，返回 null。
  translate(p) {
    const value = typeof p === 'bigint' ? p : signedHex(p);
    check(value >= 0n, '探针时钟读数无效');
    if (this.#low === null || this.#conflict !== null) {
      return null;
    }
    return { low: value + this.#low, high: value + this.#high };
  }

  status() {
    const observations = this.#observations.map(({ seq, p, m, epsilon, deltaLow, deltaHigh }) => ({
      seq,
      p: toHex(signedHex(p)),
      m: toHex(signedHex(m)),
      epsilon: toHex(signedHex(epsilon)),
      deltaLow,
      deltaHigh,
    }));
    if (this.#observations.length === 0) {
      return { status: 'absent', observations, interval: null, support: [], conflict: null };
    }
    if (this.#conflict !== null) {
      return { status: 'held', observations, interval: null, support: [], conflict: this.#conflict };
    }
    return {
      status: 'bounded',
      observations,
      interval: { low: toHex(this.#low), high: toHex(this.#high) },
      support: observations.map(item => item.seq),
      conflict: null,
    };
  }
}
