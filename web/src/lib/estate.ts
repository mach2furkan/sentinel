/** Helpers behind the asset register, the evidence of cases and the response trend. */

export type Criticality = "low" | "normal" | "high" | "critical";

export const CRITICALITY_LABEL: Record<Criticality, string> = { low: "Düşük", normal: "Normal", high: "Yüksek", critical: "Kritik" };
/** How much a level weighs the risk; the server uses the same numbers (estate.py). */
export const CRITICALITY_WEIGHT: Record<Criticality, number> = { low: 0.5, normal: 1, high: 1.5, critical: 2 };

export interface AssetRow {
  host_id: string;
  name: string;
  hostname: string;
  ip_address: string;
  os_name: string;
  status: "online" | "offline";
  risk_score: number;
  priority: number;
  active_alerts: number;
  criticality: Criticality;
  owner: string;
  location: string;
  asset_no: string;
  note: string;
  recorded: boolean;
}

/** Rows whose name, address, owner, place or number contains the text. */
export function filterAssets(rows: AssetRow[], text: string, criticality: Criticality | ""): AssetRow[] {
  const term = text.trim().toLocaleLowerCase("tr-TR");
  return rows.filter(
    (row) =>
      (!criticality || row.criticality === criticality) &&
      (!term || [row.name, row.hostname, row.ip_address, row.owner, row.location, row.asset_no].some((value) => value.toLocaleLowerCase("tr-TR").includes(term))),
  );
}

/** The addresses written into a text field: one per line or separated by commas. */
export const splitAddresses = (text: string): string[] => [...new Set(text.split(/[\s,;]+/).filter(Boolean))];

// SHA-256 --------------------------------------------------------------------------------------
// crypto.subtle only exists on pages served over HTTPS and takes a file as a whole. The panel is often
// opened over plain HTTP inside a network, and a memory image does not fit into the memory of a tab.

const K = new Uint32Array(64);
const START = new Uint32Array(8);
for (let candidate = 2, found = 0; found < 64; candidate++) {
  let prime = true;
  for (let divisor = 2; divisor * divisor <= candidate; divisor++) if (candidate % divisor === 0) prime = false;
  if (!prime) continue;
  const fraction = (value: number) => Math.floor((value - Math.floor(value)) * 2 ** 32);
  if (found < 8) START[found] = fraction(Math.sqrt(candidate));
  K[found++] = fraction(Math.cbrt(candidate));
}

/** SHA-256 over data that arrives in pieces. */
export class Sha256 {
  private readonly state = START.slice();
  private readonly words = new Uint32Array(64);
  private readonly rest = new Uint8Array(64);
  private filled = 0;
  private length = 0;

  private block(data: Uint8Array, offset: number) {
    const w = this.words;
    for (let i = 0; i < 16; i++) {
      const at = offset + i * 4;
      w[i] = (data[at] << 24) | (data[at + 1] << 16) | (data[at + 2] << 8) | data[at + 3];
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, h] = this.state;
    for (let i = 0; i < 64; i++) {
      const s1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const t1 = (h + s1 + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
      const s0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const t2 = (s0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) | 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) | 0;
    }
    [a, b, c, d, e, f, g, h].forEach((value, index) => {
      this.state[index] += value;
    });
  }

  update(data: Uint8Array): this {
    this.length += data.length;
    let at = 0;
    if (this.filled) {
      at = Math.min(64 - this.filled, data.length);
      this.rest.set(data.subarray(0, at), this.filled);
      this.filled += at;
      if (this.filled < 64) return this;
      this.block(this.rest, 0);
    }
    for (; at + 64 <= data.length; at += 64) this.block(data, at);
    this.rest.set(data.subarray(at));
    this.filled = data.length - at;
    return this;
  }

  /** The digest in hexadecimal. The object cannot be used afterwards. */
  hex(): string {
    const bits = this.length * 8;
    const tail = new Uint8Array(this.filled < 56 ? 64 : 128);
    tail.set(this.rest.subarray(0, this.filled));
    tail[this.filled] = 0x80;
    const view = new DataView(tail.buffer);
    view.setUint32(tail.length - 8, Math.floor(bits / 2 ** 32));
    view.setUint32(tail.length - 4, bits >>> 0);
    for (let at = 0; at < tail.length; at += 64) this.block(tail, at);
    return [...this.state].map((value) => value.toString(16).padStart(8, "0")).join("");
  }
}

const PIECE = 4 * 1024 * 1024;

/** The digest of a file, read piece by piece. `progress` gets the share that is done, from 0 to 1. */
export async function digestFile(file: Blob, progress: (share: number) => void = () => {}): Promise<string> {
  const hash = new Sha256();
  for (let at = 0; at < file.size; at += PIECE) {
    // Reading is asynchronous, so the page stays usable between two pieces.
    hash.update(new Uint8Array(await file.slice(at, at + PIECE).arrayBuffer()));
    progress(Math.min(1, (at + PIECE) / file.size));
  }
  return hash.hex();
}
