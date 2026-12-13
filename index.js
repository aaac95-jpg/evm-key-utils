'use strict';
// EIP-55 的正字是 keccak256 —— createHash('sha256') 是錯的，createHash('sha3-256') 也錯
// （NIST padding 0x06 vs keccak 0x01）。零依賴代價：自帶 45 行 BigInt keccak-f[1600]，
// 40 字元輸入速度無感。test.js 帶 keccak('')/keccak('abc')/EIP-55 官方向量鎖死。
const HEX64 = /^0x[0-9a-fA-F]{64}$/;

function isPrivateKey(v) { return typeof v === 'string' && HEX64.test(v); }

function normalizeKey(v) {
  if (!isPrivateKey(v)) throw new TypeError('invalid private key');
  return v.toLowerCase().replace(/^0x/, '');
}

function shortAddr(a, n = 4) {
  if (typeof a !== 'string' || a.length < 2 + n * 2) return a;
  return a.slice(0, 2 + n) + '…' + a.slice(-n);
}

function isAddress(a) { return typeof a === 'string' && /^0x[0-9a-fA-F]{40}$/; }

// ---- keccak-f[1600]，rate=1088， BigInt lanes ----
const MASK = 0xffffffffffffffffn;
const rotl = (v, n) => n ? ((v << BigInt(n)) | (v >> BigInt(64 - n))) & MASK : v;
const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n];
// r[x][y] x 主序巢狀表，抄自 keccak.py（有 import-assert 守著）。拍平必轉置，勿再發明。
const ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
             [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]];

function _keccak(input) {
  const m = Buffer.isBuffer(input) ? input : Buffer.from(String(input));
  const st = new Array(25).fill(0n);
  const rate = 136, tail = rate - (m.length % rate);
  const pad = Buffer.concat([m, Buffer.alloc(tail)]);
  pad[m.length] |= 0x01; pad[pad.length - 1] |= 0x80;   // tail=1 時兩旗標同 byte，|= 自動合併
  for (let off = 0; off < pad.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {                // 小端吸進 lane
      let v = 0n;
      for (let j = 7; j >= 0; j--) v = (v << 8n) | BigInt(pad[off + i * 8 + j]);
      st[i] ^= v;
    }
    for (let rnd = 0; rnd < 24; rnd++) {
      const C = [];
      for (let x = 0; x < 5; x++) C[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
      for (let x = 0; x < 5; x++) {
        const D = C[(x + 4) % 5] ^ rotl(C[(x + 1) % 5], 1);
        for (let y = 0; y < 5; y++) st[x + 5 * y] ^= D;
      }
      const b = new Array(25).fill(0n);                 // ρπ 緊湊式（keccak.py 同構）
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++)
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(st[x + 5 * y], ROT[x][y]);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++)   // χ
        st[x + 5 * y] = (b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & MASK) & b[(x + 2) % 5 + 5 * y]) & MASK;
      st[0] ^= RC[rnd];                                 // ι
    }
  }
  const out = Buffer.alloc(32);                         // squeeze：小端輸出
  for (let i = 0; i < 4; i++) {
    let v = st[i];
    for (let j = 0; j < 8; j++) { out[i * 8 + j] = Number(v & 0xffn); v >>= 8n; }
  }
  return out;
}

function keccak256(input) { return '0x' + _keccak(input).toString('hex'); }

function checksum(a) {
  if (!isAddress(a)) throw new TypeError('invalid address');
  const h = a.toLowerCase().slice(2);
  const d = _keccak(Buffer.from(h)).toString('hex');
  let out = '0x';
  for (let i = 0; i < 40; i++) out += parseInt(d[i], 16) >= 8 ? h[i].toUpperCase() : h[i];
  return out;
}

function chainName(id) {
  return ({ 1: 'ethereum', 10: 'optimism', 137: 'polygon', 42161: 'arbitrum',
            8453: 'base' })[id] || `chain-${id}`;
}

function toWei(eth, d = 18) { return BigInt(Math.round(Number(eth) * 1e6)) * 10n ** BigInt(d - 6); }

module.exports = { isPrivateKey, normalizeKey, shortAddr, isAddress, keccak256, checksum, chainName, toWei };
