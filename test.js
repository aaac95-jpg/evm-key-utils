'use strict';
const assert = require('assert');
const k = require('./index');

assert.ok(k.isPrivateKey('0x' + 'ab'.repeat(32)));
assert.strictEqual(k.normalizeKey('0x' + 'CD'.repeat(32)), 'cd'.repeat(32));
assert.strictEqual(k.shortAddr('0x' + 'a'.repeat(40)), '0xaaaa…aaaa');
assert.strictEqual(k.chainName(137), 'polygon');
// keccak 官方向量：这两條掛了，checksum 就是假的
assert.strictEqual(k.keccak256(''), '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
assert.strictEqual(k.keccak256('abc'), '0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');
// EIP-55 原文 Test Cases 的 Normal 四條（原文抄錄，勿手打）
for (const v of ['0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
                 '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359',
                 '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB',
                 '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb'])
  assert.strictEqual(k.checksum(v.toLowerCase()), v);
assert.strictEqual(k.toWei(1.5), 1500000000000000000n);
console.log('ok');
