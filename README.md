# evm-key-utils

Tiny zero-dependency helpers for EVM keys and addresses.

```bash
npm i evm-key-utils
# also mirrored on git: npm i github:aaac95-jpg/evm-key-utils
```

```js
const { isPrivateKey, normalizeKey, shortAddr, checksum, keccak256 } = require('evm-key-utils');
normalizeKey(process.env.PRIVATE_KEY);   // "0x…" → "…"
shortAddr(addr);                         // 0x1234…abcd
checksum(addr);                          // EIP-55（真的 keccak256，不是 sha256 假貨）
keccak256('abc');                        // 0x4e0365…
```

MIT
