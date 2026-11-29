const crypto = require('node:crypto');
const fs = require('node:fs');

// 27. A private key read from a file. The code names no algorithm and no size
function loadServiceKey(path) {
  return crypto.createPrivateKey(fs.readFileSync(path));
}

module.exports = { loadServiceKey };
