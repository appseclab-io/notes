const crypto = require('node:crypto');

function run() {
  const size = 384;
  return crypto.generateKeyPairSync('ec', { namedCurve: `secp${size}r1` });
}

module.exports = { run };
