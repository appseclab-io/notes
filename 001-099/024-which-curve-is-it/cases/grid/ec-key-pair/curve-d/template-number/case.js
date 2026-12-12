const crypto = require('node:crypto');

function run() {
  const size = 256;
  return crypto.generateKeyPairSync('ec', { namedCurve: `secp${size}k1` });
}

module.exports = { run };
