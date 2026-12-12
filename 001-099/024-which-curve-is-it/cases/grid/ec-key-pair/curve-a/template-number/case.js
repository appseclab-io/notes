const crypto = require('node:crypto');

function run() {
  const size = 256;
  return crypto.generateKeyPairSync('ec', { namedCurve: `prime${size}v1` });
}

module.exports = { run };
