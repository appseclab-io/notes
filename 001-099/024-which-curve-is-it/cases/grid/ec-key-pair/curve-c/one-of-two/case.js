const crypto = require('node:crypto');

function run(_input, fallback) {
  return crypto.generateKeyPairSync('ec', { namedCurve: fallback ? 'secp256k1' : 'secp521r1' });
}

module.exports = { run };
