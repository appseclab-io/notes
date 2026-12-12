const crypto = require('node:crypto');

function run(_input, fallback) {
  return crypto.generateKeyPairSync('ec', { namedCurve: fallback ? 'prime256v1' : 'secp256k1' });
}

module.exports = { run };
