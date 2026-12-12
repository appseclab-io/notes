const crypto = require('node:crypto');

function run(_input, fallback) {
  return crypto.generateKeyPairSync('ec', { namedCurve: fallback ? 'secp521r1' : 'secp384r1' });
}

module.exports = { run };
