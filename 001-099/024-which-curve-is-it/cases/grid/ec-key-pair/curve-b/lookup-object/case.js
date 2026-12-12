const crypto = require('node:crypto');

const CURVES = { a: 'prime256v1', b: 'secp384r1', c: 'secp521r1', d: 'secp256k1' };

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: CURVES.b });
}

module.exports = { run };
