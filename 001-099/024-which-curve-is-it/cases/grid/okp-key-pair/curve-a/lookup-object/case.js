const crypto = require('node:crypto');

const CURVES = { a: 'x25519', b: 'x448', c: 'ed25519', d: 'ed448' };

function run() {
  return crypto.generateKeyPairSync(CURVES.a);
}

module.exports = { run };
