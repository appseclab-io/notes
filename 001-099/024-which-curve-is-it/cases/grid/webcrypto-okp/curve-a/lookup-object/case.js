const crypto = require('node:crypto');

const CURVES = { a: 'X25519', b: 'X448', c: 'Ed25519', d: 'Ed448' };

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: CURVES.a }, true, ['deriveBits']);
}

module.exports = { run };
