const crypto = require('node:crypto');

const CURVE = 'P-256';

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: CURVE }, true, ['sign', 'verify']);
}

module.exports = { run };
