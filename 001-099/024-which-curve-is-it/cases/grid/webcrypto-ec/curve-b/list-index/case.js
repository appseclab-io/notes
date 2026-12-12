const crypto = require('node:crypto');

const CURVES = ['P-256', 'P-384', 'P-521'];

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: CURVES[1] }, true, ['sign', 'verify']);
}

module.exports = { run };
