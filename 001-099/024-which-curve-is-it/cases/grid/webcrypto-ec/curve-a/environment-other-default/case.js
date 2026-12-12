const crypto = require('node:crypto');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: process.env.CURVE_NAME || 'P-384' }, true, ['sign', 'verify']);
}

module.exports = { run };
