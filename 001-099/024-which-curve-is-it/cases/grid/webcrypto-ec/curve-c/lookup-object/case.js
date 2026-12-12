const crypto = require('node:crypto');

const CURVES = { a: 'P-256', b: 'P-384', c: 'P-521' };

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: CURVES.c }, true, ['sign', 'verify']);
}

module.exports = { run };
