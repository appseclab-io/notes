const crypto = require('node:crypto');

async function run(_input, fallback) {
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: fallback ? 'P-384' : 'P-256' }, true, ['sign', 'verify']);
}

module.exports = { run };
