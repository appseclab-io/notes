const crypto = require('node:crypto');

async function run(_input, fallback) {
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: fallback ? 'P-256' : 'P-521' }, true, ['sign', 'verify']);
}

module.exports = { run };
