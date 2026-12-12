const crypto = require('node:crypto');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-' + '256' }, true, ['sign', 'verify']);
}

module.exports = { run };
