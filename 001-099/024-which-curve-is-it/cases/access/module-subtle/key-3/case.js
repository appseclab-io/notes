const crypto = require('node:crypto');

async function run() {
  return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
}

module.exports = { run };
