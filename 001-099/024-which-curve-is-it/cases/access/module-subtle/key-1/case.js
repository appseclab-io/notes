const crypto = require('node:crypto');

async function run() {
  return crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
}

module.exports = { run };
