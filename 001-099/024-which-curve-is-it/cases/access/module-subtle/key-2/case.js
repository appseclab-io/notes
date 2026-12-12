const crypto = require('node:crypto');

async function run() {
  return crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify']);
}

module.exports = { run };
