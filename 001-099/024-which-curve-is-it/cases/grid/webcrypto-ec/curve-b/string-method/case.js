const crypto = require('node:crypto');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: ' P-384 '.trim() }, true, ['sign', 'verify']);
}

module.exports = { run };
