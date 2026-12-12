const crypto = require('node:crypto');

async function run() {
  let curve;
  curve = 'P-521';
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: curve }, true, ['sign', 'verify']);
}

module.exports = { run };
