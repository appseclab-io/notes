const crypto = require('node:crypto');

async function run(_input, curve = 'P-384') {
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: curve }, true, ['sign', 'verify']);
}

module.exports = { run };
