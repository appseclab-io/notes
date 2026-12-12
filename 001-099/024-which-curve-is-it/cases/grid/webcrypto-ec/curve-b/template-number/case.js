const crypto = require('node:crypto');

async function run() {
  const size = 384;
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: `P-${size}` }, true, ['sign', 'verify']);
}

module.exports = { run };
