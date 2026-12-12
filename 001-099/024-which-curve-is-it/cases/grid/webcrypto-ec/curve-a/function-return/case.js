const crypto = require('node:crypto');

function curveName() {
  return 'P-256';
}

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: curveName() }, true, ['sign', 'verify']);
}

module.exports = { run };
