const crypto = require('node:crypto');

function curveName() {
  return 'X25519';
}

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: curveName() }, true, ['deriveBits']);
}

module.exports = { run };
