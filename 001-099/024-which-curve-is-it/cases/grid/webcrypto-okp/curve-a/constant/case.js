const crypto = require('node:crypto');

const CURVE = 'X25519';

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: CURVE }, true, ['deriveBits']);
}

module.exports = { run };
