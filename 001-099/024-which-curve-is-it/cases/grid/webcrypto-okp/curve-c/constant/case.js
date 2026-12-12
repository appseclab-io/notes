const crypto = require('node:crypto');

const CURVE = 'Ed25519';

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: CURVE }, true, ['sign', 'verify']);
}

module.exports = { run };
