const crypto = require('node:crypto');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
}

module.exports = { run };
