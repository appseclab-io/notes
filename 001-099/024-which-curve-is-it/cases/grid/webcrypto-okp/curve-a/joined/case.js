const crypto = require('node:crypto');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: 'X' + '25519' }, true, ['deriveBits']);
}

module.exports = { run };
