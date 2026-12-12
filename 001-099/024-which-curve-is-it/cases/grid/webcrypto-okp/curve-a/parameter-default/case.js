const crypto = require('node:crypto');

async function run(_input, curve = 'X25519') {
  return crypto.webcrypto.subtle.generateKey({ name: curve }, true, ['deriveBits']);
}

module.exports = { run };
