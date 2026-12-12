const crypto = require('node:crypto');

async function run(_input, fallback) {
  return crypto.webcrypto.subtle.generateKey({ name: fallback ? 'X448' : 'X25519' }, true, ['deriveBits']);
}

module.exports = { run };
