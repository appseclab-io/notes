const crypto = require('node:crypto');

async function run(_input, fallback) {
  return crypto.webcrypto.subtle.generateKey({ name: fallback ? 'Ed25519' : 'X448' }, true, ['deriveBits']);
}

module.exports = { run };
