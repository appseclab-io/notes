const crypto = require('node:crypto');

async function run(_input, fallback) {
  return crypto.webcrypto.subtle.generateKey({ name: fallback ? 'X25519' : 'Ed448' }, true, ['sign', 'verify']);
}

module.exports = { run };
