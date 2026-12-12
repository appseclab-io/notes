const crypto = require('node:crypto');

async function run(_input, fallback) {
  return crypto.webcrypto.subtle.generateKey({ name: fallback ? 'Ed448' : 'Ed25519' }, true, ['sign', 'verify']);
}

module.exports = { run };
