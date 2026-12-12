const crypto = require('node:crypto');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: ' Ed25519 '.trim() }, true, ['sign', 'verify']);
}

module.exports = { run };
