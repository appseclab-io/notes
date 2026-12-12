const crypto = require('node:crypto');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: 'Ed' + '25519' }, true, ['sign', 'verify']);
}

module.exports = { run };
