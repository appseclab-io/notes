const crypto = require('node:crypto');

async function run() {
  return crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
}

module.exports = { run };
