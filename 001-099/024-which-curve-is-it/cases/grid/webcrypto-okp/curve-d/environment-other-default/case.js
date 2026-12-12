const crypto = require('node:crypto');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: process.env.CURVE_NAME || 'X25519' }, true, ['sign', 'verify']);
}

module.exports = { run };
