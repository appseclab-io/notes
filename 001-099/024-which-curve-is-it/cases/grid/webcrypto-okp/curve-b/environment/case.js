const crypto = require('node:crypto');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: process.env.CURVE_NAME || 'X448' }, true, ['deriveBits']);
}

module.exports = { run };
