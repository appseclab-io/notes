const crypto = require('node:crypto');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: process.env.CURVE_NAME || 'Ed448' }, true, ['sign', 'verify']);
}

module.exports = { run };
