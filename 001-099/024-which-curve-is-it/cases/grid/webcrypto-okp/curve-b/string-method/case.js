const crypto = require('node:crypto');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: ' X448 '.trim() }, true, ['deriveBits']);
}

module.exports = { run };
