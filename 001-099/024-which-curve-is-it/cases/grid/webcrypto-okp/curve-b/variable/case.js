const crypto = require('node:crypto');

async function run() {
  let curve;
  curve = 'X448';
  return crypto.webcrypto.subtle.generateKey({ name: curve }, true, ['deriveBits']);
}

module.exports = { run };
