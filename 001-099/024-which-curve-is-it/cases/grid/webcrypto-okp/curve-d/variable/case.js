const crypto = require('node:crypto');

async function run() {
  let curve;
  curve = 'Ed448';
  return crypto.webcrypto.subtle.generateKey({ name: curve }, true, ['sign', 'verify']);
}

module.exports = { run };
