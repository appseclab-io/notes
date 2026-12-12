const crypto = require('node:crypto');

async function run() {
  const size = 448;
  return crypto.webcrypto.subtle.generateKey({ name: `Ed${size}` }, true, ['sign', 'verify']);
}

module.exports = { run };
