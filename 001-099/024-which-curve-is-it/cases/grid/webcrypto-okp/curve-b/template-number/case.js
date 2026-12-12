const crypto = require('node:crypto');

async function run() {
  const size = 448;
  return crypto.webcrypto.subtle.generateKey({ name: `X${size}` }, true, ['deriveBits']);
}

module.exports = { run };
