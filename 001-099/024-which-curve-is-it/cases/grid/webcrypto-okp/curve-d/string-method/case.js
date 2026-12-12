const crypto = require('node:crypto');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: ' Ed448 '.trim() }, true, ['sign', 'verify']);
}

module.exports = { run };
