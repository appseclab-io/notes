const crypto = require('node:crypto');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: 'Ed' + '448' }, true, ['sign', 'verify']);
}

module.exports = { run };
