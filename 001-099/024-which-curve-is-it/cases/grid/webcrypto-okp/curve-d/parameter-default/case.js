const crypto = require('node:crypto');

async function run(_input, curve = 'Ed448') {
  return crypto.webcrypto.subtle.generateKey({ name: curve }, true, ['sign', 'verify']);
}

module.exports = { run };
