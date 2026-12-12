const crypto = require('node:crypto');

function run(_input, fallback) {
  return crypto.generateKeyPairSync(fallback ? 'x448' : 'x25519');
}

module.exports = { run };
