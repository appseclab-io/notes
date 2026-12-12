const crypto = require('node:crypto');

function run(_input, fallback) {
  return crypto.generateKeyPairSync(fallback ? 'ed25519' : 'x448');
}

module.exports = { run };
