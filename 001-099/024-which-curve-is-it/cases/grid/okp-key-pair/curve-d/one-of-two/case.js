const crypto = require('node:crypto');

function run(_input, fallback) {
  return crypto.generateKeyPairSync(fallback ? 'x25519' : 'ed448');
}

module.exports = { run };
