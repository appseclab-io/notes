const crypto = require('node:crypto');

function run(_input, fallback) {
  return crypto.generateKeyPairSync(fallback ? 'ed448' : 'ed25519');
}

module.exports = { run };
