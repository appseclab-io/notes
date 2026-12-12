const crypto = require('node:crypto');

function run(_input, curve = 'ed25519') {
  return crypto.generateKeyPairSync(curve);
}

module.exports = { run };
