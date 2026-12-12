const crypto = require('node:crypto');

function run(_input, curve = 'x25519') {
  return crypto.generateKeyPairSync(curve);
}

module.exports = { run };
