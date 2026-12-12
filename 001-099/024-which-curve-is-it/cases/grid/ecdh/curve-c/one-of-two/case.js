const crypto = require('node:crypto');

function run(_input, fallback) {
  return crypto.createECDH(fallback ? 'secp256k1' : 'secp521r1');
}

module.exports = { run };
