const crypto = require('node:crypto');

function run(_input, curve = 'secp256k1') {
  return crypto.createECDH(curve);
}

module.exports = { run };
