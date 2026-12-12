const crypto = require('node:crypto');

function run(_input, curve = 'secp521r1') {
  return crypto.createECDH(curve);
}

module.exports = { run };
