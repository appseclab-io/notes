const crypto = require('node:crypto');

function run(_input, curve = 'secp384r1') {
  return crypto.createECDH(curve);
}

module.exports = { run };
