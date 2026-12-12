const crypto = require('node:crypto');

function run() {
  return crypto.createECDH('secp' + '256k1');
}

module.exports = { run };
