const crypto = require('node:crypto');

function run() {
  return crypto.createECDH('secp256k1');
}

module.exports = { run };
