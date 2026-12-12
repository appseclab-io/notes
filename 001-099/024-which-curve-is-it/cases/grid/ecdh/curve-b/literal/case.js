const crypto = require('node:crypto');

function run() {
  return crypto.createECDH('secp384r1');
}

module.exports = { run };
