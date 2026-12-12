const crypto = require('node:crypto');

function run() {
  return crypto.createECDH(' secp521r1 '.trim());
}

module.exports = { run };
