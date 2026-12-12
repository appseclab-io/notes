const crypto = require('node:crypto');

function run() {
  return crypto.createECDH(' secp384r1 '.trim());
}

module.exports = { run };
