const crypto = require('node:crypto');

function run() {
  return crypto.createECDH('secp' + '521r1');
}

module.exports = { run };
