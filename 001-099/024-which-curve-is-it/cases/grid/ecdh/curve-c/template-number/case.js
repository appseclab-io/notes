const crypto = require('node:crypto');

function run() {
  const size = 521;
  return crypto.createECDH(`secp${size}r1`);
}

module.exports = { run };
