const crypto = require('node:crypto');

function run() {
  return crypto.createECDH(process.env.CURVE_NAME || 'secp521r1');
}

module.exports = { run };
