const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync(process.env.CURVE_NAME || 'ed448');
}

module.exports = { run };
