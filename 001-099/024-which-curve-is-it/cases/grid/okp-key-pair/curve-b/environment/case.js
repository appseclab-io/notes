const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync(process.env.CURVE_NAME || 'x448');
}

module.exports = { run };
