const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync(process.env.CURVE_NAME || 'ed25519');
}

module.exports = { run };
