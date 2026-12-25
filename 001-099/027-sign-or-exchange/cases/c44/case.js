const crypto = require('node:crypto');

async function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
}

module.exports = { run };
