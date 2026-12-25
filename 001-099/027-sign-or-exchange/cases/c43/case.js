const crypto = require('node:crypto');

async function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}

module.exports = { run };
