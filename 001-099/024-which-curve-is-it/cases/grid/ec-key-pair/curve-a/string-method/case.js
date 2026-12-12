const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: ' prime256v1 '.trim() });
}

module.exports = { run };
