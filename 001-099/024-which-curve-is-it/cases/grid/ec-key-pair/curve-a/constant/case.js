const crypto = require('node:crypto');

const CURVE = 'prime256v1';

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: CURVE });
}

module.exports = { run };
