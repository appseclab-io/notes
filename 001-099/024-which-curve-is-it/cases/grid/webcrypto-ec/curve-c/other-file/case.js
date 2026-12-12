const crypto = require('node:crypto');
const settings = require('./settings.js');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: settings.curve }, true, ['sign', 'verify']);
}

module.exports = { run };
