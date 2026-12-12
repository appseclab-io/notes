const crypto = require('node:crypto');
const settings = require('./settings.json');

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: settings.curve }, true, ['sign', 'verify']);
}

module.exports = { run };
