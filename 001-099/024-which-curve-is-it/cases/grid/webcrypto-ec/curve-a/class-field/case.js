const crypto = require('node:crypto');

class Settings {
  constructor() {
    this.curve = 'P-256';
  }
}

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: new Settings().curve }, true, ['sign', 'verify']);
}

module.exports = { run };
