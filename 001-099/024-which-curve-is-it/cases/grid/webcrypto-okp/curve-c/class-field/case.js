const crypto = require('node:crypto');

class Settings {
  constructor() {
    this.curve = 'Ed25519';
  }
}

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: new Settings().curve }, true, ['sign', 'verify']);
}

module.exports = { run };
