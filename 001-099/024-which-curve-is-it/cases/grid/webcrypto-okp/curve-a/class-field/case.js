const crypto = require('node:crypto');

class Settings {
  constructor() {
    this.curve = 'X25519';
  }
}

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: new Settings().curve }, true, ['deriveBits']);
}

module.exports = { run };
