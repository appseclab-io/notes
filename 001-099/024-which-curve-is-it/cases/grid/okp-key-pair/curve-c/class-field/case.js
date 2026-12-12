const crypto = require('node:crypto');

class Settings {
  constructor() {
    this.curve = 'ed25519';
  }
}

function run() {
  return crypto.generateKeyPairSync(new Settings().curve);
}

module.exports = { run };
