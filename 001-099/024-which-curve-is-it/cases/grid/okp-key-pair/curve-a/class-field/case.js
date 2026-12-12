const crypto = require('node:crypto');

class Settings {
  constructor() {
    this.curve = 'x25519';
  }
}

function run() {
  return crypto.generateKeyPairSync(new Settings().curve);
}

module.exports = { run };
