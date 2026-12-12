const crypto = require('node:crypto');

class Settings {
  constructor() {
    this.curve = 'secp256k1';
  }
}

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: new Settings().curve });
}

module.exports = { run };
