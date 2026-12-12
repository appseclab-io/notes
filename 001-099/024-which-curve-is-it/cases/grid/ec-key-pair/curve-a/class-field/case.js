const crypto = require('node:crypto');

class Settings {
  constructor() {
    this.curve = 'prime256v1';
  }
}

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: new Settings().curve });
}

module.exports = { run };
