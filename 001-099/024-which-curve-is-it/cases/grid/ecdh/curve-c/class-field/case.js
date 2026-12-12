const crypto = require('node:crypto');

class Settings {
  constructor() {
    this.curve = 'secp521r1';
  }
}

function run() {
  return crypto.createECDH(new Settings().curve);
}

module.exports = { run };
