const crypto = require('node:crypto');

class Settings {
  constructor() {
    this.curve = 'prime256v1';
  }
}

function run() {
  return crypto.createECDH(new Settings().curve);
}

module.exports = { run };
