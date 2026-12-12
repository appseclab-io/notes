const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

function run(input) {
  return crypto.createECDH(input.curve);
}

module.exports = { run };
