const crypto = require('node:crypto');

function run() {
  let curve;
  curve = 'prime256v1';
  return crypto.createECDH(curve);
}

module.exports = { run };
