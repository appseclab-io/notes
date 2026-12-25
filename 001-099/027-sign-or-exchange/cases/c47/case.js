const crypto = require('node:crypto');

async function run() {
  return { alg: 'ES256', crv: 'P-256', use: 'sig' };
}

module.exports = { run };
