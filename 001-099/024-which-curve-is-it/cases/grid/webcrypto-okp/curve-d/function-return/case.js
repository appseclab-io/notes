const crypto = require('node:crypto');

function curveName() {
  return 'Ed448';
}

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: curveName() }, true, ['sign', 'verify']);
}

module.exports = { run };
