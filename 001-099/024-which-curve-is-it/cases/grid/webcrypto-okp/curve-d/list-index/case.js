const crypto = require('node:crypto');

const CURVES = ['X25519', 'X448', 'Ed25519', 'Ed448'];

async function run() {
  return crypto.webcrypto.subtle.generateKey({ name: CURVES[3] }, true, ['sign', 'verify']);
}

module.exports = { run };
