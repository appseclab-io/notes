const crypto = require('node:crypto');

async function run() {
  return ['ECDH-ES', 'X25519', 'ecdsa-sha2-nistp256'].join(',');
}

module.exports = { run };
