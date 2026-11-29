const crypto = require('node:crypto');

// 24. The size taken from the environment, with a default written in the code
function newServiceKeys() {
  const bits = Number(process.env.RSA_KEY_BITS || 2048);
  return crypto.generateKeyPairSync('rsa', { modulusLength: bits });
}

module.exports = { newServiceKeys };
