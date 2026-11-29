const crypto = require('node:crypto');

// 21. A key pair of 1,024 bits, kept for an old device
function newDeviceKeys() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
}

module.exports = { newDeviceKeys };
