const crypto = require('node:crypto');

// 22. A key pair of 4,096 bits, made without blocking
function newRootKeys() {
  return new Promise((resolve, reject) => {
    crypto.generateKeyPair('rsa', { modulusLength: 4096 }, (error, publicKey, privateKey) => {
      if (error) reject(error);
      else resolve({ publicKey, privateKey });
    });
  });
}

module.exports = { newRootKeys };
