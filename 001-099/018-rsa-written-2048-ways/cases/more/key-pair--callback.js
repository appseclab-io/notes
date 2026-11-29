const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The asynchronous call, with a callback.
function run() {
  return new Promise((resolve, reject) => {
    crypto.generateKeyPair('rsa', { modulusLength: 3072 }, (error, publicKey, privateKey) => {
      if (error) reject(error);
      else resolve({ publicKey, privateKey });
    });
  });
}

module.exports = { run };
