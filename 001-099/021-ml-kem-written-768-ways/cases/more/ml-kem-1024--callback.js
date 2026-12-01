const crypto = require('node:crypto');

// Make an ML-KEM key pair. The asynchronous call, with a callback.
function run() {
  return new Promise((resolve, reject) => {
    crypto.generateKeyPair('ml-kem-1024', (error, publicKey, privateKey) => {
      if (error) reject(error);
      else resolve({ publicKey, privateKey });
    });
  });
}

module.exports = { run };
