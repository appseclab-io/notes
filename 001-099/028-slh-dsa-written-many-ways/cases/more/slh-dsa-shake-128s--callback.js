const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The asynchronous call, with a callback.
function run() {
  return new Promise((resolve, reject) => {
    crypto.generateKeyPair('slh-dsa-shake-128s', (error, publicKey, privateKey) => {
      if (error) reject(error);
      else resolve({ publicKey, privateKey });
    });
  });
}

module.exports = { run };
