const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The name as two strings joined with +.
function run() {
  return generateKeyPairSync('slh-dsa-shake-' + '192f');
}

module.exports = { run };
