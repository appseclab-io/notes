const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The name in a variable set on another line.
function run() {
  let type;
  type = 'slh-dsa-shake-128s';
  return generateKeyPairSync(type);
}

module.exports = { run };
