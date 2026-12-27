const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The name in a template literal, with the level as a number.
function run() {
  const level = 192;
  return generateKeyPairSync(`slh-dsa-shake-${level}f`);
}

module.exports = { run };
