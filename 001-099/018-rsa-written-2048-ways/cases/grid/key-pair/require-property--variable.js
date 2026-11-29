const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function as a property of the require call. The name in a variable set on another line.
function run() {
  let type;
  type = 'rsa';
  return generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };
