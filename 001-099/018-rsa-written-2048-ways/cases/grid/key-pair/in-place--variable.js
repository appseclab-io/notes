// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. The name in a variable set on another line.
function run() {
  let type;
  type = 'rsa';
  return require('node:crypto').generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };
