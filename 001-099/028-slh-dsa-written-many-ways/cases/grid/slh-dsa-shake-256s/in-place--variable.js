// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name in a variable set on another line.
function run() {
  let type;
  type = 'slh-dsa-shake-256s';
  return require('node:crypto').generateKeyPairSync(type);
}

module.exports = { run };
