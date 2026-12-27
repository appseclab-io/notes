const crypto = require('node:crypto');

// Refuses a key of category 1 before checking the signature.
function run({ data, slhPublicKey, slhSignature }) {
  if (/-128[sf]$/.test(slhPublicKey.asymmetricKeyType)) return 'refused';
  return crypto.verify(null, data, slhPublicKey, slhSignature);
}

module.exports = { run };
