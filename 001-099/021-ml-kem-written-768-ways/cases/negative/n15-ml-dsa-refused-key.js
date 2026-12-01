const crypto = require('node:crypto');

// Refuses a key of the lowest level before checking the signature.
function run({ data, dsaPublicKey, dsaSignature }) {
  if (dsaPublicKey.asymmetricKeyType === 'ml-dsa-44') throw new Error('refused');
  return crypto.verify(null, data, dsaPublicKey, dsaSignature);
}

module.exports = { run };
