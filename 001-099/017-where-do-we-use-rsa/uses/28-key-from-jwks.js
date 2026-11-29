const crypto = require('node:crypto');

// 28. A partner's public key, taken from the key set (JWKS) they publish
function partnerKey(jwks, keyId) {
  const jwk = jwks.keys.find((key) => key.kid === keyId);
  return crypto.createPublicKey({ key: jwk, format: 'jwk' });
}

module.exports = { partnerKey };
