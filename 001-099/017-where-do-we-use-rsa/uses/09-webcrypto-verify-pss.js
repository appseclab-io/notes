const crypto = require('node:crypto');

// 09. Checking a PSS signature through WebCrypto, with the signer's public key
async function documentIsSigned(spki, document, signature) {
  const key = await crypto.subtle.importKey('spki', spki, { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['verify']);
  return crypto.subtle.verify({ name: 'RSA-PSS', saltLength: 32 }, key, signature, document);
}

module.exports = { documentIsSigned };
