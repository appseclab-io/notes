const crypto = require('node:crypto');

// 17. Encrypting through WebCrypto: RSA-OAEP, the public key imported from SPKI
async function sealForBrowser(spki, secret) {
  const key = await crypto.subtle.importKey('spki', spki, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
  return crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, secret);
}

module.exports = { sealForBrowser };
