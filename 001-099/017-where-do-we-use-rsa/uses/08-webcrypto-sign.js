const crypto = require('node:crypto');

// 08. A signature through WebCrypto: RSASSA-PKCS1-v1_5, the key imported from PKCS #8
async function signDocument(pkcs8, document) {
  const key = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  return crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, key, document);
}

module.exports = { signDocument };
