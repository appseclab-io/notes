const crypto = require('node:crypto');

// 18. Wrapping an AES key with RSA-OAEP through WebCrypto
async function wrapDataKey(spki) {
  const wrappingKey = await crypto.subtle.importKey('spki', spki, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['wrapKey']);
  const dataKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const wrapped = await crypto.subtle.wrapKey('raw', dataKey, wrappingKey, { name: 'RSA-OAEP' });
  return { dataKey, wrapped };
}

module.exports = { wrapDataKey };
