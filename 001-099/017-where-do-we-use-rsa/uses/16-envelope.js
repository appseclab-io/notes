const crypto = require('node:crypto');

// 16. An envelope: AES-256-GCM encrypts the document, RSA encrypts the AES key
function sealDocument(publicKey, document) {
  const key = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const body = Buffer.concat([cipher.update(document), cipher.final()]);
  const wrappedKey = crypto.publicEncrypt(
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    key,
  );
  return { wrappedKey, iv, tag: cipher.getAuthTag(), body };
}

module.exports = { sealDocument };
