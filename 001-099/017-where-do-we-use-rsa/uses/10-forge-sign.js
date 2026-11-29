const forge = require('node-forge');

// 10. A signature made by a library written in JavaScript. node:crypto is not called
function signManifest(privateKeyPem, manifest) {
  const privateKey = forge.pki.privateKeyFromPem(privateKeyPem);
  const digest = forge.md.sha256.create();
  digest.update(manifest, 'utf8');
  return Buffer.from(privateKey.sign(digest), 'binary');
}

module.exports = { signManifest };
