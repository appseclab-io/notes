const subtle = crypto.subtle;

// Sign with RSA through WebCrypto: RSA-PSS. subtle of the global kept in a constant. The object in a constant of the file.
const RSA_PSS = { name: 'RSA-PSS', saltLength: 32 };

function run({ signingKey, data }) {
  return subtle.sign(RSA_PSS, signingKey, data);
}

module.exports = { run };
