const subtle = crypto.subtle;

// Sign with RSA through WebCrypto: RSA-PSS. subtle of the global kept in a constant. The object in a parameter with a default value.
function run({ signingKey, data }, algorithm = { name: 'RSA-PSS', saltLength: 32 }) {
  return subtle.sign(algorithm, signingKey, data);
}

module.exports = { run };
