const subtle = crypto.subtle;

// Sign with RSA through WebCrypto: RSA-PSS. subtle of the global kept in a constant. The name in a variable set on another line.
function run({ signingKey, data }) {
  let name;
  name = 'RSA-PSS';
  return subtle.sign({ name: name, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
