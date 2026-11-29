// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The name in a variable set on another line.
function run({ signingKey, data }) {
  const { subtle } = crypto;
  let name;
  name = 'RSA-PSS';
  return subtle.sign({ name: name, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
