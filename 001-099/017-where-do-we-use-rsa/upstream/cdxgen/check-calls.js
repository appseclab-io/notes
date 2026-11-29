// Runs every file of encryption/ and signature/ once and checks, with code of our
// own, what each call does: which padding, which digest, and whether the call
// accepts a key that is not RSA. Keys are made here and never written to disk.
//
// Run it from this folder: node check-calls.js
const crypto = require('node:crypto');

const { RSA_NO_PADDING, RSA_PKCS1_PADDING, RSA_PKCS1_OAEP_PADDING, RSA_PKCS1_PSS_PADDING } = crypto.constants;
const encryption = (name) => require(`./encryption/${name}.js`);
const signature = (name) => require(`./signature/${name}.js`);

const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const secret = crypto.randomBytes(32);
const data = Buffer.from('a release to sign');

let failed = 0;
function check(file, claim, test) {
  let answer;
  try {
    answer = test() ? 'yes' : 'NO';
  } catch (error) {
    answer = `NO (${error.code || error.message})`;
  }
  if (answer !== 'yes') failed += 1;
  console.log(`${file.padEnd(22)} ${claim}: ${answer}`);
}

// What a call answers to a key that is not RSA: the error, or "accepted".
function refusal(test) {
  try {
    test();
    return 'accepted';
  } catch (error) {
    return error.code || error.message;
  }
}

function opens(sealed, options) {
  try {
    return crypto.privateDecrypt(options, sealed).equals(secret);
  } catch {
    return false;
  }
}

console.log('-- encryption/');
check('a-options.js', 'opens as OAEP with SHA-256', () =>
  opens(encryption('a-options').seal(rsa.publicKey, secret), { key: rsa.privateKey, oaepHash: 'sha256' }));
{
  const sealed = encryption('b-key').seal(rsa.publicKey, secret);
  check('b-key.js', 'opens as OAEP with SHA-1', () =>
    opens(sealed, { key: rsa.privateKey, padding: RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha1' }));
  check('b-key.js', 'does not open as OAEP with SHA-256', () => !opens(sealed, { key: rsa.privateKey, oaepHash: 'sha256' }));
  check('c-decrypt-key.js', 'opens what b sealed', () => encryption('c-decrypt-key').open(rsa.privateKey, sealed).equals(secret));
}
check('d-options-name.js', 'opens as OAEP with SHA-256', () =>
  opens(encryption('d-options-name').seal(rsa.publicKey, secret), { key: rsa.privateKey, oaepHash: 'sha256' }));
for (const name of ['e-own-key', 'f-own-key-options']) {
  const { sealed, privateKey } = encryption(name).sealForNewKey(secret);
  check(`${name}.js`, `opens as OAEP with SHA-1, with a new ${privateKey.asymmetricKeyDetails.modulusLength}-bit key`, () =>
    crypto.privateDecrypt({ key: privateKey, oaepHash: 'sha1' }, sealed).equals(secret));
}
{
  // With no padding the block has the size of the modulus and must be below it.
  const block = Buffer.concat([Buffer.alloc(1), crypto.randomBytes(255)]);
  const raw = encryption('g-no-padding').raw;
  const first = raw(rsa.publicKey, block);
  check('g-no-padding.js', 'the same block gives the same output twice', () => first.equals(raw(rsa.publicKey, block)));
  check('g-no-padding.js', 'opens with no padding', () =>
    crypto.privateDecrypt({ key: rsa.privateKey, padding: RSA_NO_PADDING }, first).equals(block));
  check('g-no-padding.js', 'does not open as OAEP', () => {
    try {
      crypto.privateDecrypt({ key: rsa.privateKey, padding: RSA_PKCS1_OAEP_PADDING }, first);
      return false;
    } catch {
      return true;
    }
  });
  check('a-options.js', 'for comparison, OAEP gives a different output each time', () =>
    !encryption('a-options').seal(rsa.publicKey, secret).equals(encryption('a-options').seal(rsa.publicKey, secret)));
}

console.log('-- signature/');
{
  // The block of a PKCS #1 v1.5 signature with SHA-256: the DigestInfo of RFC 8017, section 9.2.
  const digestInfo = Buffer.concat([
    Buffer.from('3031300d060960864801650304020105000420', 'hex'),
    crypto.createHash('sha256').update(data).digest(),
  ]);
  const signed = signature('a-private-encrypt').signBlock(rsa.privateKey, digestInfo);
  check('a-private-encrypt.js', 'the output verifies as a PKCS #1 v1.5 signature with SHA-256', () =>
    crypto.verify('sha256', data, rsa.publicKey, signed));
  check('a-private-encrypt.js', 'equals what crypto.sign gives for the same data and key', () =>
    signed.equals(crypto.sign('sha256', data, rsa.privateKey)));
  check('b-public-decrypt.js', 'gives the block back from a signature made by crypto.sign', () =>
    signature('b-public-decrypt').openBlock(rsa.publicKey, crypto.sign('sha256', data, rsa.privateKey)).equals(digestInfo));
}
const pss = (key) => ({ key, padding: RSA_PKCS1_PSS_PADDING });
{
  const made = signature('c-sign-own-key').signWithNewKey(data);
  check('c-sign-own-key.js', 'verifies as PKCS #1 v1.5', () => crypto.verify('sha256', data, made.publicKey, made.signature));
  check('c-sign-own-key.js', 'does not verify as PSS', () => !crypto.verify('sha256', data, pss(made.publicKey), made.signature));
}
{
  const made = signature('d-sign-own-key-pss').signWithNewKey(data);
  check('d-sign-own-key-pss.js', 'verifies as PSS', () => crypto.verify('sha256', data, pss(made.publicKey), made.signature));
  check('d-sign-own-key-pss.js', 'does not verify as PKCS #1 v1.5', () => !crypto.verify('sha256', data, made.publicKey, made.signature));
}
{
  const made = signature('e-sign-own-pss-key').signWithNewKey(data);
  check('e-sign-own-pss-key.js', 'verifies with the key alone, of type rsa-pss', () =>
    made.publicKey.asymmetricKeyType === 'rsa-pss' && crypto.verify('sha256', data, made.publicKey, made.signature));
}
{
  const signed = signature('f-sign-pss').sign(rsa.privateKey, data);
  check('f-sign-pss.js', 'does not verify as PKCS #1 v1.5', () => !crypto.verify('sha256', data, rsa.publicKey, signed));
  check('g-verify-pss.js', 'verifies what f signed', () => signature('g-verify-pss').verify(rsa.publicKey, data, signed));
}
check('h-sign-pkcs1.js', 'verifies as PKCS #1 v1.5', () =>
  crypto.verify('sha256', data, rsa.publicKey, signature('h-sign-pkcs1').sign(rsa.privateKey, data)));
{
  const signed = signature('i-createsign-pss').sign(rsa.privateKey, data);
  check('i-createsign-pss.js', 'verifies as PSS', () => crypto.verify('sha256', data, pss(rsa.publicKey), signed));
  check('i-createsign-pss.js', 'does not verify as PKCS #1 v1.5', () => !crypto.verify('sha256', data, rsa.publicKey, signed));
}
check('j-sign-key.js', 'verifies as PKCS #1 v1.5 with an RSA key', () =>
  crypto.verify('sha256', data, rsa.publicKey, signature('j-sign-key').sign(rsa.privateKey, data)));
check('j-sign-key.js', 'the same file signs with an EC key', () =>
  crypto.verify('sha256', data, ec.publicKey, signature('j-sign-key').sign(ec.privateKey, data)));

// Node.js gives these four calls any key. Only a key of type rsa gets through.
console.log('-- the four calls with a key of another type');
const others = {
  'rsa-pss': () => crypto.generateKeyPairSync('rsa-pss', { modulusLength: 2048 }),
  'ec (P-256)': () => ec,
  'ec (SM2)': () => crypto.generateKeyPairSync('ec', { namedCurve: 'SM2' }),
  ed25519: () => crypto.generateKeyPairSync('ed25519'),
  x25519: () => crypto.generateKeyPairSync('x25519'),
  dsa: () => crypto.generateKeyPairSync('dsa', { modulusLength: 2048, divisorLength: 256 }),
  'ml-kem-768': () => crypto.generateKeyPairSync('ml-kem-768'),
  'ml-dsa-65': () => crypto.generateKeyPairSync('ml-dsa-65'),
};
const pairs = Object.entries(others).map(([type, make]) => [type, make()]);
const calls = {
  'publicEncrypt(key, data)': (pair) => crypto.publicEncrypt(pair.publicKey, secret),
  'privateDecrypt(key, data)': (pair) => crypto.privateDecrypt(pair.privateKey, crypto.randomBytes(256)),
  'privateEncrypt(key, data)': (pair) => crypto.privateEncrypt(pair.privateKey, secret),
  'publicDecrypt(key, data)': (pair) => crypto.publicDecrypt(pair.publicKey, crypto.randomBytes(256)),
};
for (const [call, run] of Object.entries(calls)) {
  const accepted = pairs.filter(([, pair]) => refusal(() => run(pair)) === 'accepted').map(([type]) => type);
  check(call, `refuses the ${pairs.length} other key types (${pairs.map(([type]) => type).join(', ')})`, () => accepted.length === 0);
}

// The padding option of a signature is another matter: Node.js takes it with an EC key.
console.log('-- the padding option of crypto.sign with an EC key');
for (const [name, padding] of [['RSA_PKCS1_PSS_PADDING', RSA_PKCS1_PSS_PADDING], ['RSA_PKCS1_PADDING', RSA_PKCS1_PADDING]]) {
  check(`sign('sha256', data, { key, padding: ${name} })`, 'is accepted, and the result verifies as ECDSA', () =>
    crypto.verify('sha256', data, ec.publicKey, crypto.sign('sha256', data, { key: ec.privateKey, padding })));
}

console.log(`-- ${failed === 0 ? 'every check passed' : `${failed} check(s) failed`}`);
process.exitCode = failed === 0 ? 0 : 1;
