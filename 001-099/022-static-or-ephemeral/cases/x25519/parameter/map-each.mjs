async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

const keys = new Map();

async function keyFor(name, keyBytes) {
  if (!keys.has(name)) {
    keys.set(name, await crypto.subtle.importKey('pkcs8', keyBytes, { name: 'X25519' }, true, ['deriveBits']));
  }
  return keys.get(name);
}

export async function main(messages, supply) {
  for (const [index, peer] of messages.entries()) {
    await agree(await keyFor(`peer-${index}`, supply()), peer);
  }
}
