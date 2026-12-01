const { privateKey: moduleKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

const keys = new Map();

async function keyFor(name) {
  if (!keys.has(name)) {
    keys.set(name, moduleKey);
  }
  return keys.get(name);
}

export async function main(messages) {
  for (const [index, peer] of messages.entries()) {
    await agree(await keyFor(`peer-${index}`), peer);
  }
}
