const { privateKey: moduleKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

const keys = new Map();
let sent = 0;

async function keyFor(name) {
  if (!keys.has(name)) {
    keys.set(name, moduleKey);
  }
  return keys.get(name);
}

export async function main(messages) {
  for (const peer of messages) {
    sent += 1;
    await agree(await keyFor(`peer-${sent}`), peer);
  }
}
