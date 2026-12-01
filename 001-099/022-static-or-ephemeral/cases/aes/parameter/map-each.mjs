async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

const keys = new Map();
let sent = 0;

async function keyFor(name, keyBytes) {
  if (!keys.has(name)) {
    keys.set(name, await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']));
  }
  return keys.get(name);
}

export async function main(messages, supply) {
  for (const message of messages) {
    sent += 1;
    await seal(await keyFor(`message-${sent}`, supply()), message);
  }
}
