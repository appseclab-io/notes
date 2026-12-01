async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

async function makeUser(keyBytes) {
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
  return (message) => seal(key, message);
}

export async function main(messages, supply) {
  for (const message of messages) {
    const useKey = await makeUser(supply());
    await useKey(message);
  }
}
