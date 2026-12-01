let kept;

export function keep(key) {
  kept = key;
}

export async function sealWithKept(message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, kept, message);
}
