// Request ids only correlate a request with its reply on this page; they are not secrets. They still come from the
// platform CSPRNG so that no Math.random value is used for an identifier (code scanning js/insecure-randomness).
// crypto.randomUUID needs a secure context (https/localhost); getRandomValues also works over plain http.

/** @param {string} prefix */
export function newRequestId(prefix) {
  const c = globalThis.crypto;
  if (typeof c?.randomUUID === "function") return c.randomUUID();
  const b = new Uint32Array(3);
  c.getRandomValues(b);
  return `${prefix}-${Date.now().toString(36)}-${b[0].toString(36)}${b[1].toString(36)}${b[2].toString(36)}`;
}
