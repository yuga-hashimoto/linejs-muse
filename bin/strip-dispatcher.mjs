// LINEJS creates its own undici Agent dispatcher, which bypasses the
// NODE_USE_ENV_PROXY handling of Muse's egress proxy. Direct connections
// from the Muse VM then fail with ERR_SSL_WRONG_VERSION_NUMBER.
// Stripping the dispatcher makes fetch use the default dispatcher, which
// honours the proxy environment. Verified 2026-12-11: QR login session
// creation returns 200 with this preload, fetch failed without it.
const orig = globalThis.fetch;
globalThis.fetch = async (info, init) => {
  if (init && "dispatcher" in init) {
    const { dispatcher, ...rest } = init;
    init = rest;
  }
  return orig(info, init);
};
