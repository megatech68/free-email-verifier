// Website version: replaces Chrome extension storage with the browser's localStorage.
window.IS_WEB = true;
(function () {
  const area = (prefix) => ({
    get: async (keys) => {
      const out = {}; const list = keys == null ? [] : Array.isArray(keys) ? keys : typeof keys === "string" ? [keys] : Object.keys(keys);
      for (const k of list) { try { const v = localStorage.getItem(prefix + k); if (v != null) out[k] = JSON.parse(v); } catch {} }
      return out;
    },
    set: async (obj) => { for (const [k, v] of Object.entries(obj)) { try { localStorage.setItem(prefix + k, JSON.stringify(v)); } catch {} } },
  });
  window.chrome = { storage: { sync: area("ev_"), local: area("ev_") }, runtime: {} };
})();
