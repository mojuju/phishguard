/*
 * Runs in Gmail's own page context (not the extension's isolated world) for one job:
 * Gmail keeps the account key ("ik") that its "Show original" links need in window.GLOBALS[9].
 * Extension content scripts can't see page variables, so this copies the key to a DOM attribute.
 * It reads nothing else and sends nothing anywhere.
 */
(() => {
  const publish = () => {
    try {
      const g = window.GLOBALS;
      const ik = Array.isArray(g) ? g[9] : null;
      if (typeof ik === "string" && /^[0-9a-f]{6,16}$/.test(ik)) {
        document.documentElement.setAttribute("data-phishguard-ik", ik);
        return true;
      }
    } catch (e) { /* ignore */ }
    return false;
  };
  if (!publish()) {
    let tries = 0;
    const timer = setInterval(() => { if (publish() || ++tries > 60) clearInterval(timer); }, 1000);
  }
})();
