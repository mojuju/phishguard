/*
 * PhishGuard engine - text preprocessing.
 * Must produce exactly the same tokens as phishguard/text.py, because the
 * model was trained on those tokens (checked by tests/test_extension_engine.py).
 *
 * Python's re is Unicode-aware (\w, \d, \b match Arabic letters and digits too),
 * so the patterns below use explicit Unicode classes instead of JS's ASCII \w \d \b.
 */
(function (root) {
  "use strict";
  const PG = (root.PGEngine = root.PGEngine || {});

  const W = "[\\p{L}\\p{N}_]";            // Python \w
  const B_START = `(?<!${W})(?=${W})`;     // Python \b before a word character
  const B_END = `(?<=${W})(?!${W})`;       // Python \b after a word character

  const URL_RE = /https?:\/\/\S+|www\.\S+/giu;
  const EMAIL_RE = new RegExp(`${B_START}[\\p{L}\\p{N}_.+-]+@[\\p{L}\\p{N}_-]+\\.[\\p{L}\\p{N}_.]+${B_END}`, "gu");
  const NUMBER_RE = new RegExp(`${B_START}\\p{Nd}+(?:[.,]\\p{Nd}+)*${B_END}`, "gu");
  const MONEY_RE = /[$€£]\s?\p{Nd}/gu;
  const TOKEN_RE = /[a-z][a-z0-9']+/g;

  const STOP_WORDS = new Set(`
a about above after again all am an and any are as at be because been before being below
between both but by can could did do does doing down during each few for from further had has
have having he her here hers herself him himself his how i if in into is it its itself just me
more most my myself no nor not now of off on once only or other our ours ourselves out over own
same she should so some such than that the their theirs them themselves then there these they
this those through to too under until up very was we were what when where which while who whom
why will with would you your yours yourself yourselves`.split(/\s+/).filter(Boolean));

  const MAX_TOKENS_PER_EMAIL = 3000;

  function normalize(text) {
    return String(text)
      .toLowerCase()
      .replace(URL_RE, " urltoken ")
      .replace(EMAIL_RE, " emailtoken ")
      .replace(MONEY_RE, " moneytoken ")
      .replace(NUMBER_RE, " numtoken ");
  }

  function tokenize(text) {
    const words = (normalize(text).match(TOKEN_RE) || []).filter((w) => !STOP_WORDS.has(w)).slice(0, MAX_TOKENS_PER_EMAIL);
    const bigrams = [];
    for (let i = 0; i + 1 < words.length; i++) bigrams.push(words[i] + " " + words[i + 1]);
    return words.concat(bigrams);
  }

  /** Whole-word search, like re.search(r"\bTERM\b", text) in Python. */
  function wordRegex(term) {
    const esc = term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const start = /^[\p{L}\p{N}_]/u.test(term) ? B_START : `(?<=${W})(?!${W})|(?<!${W})(?=${W})`;
    const end = /[\p{L}\p{N}_]$/u.test(term) ? B_END : `(?<=${W})(?!${W})|(?<!${W})(?=${W})`;
    return new RegExp(`(?:${start})${esc}(?:${end})`, "u");
  }

  PG.text = { normalize, tokenize, wordRegex, W, B_START, B_END };
})(typeof self !== "undefined" ? self : globalThis);
