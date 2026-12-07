const dns = require('dns').promises;
const net = require('net');
const config = require('../config');

// Résolution des liens raccourcis.
//
// Une liste de domaines interdits est contournée par n'importe quel raccourcisseur :
// bit.ly est un domaine parfaitement légitime, et le texte du message ne dit rien de
// la page d'arrivée. Pour savoir où il mène, il faut faire la requête HTTP et suivre
// les redirections — ce qu'aucun moteur de correspondance de texte ne peut faire.
//
// On lit donc le message au moment où il est publié, on extrait ses liens, et pour
// chaque raccourcisseur connu on déroule la chaîne de redirections jusqu'à la vraie
// destination, que l'on juge alors avec les mêmes règles que les liens en clair.

const URL_RE = /https?:\/\/[^\s<>()"'`]+/gi;

// Petit cache : un lien de campagne est souvent posté par plusieurs comptes d'affilée,
// et une vague de spam réutilise le même code court. Inutile de refaire la requête.
const cache = new Map();

function cacheGet(url) {
  const hit = cache.get(url);
  if (!hit) return null;
  if (Date.now() - hit.at > config.linkResolver.cacheTtlMs) { cache.delete(url); return null; }
  return hit.value;
}

function cacheSet(url, value) {
  if (cache.size >= config.linkResolver.cacheMax) {
    // Purge la moitié la plus ancienne plutôt que de laisser la table croître.
    const sorted = [...cache.entries()].sort((a, b) => a[1].at - b[1].at);
    for (let i = 0; i < Math.floor(sorted.length / 2); i++) cache.delete(sorted[i][0]);
  }
  cache.set(url, { at: Date.now(), value });
}

function hostOf(url) {
  try { return new URL(url).hostname.toLowerCase().replace(/^www\./, ''); } catch { return null; }
}

function isShortener(url) {
  const host = hostOf(url);
  if (!host) return false;
  return config.linkResolver.shorteners.some(s => host === s || host.endsWith('.' + s));
}

/**
 * Refuse les adresses internes. Un lien peut rediriger vers 127.0.0.1 ou vers une IP
 * du réseau privé de l'hébergeur : suivre ça aveuglément transformerait le bot en
 * relais vers des services qui ne sont pas exposés sur Internet.
 */
function isPrivateAddress(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0
      || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && b === 168)
      || (a === 169 && b === 254)
      || (a === 100 && b >= 64 && b <= 127);
  }
  const low = ip.toLowerCase();
  return low === '::1' || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80');
}

async function isSafeToFetch(url, lookupImpl = dns.lookup) {
  let parsed;
  try { parsed = new URL(url); } catch { return false; }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
  try {
    const records = await lookupImpl(parsed.hostname, { all: true });
    if (!records.length) return false;
    return !records.some(r => isPrivateAddress(r.address));
  } catch {
    return false;
  }
}

/**
 * Déroule la chaîne de redirections et renvoie toutes les étapes, destination finale
 * comprise. On ne télécharge jamais la page : une requête HEAD suffit, et on lit
 * seulement l'en-tête Location.
 */
async function resolveChain(url, { fetchImpl = globalThis.fetch, lookupImpl = dns.lookup } = {}) {
  const cfg = config.linkResolver;
  const cached = cacheGet(url);
  if (cached) return cached;

  const chain = [url];
  let current = url;

  for (let hop = 0; hop < cfg.maxHops; hop++) {
    if (!(await isSafeToFetch(current, lookupImpl))) break;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), cfg.timeoutMs);
    let res;
    try {
      res = await fetchImpl(current, {
        method: 'HEAD',
        redirect: 'manual',
        signal: controller.signal,
        headers: { 'User-Agent': cfg.userAgent },
      });
    } catch {
      break; // hors ligne, DNS mort, délai dépassé : on s'arrête sur ce qu'on a
    } finally {
      clearTimeout(timer);
    }

    const location = res.headers?.get?.('location');
    if (!location) break;

    let next;
    try { next = new URL(location, current).toString(); } catch { break; }
    if (chain.includes(next)) break;   // boucle de redirections
    chain.push(next);
    current = next;
  }

  cacheSet(url, chain);
  return chain;
}

/**
 * Cherche dans un message un lien raccourci dont la destination est interdite.
 * Renvoie { shortUrl, finalUrl, finalHost, label } ou null.
 *
 * `detect` est la détection appliquée aux liens en clair : la destination est jugée
 * exactement comme si elle avait été écrite directement dans le message.
 */
async function findHiddenBadLink(content, detect, opts = {}) {
  if (!config.linkResolver.enabled || !content) return null;

  const urls = [...new Set(String(content).match(URL_RE) || [])]
    .filter(isShortener)
    .slice(0, config.linkResolver.maxLinksPerMessage);

  for (const short of urls) {
    const chain = await resolveChain(short, opts);
    for (const step of chain.slice(1)) {
      const label = detect(step);
      if (label) {
        return { shortUrl: short, finalUrl: step, finalHost: hostOf(step), label };
      }
    }
  }
  return null;
}

module.exports = { findHiddenBadLink, resolveChain, isShortener, hostOf, isPrivateAddress };
