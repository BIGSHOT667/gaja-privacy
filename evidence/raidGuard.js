const crypto = require('crypto');
const config = require('../config');

// Détection de raids et de spam coordonné.
//
// La différence avec un filtre classique : aucune de ces trois détections ne peut être
// faite en regardant un message isolément. Il faut corréler plusieurs messages entre
// eux — publiés par des membres différents, dans des salons différents, à quelques
// secondes d'intervalle — pour voir le motif. C'est ce qui la distingue d'une règle
// par mot-clé, qui juge chaque message séparément et ne voit jamais la vague.
//
// Rien n'est conserve : on ne garde en mémoire que l'empreinte du message (un hachage
// non réversible du texte normalisé), l'identifiant de son auteur, celui du salon et
// l'horodatage. Le texte lui-même n'est jamais stocké, et les empreintes sont effacées
// au bout de quelques secondes.

const ZERO_WIDTH = /[​-‍⁠﻿]/g;

// Caractères visuellement identiques utilisés pour contourner les listes de mots.
const CONFUSABLES = new Map(Object.entries({
  а: 'a', в: 'b', с: 'c', е: 'e', н: 'h', к: 'k', м: 'm', о: 'o', р: 'p', т: 't', у: 'y', х: 'x',
  α: 'a', β: 'b', ε: 'e', ι: 'i', κ: 'k', ο: 'o', ρ: 'p', τ: 't', υ: 'u', χ: 'x',
  0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', 8: 'b', '@': 'a', $: 's',
}));

// « ! » et « | » ne remplacent un « i » qu'au milieu d'un mot : ailleurs ce n'est que
// de la ponctuation, et la traiter comme une lettre ferait diverger « Nitro!!! » de
// « Nitro ».
const INNER_I = /(?<=[\p{L}\p{N}])[!|](?=[\p{L}\p{N}])/gu;

/**
 * Ramène un message à sa forme canonique, de sorte que « 𝖋𝖗𝖊𝖊 𝖓𝖎𝖙𝖗𝖔 »,
 * « F R E E N1TR0 » et « freee nitro!!! » produisent la même empreinte.
 */
function normalize(content) {
  const folded = content
    .normalize('NFKD')
    .replace(/\p{Diacritic}/gu, '')
    .replace(ZERO_WIDTH, '')
    .toLowerCase()
    .replace(INNER_I, 'i');

  let out = '';
  for (const ch of folded) {
    const mapped = CONFUSABLES.get(ch) ?? ch;
    if (mapped >= 'a' && mapped <= 'z') out += mapped;
    else if (mapped >= '0' && mapped <= '9') out += mapped;
  }

  // « helloooo » et « hello » deviennent la même chose : l'allongement de lettres est
  // la variation la moins coûteuse pour un spammeur, donc la première à neutraliser.
  return out.replace(/(.)\1{1,}/g, '$1');
}

function fingerprint(content) {
  const canonical = normalize(content);
  if (canonical.length < config.raidGuard.minLength) return null;
  return crypto.createHash('sha1').update(canonical).digest('hex').slice(0, 16);
}

function createRaidGuard({ now = Date.now } = {}) {
  // empreinte -> occurrences récentes [{ userId, channelId, messageId, at }]
  const recent = new Map();
  let detections = 0;

  function prune(at) {
    const cutoff = at - config.raidGuard.windowMs;
    for (const [fp, hits] of recent) {
      const kept = hits.filter(h => h.at > cutoff);
      if (kept.length) recent.set(fp, kept);
      else recent.delete(fp);
    }
  }

  /**
   * Enregistre un message et renvoie un verdict si un motif est reconnu, sinon null.
   * Le verdict decrit QUI est implique, ce qui permet d'agir sur toute la vague et
   * pas seulement sur le dernier message arrive.
   */
  function inspect({ userId, channelId, messageId, content }) {
    const cfg = config.raidGuard;
    if (!cfg.enabled) return null;

    const fp = fingerprint(content);
    if (!fp) return null;

    const at = now();
    prune(at);

    const hits = recent.get(fp) ?? [];
    hits.push({ userId, channelId, messageId, at });
    recent.set(fp, hits);

    // Garde-fou mémoire : au-delà du plafond, on oublie les empreintes les plus
    // anciennes plutôt que de laisser la table grandir sans fin.
    if (recent.size > cfg.maxFingerprints) {
      const oldest = [...recent.entries()].sort((a, b) => a[1][0].at - b[1][0].at);
      for (let i = 0; i < oldest.length - cfg.maxFingerprints; i++) recent.delete(oldest[i][0]);
    }

    const distinctUsers = new Set(hits.map(h => h.userId));
    const ownHits = hits.filter(h => h.userId === userId);
    const ownChannels = new Set(ownHits.map(h => h.channelId));

    // 1. Raid coordonné — le même message venant de plusieurs comptes différents.
    //    Invisible pour une règle par message : chaque message, pris seul, est banal.
    if (distinctUsers.size >= cfg.raid.distinctUsers) {
      detections++;
      recent.delete(fp); // évite de redéclencher sur chaque message suivant de la vague
      return {
        kind: 'raid',
        label: 'Raid coordonné',
        detail: `Message identique publié par ${distinctUsers.size} comptes différents en moins de ${Math.round(cfg.windowMs / 1000)} s.`,
        hits,
        actors: [...distinctUsers],
      };
    }

    // 2. Spam multi-salons — un membre qui diffuse le même message partout.
    if (ownChannels.size >= cfg.crossChannel.channels) {
      detections++;
      recent.delete(fp);
      return {
        kind: 'crosspost',
        label: 'Spam multi-salons',
        detail: `Message identique publié dans ${ownChannels.size} salons en moins de ${Math.round(cfg.windowMs / 1000)} s.`,
        hits: ownHits,
        actors: [userId],
      };
    }

    // 3. Répétition — le même message martelé dans un même salon.
    if (ownHits.length >= cfg.repeat.count) {
      detections++;
      recent.delete(fp);
      return {
        kind: 'repeat',
        label: 'Répétition en rafale',
        detail: `Message identique répété ${ownHits.length} fois en moins de ${Math.round(cfg.windowMs / 1000)} s.`,
        hits: ownHits,
        actors: [userId],
      };
    }

    return null;
  }

  return {
    inspect,
    stats: () => ({ tracked: recent.size, detections }),
  };
}

const raidGuard = createRaidGuard();

module.exports = { normalize, fingerprint, createRaidGuard, raidGuard };
