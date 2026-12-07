const test = require('node:test');
const assert = require('node:assert');
const { findHiddenBadLink, resolveChain, isShortener, hostOf, isPrivateAddress } = require('../src/utils/linkResolver');
const config = require('../src/config');

// La détection appliquée aux liens en clair, identique à celle du filtre.
const detect = (text) => {
  const found = config.linkFilter.patterns.find(p => p.regex.test(text));
  return found ? found.label : null;
};

/** Faux serveur : une table url -> url suivante. */
function fakeFetch(redirects) {
  return async (url) => ({
    headers: { get: (h) => (h.toLowerCase() === 'location' ? (redirects[url] || null) : null) },
  });
}

// Faux DNS : tout resout vers une adresse publique, sauf ce qu'on veut interdire.
const fakeLookup = async () => [{ address: '93.184.216.34' }];

/** Options de test : faux reseau de bout en bout, aucune requete reelle. */
function opts(redirects, extra = {}) {
  return { fetchImpl: fakeFetch(redirects), lookupImpl: fakeLookup, ...extra };
}

test('reconnaît les raccourcisseurs', () => {
  assert.ok(isShortener('https://bit.ly/a1b2c3'));
  assert.ok(isShortener('https://www.tinyurl.com/x'));
  assert.ok(!isShortener('https://github.com/a/b'));
  assert.ok(!isShortener('https://notbit.ly.example.com/x'));
});

test('déroule une chaîne de redirections', async () => {
  const chain = await resolveChain('https://bit.ly/a', opts({
    'https://bit.ly/a': 'https://cutt.ly/b',
    'https://cutt.ly/b': 'https://discord-nitro-gift.ru/claim',
  }));
  assert.deepStrictEqual(chain, [
    'https://bit.ly/a',
    'https://cutt.ly/b',
    'https://discord-nitro-gift.ru/claim',
  ]);
});

test('attrape un domaine interdit cache derrière un raccourcisseur', async () => {
  const hit = await findHiddenBadLink(
    'cadeau gratuit ici https://bit.ly/free-nitro vite',
    detect,
    opts({ 'https://bit.ly/free-nitro': 'https://discord-nitro-gift.ru/claim' }),
  );
  assert.ok(hit, 'la destination interdite doit être détectée');
  assert.strictEqual(hit.finalHost, 'discord-nitro-gift.ru');
  assert.strictEqual(hit.label, 'Domaine suspect');
});

test('attrape une invitation Discord masquée', async () => {
  const hit = await findHiddenBadLink(
    'rejoins https://tinyurl.com/xyz',
    detect,
    opts({ 'https://tinyurl.com/xyz': 'https://discord.gg/abcdef' }),
  );
  assert.ok(hit);
  assert.strictEqual(hit.label, 'Invitation Discord');
});

test('laisse passer un raccourcisseur vers une destination saine', async () => {
  const hit = await findHiddenBadLink(
    'regarde https://bit.ly/ok',
    detect,
    opts({ 'https://bit.ly/ok': 'https://github.com/BIGSHOT667' }),
  );
  assert.strictEqual(hit, null);
});

test('ignore les liens qui ne sont pas des raccourcisseurs', async () => {
  let called = false;
  const hit = await findHiddenBadLink(
    'https://github.com/a/b',
    detect,
    { fetchImpl: async () => { called = true; return { headers: { get: () => null } }; }, lookupImpl: fakeLookup },
  );
  assert.strictEqual(hit, null);
  assert.strictEqual(called, false, 'aucune requête ne doit partir pour un lien normal');
});

test('ne tourne pas en rond sur une boucle de redirections', async () => {
  const chain = await resolveChain('https://bit.ly/loop1', opts({
    'https://bit.ly/loop1': 'https://bit.ly/loop2',
    'https://bit.ly/loop2': 'https://bit.ly/loop1',
  }));
  assert.deepStrictEqual(chain, ['https://bit.ly/loop1', 'https://bit.ly/loop2']);
});

test('refuse de suivre une redirection vers une adresse interne', async () => {
  // Un lien raccourci qui pointe vers le réseau privé de l'hébergeur : la chaîne
  // doit s'arrêter avant d'émettre la moindre requête vers cette adresse.
  const lookupImpl = async (host) =>
    (host === 'interne.exemple' ? [{ address: '10.0.0.5' }] : [{ address: '93.184.216.34' }]);
  const chain = await resolveChain('https://bit.ly/interne', {
    fetchImpl: fakeFetch({
      'https://bit.ly/interne': 'http://interne.exemple/admin',
      'http://interne.exemple/admin': 'http://interne.exemple/secret',
    }),
    lookupImpl,
  });
  assert.deepStrictEqual(chain, ['https://bit.ly/interne', 'http://interne.exemple/admin']);
});

test('reconnaît les adresses internes', () => {
  for (const ip of ['127.0.0.1', '10.0.0.5', '192.168.1.1', '172.16.0.1', '169.254.1.1', '::1', 'fd00::1']) {
    assert.ok(isPrivateAddress(ip), ip + ' doit être refusée');
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700::1111']) {
    assert.ok(!isPrivateAddress(ip), ip + ' doit être autorisée');
  }
});

test('hostOf retire le www et la casse', () => {
  assert.strictEqual(hostOf('https://WWW.Example.COM/a'), 'example.com');
  assert.strictEqual(hostOf('pas une url'), null);
});
