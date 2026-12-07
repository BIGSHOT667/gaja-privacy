const test = require('node:test');
const assert = require('node:assert');
const { normalize, fingerprint, createRaidGuard } = require('../src/utils/raidGuard');

const RAID = 'FREE NITRO ICI discord.gg/scam';

test('les variantes obfusquées produisent la même empreinte', () => {
  const variantes = [
    'FREE NITRO discord.gg/abcd',
    'ｆｒｅｅ　ｎｉｔｒｏ discord.gg/abcd',
    'f r e e   n1tr0  discord.gg/abcd',
    'Freeee   Nítro!!! discord.gg/abcd',
    'FR​EE NITRO discord.gg/abcd',
    'frее nitro discord.gg/abcd', // е cyrillique
  ];
  assert.strictEqual(new Set(variantes.map(fingerprint)).size, 1);
});

test('un message différent a une empreinte différente', () => {
  assert.notStrictEqual(fingerprint('coucou tout le monde ça va'), fingerprint(RAID));
});

test('les messages trop courts sont ignorés', () => {
  assert.strictEqual(fingerprint('ok'), null);
  assert.strictEqual(fingerprint('lol'), null);
});

test('la ponctuation finale ne change pas l’empreinte', () => {
  assert.strictEqual(normalize('free nitro'), normalize('free n!tro'));
  assert.strictEqual(normalize('free nitro'), normalize('free nitro!!!'));
});

test('trois comptes publiant le même message déclenchent un raid', () => {
  let t = 0;
  const guard = createRaidGuard({ now: () => t });
  const send = (userId) => { t += 500; return guard.inspect({ userId, channelId: 'c1', messageId: 'm' + t, content: RAID }); };

  assert.strictEqual(send('u1'), null);
  assert.strictEqual(send('u2'), null);
  const verdict = send('u3');
  assert.strictEqual(verdict.kind, 'raid');
  assert.deepStrictEqual(verdict.actors.sort(), ['u1', 'u2', 'u3']);
  assert.strictEqual(verdict.hits.length, 3, 'toute la vague doit être remontée, pas seulement le dernier message');
});

test('un membre qui poste dans trois salons déclenche un spam multi-salons', () => {
  let t = 0;
  const guard = createRaidGuard({ now: () => t });
  const send = (channelId) => { t += 500; return guard.inspect({ userId: 's', channelId, messageId: 'm' + t, content: 'achetez mes comptes pas chers' }); };

  assert.strictEqual(send('c1'), null);
  assert.strictEqual(send('c2'), null);
  assert.strictEqual(send('c3').kind, 'crosspost');
});

test('cinq répétitions dans un salon déclenchent une rafale', () => {
  let t = 0;
  const guard = createRaidGuard({ now: () => t });
  let verdict = null;
  for (let i = 0; i < 5; i++) {
    t += 500;
    verdict = guard.inspect({ userId: 'r', channelId: 'c1', messageId: 'm' + i, content: 'regardez mon serveur svp' });
  }
  assert.strictEqual(verdict.kind, 'repeat');
});

test('une conversation normale ne déclenche rien', () => {
  let t = 0;
  const guard = createRaidGuard({ now: () => t });
  const messages = ['salut tout le monde ça va ?', 'ouais et toi tranquille', 'moi ça va nickel merci'];
  messages.forEach((content, i) => {
    t += 500;
    assert.strictEqual(guard.inspect({ userId: 'u' + i, channelId: 'c1', messageId: 'm' + i, content }), null);
  });
});

test('deux membres disant la même phrase ne suffisent pas', () => {
  let t = 0;
  const guard = createRaidGuard({ now: () => t });
  ['u1', 'u2'].forEach((userId, i) => {
    t += 500;
    assert.strictEqual(guard.inspect({ userId, channelId: 'c1', messageId: 'm' + i, content: 'bonjour à tous bienvenue' }), null);
  });
});

test('hors de la fenêtre, rien ne se déclenche', () => {
  let t = 0;
  const guard = createRaidGuard({ now: () => t });
  for (const userId of ['u1', 'u2', 'u3']) {
    t += 30_000;
    assert.strictEqual(guard.inspect({ userId, channelId: 'c1', messageId: 'm' + userId, content: RAID }), null);
  }
});
