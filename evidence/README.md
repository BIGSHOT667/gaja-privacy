# Gaja — Why the Message Content intent is required

This folder contains the actual source of two Gaja moderation features,
published so that a reviewer can read them without needing access to the
private repository.

Application: **Gaja**, ID `1518344719166603405`.

Both features share the property that matters for this request: **the decision
depends on information that is not in the message.** The bot must read the text
as it is posted, then go and find what the text is hiding. No static rule can do
that, at any setting.

---

# 1. Shortened-link resolution (`linkResolver.js`)

A domain blocklist only ever sees text. `bit.ly/a1b2c3` is a perfectly
legitimate domain, and nothing in the message says it lands on
`discord-nitro-gift[.]ru`.

Finding out requires an **HTTP request**. AutoMod makes none — it is a text
matching engine, so this is not a question of configuration but of a capability
the feature does not have. A shortener defeats any domain blocklist in seconds,
and it is the single most common bypass we see.

`linkResolver.js` walks the redirect chain of known shorteners and applies the
exact same rules to the real destination.

- `HEAD` request with `redirect: 'manual'`, bounded hops, per-hop timeout
- the page itself is **never downloaded** — only the `Location` header is read
- **SSRF guard**: every hop is resolved first, and the chain stops if it points
  at a private or loopback address, so the bot can never be used as a relay into
  the host's internal network
- redirect loops are detected, results are cached, and **no request at all is
  issued for a link that is not a shortener**

A slash command cannot replace this either: nobody invokes a command on a
scam message.

---

# 2. Raid detection by correlation (`raidGuard.js`)

## The short version

Discord AutoMod evaluates **one message at a time**. It keeps no state between
messages, so it cannot see who posted what elsewhere, and it never sees a wave.

`raidGuard.js` correlates every incoming message with those of the last few
seconds and reacts to three patterns that only exist *in the relationship
between distinct messages*:

| Pattern | Condition |
|---|---|
| Coordinated raid | the same message posted by N **different accounts** |
| Cross-channel spam | the same message from one member in N **different channels** |
| Burst repetition | the same message repeated N times by one member |

Taken individually, each of those messages is completely ordinary — no keyword
rule can catch them, and no slash command can either, because nobody invokes a
command during a raid. Detecting them requires reading message content as it is
posted.

## Obfuscation

`normalize()` folds a message to a canonical form before hashing, so these all
collapse to the same fingerprint:

```
FREE NITRO discord.gg/abcd
ｆｒｅｅ　ｎｉｔｒｏ discord.gg/abcd
f r e e   n1tr0  discord.gg/abcd
Freeee   Nítro!!! discord.gg/abcd
FR<zero-width space>EE NITRO discord.gg/abcd
frее nitro discord.gg/abcd      (Cyrillic е)
```

An AutoMod keyword list is defeated by every one of those variants. A normalized
fingerprint is not.

## No message content is retained

Only a truncated SHA-1 of the normalized text is kept, together with the author
id, the channel id and a timestamp. The text itself is never stored, never
written to disk, and never leaves the process. Fingerprints are pruned after the
observation window — a few seconds.

The fingerprint is one-way: the original message cannot be recovered from it.

## On Discord's own Spam preset and Raid Protection

AutoMod's Spam rule judges **one author at a time**: it catches an account that
repeats itself, not three accounts that each post a single identical message,
each one individually below any threshold. Raid Protection targets waves of
**joins**, not waves of **messages** from members who are already in the server.
Both of the patterns above fall between the two.

---

# Files

- `linkResolver.js` / `linkResolver.test.js` — shortened-link resolution
- `raidGuard.js` / `raidGuard.test.js` — raid detection

All four are the files that run in production. The test suites include the
negative cases that must **not** trigger anything: an ordinary conversation,
several members saying "ok", two members posting the same greeting, a shortener
pointing at a harmless destination, and a redirect into a private address.

Thresholds, time windows and the shortener list are server configuration, not
part of these files.
