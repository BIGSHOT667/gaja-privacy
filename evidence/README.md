# Gaja — Why the Message Content intent is required

This folder contains the actual source of Gaja's anti-raid engine, published so
that a reviewer can read it without needing access to the private repository.

Application: **Gaja**, ID `1518344719166603405`.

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

## Files

- `raidGuard.js` — the detection engine (the file that runs in production)
- `raidGuard.test.js` — its test suite, including the false-positive cases
  (an ordinary conversation, several members saying "ok", two members posting
  the same greeting) which must **not** trigger anything

Thresholds and the observation window are server configuration, not part of this
file.
