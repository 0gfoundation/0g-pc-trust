# Skills

Agent skills that answer questions from what this repository publishes. Each one is
a folder with a `SKILL.md` that an agent reads and the scripts it runs.

| Skill | What it answers |
|---|---|
| [`pc-trust-check/`](pc-trust-check/) | Whether a request to the 0G Private Computer router could have been served by an attested gateway machine at a given time, which versions the gateway could have run then, and what a certificate fingerprint is. The same answer as [`/check/`](https://0gfoundation.github.io/0g-pc-trust/check/), from the same data and the same code. |

## Installing

Copy the skill's folder where your agent looks for skills. For Claude Code, that
is `~/.claude/skills/` for yourself, or `.claude/skills/` in a project:

```bash
git clone --depth 1 https://github.com/0gfoundation/0g-pc-trust
cp -r 0g-pc-trust/skills/pc-trust-check ~/.claude/skills/
```

An app that takes skills as uploads takes the folder zipped. The site publishes it
that way at every build, from the same commit as its data:
[`pc-trust-check.zip`](https://0gfoundation.github.io/0g-pc-trust/skills/pc-trust-check.zip),
linked from [`/check/`](https://0gfoundation.github.io/0g-pc-trust/check/#assistant)
with how to install it (for Claude Code, `unzip pc-trust-check.zip -d ~/.claude/skills/`).

The scripts need Node.js 18 or later, and network access to the site, or a
downloaded copy of its data (`--data`).

Update the copy when the site's data format changes: the script refuses data in a
format it was not built for, and says so.

## How `pc-trust-check` stays the page's answer

`scripts/check.mjs` runs `lookup()` from [`web/src/lib/check.ts`](../web/src/lib/check.ts),
the function `/check/` renders. `scripts/lib/` holds that module and the two it
imports, transpiled by [`web/scripts/build-skill.mjs`](../web/scripts/build-skill.mjs).
After changing any of them, run `pnpm skill` in `web/`.
[`web/src/lib/skill.test.ts`](../web/src/lib/skill.test.ts) fails while the copies
differ from the source, and checks that the script's answers are the page's.
The data is [`/check/data.json`](https://0gfoundation.github.io/0g-pc-trust/check/data.json):
what the page embeds, published beside it at every build.
