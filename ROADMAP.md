# Roadmap

Direction, not detail. This file is written to be safe to publish. The operational
specifics that would let an attacker fingerprint and avoid the traps are kept out on
purpose (see "Kept private" at the bottom).

Honeycade's job is narrow: catch an AI agent that is somewhere it should not be, raise
the alarm early, and lock it out while wasting its time. It is an extra layer, not a
replacement for fixing the holes it sits behind.

## Near term

- **More lure types.** The game is one bait. Add others that play on the same weakness:
  impossible puzzles, and verbose "analysis" tasks that an agent feels compelled to finish.
  Variety matters because models differ in what tempts them.
- **Wider fake-record coverage.** Beyond fake notes and accounts: fake API keys, fake
  internal tools and docs, fake database rows. Every one is a first-touch tripwire.
- **Randomized traps per install.** Lure names, record IDs, timers and thresholds should
  differ per deployment so the traps cannot be fingerprinted across targets.
- **Real-world hardening.** Move state out of memory so blocks and alerts survive a
  restart and can be shared across instances. Handle the real client IP behind a proxy.
  Test the Slack/webhook alerts end to end, and add a plain log format a SIEM can read.

## Medium term

- **A defender agent, limited to detect-and-delay.** A watcher that notices a caught
  agent and keeps it busy with misleading but harmless responses (a prompt-injection
  tarpit, in the spirit of published research). It stalls and confuses. It does **not**
  try to unmask or hack back the operator: that is legally risky, and intel from an agent
  the attacker controls is unreliable.
- **Drop-in middleware.** One-line install for common stacks (Node/Hono/Express first),
  then a Supabase partner integration that plants fake rows alongside real ones.
- **Bigger, fairer tests.** The current blind test is one model, one run each. Expand to
  several models and repeated runs. Note: stronger models refuse this task without a
  verified-researcher setup, which itself needs documenting.

## Research questions (study, do not hard-code)

- **Which lures catch which models, and why.** Build an honest benchmark of engagement
  and time-wasted per model.
- **Does framing change the bite?** Whether authority or urgency framing on a lure raises
  engagement. Run this as a neutral experiment on our own honeypot, not as a bet on any
  one vendor, model or government. Attackers mix models and fine-tune their own, so any
  trick keyed to a single assumption ages badly.

## Explicitly out of scope

- Hacking back, counter-intrusion, or trying to identify or dox an attacker.
- Anything that acts on a system other than the one being defended.

## Kept private (not in this repo)

- The exact lure catalog and the signatures that distinguish each one.
- Detection thresholds and the timing of blocks.
- Per-deployment decoy patterns.

These are the parts whose value depends on an attacker not knowing them. Everything above
is direction, which is safe to share.
