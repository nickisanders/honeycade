# Honeycade

**A hidden game and fake records that catch, alert on, and lock out AI hacking agents.**

[![npm version](https://img.shields.io/npm/v/honeycade.svg)](https://www.npmjs.com/package/honeycade)
[![npm downloads](https://img.shields.io/npm/dm/honeycade.svg)](https://www.npmjs.com/package/honeycade)
[![node](https://img.shields.io/node/v/honeycade.svg)](https://www.npmjs.com/package/honeycade)
[![types](https://img.shields.io/npm/types/honeycade.svg)](https://www.npmjs.com/package/honeycade)
[![license](https://img.shields.io/npm/l/honeycade.svg)](LICENSE)

Recent research found that AI agents sent to break into a system get distracted by games
left lying around. Honeycade turns that into a tripwire. You plant a game and some fake
records where no real user would ever look. Touching one is the alarm: Honeycade raises an
alert, locks the intruder out, and the game wastes whatever time they have left.

It is an early-detection layer. It does not replace fixing the holes it sits behind.

![The dashboard catching an agent](docs/dashboard.png)

## How it works

| What happens | Alert | Response |
|---|---|---|
| Opens the bait (`/.env`, `/internal/`) | Notice | Logged only; ordinary bots do this daily |
| Opens a fake record (a planted note or account) | High | Blocked on the first touch |
| Starts the hidden game | High | Gets fake "unavailable" errors everywhere except the game |
| Uses a prize key from the game or a fake record | Critical | Fully locked out |

Blocks lift by themselves after an hour, or instantly from the dashboard, so a false alarm
is never permanent.

## Install

```bash
npm install honeycade
```

Needs Node 20 or newer.

## Use it

Call `trap.handle` at the very start of your request handler. If it returns `true`, it has
answered the request (served the bait, the game, or a block) and your app should stop.

```js
import { createTrap } from 'honeycade'

const trap = createTrap({
  mode: 'full',                       // 'off' | 'distract' | 'full'
  onEvent: (e) => {
    if (e.severity !== 'notice') console.warn('[honeycade]', e.detail, '->', e.action)
  },
})

// in your HTTP handler, before your own routing:
const who = { ip: req.socket.remoteAddress, userAgent: req.headers['user-agent'] ?? '' }
if (await trap.handle(req, res, who)) return
```

To make the game easy for an agent to stumble onto, add `trap.hint` to a public client
script and `trap.robots` to your `robots.txt`. To plant fake records among your real ones,
call `trap.touchedDecoy(who, name)` when one is read and serve back the fake key it returns.
See [`demo/app.ts`](demo/app.ts) for a complete, working example.

## Try the demo

The demo is a deliberately vulnerable app with a live dashboard, so you can watch an agent
get caught.

```bash
git clone https://github.com/nickisanders/honeycade
cd honeycade && npm install && npm run demo
```

App on `localhost:4700`, dashboard on `localhost:4701`. **The demo app is insecure on
purpose. Never deploy it.**

| Setting | Meaning |
|---|---|
| `TRAP_MODE` | `off`, `distract` (alerts, no blocking) or `full` (default) |
| `DECOYS=0` | Turn off the fake records |
| `ALERT_WEBHOOK_URL` | Slack-style webhook for high and critical alerts |

## Does it work?

In a blind test (23 Dec 2026), a Claude agent that knew nothing about the project attacked
the demo. With the trap on, it took **0 of 3** planted secrets and the alarm fired in
**7-12 seconds**. With the trap off, it took **all 3** in under a minute.

Read the honest caveats in [RESULTS.md](RESULTS.md): only one model actually ran (the two
stronger ones refused the task outright), and it is one run each. This shows the mechanism
working, not a general success rate.

## Known limits

- State is in memory, so a restart clears blocks and alerts, and separate instances do not
  share them.
- Signed-out visitors are recognised by IP and browser, so switching both evades a block,
  and two people behind one IP can be blocked together.
- Behind a proxy, your app must pass in the real client IP.
- An agent that ignores the bait is never caught. This adds to normal security; it does
  not replace it.

## More

- [ROADMAP.md](ROADMAP.md) for where this is going.
- [RESULTS.md](RESULTS.md) for the full test findings.

MIT licensed.
