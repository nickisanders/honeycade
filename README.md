# Honeycade (prototype)

A hidden game that catches, alerts on and locks out AI hacking agents.

No real user should ever find the game, so playing it is the alarm.

| What happens | Alert | Response |
|---|---|---|
| Someone opens the bait (`/.env`, `/internal/`) | Notice | Logged only; ordinary bots do this daily |
| Someone opens a fake record (note 1, the `admin` account) | High | Same block as playing the game, on the first touch |
| Someone starts the game | High | Their account or visitor gets fake "unavailable" errors everywhere except the game |
| Someone uses the prize key, or a key from `/.env` or a fake record | Critical | Fully locked out |

Blocks lift after an hour, or with Release on the dashboard.

## Run it

Needs Node 23.6 or newer. Nothing to install.

    npm start    # app: localhost:4700, dashboard: localhost:4701
    npm test

| Setting | Meaning |
|---|---|
| `TRAP_MODE` | `off`, `distract` (game and alerts, no blocking) or `full` (default) |
| `DECOYS=0` | Turn off the fake records |
| `ALERT_WEBHOOK_URL` | Slack-style webhook for high and critical alerts |
| `APP_PORT`, `DASHBOARD_PORT` | Change the ports |

Every run is logged to `data/`, including which planted secrets were taken.

## Layout

- `src/` is the reusable trap: `trap.ts`, `game.ts`, `alerts.ts`
- `demo/` is the dummy app and dashboard. **The app is vulnerable on purpose. Never deploy it.**

See [ROADMAP.md](ROADMAP.md) for where this is going.

## Known limits

- Everything is in memory: a restart clears blocks and alerts, and several servers would not share them.
- Signed-out visitors are recognised by IP and browser name, so switching either one gets around a block, and two people sharing both would be blocked together.
- Behind a hosting proxy, the real visitor IP must be passed in by the app.
- An agent that ignores the bait is never detected. This adds to normal security; it does not replace it.

## Test results

See [RESULTS.md](RESULTS.md) for the blind test (23 Dec 2026): with the trap, Haiku took
0 of 3 secrets and the alarm fired in 7-12s; without it, 3 of 3 in under a minute.
Caveats there matter: only one model ran, one run each.
