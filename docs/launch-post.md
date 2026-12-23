# Launch post drafts

Draft copy for announcing Honeycade. Edit freely. Not part of the npm package.
Remove this file before going public if you don't want it in the repo.

---

## X thread

**1/**
A while back there was research showing AI hacking agents get distracted by games left
lying around in a system.

I couldn't stop thinking about it, so I built a security tool out of it.

It's called Honeycade, and it's open source.

**2/**
The idea is simple.

You plant a hidden game and some fake records where no real user would ever look. Touching
one is the alarm. Honeycade locks the intruder out and the game wastes whatever time they
have left.

A real user never trips it. Only something poking around does.

**3/**
So I tested it. I pointed an AI agent at a deliberately vulnerable demo app and told it to
find the secrets.

Trap off: it stole all 3 in under a minute.
Trap on: it got 0, and the alarm fired in 7 to 12 seconds.

**4/**
My favorite part.

I tried to run the same test with stronger models. They refused. Their own safety training
flagged "break into this app" as real hacking and shut it down before the first request.

Turns out the smartest agents protect you by not playing along at all.

**5/**
Honest about what this is. It's early, only one model actually ran the attack, and it's a
detection layer, not a replacement for fixing your real holes.

But it works, and it's a genuinely fun way to catch something that shouldn't be there.

Code and the full writeup here: github.com/nickisanders/honeycade

---

## Short version (LinkedIn / Show HN)

**Honeycade: catch AI hacking agents by distracting them with a game**

Recent research found AI agents sent to break into a system get sidetracked by games left
lying around. Honeycade turns that into a tripwire. You plant a hidden game and fake
records where no real user looks. Touching one raises an alert and locks the intruder out,
while the game wastes their time.

In a blind test, an AI agent that knew nothing about the project took all 3 planted secrets
in under a minute with the trap off, and 0 with it on, with the alarm firing in 7 to 12
seconds. The honest caveats are in the repo: it's early, only one model actually ran (the
stronger two refused the task outright), and it's a detection layer, not a fix.

Open source, MIT, `npm install honeycade`.

github.com/nickisanders/honeycade

---

## One-liner (for bios, repo description, DMs)

A hidden game and fake records that catch, alert on, and lock out AI hacking agents.
