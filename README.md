<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo-light.svg" alt="Flagprint" width="320">
  </picture>
</p>

<p align="center"><b>Every team gets its own flag and its own files.<br>A shared flag tells you who leaked it.</b></p>

<p align="center">An anti flag-sharing plugin for CTFd: unique flags per team, per-team challenge files,<br>and shared-flag detection that names the leaker.</p>

<p align="center">
  <a href="https://github.com/rj-karan/ctfd-flagprint/actions/workflows/tests.yml"><img src="https://github.com/rj-karan/ctfd-flagprint/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <a href="https://github.com/rj-karan/ctfd-flagprint/releases/latest"><img src="https://img.shields.io/github/v/release/rj-karan/ctfd-flagprint?label=release" alt="latest release"></a>
  <img src="https://img.shields.io/badge/CTFd-3.8-blue" alt="CTFd 3.8">
  <a href="https://github.com/rj-karan/ctfd-flagprint/pkgs/container/flagprint-generator"><img src="https://img.shields.io/badge/ghcr.io-sandbox%20image-2496ED?logo=docker&logoColor=white" alt="sandbox image on ghcr.io"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-green" alt="Apache 2.0"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#create-a-per-team-challenge">Create a challenge</a> ·
  <a href="#writing-generatepy">generate.py</a> ·
  <a href="#admin-monitor">Admin monitor</a> ·
  <a href="#compared-with-other-options">Compared with</a> ·
  <a href="#development">Development</a>
</p>

<br>

<p align="center">
  <img src="docs/images/demo.gif" alt="A team pastes another team's flag, sees Incorrect, and the admin is told who copied whose flag" width="880">
</p>

<br>

Flagprint is a plugin for [CTFd](https://github.com/CTFd/CTFd). Each team gets a flag nobody else has, usually inside
a file built just for them. When Team B submits Team A's flag, Team B sees a plain "Incorrect". You see who copied,
whose flag it was, and when. It also shows which teams look like they are using AI agents or scripts, so you know who
to ask.

## Why

In any CTF with prizes, someone pastes a flag into a group chat. With one static flag per challenge you never find out.
CTFd's own per-user flags are Enterprise-only and only for hosted containers, while most challenges are files: an
image, a pcap, a binary, a zip. Flagprint gives those files per-team flags too, on the open-source CTFd you already run.

## What you get

| | |
|---|---|
| **Per-team flags** | Write `flag{st3g0_l0v3s_y0u_{team}}`. Each team's `{team}` becomes a 12-character code, an HMAC of the challenge and the team. No flag table to fill in or keep in sync. |
| **Per-team files** | **Replace:** upload a file holding a sample flag and each team downloads a copy with their own. Works on text, binaries, pcaps and inside zips. **Script:** upload a `generate.py` and it builds each team's file in an offline sandbox: stego images, compiled crackmes, encrypted blobs. |
| **Variants** | For fixed-answer tasks (OSINT, trivia) each team gets one of several versions. Another version's answer counts as sharing. |
| **Who leaked it** | A wrong submission that matches another team's flag is logged with both teams, the player, IP and time, and pops up on every admin page. |
| **Trace a leaked file** | Found a challenge file on Discord? Upload it and see which team, player and IP downloaded that exact copy. Also reads writeups and chat exports for anyone's flag. |
| **Sharing cases** | Who copied from whom across all challenges, whether they ever downloaded their own file, shared IPs, two-way trading, and a CSV of the evidence. |
| **Which AI is playing** | Names Manus, ChatGPT, Claude Code, Gemini and CTFd MCP bots, by verified signature where they sign requests. Plus an optional AI trap, invented flags, scripts and suspicious speed, on every challenge type. |
| **AI declarations and questions** | Teams declare No AI, AI-assisted or AI agents; you see who doesn't match. Ask a team how they solved something and get the answer in CTFd. |
| **Chat alerts** | Discord or Slack message when a flag is shared or a decoy is submitted. |
| **Admin monitor** | Share alerts, every submission with its owner, flag lookup, teams sharing an IP, an optional Hall of Shame. |
| **Team flags panel** | On each challenge: every team's flag, their exact file, solve and sharing counts, and **Regenerate** when a flag leaks. |
| **Bot kill switch** | Every participant API token in one list. Revoke one, a whole team's, or all of them: scripts, CLI clients and AI agents are cut off on their next request, and nobody is logged out. |
| **Quiet by default** | The type shows as `classic`, players never see the template, and under a neutral folder name nothing player-facing mentions Flagprint. |

## How it works

```
template       flag{st3g0_l0v3s_y0u_{team}}
team code      HMAC-SHA256(secret, "challenge_id:team_id")[:12]   →  5f1c09a2be47
Team A's flag  flag{st3g0_l0v3s_y0u_5f1c09a2be47}
```

When a submission is wrong but fits the template, Flagprint checks the code against every team's. If it belongs to
someone else, that's a share: logged for you, "Incorrect" for them. The secret lives in your database, so flags stay
the same across restarts and don't depend on `SECRET_KEY`.

## Install

```bash
cd CTFd/CTFd/plugins
git clone https://github.com/rj-karan/ctfd-flagprint flagprint
```

Restart CTFd. The tables are created on startup. Open **Admin → Flagprint** and create a challenge of type
**classic**. That's all you need for flag, replace and variants delivery.

<details>
<summary><b>Script delivery</b> (generate.py) needs Docker</summary>

<br>

The sandbox image is published on GitHub Container Registry, so you pull it rather than build it:

```bash
docker pull ghcr.io/rj-karan/flagprint-generator:latest
```

It has Python 3.12 with Pillow and PyCryptodome, gcc/g++ (including `-m32` and static musl builds), rustc, nasm,
binutils, patchelf and upx. Without it, scripts run in plain `python:3.12-slim`. To use your own image, set
`FLAGPRINT_SANDBOX_IMAGE`; to build this one yourself, `docker build -t flagprint/generator:latest generator`.

The CTFd process also needs the Python docker client (`requirements.txt`, installed automatically when CTFd's Docker
image is built) and access to the Docker socket. With CTFd's `docker-compose.yml`, copy
[`docs/docker-compose.override.yml`](docs/docker-compose.override.yml) next to it and run:

```bash
DOCKER_GID=$(getent group docker | cut -d: -f3) docker compose up -d --build
```

> Mounting the Docker socket gives CTFd control of the host's Docker. Only script delivery needs it; skip it otherwise.

</details>

<details>
<summary><b>Hide it from players</b></summary>

<br>

Asset paths follow the folder name, and players can see those paths in the challenge API. Clone into a neutral name
and the plugin becomes invisible, so sharers get caught rather than warned:

```bash
git clone https://github.com/rj-karan/ctfd-flagprint classic
```

Or keep the name and use it as a deterrent. Both work.

</details>

## Create a per-team challenge

**Admin → Challenges → New → classic**, then choose how teams get their flag:

| Delivery | Use it for | You upload |
|---|---|---|
| Replace | Files that hold the flag as-is: text, pcap, binary, zip | The file, containing the sample flag shown under the template |
| Script | Files that must be built: stego, crackmes, encrypted data | `generate.py`, plus an optional input file |
| Flag only | Services and instances that print the flag themselves | Nothing |
| Variants | Fixed answers: OSINT, trivia | Two or more task texts with their answers |

Write the template with `{team}` exactly once, e.g. `flag{n0t_y0ur_fl4g_{team}}`, and save. Script delivery test-runs
your script before anything is saved, so a broken script never reaches players.

<p align="center">
  <img src="docs/images/script-form.png" alt="The per-team settings on a challenge's edit page" width="620">
</p>

Players download their file from the challenge window as usual:

<p align="center">
  <img src="docs/images/player-download.png" alt="A challenge window with the team's own evidence.zip download" width="440">
</p>

## Writing generate.py

Your script gets five environment variables and writes one file into `OUTPUT_DIR`:

| Variable | Value |
|---|---|
| `FLAG` | This team's flag |
| `DECOY_FLAG` | This team's decoy: looks like a flag, is never correct, and is reported when submitted. Optional to use |
| `INPUT` | Path of the optional input file, or empty |
| `OUTPUT_DIR` | Folder to write the result into |
| `OUTPUT_NAME` | The download name you chose, e.g. `image.png` |

It runs with no network, all capabilities dropped, 1 GB of memory and a 3-minute limit. Each team's file is built on
their first download and cached. Three complete examples:

- [`examples/stego_png.py`](examples/stego_png.py) hides the flag in the low bits of a cover image.
- [`examples/rev_binary.py`](examples/rev_binary.py) compiles a crackme with the flag XOR-encoded inside.
- [`examples/forensics_layers.py`](examples/forensics_layers.py) builds a zip with a log and a SQLite database, the
  flag three layers down behind a per-team key.

**[Writing generate.py](docs/GENERATE.md)** has the full contract, the six rules that keep scripts working for a
thousand teams, and a copy-paste prompt for letting an AI assistant write the script from your existing challenge
file. Try a script before uploading with `python tools/try_generate.py generate.py`.

## Admin monitor

<p align="center">
  <img src="docs/images/share-alerts.png" alt="Share alerts: who submitted whose flag, on which challenge, with IP and time">
</p>

**Admin → Flagprint** has eleven tabs:

- **Share alerts:** every time a team submitted another team's flag.
- **Cases:** the same events grouped by who copied from whom, with context and a CSV export.
- **Automation:** signs of AI agents and scripts. See [below](#spot-ai-agents-and-automation).
- **Questions:** ask a team to explain a solve, and read the answer.
- **All submissions** to per-team challenges, each with whose flag it was.
- **Flag lookup:** paste a flag, or upload a leaked file, writeup or chat export, and see which team it was issued to.
- **Shared IPs:** addresses used by more than one team. A lead, not proof.
- **User Tokens:** every participant API token, with revoke buttons. See [below](#cut-off-bots-and-ai-agents).
- **Hall of Shame:** the public page on or off, auto-add caught teams, add or hide entries by hand.
- **Per-team challenges:** every challenge that uses per-team flags.
- **Settings:** the AI trap, AI declarations, the fast-solve limit and the chat webhook.

<p align="center">
  <img src="docs/images/flag-lookup.png" alt="Flag lookup shows which team a flag was issued to">
</p>

Each per-team challenge's edit page gets a **Team flags** panel: every team's flag, a download of their exact file,
solve status, how often their flag leaked or they used someone else's, and **Regenerate**, which gives one team (or
everyone) a new flag and resets their solve on that challenge.

<p align="center">
  <img src="docs/images/team-flags.png" alt="Team flags panel: each team's flag, solve, leaked and copied counts, file download and Regenerate">
</p>

New shares pop up on whatever admin page you're on:

<p align="center">
  <img src="docs/images/alert-toast.png" alt="Flag sharing caught: Root Cause submitted Null Pointers' flag on Exfil" width="440">
</p>

<p align="center">
  <img src="docs/images/cases.png" alt="Cases tab: who submitted whose flags, whether they downloaded their own file, and shared IPs">
</p>

### Spot AI agents and automation

**Automation** answers two questions: is something other than a person playing, and which AI is it?

<p align="center">
  <img src="docs/images/ai-trap.gif" alt="A challenge looks normal to players, AI tools also read a hidden note with a private link and a decoy flag, and the Automation tab shows which AI opened it and for which team" width="880">
</p>

<p align="center">
  <img src="docs/images/automation.png" alt="Automation tab: which AI was identified and how, decoys, invented flags, scripts, fast solves, and whether that matches the team's declaration">
</p>

| Signal | What it tells you | What it doesn't |
|---|---|---|
| **Verified signature** | The request came from that AI service. Manus, ChatGPT's cloud browser and Google's agent sign requests ([Web Bot Auth](https://datatracker.ietf.org/wg/webbotauth/about/)), and Flagprint checks the signature against the operator's published key | What the AI was asked to do |
| **Opened trap link** | Something fetched an address found only in that team's challenge, and gave that AI's name | The name comes from the user agent, which can be faked |
| **Names itself** | The client sent an AI's or CTFd bot's user agent: Manus, Claude Code, Gemini CLI, the CTFd MCP servers and others | Also a user agent |
| **Decoy submitted** | Something followed a note written for AI tools, before or after solving | Someone reading the page source could submit it by hand |
| **Invented flags** | Right format, but a code nobody was ever given. Stuck language models guess plausible flags | One can be an honest mistake; near misses of the team's own flag aren't counted |
| **Token or script submissions** | A program sent them | That it was AI: plenty of players script |
| **Fast solves and bursts** | Solved within a minute of opening, or four or more solves in five minutes | Why. Challenges most teams solve that quickly are left out |

**What can't be seen:** AI in a separate chat window, and agents that drive the player's own browser, such as Claude in
Chrome, Perplexity Comet and Manus Browser Operator. They look like that player. An agent that solves
with its own `curl` or Python shows up as a script, without its name, and one that acts like a browser and ignores the
note leaves nothing. An empty tab never means "no AI".

Nothing here is scored and nobody is banned automatically. What worked for other events is the combination: use the
signals to choose who to ask, then ask.

- **AI trap** (Settings, off by default): adds a note to per-team challenges that people don't see on the page but AI
  tools read. It holds a decoy flag and a private link, both unique to the team. Publish your AI rule before you use it.
- **AI declarations** (Settings, off by default): a **Fair play** page where each team says No AI, AI-assisted or AI
  agents, public if you like. Automation marks teams whose declaration differs from what was seen. It closes when the
  event ends.
- **Questions:** ask a team how they solved a challenge and get the answer in CTFd.

Signature checks need the CTFd server to reach the operators' key pages, and your reverse proxy to pass on `Host`,
`Signature`, `Signature-Input` and `Signature-Agent`. Otherwise the agent still shows up as "names itself".

In `generate.py`, `DECOY_FLAG` holds the same team's decoy, so you can plant it where only a careless tool would look.

Flagprint stores the IP and user agent of downloads and submissions. Say so in your privacy notice if you need one.

### Cut off bots and AI agents

Players can create CTFd API tokens and hand them to scripts, CLI clients or AI agents that poll challenges and submit
flags. **User Tokens** lists every participant token with its owner, team, and expiry, and lets you revoke one token,
a whole team's tokens, or every participant token at once.

<p align="center">
  <img src="docs/images/token-revoke.gif" alt="A team's bot gets HTTP 200, the admin revokes the team's tokens, and the bot's next request gets 401" width="880">
</p>

- Revocation takes effect on the next request: CTFd checks tokens in its database every time.
- Only tokens go. Players and admins stay logged in to the website.
- Admin tokens are never listed or revoked from here.

<p align="center">
  <img src="docs/images/user-tokens.png" alt="User Tokens tab: token, user, email, team, created, expiry, with Revoke, Revoke Team and Revoke All buttons">
</p>

Contributed by [@aigo-admin](https://github.com/aigo-admin).

## Compared with other options

| | Per-team flags | Per-team **files** | Names the leaker | CTFd 3.8 | Free |
|---|:---:|:---:|:---:|:---:|:---:|
| **Flagprint** | ✓ | ✓ any file type, or a script | ✓ | ✓ | ✓ |
| CTFd Application Target | ✓ | containers only | ✓ | ✓ | Enterprise |
| [ctfd-warden](https://github.com/0xZyyz/ctfd-warden) | needs them from elsewhere | – | ✓ | ✓ | ✓ |
| Container instancers ([CTFd-Docker-Plugin](https://github.com/phannhat17/CTFd-Docker-Plugin), [RedHerring](https://github.com/Isotech42/CTFd-RedHerring)) | ✓ | containers only | some | varies | ✓ |
| [ctfd-dynamic-flag](https://github.com/defojeco/ctfd-dynamic-flag) | ✓ hashed | – | – | ✓ | ✓ |
| [CTFd_unique_challenges](https://github.com/Gerrit0/CTFd_unique_challenges) | ✓ | text only | – | 2.2 | ✓ |

Flagprint and Warden go well together: Flagprint makes the flags unique and attributes leaks, Warden watches for bots,
shared accounts and suspicious solve speed.

## Works with other plugins

An instancer or any plugin that issues its own per-team flags can join the monitor, lookup and share logging:

```python
from CTFd.plugins.flagprint import ON_REGENERATE, PER_TEAM_SOURCES, TEAM_FLAG_EXTRAS, record_if_shared
from CTFd.plugins.flagprint.flags import classify, flag_for

# Your challenge model needs flag_template (with {team}) and delivery = "flag".
PER_TEAM_SOURCES.append(lambda: MyContainerChallenge.query.all())
TEAM_FLAG_EXTRAS.append(lambda challenge, account_ids: {})  # extra columns for the Team flags panel
ON_REGENERATE.append(lambda challenge, account_ids: None)   # e.g. stop instances holding the old flag

# Give each instance flag_for(challenge, account_id), check answers with classify(...),
# and call record_if_shared(user, team, challenge, request) from your challenge type's fail().
```

## Limits

Flagprint catches **flags** that move between teams. It can't stop a team sharing a writeup or a solve script that
each team then runs on its own file. For that, make the files differ in more than the flag: a random key, offset or
layout chosen in `generate.py`.

## Compatibility

CTFd 3.8.x, teams mode and users mode. CI runs the suite against CTFd 3.8.7 and 3.8.9 on SQLite; MariaDB is used in
production. PostgreSQL should work but is untested.

## Development

```bash
git clone https://github.com/CTFd/CTFd && cd CTFd
pip install -r requirements.txt pytest docker
git clone https://github.com/rj-karan/ctfd-flagprint CTFd/plugins/flagprint
mkdir tests/flagprint && touch tests/flagprint/__init__.py
cp CTFd/plugins/flagprint/tests/test_*.py tests/flagprint/
python -m pytest tests/flagprint -p no:randomly
```

Tests that run `generate.py` need Docker and are skipped without it. See [CONTRIBUTING.md](CONTRIBUTING.md) for how
to send changes and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Support

If Flagprint helped your event, star the repo so other organizers find it, and tell us how it went in
[Discussions](https://github.com/rj-karan/ctfd-flagprint/discussions).

## License

[Apache 2.0](LICENSE). Copyright 2026 [KARAN RJ](https://github.com/rj-karan).
