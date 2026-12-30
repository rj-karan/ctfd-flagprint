# Changelog

## Unreleased

- **Trace a file** (Flag lookup): upload a leaked challenge file, writeup or chat export and see whose copy or flag it is
- **Cases** tab: sharing grouped by who copied from whom, with own-file downloads, shared IPs and a CSV export
- **Automation** tab: decoys submitted, API-token and script submissions, fast solves and bursts, on every challenge type
- **AI trap** (off by default): a hidden note that asks automated solvers to submit a decoy flag unique to each team;
  `generate.py` gets the same value as `DECOY_FLAG`
- **Named AI agents**: Manus, ChatGPT, Google and other signing agents are verified by Web Bot Auth signature; Claude Code,
  Gemini CLI, CTFd MCP servers and others are recognised by user agent, on every request rather than only submissions
- The AI trap note carries a private link per team, which shows which AI opened it
- **Invented flags**: wrong submissions in the exact flag format with a code nobody was given
- **AI declarations** on a Fair play page (off by default), compared with what was seen
- **Questions**: ask a team to explain a solve and get the answer in CTFd
- Discord and Slack alerts for shared flags and decoys, without the flag in the message
- Fixed: players could download per-team files while challenge visibility was set to admins only
- Fixed: per-team files were blocked after the event even with "view after CTF" on
- Fixed: files could be downloaded before a challenge's scheduled release or outside its module, and setting a
  release time failed (CTFd after 3.8.9)
- Fixed: a team name starting with `=` could run as a formula in the Team flags CSV
- Faster **All submissions** tab on large events
- New tables only; they are created on the next start, nothing to run

- **User Tokens** tab: list every participant API token and revoke one, a team's, or all of them, without logging
  anyone out; admin tokens are never touched. Contributed by @aigo-admin (#17, #19)
- Script delivery shows which sandbox image will run scripts, or that none is present with the exact `docker pull`,
  on the challenge edit page (#13)
- A script that fails in the plain Python fallback always gets the "pull the sandbox" hint, including import errors (#13)
- Issued files are written to a unique temporary name, so two workers building the same team's file can't serve a
  truncated download (#14)

- `docs/GENERATE.md`: the generate.py contract, six rules, and a copy-paste prompt for writing the script with an
  AI assistant from an existing challenge file
- `tools/try_generate.py` runs a script locally or in the sandbox image and warns when the flag is visible in the output
- `examples/forensics_layers.py`: a harder, standard-library-only example with a per-team key
- Pull request template, Dependabot for Actions, protected `main` with required CI

## 1.1.0 (2026-11-11)

- The sandbox image is published as `ghcr.io/rj-karan/flagprint-generator`; the plugin uses it by default, then a
  locally built `flagprint/generator`, then plain Python
- Fixed: with several workers, the first flags issued could be computed with different secrets. The secret is now
  created once at startup and every worker reads the same row
- Fixed: per-team files could be downloaded before the challenge's prerequisites were solved
- Fixed: downloading from a flag-only or variants challenge returned 500 instead of 404
- Fixed: "Null Pointers's" in share alerts
- Faster admin monitor: one account lookup per team per page instead of per row
- Clean README with screenshots, a demo, and a comparison with other options; CONTRIBUTING, SECURITY and
  code of conduct; a docker-compose override for script delivery

## 1.0.0 (2026-11-11)

First public release.

- Per-team flags from an HMAC of challenge and team; no flag table to manage
- Per-team files: Replace (sample flag swapped in any file, including zip members) and Script (`generate.py` in a Docker sandbox)
- Variants for fixed-answer challenges
- Shared-flag detection with live admin alerts
- Admin monitor: alerts, submissions, flag lookup, shared IPs, Hall of Shame
- Team flags panel with per-team file preview and flag regeneration
- Hooks for other plugins that issue per-team flags
