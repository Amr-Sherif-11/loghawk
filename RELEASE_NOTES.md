# Release notes

## v1.0.0 - 2026-12-28

First tagged release. The tool code is the code from commit `fc57978`
("Initial commit: loghawk"), unchanged. What this release adds is what lets
someone else check the code:

- **CI**: `.github/workflows/ci.yml` runs the 15 unit tests on Python 3.8 through
  3.13 on every push and pull request, then runs the tool on `sample_access.log`
  and diffs the result against `sample-output.txt`.
- **Write-up**: `WRITEUP.md` records the design, the measured behaviour and the
  limits, including the score arithmetic as the code actually performs it.
- **README**: one real run with its output, the full weight table, and a Limits
  section that says where the tool produces false positives.

### What it does

Parses Apache/Nginx combined and common logs, gzipped logs, stdin and JSON
lines, and flags SQL injection, traversal, XSS, command injection, file
inclusion, Log4Shell, Shellshock, sensitive-path probing, known scanner user
agents, brute force and directory enumeration. Ranks sources by a risk score out
of 100.

### Verified in this release

- 15 unit tests pass on Python 3.10.12.
- `python3 loghawk.py sample_access.log` reports 62 lines parsed, 0 skipped, 49
  suspicious events from 5 sources, and matches the committed
  `sample-output.txt` exactly.
- A gzipped copy of the same log parses to the same 62 lines.
- Two JSON log lines from one source with a `nuclei` user agent and a `/.env`
  probe score 50 (scanner 30 + sensitive-path 20).

### Known limits

Pattern matching, so documentation text that contains attack syntax is a false
positive. No POST bodies, no GeoIP, no blocking. Event counts are per request.
`--min-score` filters the table but not the JSON `events` array. Unparsed lines
are counted and dropped.

### Upgrade notes

First release. Nothing to upgrade from.

### Install

```bash
git clone https://github.com/Amr-Sherif-11/loghawk.git
cd loghawk
python3 loghawk.py --help
```
