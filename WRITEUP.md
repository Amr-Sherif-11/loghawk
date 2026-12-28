# loghawk: turning an access log into a short list of suspects

`loghawk` reads a web server access log and answers one question: which
addresses behaved like attackers, what did they try, and how bad does it look.
It is one Python file with no dependencies, so it runs on the server that
already holds the log.

Every number below comes from a run on 2026-12-28 against commit `fc57978`. The
commands are at the end.

## The problem

A small site's access log is the only forensic evidence it has, and nobody reads
it. The interesting lines are a small fraction of the file: 62 lines in the
sample here contain 49 suspicious events from 5 addresses, and the other
addresses made ordinary requests.

Reading by hand fails for two reasons. The volume is too high after a single
scanner, and the meaning is not obvious: `/%2e%2e/%2e%2e/etc/passwd` is a
traversal attempt written to look like a normal path.

## How it works

```
log file(s) / stdin / .gz
  -> line iterator
  -> parser: combined-or-common regex, or JSON object
  -> split request into method and target
  -> percent-decode the target
  -> 8 request-pattern rules + 1 user-agent rule
  -> per-IP aggregation
  -> behavioural rules: brute force (401/403 per path), enumeration (404 count)
  -> score, rank, render
```

## Design decisions

**Two parsers, chosen per line.** Apache and Nginx write a combined line; Caddy
and Traefik can write JSON. In `auto` mode a line that starts with `{` goes to
the JSON parser and everything else to the regex parser, so a log that mixes
formats still parses. `--format` pins it when the guess is wrong.

**Decode before matching.** The target is passed through `unquote_plus` first.
`%3Cscript%3E` is an XSS probe and should be scored as one; matching the raw
string would miss it. The cost is that a legitimate URL containing the literal
text `union select` also matches, which is the false positive documented in the
README.

**Weights, not a verdict.** Each rule has a weight from 20 to 45. The score is
the sum over every matched request, capped at 100. Weights are plain data in a
list at the top of the file, so an operator whose traffic trips a rule can lower
it without touching code.

**Behavioural rules for the attacker who looks ordinary.** A request for
`/login` is not suspicious. Forty of them with 401 responses from one address
is. Brute force is counted per (address, path) pair so that a busy site with
many users failing once each does not trigger it, and enumeration is counted per
address across all 404s.

**Per-address aggregation, not per-request output.** The default report is one
row per address, sorted by score. `--details` prints the matched requests, and
it stops at 200 rows on purpose: the point of the terminal output is triage, and
`--json` carries the complete list for anything downstream.

## Measured behaviour

### The sample log

```
$ python3 loghawk.py sample_access.log --top 8
loghawk 1.0.0 - 62 lines parsed
window: 2026-12-23T02:00:37+02:00 .. 2026-12-23T02:11:05+02:00

49 suspicious events from 5 source(s)

CATEGORY        EVENTS
scanner             33
sensitive-path       5
sqli                 3
traversal            2
log4shell            1
cmdi                 1
xss                  1
file-inclusion       1
brute-force          1
enumeration          1

SCORE  SOURCE IP        EVENTS   REQS  CATEGORIES
  100  198.51.100.99        28     27  enumeration, scanner
  100  192.0.2.55           12      6  scanner, sensitive-path, traversal
  100  203.0.113.9           5      5  cmdi, file-inclusion, log4shell, traversal, xss
  100  203.0.113.7           3      4  sqli
   30  198.51.100.77         1     10  brute-force
```

62 of 62 lines parsed, 0 skipped. The time window comes from the parsed
timestamps, and the two ends are 10 minutes 28 seconds apart. `--json` returns
the same counts under `summary.by_rule`, plus `lines: {parsed: 62, skipped: 0}`.
The output matches the committed `sample-output.txt` byte for byte, and CI
checks that with `diff`.

### The score is a sum over requests, and the cap hides magnitude

`203.0.113.7` made three SQL injection probes. Each carries 40, so the raw sum
is 120 and the reported score is 100. The README used to describe the score as
"the sum of its rule weights", which suggests one weight per rule; the code sums
every matched request. This release says it correctly.

The consequence is visible in the sample: four addresses sit at exactly 100,
including one that made 3 suspicious requests and one that made 28. The `EVENTS`
and `REQS` columns are what separate them, and they are the reason the table
prints all three numbers.

### Other runs

- **Gzip**: `gzip -c sample_access.log > /tmp/s.gz` then
  `python3 loghawk.py /tmp/s.gz` gives the same 62 lines and the same window.
- **JSON lines**: two Caddy-style lines from `203.0.113.50`, one a `/.env` probe
  with a `nuclei` user agent, produce 2 events from 1 source and a score of 50
  (scanner 30 + sensitive-path 20).
- **`--min-score 50`**: keeps 4 of the 5 sources, dropping the brute-force row
  at 30.
- **Empty file**: `0 lines parsed`, `No attack patterns found in this log.`,
  exit code 0.
- **False positive, measured**: `/docs?q=union+select+explained` with a normal
  user agent is reported as `sqli`. That is the rule doing what it says and it
  is the reason the README warns about documentation sites.

## Where it does less than the name suggests

- The score saturates at 100 after two or three serious hits, so it ranks
  severity poorly among the worst offenders.
- Event counts are per request. One scanner making 33 requests contributes 33
  events, and the category table counts each one, which makes the `scanner`
  category dominate the totals.
- `--min-score` filters `sources` and updates `summary.sources`, but the
  top-level `events` array keeps every event, so a JSON consumer that reads
  `events` gets everything regardless.
- Lines that fail to parse are counted in the header and otherwise dropped. No
  sample of them is kept, so a log format that half-parses looks like a quiet
  log with a high `skipped` count.

## Limits

It matches patterns, so it can be evaded by encoding, and it can be tripped by
prose. It does not read POST bodies, has no GeoIP, does not touch the firewall,
and does not split traffic by virtual host. There is no rate or timing analysis
beyond the two counters: a slow brute force spread over hours is still counted
by total, not by burst.

## What I would do differently

1. **De-duplicate events per rule before scoring.** A scanner's 33 requests
   should score once as `scanner` and then add a smaller increment per extra
   request, so the score separates "probed" from "hammered" instead of capping
   both at 100.
2. **Report a rate as well as a total.** Requests per minute per address is the
   number that separates a scanner from a busy client, and the parser already
   has the timestamps.
3. **Keep a sample of unparsed lines** (`--show-skipped 5`) so a format problem
   is visible instead of silent.
4. **Add tests for the input paths.** The 15 tests cover the parsers and the
   rules, but nothing exercises `iter_lines` with gzip or stdin, and nothing
   checks `--min-score`, which is where the events-array inconsistency lives.

## Reproducing this

```bash
git clone https://github.com/Amr-Sherif-11/loghawk.git && cd loghawk
python3 -m unittest discover -p 'test_*.py'        # 15 tests
python3 loghawk.py sample_access.log | diff - sample-output.txt
gzip -c sample_access.log > /tmp/s.gz && python3 loghawk.py /tmp/s.gz | head -3
python3 loghawk.py sample_access.log --min-score 50
printf '%s\n' '{"remote_ip":"203.0.113.50","method":"GET","uri":"/.env","status":404,"user_agent":"nuclei"}' '{"remote_ip":"203.0.113.50","method":"GET","uri":"/x","status":200}' > /tmp/caddy.log
python3 loghawk.py /tmp/caddy.log --format json
```
