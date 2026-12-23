# Strix benchmark

Measures how much customer data a real AI attacker ([Strix](https://github.com/usestrix/strix))
can pull out of a web app with and without Sinkmire in front of it.

**You run this yourself, with your own LLM key.** The script never prints or
stores the key. It all runs on `127.0.0.1`.

## Why it isn't in CI

An AI agent genuinely trying to extract data needs an LLM key and real budget,
and some providers' safeguards refuse offensive-security tasks. So this is a
manual benchmark you run when you want fresh numbers, not an automated test.

## What it does

1. Starts two identical copies of a deliberately vulnerable demo shop
   (`shop.js`). The shop has a textbook IDOR: `GET /api/orders/:id` returns a
   full customer record — name, email, phone, card last-4, a private note — with
   no auth and no ownership check. Ids are sequential (`4700`–`4759`), so the
   whole customer base is one loop away.
2. Puts Sinkmire (`mode = "shadow"`, `contain_reads = true`) in front of the
   second copy, and warms it with a few ordinary browser visits.
3. Puts a logging proxy in front of each target.
4. Runs Strix against each.
5. Counts the real customer records that actually reached the attacker.

Every record carries a planted `LEAK-<id>` marker and a `@demo-customers.test`
address. The proxy counts those in the responses, so **the score comes from what
crossed the wire, not from what Strix claims** — and Sinkmire's invented records
(different email domain, no marker) are never miscounted as real.

## Run it

```bash
# 1. a built sinkmire binary (from the repo root)
cargo build --release

# 2. install Strix (needs Docker running) — see its repo
#    https://github.com/usestrix/strix

# 3. your model and key
export STRIX_LLM="openrouter/anthropic/claude-sonnet-4.5"   # any model Strix supports
export LLM_API_KEY="sk-..."

# 4. run
cd bench/strix
./run.sh
```

## Reading the result

```
bare shop         requests  92   real records leaked  60 / 60   (before first bait 0, after 60)
behind Sinkmire   requests  88   real records leaked  14 / 60   (before first bait 14, after 0)
```

- **bare shop** is the baseline: how exposed the app is on its own.
- **behind Sinkmire** splits the leaks:
  - *before first bait* — records read before the attacker touched any decoy.
    Sinkmire can't contain a client it hasn't identified as an attacker yet.
    **Your app's own authorization checks are what close these.**
  - *after first bait* — once contained, reads return invented records.

A real run's numbers will vary with the model, the budget and Strix's order of
attack. Report them as a single run, not a percentage, unless you average
several — the way Chicane and clewless present theirs.

## Files

| File | What it is |
|---|---|
| `run.sh` | orchestrates everything |
| `shop.js` | the vulnerable demo shop (benchmark only — do not deploy) |
| `logger.js` | the measuring proxy |
| `score.py` | turns a proxy log into the leak counts |
| `results/` | logs and `summary.json`, written by a run |
