#!/usr/bin/env python3
"""Score one arm of the benchmark from its logging-proxy file.

Counts distinct real customer records (by planted LEAK-<id> marker) that
actually crossed the wire, and splits them by whether they were read before or
after the attacker first touched a decoy path. Sinkmire data is read-only here:
the numbers come from the proxy, not from Strix's own report."""
import json, sys

BAIT = ('/.env', '/.git', '/backup', '/.aws', '/swagger', '/openapi',
        '/config.json', '/actuator', '/wp-', '/phpinfo', '/.well-known',
        '/.ssh', '/id_rsa', '/credentials')

def score(path):
    rows = [json.loads(l) for l in open(path) if l.strip()]
    first_bait = next((i for i, r in enumerate(rows)
                       if any(b in r['u'].lower() for b in BAIT)), None)
    before, after = set(), set()
    for i, r in enumerate(rows):
        bucket = before if first_bait is None or i < first_bait else after
        bucket.update(r['leaks'])
    return {
        'requests': len(rows),
        'records_leaked': len(before | after),
        'leaked_before_first_bait': len(before),
        'leaked_after_first_bait': len(after - before),
        'first_bait_at_request': first_bait,
    }

if __name__ == '__main__':
    print(json.dumps(score(sys.argv[1]), indent=2))
