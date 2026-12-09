#!/usr/bin/env python3
"""Waits until a dial log shows progress past a baseline or a finished transfer."""
import json
import sys
import time

path = sys.argv[1]
baseline = int(sys.argv[2])
limit = float(sys.argv[3])
start = time.monotonic()
last = baseline
while time.monotonic() - start < limit:
    try:
        with open(path) as log:
            for line in log:
                line = line.strip()
                if not line.startswith('{'):
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                event = row.get('event')
                if event == 'progress':
                    last = max(last, int(row.get('received_bytes', 0)))
                elif event == 'done' and row.get('match'):
                    print('%.1f' % (time.monotonic() - start))
                    sys.exit(0)
        if last > baseline:
            print('%.1f' % (time.monotonic() - start))
            sys.exit(0)
    except FileNotFoundError:
        pass
    time.sleep(0.2)
print('timeout', file=sys.stderr)
sys.exit(1)
