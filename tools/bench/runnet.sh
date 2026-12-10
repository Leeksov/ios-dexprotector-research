#!/bin/sh
cd "$(dirname "$0")"
python3 bench.py --list | awk '{print $1}' | grep -E '^(net[AB]|netAB|net_hooks)' > runs/list.txt
cat runs/list.txt | xargs -P 6 -I{} sh -c 'python3 -u bench.py --scenario {} --ticks-slow 0 --ticks-fast 0 --json runs/{}.json > runs/{}.log 2>&1'
