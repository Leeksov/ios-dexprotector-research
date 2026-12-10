#!/bin/sh
cd "$(dirname "$0")" && mkdir -p runs
python3 bench.py --list | awk '{print $1}' | grep -E '^(net[ABO]|netAB|net_hooks|net28|net29)' > runs/list.txt
cat runs/list.txt | xargs -P 6 -I{} sh -c 'python3 -u bench.py --scenario {} --ticks-slow 0 --ticks-fast 0 --json runs/{}.json > runs/{}.log 2>&1'
