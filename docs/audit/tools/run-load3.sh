#!/bin/bash
# Section 5's method: per scenario one warm-up run (c=10, discarded), then three 12 s runs at c=1, 10 and 50.
cd "$(dirname "$0")"
for s in users_default users_search users_deep_page servers_default pqc_default certs_api unread_count stats_users page_users_html; do
  node load2.js http://localhost:18080 scen-$s.json 10 12 > /dev/null 2>&1
  for c in 1 10 50; do
    for run in 1 2 3; do
      printf '%s c=%s run=%s ' "$s" "$c" "$run"; node load2.js http://localhost:18080 scen-$s.json $c 12 2>&1 | tail -1
    done
  done
done
