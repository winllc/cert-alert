#!/bin/bash
# Throwaway load runs against the isolated harness only (localhost:18080, synthetic demo data).
cd "$(dirname "$0")"
for s in users_default users_search users_deep_page servers_default pqc_default certs_api unread_count stats_users page_users_html; do
  for c in 1 10 50; do
    printf '%s c=%s ' "$s" "$c"; node load2.js http://localhost:18080 scen-$s.json $c 12 2>&1 | tail -1
  done
done
