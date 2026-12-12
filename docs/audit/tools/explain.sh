#!/bin/bash
# Scaled EXPLAIN on a throwaway database ("scale") on the throwaway PostgreSQL 16 server (127.0.0.1:55432).
# Copies the harness directory_user table (synthetic demo data) and replicates it to ~200k rows.
set -e
P="psql -h 127.0.0.1 -p 55432 -U postgres -v ON_ERROR_STOP=1"
$P -qc "drop database if exists scale" -c "create database scale"
pg_dump -h 127.0.0.1 -p 55432 -U postgres -t directory_user harness | $P -q -d scale >/dev/null
$P -d scale -q <<'SQL'
insert into directory_user (id,dn,uid,common_name,display_name,given_name,surname,email,title,employee_type,country_of_affiliation,
  duty_organization,duty_sub_organization,certificate_count,certificate_status,earliest_expiry,latest_expiry,first_seen_at,last_synced_at,version)
select id + k*100000, 'k='||k||','||dn, uid||k, common_name, display_name, given_name, surname, k||'.'||email, title, employee_type,
  country_of_affiliation, duty_organization, duty_sub_organization, certificate_count, certificate_status,
  earliest_expiry + (k||' minutes')::interval, latest_expiry, first_seen_at, last_synced_at, version
from directory_user, generate_series(1,66) k;
vacuum analyze directory_user;
SQL
Q_WHERE="(lower(display_name) like '%smi%' or lower(uid) like '%smi%' or lower(email) like '%smi%' or lower(title) like '%smi%' or lower(employee_type) like '%smi%' or lower(duty_organization) like '%smi%' or lower(country_of_affiliation) like '%smi%' or lower(dn) like '%smi%') and (certificate_status is null or certificate_status<>'EXPIRED')"
run() { echo "### $1"; $P -d scale -Atc "explain (analyze, buffers, timing off, summary on) $2" | grep -E 'Scan|Sort|Limit|Aggregate|Bitmap|Execution Time|Buffers: shared' | head -12; }
echo "rows: $($P -d scale -Atc 'select count(*) from directory_user')"
run "A. unfiltered total (every draw)" "select count(*) from directory_user"
run "B. default page (order by earliest_expiry, first 25)" "select * from directory_user where 1=1 and (certificate_status is null or certificate_status<>'EXPIRED') order by earliest_expiry offset 0 rows fetch first 25 rows only"
run "C. default filtered count" "select count(id) from directory_user where 1=1 and (certificate_status is null or certificate_status<>'EXPIRED')"
run "D. search page '%smi%' (8-column LIKE)" "select * from directory_user where $Q_WHERE order by earliest_expiry offset 0 rows fetch first 25 rows only"
run "E. search filtered count" "select count(id) from directory_user where $Q_WHERE"
run "F. deep page offset 9975" "select * from directory_user where 1=1 and (certificate_status is null or certificate_status<>'EXPIRED') order by earliest_expiry offset 9975 rows fetch first 25 rows only"
echo "### creating pg_trgm GIN indexes on lower(col) for the 8 searched columns (remediation experiment)"
$P -d scale -q -c "create extension if not exists pg_trgm" $(for c in display_name uid email title employee_type duty_organization country_of_affiliation dn; do echo -c "create index on directory_user using gin (lower($c) gin_trgm_ops)"; done) -c "analyze directory_user"
$P -d scale -Atc "select pg_size_pretty(sum(pg_relation_size(indexrelid))) from pg_index i join pg_class c on c.oid=i.indexrelid where c.relname like '%lower%idx' or c.relname like 'directory_user_lower%'" | sed 's/^/trigram index total size: /'
run "D'. search page with trigram indexes" "select * from directory_user where $Q_WHERE order by earliest_expiry offset 0 rows fetch first 25 rows only"
run "E'. search filtered count with trigram indexes" "select count(id) from directory_user where $Q_WHERE"
