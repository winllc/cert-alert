#!/bin/bash
# Runtime confirmation of reviewer error-handling claims against the throwaway harness.
B=http://localhost:18080
C=$(node -e 'const s=require("./scen-users_default.json");const r=s.requests?s.requests[0]:s;process.stdout.write((r.headers||s.headers).cookie)')
T=$(node -e 'const s=require("./scen-users_default.json");const r=s.requests?s.requests[0]:s;process.stdout.write((r.headers||s.headers)["x-csrf-token"])')
BODY=$(node -e 'const s=require("./scen-users_default.json");const r=s.requests?s.requests[0]:s;process.stdout.write(r.body)')
req(){ # label method url [body]
  printf '%-44s ' "$1"; curl -s -o last.out -w '%{http_code}' -X "$2" "$B$3" -H "Cookie: $C" -H "x-csrf-token: $T" -H 'Content-Type: application/json' ${4:+--data-binary "$4"}; printf '  %s\n' "$(head -c 160 last.out | tr '\n' ' ')"; }
req "WEB-1 malformed JSON body"            POST "/api/v1/projects" '{'
req "WEB-1 path type mismatch"             GET  "/api/v1/users/abc/audit"
req "WEB-1 query type mismatch"            GET  "/api/v1/sync/runs?limit=x"
ORD=$(node -e 'const b=JSON.parse(process.argv[1]);b.order=[{column:999,dir:"asc"}];console.log(JSON.stringify(b))' "$BODY")
req "WEB-2 order index out of range"       POST "/api/v1/datatables/users" "$ORD"
DIR=$(node -e 'const b=JSON.parse(process.argv[1]);b.order=[{column:1,dir:"x"}];console.log(JSON.stringify(b))' "$BODY")
req "WEB-2 bad order dir"                  POST "/api/v1/datatables/users" "$DIR"
req "WEB-2 expiringWithinDays=MAX_INT"     POST "/api/v1/datatables/users?expiringWithinDays=2147483647" "$BODY"
req "WEB-10 certificates page overflow"    GET  "/api/v1/certificates?page=2147483647&size=500"
req "WEB-10 audit events page overflow"    GET  "/api/v1/admin/audit/events?page=2147483647&size=200"
req "control: normal users draw"           POST "/api/v1/datatables/users" "$BODY"
