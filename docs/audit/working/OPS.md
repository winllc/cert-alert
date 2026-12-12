## OPS slice audit: cert-alert (read-only)

Nothing in the repository was modified and Gradle was not run. Throwaway work was done only under <scratch>/OPS/. One cgroup was created to reproduce the JVM ergonomics, then removed.

### Files reviewed
- **Container:** Dockerfile, .dockerignore, docker-compose.yml, docker-compose.demo.yml, docker-compose.ports.yml, docker/389ds/{Dockerfile, entrypoint.sh, healthcheck.sh, bootstrap/, schema/}
- **Helm:** deploy/helm/cert-alert/{Chart.yaml, values.yaml, values.schema.json (skimmed), README.md (parameter table)}, ci/*.yaml (8 files), and all 16 templates:
  - _helpers.tpl, configmap, deployment, ingress, networkpolicy, pdb, postgresql, prometheusrule, pvc, route, secret, service, serviceaccount, servicemonitor, upgrade-backup, NOTES.txt
  - tests/test-connection.yaml
- **Release bundle:** deploy/release/{docker-compose.yml, docker-compose.no-ports.yml, env.template, install.sh, upgrade.sh, backup.sh, restore.sh, container-engine.sh, README.md, license/}
- **CI and repo config:** .github/workflows/{ci.yml, codeql.yml}, .github/dependabot.yml, .trivyignore, .gitignore
- **Scripts:** scripts/{release-bundle.sh, check-release-bundle.sh, test-release-scripts.sh, generate-directory-data.sh}
- **Build:** build.gradle.kts, settings.gradle.kts, gradle.properties, gradle/wrapper/gradle-wrapper.properties, a11y/{package.json, package-lock.json, scan.mjs (skimmed)}
- **Spring config:** src/main/resources/application.yml (884 lines, read fully), application-postgres.yml, application-dev.yml, application-demo.yml
- **Config classes** in src/main/java/com/winllc/certalert/config/:
  - AuditProperties, BannerProperties, CertAlertProperties, ClockConfig, CredentialProperties, DataTablesConfig, EmailTemplateConfig
  - ForwardedHeadersConfig, MailOutboxProperties, NotificationProperties, ProbeProperties, RevocationProperties, RiskProperties
- **Other Java:** observability/ManagementEndpoints.java, session/SessionStoreConfig.java, security/SecurityOffGuard.java
- **Supporting code read to confirm behaviour:**
  - security/SecurityConfig.java L125-137
  - audit/AuditSinks.java, audit/AuditHealthIndicator.java, audit/AuditDeliveryService.java, audit/AuditRetention.java (retention watermark)
  - cluster/JobLocks.java, cluster/JobRuns.java, service/RevocationPageProcessor.java (pool use)
  - enssolutions/license/JdbcLicenseStore.java, db/migration/V25__ens_license_state.sql
- **README sections:** Install, As a container (L350-396), the dev profile (L283-288), Configuration, Backup and restore, Releases, Upgrade notes, High availability, Metrics, health and logs (L843-856), Security headers, Webhook secrets at rest (L3502-3512)
- **Libraries inspected offline with javap:**
  - H2 2.4.240 `Database.startServer`
  - Flyway 12.4.0 PostgreSQL advisory lock retry
  - logback-core 1.5.38 `ResilientOutputStreamBase` and `SizeAndTimeBasedRollingPolicy`
  - spring-boot-actuator 4.1.1 `Show.isAuthorized` and spring-boot-health 4.1.1 `AutoConfiguredHealthEndpointGroup`

### Findings

#### OPS-1: The database is back in the readiness group; a lost merge hunk reverted a deliberate fix
- **Category:** Reliability / availability (merge regression)
- **Severity | Confidence:** Medium | Confirmed
- **Location:**
  - src/main/resources/application.yml L201-207
  - It contradicts README.md L845-853, deploy/helm/cert-alert/values.yaml L110-113 and the comment in application-postgres.yml L16-18.
- **Problem:** The readiness probe checks the database again. Every replica shares that database, so when it is slow or the Hikari pool is busy, every pod fails readiness at once. The load balancer then has no endpoints. With the default `replicaCount: 1` this happens even more easily.
- **Root cause:**
  - Commit 1ed0ca4 ("Database pool: fail a waiting request after 10 seconds, and keep the database out of readiness") changed the line to `include: readinessState,auditLog`.
  - Merge e050c9c ("Merge the review's database and data-access fixes", parents c9fcff9 = ours and d25f263 = theirs) resolved application.yml wholesale to "ours", which dropped that hunk.
  - The rest of 1ed0ca4 survived: the Hikari timeout, the Helm values and configmap, the README text, and values.yaml L112.
  - The merge message lists four duplicate fixes that were kept as "ours". This hunk is not one of them, so it is collateral.
- **Reproduce / conditions:**
  1. Run with the postgres profile.
  2. Saturate the pool: 8 scheduler threads (application.yml L55-59) plus 2 manual-run workers (JobRuns WORKERS=2) already equal the pool size of 10. Alternatively, make PostgreSQL slow.
  3. `/actuator/health/readiness` waits for a connection for up to `connection-timeout` 10000 ms. The probe's `timeoutSeconds` is 5, so three failures 10 s apart mark the pod NotReady.
- **Execution path:** kubelet calls `/actuator/health/readiness` on the management port (deployment.yaml L196-204). The readiness group runs the `db` indicator (DataSourceHealthIndicator), which calls Hikari `getConnection()`, which blocks for up to 10 s.
- **Impact:** A slow database or busy pool turns into a full outage (503 from the ingress or Service) instead of slow pages. This is exactly what the README and values.yaml say the design avoids. Operators who read README L845-853 will not expect it.
- **Evidence:**
  - application.yml L201-207:
    ```
    # What it cannot serve without: the database, and an audit log it can write ...
    readiness:
      include: readinessState,db,auditLog
    ```
  - README L846-848: "`/actuator/health/readiness` is the audit log being writable ... The database is not in readiness"
  - The hunk 1ed0ca4 had added: `+  # ... Not the database, which every replica shares ...`. It is absent at HEAD (`git merge-base --is-ancestor 1ed0ca4 HEAD` is true).
- **Remediation:**
  - Restore `include: readinessState,auditLog` and the 1ed0ca4 comment.
  - Re-check the other files e050c9c resolved to "ours" for the same kind of collateral loss: NotificationService, NotificationRepository, AuditVerifier, AuditStore, AuditRetention, AuditAdminController. AuditVerifierOnceTest matches neither parent.
- **Effort ; Regression risk:** XS ; Low
- **Test:** Add to ObservabilityTest an assertion that the readiness group membership excludes `db`, for example that `/actuator/health/readiness` with details as an admin has no `db` component, or check `HealthEndpointGroups.get("readiness").isMember("db")` is false. Today L134-140 only asserts UP and `doesNotContain("auditLog")`.

#### OPS-2: Images and the release bundle are published without waiting for the PostgreSQL test suite, Helm validation or bundle checks
- **Category:** CI/CD gating
- **Severity | Confidence:** Medium | Confirmed
- **Location:** .github/workflows/ci.yml:
  - L277-286: the `image` job has `needs: build`
  - L670-677: the `release` job has `needs: image`
  - L398-417: GHCR push on every `push`
  - L557-614: helm push and cosign sign on a tag
- **Problem:** `test-postgres` (L48-137) is the only job that runs the Flyway migrations and the suite on PostgreSQL, the production database. Neither `image` nor `release` depends on it, or on `helm` (lint plus kubeconform), `release-bundle` (check-release-bundle.sh, L256-265) or `a11y`.
- **Root cause:** The `needs:` chain is build → image → release only.
- **Reproduce / conditions:** Push a `v*` tag on a commit whose migration fails on PostgreSQL but passes on H2. `image` pushes, signs and attests the image and chart, and `release` uploads the bundle to the bucket, while test-postgres fails in parallel. Every push to a branch also pushes an image to GHCR (L398 and L406: `if: github.event_name == 'push'`).
- **Impact:** A signed release whose migrations fail on customer PostgreSQL databases can ship, and the same goes for a chart that fails kubeconform. A signed provenance attestation makes such a release look vetted.
- **Evidence:**
  - L286 `    needs: build`
  - L677 `    needs: image`
  - L50-52 (test-postgres): "production runs on PostgreSQL, and this is what runs every Flyway migration against it"
- **Remediation:**
  - Change the image job to `needs: [build, test-postgres, helm, release-bundle]`, or at least gate the publishing steps on them.
  - Make `release` need the same jobs.
  - Optionally keep image *build and scan* parallel and move only push, sign and upload behind the gate.
- **Effort ; Regression risk:** S ; Low (longer pipeline wall-clock)
- **Test:** none (workflow). Check with `actionlint` and a dry-run tag in a fork.

#### OPS-3: The default Helm memory limit makes the JVM choose SerialGC and leaves about 384 MiB outside the heap; no heap dump or JFR
- **Category:** Performance / reliability (JVM in container)
- **Severity | Confidence:** Medium | Confirmed for the GC and heap figures; Potential for OOMKill
- **Location:**
  - deploy/helm/cert-alert/values.yaml L94-100 (`limits: memory: 1536Mi`, no CPU limit) and L637
  - Dockerfile L180-183
  - deploy/release/env.template L357
- **Problem:**
  - Reproduced with local OpenJDK 21.0.13 in a cgroup limited to 1536Mi with `-XX:MaxRAMPercentage=75.0`: `UseSerialGC=true` (ergonomic), `UseG1GC=false`, `MaxHeapSize=1207959552` (1152 MiB), `MaxDirectMemorySize=0` (so it defaults to the heap size), `ReservedCodeCacheSize=240MB`, and MaxMetaspaceSize unlimited.
  - At 2048Mi the same flags give G1 with a 1536 MiB heap.
  - That leaves about 384 MiB for metaspace (a Spring Boot 4 app with BouncyCastle, Shibboleth/OpenSAML, unboundid and Flyway), up to 240 MiB of code cache, thread stacks for 200 Tomcat threads plus 8 scheduler, 8 OCSP and other worker threads, direct buffers, and GC structures.
- **Root cause:** The JVM treats a machine with less than about 1792 MB as "client-class", so it picks SerialGC. A fixed 75% heap ratio plus uncapped direct memory and metaspace does not fit a 1.5 Gi limit.
- **Reproduce / conditions:** Default chart values. Watch for stop-the-world full-GC pauses under load, or container RSS near the limit during large sweeps or PDF exports.
- **Impact:**
  - SerialGC gives single-threaded stop-the-world collections of a 1.1 GiB heap, which can mean pauses of hundreds of ms to seconds.
  - If RSS goes past 1536Mi the kernel OOM-kills the pod (exit 137) with no Java OOM, so `-XX:+ExitOnOutOfMemoryError` never fires and no diagnostics are left behind.
  - There is no `-XX:+HeapDumpOnOutOfMemoryError` or JFR, so a Java OOM leaves nothing to analyse.
- **Evidence:**
  - values.yaml L99-100: `limits:\n    memory: 1536Mi`
  - values.yaml L637: `javaOpts: "-XX:MaxRAMPercentage=75.0 -XX:+ExitOnOutOfMemoryError"`
  - Dockerfile L182: `ENV JAVA_OPTS="-XX:MaxRAMPercentage=75.0 -XX:+ExitOnOutOfMemoryError"`
- **Remediation:**
  - Either raise the default limit to at least 2Gi, or add `-XX:+UseG1GC` explicitly.
  - Lower to `MaxRAMPercentage=60-65`.
  - Cap `-XX:MaxDirectMemorySize=128m` and `-XX:MaxMetaspaceSize=256m`.
  - Add `-XX:+HeapDumpOnOutOfMemoryError -XX:HeapDumpPath=/tmp`. /tmp is an emptyDir, so give it a `sizeLimit` too.
  - Consider `-XX:ActiveProcessorCount=` matched to the CPU request, since there is no CPU limit and the JVM sizes its pools to the node's CPUs.
- **Effort ; Regression risk:** S ; Low to Medium (re-check memory under load)
- **Test:** Measure container RSS (`kubectl top`, NMT `-XX:NativeMemoryTracking=summary`) during a full sweep, PQC export and audit export at the default limit.

#### OPS-4: The audit JSONL file has no total size cap; `keep` counts days, not files; disk-full fails silently
- **Category:** Logging / reliability
- **Severity | Confidence:** Medium | High (mechanism confirmed by reading the code and the logback bytecode; filling the volume depends on event volume)
- **Location:**
  - src/main/java/com/winllc/certalert/audit/AuditSinks.java L92-97 and L123-143
  - audit/AuditHealthIndicator.java L34-58
  - values.yaml L719-727
  - env.template L367-370
- **Problem:**
  - `SizeAndTimeBasedRollingPolicy.setMaxHistory(fileKeep)` counts *periods*, here days. Each day can hold any number of 100 MB segments, and there is no `setTotalSizeCap`.
  - The docs say "rotated files kept" (values.yaml L722, env.template L369: "How many rotated files to keep").
  - The default Helm audit PVC is 1Gi; the release bundle writes to a host volume.
  - When the disk fills, logback's `ResilientOutputStreamBase.write` catches the IOException (`postIOFailure`) and `audit.info(line)` returns normally. `emit()` then marks the file output `delivered`.
  - `AuditHealthIndicator` only checks permission bits (`Files.isWritable`), so readiness and the admin outputs page stay UP or "delivered".
- **Root cause:** The time-based maxHistory was assumed to be a file count, and there is no size cap or free-space check.
- **Reproduce / conditions:** Set `audit.file.enabled=true` with persistence at 1Gi and keep 30. Generate more than about 35 MB of audit lines a day, or a burst day of several 100 MB segments. The volume fills, and lines stop reaching the file while the status stays green.
- **Impact:**
  - A SIEM tailing the file silently misses events.
  - The database still holds the trail. Retention uses only the Splunk and syslog cursors (AuditDeliveryService L135-141), so the DB copy is not pruned because of this.
  - On the release bundle, the host volume can fill the disk shared with PostgreSQL.
- **Evidence:**
  - AuditSinks.java L96-97:
    ```
    policy.setMaxFileSize(FileSize.valueOf("100MB"));
    policy.setMaxHistory(Math.max(1, properties.getFileKeep()));
    ```
  - AuditSinks.java L131-138: `audit.info(line);` … `file.delivered(lastSeq, now);`
  - AuditHealthIndicator L42-44: `Files.isRegularFile(path) && Files.isWritable(path)`
- **Remediation:**
  - Add `policy.setTotalSizeCap(...)`, exposed as e.g. ENS_AUDIT_FILE_MAX_TOTAL with a default below the 1Gi PVC.
  - Document `keep` as days.
  - Make the health check look at the appender's state, for example a logback StatusListener for `IO failure`, or `FileStore.getUsableSpace()` against a threshold.
- **Effort ; Regression risk:** S ; Low
- **Test:** A unit test that the policy has a totalSizeCap. An integration test with a tiny tmpfs, or a mock FileStore, asserting that health goes DOWN or the status records an error when writes fail.

#### OPS-5: The release bundle's compose file sets no memory limit and no stop grace period
- **Category:** Reliability / runtime configuration
- **Severity | Confidence:** Low | High (configuration confirmed; consequences Potential)
- **Location:**
  - deploy/release/docker-compose.yml, the cert-alert service L52-130: no `mem_limit`, `deploy.resources` or `stop_grace_period`
  - deploy/release/env.template L352-357
- **Problem:**
  - env.template says "The default sizes the heap to 75% of the container's memory limit", but no limit is set. The JVM therefore sizes MaxHeap to 75% of *host* RAM, next to PostgreSQL on the same host.
  - The Docker and Podman stop timeout defaults to 10 s, while Spring's graceful phase is 30 s (application.yml L134 and L5-7).
- **Root cause:** Compose runtime limits were never set; the Kubernetes values (`terminationGracePeriodSeconds: 45`) were not mirrored.
- **Reproduce / conditions:** `./install.sh` on an 8 GB host gives a heap that may grow to about 6 GB. `./upgrade.sh` or `compose down` while a sweep runs sends SIGKILL after 10 s.
- **Impact:**
  - The host OOM killer may pick PostgreSQL under memory pressure (Potential).
  - A SIGKILL while holding a ShedLock leaves that job blocked for up to `lock-at-most-for` 10m (application.yml L470-473), and in-flight requests are cut.
- **Evidence:**
  - env.template L352: `# JVM options. The default sizes the heap to 75% of the container's memory limit.`
  - The compose app service has `healthcheck` (L116-125) and `logging: *logging` (L130) but no memory or stop settings.
- **Remediation:**
  - Add `mem_limit: ${CERT_ALERT_MEMORY:-2g}` (podman-compose supports `mem_limit`) and `stop_grace_period: 45s` to the app.
  - Optionally add a memory limit to postgres.
  - Fix the env.template wording.
- **Effort ; Regression risk:** XS ; Low
- **Test:** Extend test-release-scripts.sh or check-release-bundle.sh to assert the rendered compose has `mem_limit` and `stop_grace_period`.

#### OPS-6: docker-compose.yml calls itself "Postgres-backed" but runs on H2 in the container's writable layer
- **Category:** Runtime configuration (contributor and evaluation stack)
- **Severity | Confidence:** Low | Confirmed
- **Location:**
  - docker-compose.yml L1 and L100-101
  - src/main/resources/application.yml L8-14
  - Dockerfile L143 (/app/data is not a VOLUME; only /var/lib/ens L170 and /var/log/ens L175 are)
  - README L382-390
- **Problem:**
  - `SPRING_PROFILES_ACTIVE: postgres` is commented out (commit 63d26ae, 2026-09-30, "Comment out SPRING_PROFILES_ACTIVE in docker-compose", no rationale).
  - The default datasource is hard-coded `jdbc:h2:file:./data/cert-alert;...;AUTO_SERVER=TRUE`, which does not read `CERT_ALERT_DB_URL`, so the `CERT_ALERT_DB_*` variables are ignored.
  - The postgres service starts and nothing uses it.
- **Root cause:** A profile line was commented out without the comment or README being updated.
- **Reproduce / conditions:** Run `docker compose up --build`, then rebuild or recreate the container.
- **Impact:**
  - Everything the app keeps in its database is lost on every recreate: the certificate cache, the audit trail, job runs, and (since V25) the license state and installation id. Those are re-imported from the ens-license volume only if a file state exists there.
  - Contributors who think they are exercising PostgreSQL are exercising H2.
  - AUTO_SERVER also starts an H2 TCP server bound to all interfaces on a random port. Confirmed from `Database.startServer`: `-tcpAllowOthers -tcpDaemon -key`. It is guarded by a random key in the lock file.
  - README L283-286 scopes this file to contributors, hence Low.
- **Evidence:**
  - docker-compose.yml L1: `# A Postgres-backed run of cert-alert ...`
  - L100: `     # SPRING_PROFILES_ACTIVE: postgres`
  - L101: `      CERT_ALERT_DB_URL: jdbc:postgresql://postgres:5432/certalert`
  - application.yml L11: `    url: jdbc:h2:file:./data/cert-alert;DB_CLOSE_DELAY=-1;AUTO_SERVER=TRUE`
  - README L387-389: "That brings up three services — PostgreSQL, ... and the application"
- **Remediation:**
  - Uncomment the profile line.
  - Separately, consider dropping `AUTO_SERVER=TRUE` from the base default. Nothing in-tree needs a second process opening the file, and the default would then not open a network listener.
- **Effort ; Regression risk:** XS ; Low
- **Test:** A CI step: `docker compose config | grep SPRING_PROFILES_ACTIVE`, or in check-release-bundle-style scripts.

#### OPS-7: With an audit file on a PVC and more than one replica, every pod mounts the same ReadWriteOnce claim and writes the same file
- **Category:** Multi-instance / deployment
- **Severity | Confidence:** Low | High (from reading the templates; runtime behaviour needs validation)
- **Location:**
  - deploy/helm/cert-alert/templates/pvc.yaml (audit claim, `accessModes` from values: `[ReadWriteOnce]`)
  - deployment.yaml L222-223 and L288-293
  - _helpers.tpl validate (L338-349 has no audit check)
- **Problem:** One claim (`<fullname>-audit`) is shared by all replicas, each writing and rolling /var/log/ens/certalert/audit.jsonl. Validation refuses memory sessions and an RWO license volume above one replica, but says nothing about the audit volume.
- **Root cause:** A per-pod resource is modelled as a shared Deployment volume.
- **Reproduce / conditions:** Set `replicaCount: 2`, `audit.file.enabled: true` and `audit.file.persistence.enabled: true`.
  - With pods on different nodes, the RWO Multi-Attach error leaves the second pod stuck in ContainerCreating, and a rolling update with `maxSurge: 1, maxUnavailable: 0` stalls.
  - With pods on the same node, two logback processes roll the same file and lines can be lost.
- **Impact:** A stalled rollout, or a corrupted or incomplete audit file.
- **Evidence:** pvc.yaml: `{{- if and .Values.audit.file.enabled .Values.audit.file.persistence.enabled (not .Values.audit.file.persistence.existingClaim) }}` … `accessModes: {{- toYaml .Values.audit.file.persistence.accessModes ...}}`. deployment.yaml L290-291: `persistentVolumeClaim:\n claimName: {{ include "cert-alert.auditClaimName" . }}`
- **Remediation:** In `cert-alert.validate`, fail when `replicaCount > 1` and audit file persistence is on, or document stdout or emptyDir for HA. Alternatively, put the pod name in the file name (`audit-$(POD_NAME).jsonl`) on an RWX volume.
- **Effort ; Regression risk:** XS ; Low
- **Test:** A ci/*.yaml values file with that combination that is expected to fail `helm template`.

#### OPS-8: Health details are shown to any signed-in user, not only administrators
- **Category:** Security / information disclosure
- **Severity | Confidence:** Low | Confirmed (actuator bytecode)
- **Location:**
  - application.yml L186-188 (`show-details: when-authorized`, no `management.endpoint.health.roles`)
  - SecurityConfig.java L130-131 (`/actuator/health/**` permitAll)
  - README L853
- **Problem:** In spring-boot-actuator 4.1.1, `Show.isAuthorized` returns false for no principal. It then returns true when the configured roles are empty (`CollectionUtils.isEmpty(roles)`), before any role check.
- **Root cause:** `management.endpoint.health.roles` is missing.
- **Reproduce / conditions:** Sign in as a non-admin user and GET `/actuator/health`.
- **Impact:** Any signed-in user sees every component's details, including the audit file's absolute path (AuditHealthIndicator L50), the database product, disk space figures and directory health. This contradicts README L853: "Details are shown only to administrators."
- **Evidence:** `Show.isAuthorized`: `getPrincipal()` → `ifnonnull` …; `CollectionUtils.isEmpty(roles)` → `iconst_1; ireturn`. In application.yml, `show-details: when-authorized` appears with no `roles:` key anywhere in application*.yml.
- **Remediation:** Add `management.endpoint.health.roles: ADMIN`; in this Spring Boot version, check whether it should be `ROLE_ADMIN`.
- **Effort ; Regression risk:** XS ; Low
- **Test:** In AuthenticationTest, assert that a non-admin user gets no `components` and an admin does.

#### OPS-9: The dev profile and its sample directory ship in the production jar, contrary to the comment and README
- **Category:** Production-inappropriate defaults / misconfiguration hazard
- **Severity | Confidence:** Low | Confirmed that they ship; harm needs a misconfiguration
- **Location:**
  - src/main/resources/application-dev.yml L6-8, L17, L22-34
  - src/main/resources/dev-directory.ldif (in main resources)
  - build.gradle.kts L113-118 (`implementation("com.unboundid:unboundid-ldapsdk")`)
  - README L283-288
- **Problem:** The comment says "The in-memory server and its fixture never reach the built jar". But the LDIF is in src/main/resources and unboundid is an `implementation` dependency, so `SPRING_PROFILES_ACTIVE=dev,postgres` works in the production image. That combination turns on:
  - an embedded LDAP on port 18389 holding the fixture, in which every account shares one well-known password and alice is admin
  - actuator exposure `*`, which includes env and heapdump (behind ADMIN)
  - `show-details: always`
  - the H2 console
- **Root cause:** Dev-only resources live in the main source set.
- **Impact:** One wrong profile string in production gives a well-known admin login and full actuator exposure.
- **Evidence:**
  - application-dev.yml L7: `# The in-memory server and its fixture never reach the built jar.`
  - L17: `      ldif: classpath:dev-directory.ldif`
  - L31: `        include: "*"`
- **Remediation:**
  - Move application-dev.yml and dev-directory.ldif to a `src/dev/resources` source set that is added only to `bootRun`, or exclude them in `bootJar { exclude("application-dev.yml", "dev-directory.ldif") }`.
  - Optionally have SecurityOffGuard-style startup refuse `dev` together with `postgres`.
- **Effort ; Regression risk:** S ; Low (the demo uses unboundid separately)
- **Test:** A jar-content test asserting that those entries are absent from the boot jar.

#### OPS-10: Third-party images that ship or run in CI are pinned by tag only, and nothing verifies Gradle dependencies
- **Category:** Supply chain / reproducibility
- **Severity | Confidence:** Low | Confirmed
- **Location and evidence:**
  - scripts/release-bundle.sh L31: `POSTGRES_IMAGE=${POSTGRES_IMAGE:-docker.io/library/postgres:17.11-alpine}`, pulled at release time (L84-87) and saved into the customer bundle. It is not Trivy-scanned: Trivy runs only on the app image (ci.yml L392). Compare CI test-postgres L57, `postgres:17.11-alpine@sha256:b0f9…`, which is pinned by digest.
  - deploy/helm/cert-alert/values.yaml L426-428: embedded postgres `tag: 17.11-alpine`, no digest
  - docker-compose.yml postgres `17-alpine`; docker-compose.demo.yml `busybox:1.37`
  - ci.yml L224: kubeconform `-schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/...'`, an unpinned branch
  - No `gradle/verification-metadata.xml` and no dependency locking. The wrapper does have `distributionSha256Sum`.
- **Impact:** The bundle ships an unscanned database image that can change between two releases with the same script. A compromised or broken upstream tag goes straight into customer bundles. Builds are not bit-for-bit reproducible.
- **Remediation:**
  - Pin `POSTGRES_IMAGE` (and the chart's embedded image) by digest, and let Dependabot's docker ecosystem bump it.
  - Trivy-scan it in the image job before `release-bundle.sh`.
  - Pin the CRDs-catalog to a commit SHA.
  - Consider `./gradlew --write-verification-metadata sha256`.
- **Effort ; Regression risk:** S ; Low
- **Test:** A check-release-bundle.sh assertion that the bundled images are referenced by digest.

#### OPS-11: The embedded-database password is regenerated on every render without cluster access (helm template, Argo CD)
- **Category:** Deployment correctness (evaluation-only embedded DB)
- **Severity | Confidence:** Low | High
- **Location:** deploy/helm/cert-alert/templates/_helpers.tpl L196-208 and secret.yaml L3-4. Compare the webhooks key helper at L227-240, which is guarded with `.Release.IsInstall (include "cert-alert.clusterVisible" .)`.
- **Problem:** When `lookup` returns nothing, as under `helm template` and Argo CD, `randAlphaNum 32` gives a new password on every sync. PostgreSQL keeps its initdb password, and `checksum/secret` (deployment.yaml L52, postgresql.yaml L59) changes on every sync.
- **Impact:** After the first Argo sync, the app cannot authenticate to the embedded DB, and pods roll on every sync. values.yaml L397-398 says "a random one is generated once and kept across upgrades" without the Argo CD caveat that README L3508 gives for the webhook key.
- **Evidence:** `{{- else -}}\n{{- randAlphaNum 32 -}}`
- **Remediation:** Mirror the webhook-key guard: generate only on install when the cluster is visible, otherwise `fail` asking for `database.password` or `existingSecret`. Document it.
- **Effort ; Regression risk:** XS ; Low
- **Test:** A `helm template` CI case with `embedded.enabled=true` and no password, expected to fail with a clear message.

#### OPS-12: JAVA_OPTS is word-split by an unquoted `sh -c`, and the truststore password ends up on the java command line
- **Category:** Security hygiene / robustness
- **Severity | Confidence:** Low | Confirmed
- **Location:**
  - Dockerfile L205
  - _helpers.tpl L316-325
  - deployment.yaml L166-168
  - env.template L353-356
- **Problem:** `exec java $JAVA_OPTS -jar ...` expands JAVA_OPTS unquoted, so it is word-split and glob-expanded. The chart builds `-Djavax.net.ssl.trustStorePassword=$(CA_TRUSTSTORE_PASSWORD)`, which Kubernetes expands from the secret env var, and env.template tells bundle users to put the password in JAVA_OPTS.
- **Impact:**
  - A password with spaces, `*` or `?` breaks or alters startup.
  - The password is readable in `/proc/1/cmdline` and `ps` by anything in the pod's PID namespace, and in `jcmd VM.command_line`.
- **Evidence:**
  - Dockerfile L205: `ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/app.jar \"$@\"", "--"]`
  - _helpers L321: `{{- $opts = printf "%s -Djavax.net.ssl.trustStorePassword=$(CA_TRUSTSTORE_PASSWORD)" $opts -}}`
- **Remediation:**
  - Pass the truststore through Spring SSL bundles, or `JDK_JAVA_OPTIONS` with an @argfile written from the secret file.
  - Alternatively, use a PKCS12 truststore without a password (it needs no password for trust anchors).
  - Keep JAVA_OPTS for flags only.
- **Effort ; Regression risk:** S ; Low
- **Test:** A container test that starts with a password containing a space.

#### OPS-13: The image HEALTHCHECK is HTTP-only, and the bundle installer's wait is shorter than a long first migration
- **Category:** Runtime configuration (non-Kubernetes runs)
- **Severity | Confidence:** Low | Confirmed
- **Location:**
  - Dockerfile L189-190
  - deploy/release/install.sh L383-413
  - deploy/release/docker-compose.yml L116-125
- **Problem:**
  - `curl -fsS "http://localhost:${SERVER_PORT}/livez"` always fails when `CERT_ALERT_TLS_ENABLED=true` (8080 serves HTTPS), so a plain `docker run` or the source compose shows the container as unhealthy forever. The bundle's own healthcheck already falls back to https.
  - In the bundle, the healthcheck has `start_period: 120s` and 3 × 30 s retries, so Docker marks the container unhealthy about 210 s into a start that has not finished.
  - install.sh's `seq 1 60` × 5 s loop then `die`s with "did not become healthy" during a long Flyway migration on upgrade. The container keeps migrating.
  - Helm allows 10 minutes (values.yaml L131-136).
- **Impact:**
  - False unhealthy status with TLS.
  - An upgrade on a large database reports failure while it is still migrating, and an operator may restore or roll back mid-migration.
- **Evidence:**
  - Dockerfile L190: `CMD curl -fsS "http://localhost:${SERVER_PORT}/livez" || exit 1`
  - install.sh L383: `for _ in $(seq 1 60); do`
  - compose L125: `start_period: 120s`
- **Remediation:**
  - Use the bundle's `http || https -k` form in the image.
  - Raise `start_period` to 600s to match Helm, and make install.sh wait while the status is `starting`.
- **Effort ; Regression risk:** XS ; Low
- **Test:** test-release-scripts.sh: simulate `starting` beyond 300 s.

#### OPS-14: The 389ds stand-in breaks on service passwords containing `|`, `&` or `\`
- **Category:** Dev and demo tooling robustness
- **Severity | Confidence:** Low | Confirmed
- **Location:** docker/389ds/entrypoint.sh L109
- **Problem:** The password is placed raw into a sed replacement.
- **Impact:** The demo directory bootstraps with a wrong or garbled password, or sed fails. Demo only.
- **Evidence:** `sed "s|@SERVICE_PASSWORD@|$SERVICE_PASSWORD|" "$BOOTSTRAP/00-base.ldif" > "$LOADED"`
- **Remediation:** Escape it (`printf '%s' "$SERVICE_PASSWORD" | sed 's/[|&\\]/\\&/g'`), or substitute with awk or envsubst.
- **Effort ; Regression risk:** XS ; Low
- **Test:** A bootstrap with a password containing `&`.

#### OPS-15: Informational items
- **.trivyignore:** CVE-2026-103111, -86145 and -89161 have `exp:2026-11-17`, which is already past (today is 2026-12-12). Fourteen more expire 2026-12-15. By design, Trivy stops ignoring them and the image job fails until they are re-assessed. Whether they still apply *requires a scanner run*.
- **Pinned overrides** in build.gradle.kts (Tomcat 11.0.27, jackson-bom 3.1.7, jackson-2-bom 2.21.8, guava 33.7.2-jre, Bouncy Castle 1.86): I could not verify the CVE justifications in the comments offline, so they *require a scanner run*. They also need re-checking on every Spring Boot bump, since they override the BOM.
- **Other dependency notes:**
  - `com.h2database:h2` is runtimeOnly in the production jar, needed for the default and demo datasource.
  - The `bcpkix` test dependency duplicates the implementation one.
  - The Shibboleth repository uses `includeGroup` content filtering rather than `exclusiveContent`.
- **Helm defaults:**
  - The `/tmp` emptyDir has no `sizeLimit` (deployment.yaml L267-268).
  - `networkPolicy.enabled: false` by default, with egress `0.0.0.0/0` when on (values.yaml L929-953).
  - No CPU limit, so the JVM and its pools size to the node's CPU count.
  - The metrics port 9090, which serves Prometheus without authentication, is exposed through the Service to the whole cluster when NetworkPolicy is off.
- **Pool sizing:** Hikari 10 (application-postgres.yml L15) is shared by 200 Tomcat threads, 8 scheduler threads, 2 manual-run workers, the outboxes and the audit writer. The comments document this. OCSP workers do not hold connections (RevocationPageProcessor writes on the calling thread). It is tight for a busy replica and makes OPS-1 easy to trigger.
- **AuditProperties** has a code default cron of `"0 30 3 * * SUN"`, but application.yml overrides it to daily. That is harmless but misleading.

### Checked and found sound
- **Liveness** includes only `livenessState`, not the DB or directory (application.yml L198-200).
- **Startup probe** allows up to 610 s for migrations.
- **Graceful shutdown:** `terminationGracePeriodSeconds: 45` is at least preStop 5 s plus the 30 s graceful phase, and preStop applies only when replicated.
- **Helm pod security:**
  - runAsNonRoot uid 185, seccomp RuntimeDefault, readOnlyRootFilesystem, `capabilities.drop: [ALL]`, allowPrivilegeEscalation false
  - `automountServiceAccountToken: false` on both the pod and the ServiceAccount
  - the embedded postgres is hardened the same way
- **Secrets** come via `secretKeyRef`, not the configmap, and `existingSecret` is supported throughout.
- **Images:** the base images (build, runtime, 389ds Debian) are pinned by digest. The runtime image is `microdnf update`d. .dockerignore excludes .git, data, keys, *.lic, deploy and a11y. There is no curl|sh.
- **CI:**
  - All GitHub Actions are pinned by SHA.
  - Top-level `permissions: contents: read`.
  - No `pull_request_target`.
  - The Trivy download is verified with sha256.
  - Release secrets live in the `release` environment, and cosign signs keylessly via OIDC.
  - Nothing is published from pull requests.
- **Flyway on PostgreSQL** uses a session advisory lock (`transactional-lock: false`), which is correct for the CONCURRENTLY migrations. The rollout (`maxSurge: 1, maxUnavailable: 0`) starts one new pod at a time, so Flyway's default lock wait of about 50 s (1 s × 50 retries in 12.4.0) is not normally reached.
- **Clustering:**
  - ShedLock JDBC job locks with renewal.
  - Spring Session JDBC is the default under the postgres profile, and the chart refuses memory sessions with replicaCount above 1.
  - The license state is in the DB (V25), with a guarded one-time import.
- **ManagementEndpoints:** Prometheus is served only on the management port, and ObservabilityTest covers this.
- **Security config:** `/actuator/**` requires ADMIN. SecurityOffGuard refuses security off outside dev.
- **Error and request defaults:** `server.error.include-message: never`, `open-in-view: false`, INFO logging, no show-sql in the base config.
- **devtools** is `developmentOnly` and excluded from bootJar.
- **Release scripts:**
  - backup.sh and restore.sh use pipefail and a single transaction.
  - The Helm upgrade-backup hook runs pg_dump before upgrades.
  - The release bundle keeps the backend network internal and its json-file logging is rotated (10m × 5).
- **Code checks:** SessionStoreConfig (allow-listed deserialisation), ForwardedHeadersConfig (trusted proxy walk), and executors shut down in `@PreDestroy` (JobRuns, JobLocks, outboxes, RevocationPageProcessor).
- **a11y:** dependencies are pinned to exact versions, and the lockfile has integrity hashes.

### Test coverage gaps
- Nothing asserts readiness group membership (that `db` is excluded); this is what let OPS-1 regress unnoticed.
- No non-admin test for health details visibility (OPS-8).
- No test for the audit file rolling policy (size cap, keep semantics) or for behaviour on disk-full or write failure (OPS-4).
- No CI check of docker-compose.yml's effective profile or datasource (OPS-6).
- No Helm CI case for the invalid combinations of replicas above 1 with an audit PVC (OPS-7), or the embedded DB without a password under offline rendering (OPS-11).
- No JVM and GC ergonomics or memory-footprint check at the default limits (OPS-3).
- No check that the boot jar excludes dev-only resources (OPS-9), or that bundled images are digest-pinned (OPS-10).

### Not reviewed / needs runtime validation
- **Actual memory under load:** real RSS, metaspace and code cache at the 1536Mi limit, and SerialGC pause times (OPS-3). Needs a load run with NMT.
- **Release bundle memory:** whether the uncapped bundle heap actually pressures PostgreSQL (OPS-5).
- **CVE status:** the pinned overrides and the .trivyignore entries *require a scanner run*.
- **Pool saturation:** how often the scheduled jobs plus manual workers actually hold all 10 connections at once (the trigger for OPS-1).
- **Audit file across replicas:** logback behaviour when two processes roll the same file on a shared PVC (OPS-7).
- **Branch protection** settings for main and tags are outside the repo. Even if they require test-postgres for merges, OPS-2 still holds for the tag-triggered run.
- **Out of slice, but worth checking:** the other files merge e050c9c resolved to "ours" may also have lost fixes. I confirmed only the application.yml loss.
- I skimmed rather than fully read values.schema.json (1766 lines), a11y/scan.mjs and the Helm ci/*.yaml files.

