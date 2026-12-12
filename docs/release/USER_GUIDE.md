# MirageMesh: User Guide

Welcome to MirageMesh. This guide provides comprehensive, step-by-step instructions for installing, configuring, running, and managing MirageMesh in a fully open-source, local-first environment without mandatory cloud accounts, paid entitlements, or proprietary vendor locks.

The [service and privacy policy](SERVICE_POLICY.md) and
[maintenance policy](MAINTENANCE.md) define actual data locations, deletion and
recovery limits, supported hosts and best-effort support.

---

## 1. Prerequisites & System Requirements

MirageMesh runs locally on your workstation or private server. All dependencies are pinned and open-source.

### Hardware Budget
- **CPU**: 2 vCPU (tested under enforced 2 vCPU user-scope cgroup).
- **Memory**: 2048 MiB RAM (`MemorySwapMax=0` target).
- **Free Disk**: 10 GiB free disk space recommended for local storage, image layers, and segments.
- **Sustained Throughput**: Bounded local profile of 8 events/second with 5 concurrent sensors.

### Software Requirements
- **Operating System**: Ubuntu 24.04 Linux amd64 is the verified full-workflow reference host. Other Linux hosts and WSL2 require their own evidence.
- **Node.js**: `v24.19.0` (managed via nvm or package manager).
- **npm CLI**: `11.9.0` (pinned in `packageManager`).
- **Go Toolchain**: Installed `go` binary (1.21+); setup automatically selects/downloads Go `1.27.2` into local cache without altering system Go.
- **Podman**: exactly `4.9.3` (the locked provider) in rootless mode (e.g., Ubuntu reference package `4.9.3+ds1-1ubuntu0.2`) with user namespace and cgroup delegation enabled.
- **Git**: `2.40+`.

---

## 2. Clone and Quickstart

### Step 1: Clone the Repository
```sh
git clone https://github.com/Parsa-Emami/Miragemesh.git
cd Miragemesh
```

### Step 2: Bootstrap Toolchain & Dependencies
Run the reproducible bootstrap command:
```sh
npm run setup
```
`npm run setup` validates your Node, Go, and Podman versions, installs locked Node dependencies with lifecycle scripts disabled (`--ignore-scripts`), compiles web assets, and prepares the Go engine binary.

> [!TIP]
> Use `npm run setup -- --check` to inspect system prerequisites without modifying files.
> Run `npm run doctor` at any time to verify system health and runtime versions.

### Step 3: Launch Local Services
```sh
npm start
```
By default, this launches the supervised Go engine and serves the web workspace on:
```
http://127.0.0.1:4173
```
To bind to an alternative port, pass `--port`:
```sh
npm start -- --port 4301
```
Press `Ctrl+C` to gracefully terminate both the web server and the background engine process.

---

## 3. Core Reference Workflow

The core workflow demonstrates end-to-end sensor enrollment, configuration, isolated decoy observation, offline spooling, triage, and state restoration.

```mermaid
sequenceDiagram
    autonumber
    actor Operator
    participant UI as Browser (127.0.0.1:4173)
    participant Engine as Go Engine
    participant Decoy as Podman Decoy (No Network)
    participant Store as Local Store (mode 0700)

    Operator->>Engine: 1. Enroll sensor & apply signed config v1
    Engine->>Store: Persist sensor record & applied configuration
    Operator->>Engine: 2. Accept event batch via mTLS
    Engine->>Decoy: Trigger isolated decoy observation
    Decoy-->>Engine: Return bounded observation
    Operator->>Engine: 3. Disconnect sensor & queue spool events
    Engine->>Store: Buffer events in spool (track loss on overflow)
    Operator->>Engine: 4. Reconnect sensor & deliver duplicate event
    Engine->>Store: Deduplicate event & record idempotent ACK
    Operator->>UI: 5. Inspect incidents & preview retention
    UI->>Engine: Fetch /api/v1/incidents & segment coverage
    Operator->>Engine: 6. Restart engine & restore state
    Engine->>Store: Verify hashes, replay manifests & restore state
```

### Run the executable reference workflow

`npm start` opens the local workspace but does not enroll a sensor or populate domain pages. After following the [clone-to-run prerequisites and pinned image preparation](../engineering/CLONE_TO_RUN.md), prepare the browser and run the documented acceptance procedure:

```sh
npx --no-install playwright install chromium
npm run test:clone
```

The command installs and builds in a fresh clone, then executes the workflow below twice with synthetic inputs and separate private state. The browser reads the actual accepted state before and after restart. The generated `dist/ci/onboarding.json` records elapsed command times and explicit failures. See [Onboarding Results](../product/ONBOARDING_RESULTS.md). No real sensor or customer data is required. This acceptance harness exercises a local test-only mTLS transport; it does not expose a public ingestion endpoint.

### Step 1: Enroll Sensor and Apply Signed Configuration
Enroll a synthetic sensor (e.g., `sensor-01`) and apply a signed configuration payload. The engine verifies the signature, applies settings monotonically, and records configuration version 1 in durable storage.

### Step 2: Accept Events & Trigger Isolated Decoy Observation
The engine ingests incoming event batches over mTLS, validating timestamps, sequence numbers, and schemas. In parallel, it triggers a decoy observation in a rootless container:
- Container runs with `--network=none`, dropped capabilities, and read-only filesystem.
- Proves zero network egress while recording bounded attacker interaction telemetry.

### Step 3: Offline Spooling & Explicit Loss Accounting
When a sensor disconnects, pending events enter a bounded offline spool. If the queue limit (`spool_limit_events`) is reached, excess events are safely dropped, and the sequence gap is durably recorded so data loss is never hidden.

### Step 4: Reconnect and Duplicate Delivery
Upon reconnecting, queued events are delivered. The engine's idempotency check detects repeated sequence numbers, replays the original durable receipts and returns an ACK without double-counting or duplicating records.

### Step 5: Incident Triage & Retention Preview
Open the web workspace (`http://127.0.0.1:4173/#incidents`):
- In the local source build, search the loaded incidents by request path, sensor ID, event ID or incident ID. Search ignores case and stays in the current tab.
- Combine **Finding type** and **Review status** to narrow the list. **Unreviewed** means the incident has no triage history. Otherwise the most recent decision determines its status.
- Choose **Open replay** to start at the first matching event. The full event sequence and coverage report remain available. Changing filters keeps the current replay open. **Clear filters** restores the full list.
- Inspect sensor health (`#sensors`) and cryptographic credentials (`#certificates`).
- Preview retention cutoffs before applying any segment expirations.

### Step 6: Graceful Restart & State Restoration
Terminate the engine process with `SIGINT` (`Ctrl+C`) or `SIGTERM`. Upon restart, the engine validates local manifests, checks SHA-256 block digests, restores the exact accepted state, and resumes service without data loss.

---

## 4. Source Builds and Packaging

MirageMesh can be packaged into reproducible, self-contained distribution bundles without internet access at runtime.

### Building Release Artifacts
```sh
npm run package
```
This builds:
1. `miragemesh-web`: Compiled static frontend bundle.
2. `miragemesh-engine`: Native Go binary built with the recorded reproducible build flags.
3. `miragemesh-source.tar.gz`: Complete, reproducible source archive.
4. `SBOM`: Software Bill of Materials (CycloneDX 1.5 format) listing all dependencies and licenses.
5. `SHA256SUMS.txt`: Cryptographic checksums of all build outputs.

### Verifying Built Artifacts
Verify the packaging and integrity of artifacts in `dist/release/`:
```sh
npm run verify:artifact
```
This confirms that binaries match declared checksums, the SBOM is valid, and the release bundle contains all required offline resources.

---

## 5. Data Storage & Local Durability

MirageMesh adheres strictly to local-first architecture (ADR-0003):
- **Local Private Store**: Persistent state is written exclusively to private directories created with POSIX permissions `0700` (`rwx------`).
- **Atomic Manifest Publication**: Object and manifest files are staged and synced; the manifest is atomically renamed and the directory synced before acknowledgment.
- **Append-Only Segments**: Event projections use bounded segments with immutable sealed files, explicit incomplete-tail evidence and fail-closed integrity checks; corruption remains possible.
- **Zero Cloud Storage**: No external database (PostgreSQL, MongoDB), cloud bucket (S3, GCS), or remote key-value store is ever required.

---

## 6. Operational Limits and Quotas

MirageMesh enforces explicit operational bounds to protect system resources:
- **Throughput**: 8 events/s sustained ingestion under 2 vCPU / 2048 MiB RAM constraint.
- **Batch Size**: Explicit signed event-batch policy applies; each v1 event is at most 8192 bytes. The 1 MiB browser JSON-preview bound is not an ingest allowance.
- **Spool Capacity**: Signed per-sensor event limits and explicit C05 operation/byte/manifest quotas; overflow records a durable loss gap only if the store can commit it.
- **Segment Retention**: Explicit stopped-writer cutoff preview/apply for complete sealed segments. There is no automatic expiry timer, C05 deletion or secure-erasure guarantee.
- **Decoy Limits**: Hard memory limit of 64 MiB and PID limit of 32 per decoy container.

---

## 7. Privacy and Network Confinement

MirageMesh is engineered with a strict "no egress by default" policy:
- **Loopback Bindings**: By default, the web interface and API listen only on `127.0.0.1` and `::1`.
- **Zero Telemetry**: No usage metrics, crash reports, heartbeat pings, or analytics are sent to external servers.
- **Decoy Isolation**: Decoy containers have no network interfaces other than loopback (`--network=none`).
- **Reverse Proxy Support**: For remote team access, deploy behind an authenticated TLS reverse proxy (e.g. Nginx). See [deployment.md](../../infra/deployment.md).

---

## 8. Backup, Recovery, and Disaster Handling

### Creating a Backup

Stop the supervisor and every writer sharing the configured ledgers, segments
and decoy mounts; wait for process exit. Copy complete private directories,
including manifests, hidden files and `retention.json`, into new separate private
locations with modes and exact bytes preserved. There is no automatic state
path: use the actual paths passed at startup, not an assumed home directory.
Keep key/trust material protected separately and record the compatible reader,
source, limits and accepted revisions. Check the copied file hashes and test a
restore in a separate location before relying on it. Never overwrite newer
accepted state with an older backup. Follow the complete
[backup and recovery procedure](SERVICE_POLICY.md#backup-and-recovery-procedure).

### Standalone Retention Expiry

Stop the supervisor and use the complete `--expire-segments` preview command
with `--retention-dir`, `--retention-before`, reason, idempotency key and actual
segment limits from [EVENT_RETENTION.md](../architecture/EVENT_RETENTION.md).
Only add `--retention-apply` after inspecting the preview. This deletes eligible
segment copies only; C05 data, quota, audit and backups remain. There is no
`--data-dir` shortcut for retention or selective C05 purge command.

### Certificate Rotation

Use `--rotate-certificates` with its required action, `--rotation-state-dir`,
issuer, policy limits and action-specific inputs from
[CERTIFICATE_ROTATION.md](../architecture/CERTIFICATE_ROTATION.md). Stop the
shared C05 writer before mutation. The Certificates tab reads lifecycle state
only when launched with the complete public status policy; it does not rotate
keys. There is no `--cert-dir` shortcut.

---

## 9. Community & Support

MirageMesh is a transparent open-source project licensed under [Apache-2.0](../../LICENSE).

- **Source Code**: [GitHub Repository](https://github.com/Parsa-Emami/Miragemesh)
- **Bug Reports & Feature Requests**: Open an issue on GitHub. Please check existing issues before creating duplicates.
- **Community Contributions**: See [CONTRIBUTING.md](../../CONTRIBUTING.md) for pull request guidelines and code standards.
- **License Compliance**: Detailed notices for third-party libraries are maintained in [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md).
- **Security Vulnerabilities**: Do **not** open public GitHub issues for security bugs. Follow the instructions in [SECURITY.md](../../SECURITY.md).

---

## 10. Failure Handling and Accessibility

MirageMesh is designed to remain fully usable and transparent during failures:
- **Input Sanitization**: All user inputs, metadata, and log fields are rendered as inert text nodes. Malicious script or HTML sentinels (e.g. `<script>`, `onerror=`) cannot execute.
- **Keyboard Navigation**: All features are accessible via keyboard navigation (`Tab`, `Shift+Tab`, `Enter`, `Space`), with a dedicated "Skip to content" link.
- **Mobile Ergonomics**: All status pages, data tables, and error alerts are fully responsive at 360px viewports without horizontal document scrolling.
- **Explicit Error Displays**: If the engine or Podman provider is unavailable, clear HTTP 503 alerts appear in designated region/alert landmarks rather than failing silently.

---

## 11. Verified Release Installation

Published artifacts are accompanied by a detached Ed25519 release attestation, its
signature, and a public-key fingerprint published out-of-band. Verification checks the
exact manifest bytes, the artifact checksum coverage, the provenance source identity,
the SBOM/source-archive digests, the validity window and the trusted key before any file
is installed:

```sh
node scripts/verify-release.mjs dist/release \
  --manifest miragemesh-1.0.0-linux-amd64.release.json \
  --signature miragemesh-1.0.0-linux-amd64.release.sig.json \
  --trusted-key release-key.pub
```

A downloaded artifact is never trusted because it contains a signature, a checksum file
or a provenance record. Keep the trusted public key outside the artifact. The verifier
itself should come from the repository or the source archive at the reviewed commit.

`scripts/install-release.mjs` installs verified releases side by side and records the
active one in a private install state:

```sh
node scripts/install-release.mjs install \
  --prefix ~/.local/lib/miragemesh \
  --artifact dist/release \
  --manifest miragemesh-1.0.0-linux-amd64.release.json \
  --signature miragemesh-1.0.0-linux-amd64.release.sig.json \
  --trusted-key release-key.pub \
  --data-dir ~/.local/state/miragemesh

node scripts/install-release.mjs upgrade --prefix ~/.local/lib/miragemesh \
  --artifact <new-artifact> --manifest <new-release.json> \
  --signature <new-release.sig.json> --trusted-key release-key.pub

node scripts/install-release.mjs rollback --prefix ~/.local/lib/miragemesh \
  --trusted-key release-key.pub
```

Install, upgrade and rollback never write to the data directory. Upgrade requires a
newer version and a new release revision (an already accepted release may be reactivated
after rollback). Rollback only targets the recorded previous release, re-verifies its
installed bytes and refuses when the store declares a newer data schema than the target
release supports. This prevents an older release from replacing newer accepted state.
A foreign-platform artifact is refused unless `--allow-foreign-platform` is explicitly
used for staging.

The source-build alternative remains fully supported and needs no release key:

```sh
npm run setup
npm start
npm run package
npm run verify:artifact
```
