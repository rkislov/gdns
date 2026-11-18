# dev.kislovs.ru deployment — 2026-11-18

Deployed at 07:49 MSK on explicit user request. The production service now runs
exactly the tested Linux amd64 candidate associated with source commit 23a3c32,
built with `gdns_udp_addrport` (without `gdns_dnssec_mixed`). No rebuild or
version stamping was performed. Its embedded version is `dev (unknown; unknown)`;
the SHA-256 below identifies the deployed artifact unambiguously.

- Previous binary: `8325c7934322aba54242d591717962708acf366f0a612fd44a16e7a312b5c7f0`.
- Installed binary: `cb9851bcd8db5b3b1b249b14901f9e3b355c86b2f7d16e98fed9cc8069731770`.
- Root-only backup: `/var/backups/gdns/20261118T044931Z-23a3c32`.
- Backup includes the old executable and top-level operational state files,
  including SQLite/configuration/credentials, copied while the service was stopped.
  Credentials and database contents are not included in this repository.

The candidate hash was checked before and after installation. The executable was
replaced atomically, and systemd restarted the service. Configuration and service
settings were preserved (recursive mode, DNSSEC enabled, automatic UDP workers).
The deploy script included rollback on startup or validation failure; rollback
was not needed. Follow-up status: active, PID 1706737, NRestarts=0.

Twelve before/after protocol checks passed: UDP/TCP A, authenticated A/AAAA/DNSKEY,
a signed negative response, bogus-chain SERVFAIL, CD bypass without AD, and
valid/bogus answers via both DoH and DoT. TLS certificates were verified against
the configured certificate and hostname dev.kislovs.ru. Web root returned HTTP
200; an additional steady-state query returned AD. Results are in
[dev-23a3c32.json](dev-23a3c32.json).

This records functional post-deployment checks, not a new production load test.
Historical benchmark notes saying production was unchanged refer to the period
before this explicitly requested deployment.

## Published v0.7.3 installed

The official Linux amd64 release archive was verified against SHA256SUMS and
its binary installed as `/usr/bin/gdns`, retaining the existing systemd unit,
configuration and database. Version: `gdns 0.7.3 (eda553e; 2026-11-18T16:17:15Z)`.
Binary SHA256: `a2205a0befa8d8fd1a158085af7be36332bdda191e058426dabbf2e123cd8807`.

Pre/post checks passed for UDP/TCP, validated A/AAAA/DNSKEY, bogus-signature
SERVFAIL, CD bypass, signed negative answers, DoH/DoT with TLS verification,
and web availability. The service remains active with zero automatic restarts.

The previous performance build did not expose the feed scheduler. The existing
60-minute interval survived in the database and was recognized by v0.7.3; no
schedule adjustment or manual refresh was necessary. A real automatic update
completed at 19:28:45 MSK, loading 182,485 domains; next refresh 20:28:45 MSK.
No feed errors occurred. This observes an automatic refresh and the next hourly
deadline, not two consecutive hour-separated executions.

The previous binary and stopped-service state were backed up at
`/var/backups/gdns/20261118T162829Z-v0.7.3`. Details without credentials: [deployment record](dev-v0.7.3.json).
