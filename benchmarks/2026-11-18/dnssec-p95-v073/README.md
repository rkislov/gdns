# Mixed DNSSEC p95 investigation after v0.7.3

Native Linux amd64 tests on dev.kislovs.ru, 18 November 2026. Production stays on
the published v0.7.3 binary; experimental servers use loopback port 1253.

## Fixed controls

BIND 9.20.30, v0.7.3 rebuilt with gdns_udp_addrport, and candidate alternate in
rotating order. Each resolver has the same two CPUs (0,1) and 512 MiB Docker
limit. GOMAXPROCS=2; initial runs have two UDP workers. The signed fixture and
generator share CPU 2. Workload: 5,000 UDP requests/s, 10% unique names balanced
across eight flows. Each series has five ten-second trials per implementation,
250,000 requests each. Series A source ports start at 22700, B at 22716.

Every successful query requires AD and the correct answer; each trial checks
valid-AD and bogus-signature SERVFAIL beforehand. Report medians of per-trial
p95 and successful QPS, summed errors/timeouts; retain every trial. Acceptance
requires candidate p95 <=80% of BIND, lower p95 than v0.7.3, no worse loss than
either baseline and maintained offered throughput (at least 4,950 QPS).
Two independent complete series are required for a repeatability claim.

These are forward-to-fixture tests, not general Internet recursion. CPU steal
and scheduling variation remain material; profiles are separate diagnostic
runs and their latency is never substituted for uninstrumented measurements.

## Experiment 1: per-resolution upstream UDP connection

Fresh v0.7.3 profile: upstream exchange uses 1.70 of 7.01 CPU sample seconds;
DialContext uses 0.87 seconds. An experimental session retained one connected
UDP socket within a single resolution and its supporting DNSSEC lookups,
closing on upstream change, failure or completion. No sockets were shared
between resolutions. Race tests covered peer reuse, isolation, wrong questions,
expired contexts and TCP fallback; native Linux session tests passed.

`session-a`: BIND / v0.7.3 / candidate median p95 9.475 / 10.412 / 11.830 ms;
losses 18 / 0 / 0 of 250,000 requests each. Rejected and removed from active
runtime sources. Exact experimental code remains in source metadata; the extended test source
is also retained as rejected-session-test.go.txt.

The separate candidate profile reduced DialContext samples to 0.49 seconds and
total samples to 6.72 seconds, but this did not establish a network p95 win.

## Experiment 2: nonblocking IPv4 UDP write

The existing profile showed accumulated socket write-lock blocking. The
candidate attempts one atomic MSG_DONTWAIT send under RawConn.Control, which
keeps the descriptor alive without the normal Go write lock. IPv6, configured
write deadlines and any syscall failure retain the normal UDPConn path. No
queue, batching, added scheduling or DNSSEC-validation changes are introduced.

This implementation is opt-in via `gdns_udp_addrport,gdns_udp_direct`. The release script and Linux CI now enable this path for the next build;
the already published v0.7.3 artifacts and production service remain unchanged. Native Linux transport tests cover source
address preservation, IPv4/IPv6, TSIG, concurrent requests, deadlines, closed
sockets and oversized datagrams. Local host race/vet pass, but do not execute
Linux-specific code; no native Linux race claim is made.

Two-worker results, BIND / v0.7.3 / candidate:

- `direct-a`: p95 12.862 / 12.476 / 12.198 ms; losses 75 / 0 / 0.
  Candidate p95 is 5.16% below BIND and 2.23% below v0.7.3.
- `direct-b`: p95 11.861 / 10.714 / 9.719 ms; losses 92 / 0 / 0.
  Candidate p95 is 18.06% below BIND and 9.29% below v0.7.3.

Both candidate series completed all 500,000 requests without errors or timeouts,
with approximately 5k successful QPS. Neither meets the 20% BIND target.
A separate profile records 5.21 seconds of accumulated fdMutex write-lock
blocking in v0.7.3; that node disappears from the candidate block profile.
This identifies a removed contention source, not a 20% end-to-end guarantee.

After those measurements, deadline handling was made permanently conservative:
once a write deadline has been configured, always use the ordinary path,
including after clearing it. This prevents races between concurrent setters.
The measured workload never configures a write deadline. Exact measured source
is preserved; subsequent worker experiments use the final conservative build.

## Four-worker experiment and decision

`workers-a` and `workers-b` use the final conservative deadline implementation,
four candidate UDP workers, unchanged GOMAXPROCS=2 and the same two CPUs.
BIND and v0.7.3 retain two workers. This is a tuning experiment, not an
identical-worker-count comparison.

- A, BIND / v0.7.3 / candidate: p95 11.871 / 13.412 / 10.201 ms; no losses.
- B: p95 11.241 / 9.860 / 11.119 ms; losses 8 / 0 / 0 of 250,000 each.

The second series regressed against v0.7.3. Four workers are not adopted as a
recommendation or automatic default. The existing worker setting is unchanged.

The user accepted a smaller intermediate improvement instead of the 20% target.
The retained implementation is direct UDP sending, validated with two workers:
2.2–9.3% lower p95 than v0.7.3 and 5.2–18.1% lower than BIND in the two full
series, with zero candidate losses. The 20% target remains **unmet**. These are
observed medians on this shared VPS, not guaranteed speedup percentages.

`comparison.json` and `summarize.py` retain/recalculate all five uninstrumented
three-way series (75 trials). `profiles-before`, `profiles-after` and
`direct-profiles` are separate instrumented diagnostics. Exact source snapshots,
flags and hashes are retained in metadata, including the rejected session code.

The runner supports `--bind-compare --include-baseline --mode mixed --repeats 5
--seconds 10 --fixture-cpus 2 --local-port-base 22700`, a repeat with port base
22716, and `--candidate-workers 4` for the separate tuning experiment. Baseline
bundles use v0.7.3 with gdns_udp_addrport; candidate bundles add gdns_udp_direct.
Final candidate binary SHA256:
`599d57bca54c11245b568208876a3f84c26850693595977995f83f365a964a80`.

An SSH interruption occurred only between completed two-worker experiments and
four-worker setup. No measured trial was lost or selectively repeated. Access
was restored by IP using the previously pinned server key.

## Final functional controls and production health

`final-smoke` runs the final conservative build with two workers, three
five-second trials per scenario and implementation, native loopback processes
without Docker. This is a separate functional/diagnostic set, not a replacement
for either BIND control series. All 315,000 requests passed with zero errors or
timeouts; every valid-AD and bogus-SERVFAIL probe passed.

Median p95, v0.7.3 / candidate:

- Warm 5k: 3.343 / 3.140 ms.
- Mixed 5k: 10.865 / 8.817 ms.
- All misses 500: 10.906 / 13.552 ms (candidate worse).

The all-miss regression must remain visible: this change is accepted for the
measured mixed workload, not as a universal latency improvement. Long all-miss
controls and independent-generator measurements remain future validation work.

Final native Linux transport tests passed; Linux vet for the selected tags,
standard host race tests and vet, amd64 and arm64 compilation, shell syntax,
Python compilation and whitespace checks passed. The final native test log is
retained. Linux race coverage is configured in CI but was not run on this VPS.

After tests the production service was active with NRestarts=0 and unchanged
v0.7.3 SHA256 `a2205a0befa8d8fd1a158085af7be36332bdda191e058426dabbf2e123cd8807`.
cloudflare.com returned NOERROR+AD; dnssec-failed.org returned SERVFAIL with
DNSSEC Bogus. No deployment or release publication was performed in this task.
