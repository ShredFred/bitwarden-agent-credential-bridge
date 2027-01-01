# Loopback memory and lifecycle

Run the following command on a development machine to exercise 500 complete
synthetic HTTP and browser-session startup, request and shutdown cycles.

```sh
node scripts/benchmark-bridge.mjs 500 --max-growth-mib=64
```

The optional limit compares final resident set size with process RSS before
the cold cycle. Set an appropriate local baseline for each OS and Node build.
Any increase in the tracked listener, socket or child counts fails the run.
The deliberate adapter stall also has to time out and allow a fresh start.
Individual checkpoints, sampled peak RSS, heap usage and external memory help
distinguish startup cost from continued growth. Peak RSS is sampled between
cycles, so peaks within individual requests may be higher.

## Observed locally

Windows x64, Node 24.13.1, 500 measured cycles plus one cold cycle in each
process. Both runs used synthetic values, no explicit garbage collection,
and no periodic restarts. Memory in this table is in decimal MB.

| Measurement | Previous implementation (2049099) | Revised loopback transport |
| --- | ---: | ---: |
| Initial RSS | 68.0 | 69.4 |
| Final RSS | 237.2 | 89.5 |
| RSS increase | 169.2 | 20.1 |
| Peak observed RSS | 238.0 | 90.0 |
| Median cycle, ms | 46.595 | 21.205 |
| p95 cycle, ms | 68.56 | 35.38 |
| Stalled adapter cleanup, ms | 5014 | 5005 |

All three tracked resource counts started and ended at zero. Both restart
checks passed. An intermediate comparison changing only the HTTP client
also ended below 90 MB. These measurements identify a large contribution
from repeatedly using the global fetch client with ephemeral origins.
They do not establish the exact allocator mechanism or guarantee constant
RSS, production throughput or results across machines.

## What changed

The operational simulation and the service_status demo now use a dedicated
Node HTTP request for each call. The destination is fixed to the exact
numeric loopback origin of that fixture. There is no shared client pool.
The request has a total deadline, a 1 MiB body bound and no automatic
redirects. The browser broker retains responsibility for validating each
allowed local redirect. Closing a bridge aborts pending local calls and
prevents an old health check from reaching a reused port.

The startup policy supplies health check paths for the lifetime of that
bridge. Local broker diagnostic arrays retain the latest 256 records.
Browser login and replay reject over-limit streams while reading them and
cancel unused redirect bodies. External services and operator approvals
remain separate. No live Secrets Manager account is needed for this test.

```sh
node --test --test-concurrency=1 test/loopback-http.test.js test/browser-session-hardening.test.js test/operational-bridge.test.js test/action-runtime.test.js
```
