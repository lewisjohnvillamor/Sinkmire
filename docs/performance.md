# Performance

Measured on a 2-vCPU, 8 GB cloud VM, with the load generator (`ab`), an Express 4 app and Sinkmire 0.10.0 (static musl build, about 1.2 MB, `profile = "standard"`) all on the same machine, so absolute numbers are lower than on a dedicated server. Every connection is new (`ab` without keep-alive), which is how nginx talks to Sinkmire by default.

| | Requests/s | p50 | p99 | Sinkmire CPU per request |
|---|---:|---:|---:|---:|
| App alone, 50 connections | ~7,000 | 6 ms | 18 ms | — |
| Through Sinkmire, 50 connections | ~5,800 | 8 ms | 19 ms | 0.08 ms |
| Decoy (`/.env`), 50 connections | ~6,200* | 8 ms | 13 ms | 0.20 ms |
| App's 404 replayed (`/.ENV`) | ~7,700* | 6 ms | 10 ms | 0.17 ms |

\* Decoys wait about as long as the app takes to answer (so they can't be told apart by timing); the waiting costs no CPU.

**Memory.** 1.2 MB idle, 5 threads, no CPU while idle. 2–16 MB under normal load (worker threads stay 10 s after use, then exit).

**Abuse.**
- *3,000 connections sending headers one byte at a time* (slowloris): peak 58 MB, real traffic kept going at full speed, every slow connection dropped by the 20-second header deadline, back to 1.3 MB afterwards. Behind nginx this never reaches Sinkmire: nginx reads the headers first.
- *1,000 bots downloading a fake SQL dump*: 200 held in the tarpit (the `standard` profile's cap) for 18.5 s each at ~0% CPU and 12 MB, the other 2,800 answered at once; real traffic unaffected.
- *1,200 malformed and hostile requests*: no crash, no panic.

**Known limit.** The listen queue is 128 connections (Rust's standard library value; changing it would take `unsafe` code or a dependency). With 500 new connections arriving at the same instant, the slowest 1% wait for the client's one-second retry. nginx in front smooths this out.

To repeat: start the app and Sinkmire, then `ab -n 20000 -c 50 http://127.0.0.1:8080/` against the app, Sinkmire and a decoy path.
