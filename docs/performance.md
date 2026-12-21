# Performance

Measured on a 2-vCPU, 8 GB cloud VM, with the load generator (`ab`), an Express 4 app and Sinkmire 0.12.0 (static musl build, about 1.35 MB, `profile = "standard"`) all on the same machine, so absolute numbers are lower than on a dedicated server. Every connection is new (`ab` without keep-alive), which is how nginx talks to Sinkmire by default.

| | Requests/s | p50 | p99 | Sinkmire CPU per request |
|---|---:|---:|---:|---:|
| App alone, 50 connections | ~4,500 | 10 ms | 28 ms | — |
| Through Sinkmire, 50 connections | ~6,900 | 6 ms | 21 ms | 0.07 ms |
| Through Sinkmire 0.11.0, same machine, alternating runs | ~4,600 | 10 ms | 26 ms | 0.10 ms |
| Decoy (`/.env`), 50 connections | ~6,200* | 8 ms | 13 ms | 0.20 ms |
| App's 404 replayed (`/.ENV`) | ~7,700* | 6 ms | 10 ms | 0.17 ms |

**Faster than the app alone?** In this test, yes: Sinkmire keeps up to 16 connections to the app open (`upstream_keepalive`) and `ab` opens a new one per request, which costs the app more than answering does. The app spent about 35% less CPU per request behind 0.12.0 than behind 0.11.0. A client that keeps its own connections open would see the app alone win.

**Detection cost** (`cargo test --release speed -- --ignored --nocapture`): 0.3 µs for a page, 2–3 µs for a search or login form, 26 µs for a 2 KB JSON order, 0.12 ms for a 4 KB article.

The decoy and 404 rows were measured on 0.9.1, when the machine was less busy; alternating runs show 0.12.0 and 0.11.0 equal there.

\* Decoys wait about as long as the app takes to answer (so they can't be told apart by timing); the waiting costs no CPU.

**Memory.** 1.2 MB idle, 5 threads, no CPU while idle. 2–16 MB under normal load (worker threads stay 10 s after use, then exit).

**Abuse.**
- *3,000 connections sending headers one byte at a time* (slowloris): peak 58 MB, real traffic kept going at full speed, every slow connection dropped by the 20-second header deadline, back to 1.3 MB afterwards. Behind nginx this never reaches Sinkmire: nginx reads the headers first.
- *1,000 bots downloading a fake SQL dump*: 200 held in the tarpit (the `standard` profile's cap) for 18.5 s each at ~0% CPU and 12 MB, the other 2,800 answered at once; real traffic unaffected.
- *1,200 malformed and hostile requests*: no crash, no panic.

**Known limit.** The listen queue is 128 connections (Rust's standard library value; changing it would take `unsafe` code or a dependency). With 500 new connections arriving at the same instant, the slowest 1% wait for the client's one-second retry. nginx in front smooths this out.

To repeat: start the app and Sinkmire, then `ab -n 20000 -c 50 http://127.0.0.1:8080/` against the app, Sinkmire and a decoy path.
