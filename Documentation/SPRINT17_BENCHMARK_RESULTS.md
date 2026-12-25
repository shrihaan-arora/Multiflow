# Sprint 17 · Measurements on 25 December 2026

## Physical LAN

Ballistic to Mac via SSH with compression disabled and the en0 LAN source bound. Each trial read 64 KiB of warmup followed by 8 MiB timed from /dev/zero. No disk file, relay payload, tunnel change or cellular link was involved. Timings exclude SSH setup.

| Trial | Seconds | Useful Mb/s |
| --- | ---: | ---: |
| 1 | 0.9181 | 73.10 |
| 2 | 0.7374 | 91.01 |
| 3 | 0.8804 | 76.23 |

Median 76.23 Mb/s. This measures the entire SSH, Ethernet, mesh and Wi-Fi path. The fastest sample approaches the 100 Mb/s negotiated Ethernet rate. These samples do not isolate the limiting component.

## Authenticated localhost UDP

Release Swift client against this checkout's release Rust process. The 27 runs used fresh sessions, a temporary test identity, a 16 MiB shared protocol cap and a five-second maximum. All traffic stayed on lo0. Socket 1 and socket 2 were tested separately and then together, in that order, three times per direction. Both sockets share a CPU, memory and interface. These short trials characterize implementation overhead, not physical bandwidth or Internet acceleration.

Medians across three trials. Up and down count only confirmed application bytes. Combined is the sum of both directions per elapsed second. Wall time includes socket setup, handshake, capability exchange where required and close. Overhead is the fraction of submitted and matched UDP payload bytes not credited as useful data. Outer headers and carrier charges are excluded.

| Mode | Socket | Up Mb/s | Down Mb/s | Combined Mb/s | Seconds | Protocol MiB | Overhead % | Last RTT ms | Jitter ms | Client CPU % |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Upload | 1 | 404.41 | 0.00 | 404.41 | 0.2886 | 15.972 | 12.90 | 0.287 | 0.012 | 233.9 |
| Upload | 2 | 406.78 | 0.00 | 406.78 | 0.2869 | 15.972 | 12.90 | 0.313 | 0.011 | 234.0 |
| Upload | 1 + 2 | 427.77 | 0.00 | 427.77 | 0.2728 | 15.972 | 12.90 | 0.234 | 0.010 | 264.5 |
| Download | 1 | 0.00 | 507.32 | 507.32 | 0.2240 | 15.996 | 15.32 | 0.095 | 0.032 | 246.4 |
| Download | 2 | 0.00 | 497.13 | 497.13 | 0.2286 | 15.996 | 15.32 | 0.097 | 0.031 | 240.9 |
| Download | 1 + 2 | 0.00 | 536.70 | 536.70 | 0.2117 | 15.995 | 15.32 | 0.077 | 0.036 | 267.3 |
| Bidirectional | 1 | 292.96 | 175.87 | 468.84 | 0.2463 | 15.972 | 13.82 | 0.389 | 0.009 | 259.5 |
| Bidirectional | 2 | 295.07 | 177.14 | 472.22 | 0.2445 | 15.972 | 13.82 | 0.433 | 0.009 | 257.5 |
| Bidirectional | 1 + 2 | 321.76 | 193.16 | 514.93 | 0.2242 | 15.973 | 13.82 | 0.339 | 0.012 | 302.1 |

| Mode | Best single median Mb/s | Dual median Mb/s | Relative change | Three dual runs Mb/s |
| --- | ---: | ---: | ---: | --- |
| Upload | 406.78 | 427.77 | +5.16% | 427.77, 434.14, 424.46 |
| Download | 507.32 | 536.70 | +5.79% | 588.00, 536.70, 532.77 |
| Bidirectional | 472.22 | 514.93 | +9.04% | 513.88, 521.20, 514.93 |

Maximum per-run missing ACK fraction 0.000%. Total upload retries 0. Download pulls request fresh data without retransmission. RTT is the last successful data exchange per trial and jitter is an exponentially smoothed absolute RTT change. Process CPU is CPU time divided by elapsed time, so multiple cores can exceed 100%. Client test process peak RSS reached 150.02 MiB. The Rust process reported 2,672 KiB peak RSS and 3,475 ms total CPU over about 6.71 s of trials, with zero sessions left at shutdown.

After removing one socket and confirming traffic on the survivor, reconnecting the other and receiving a fresh authenticated payload took 0.686 ms in one local exercise. This excludes physical carrier detection. No real Wi-Fi to USB recovery time is available.

## Engineering observations

In the initial 2 MiB Debug run, the byte cap cancelled in-flight pulls and produced an apparent 0.746% loss in download trials. Draining the admitted requests removed that artifact. Cancelling completed ACK timers reduced the test process peak from 187.2 to 123.7 MiB between two short Debug runs. These are process high-water observations, not an allocation profile. The controlled 5 ms versus 95 ms path fixture restricts the slower link to a single sample slot, while equal links share a 24-frame window evenly. No physical scheduler gain is established.
