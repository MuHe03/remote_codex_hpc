# Session catalog performance follow-up

The 1 GiB test VM used an 85% CPU quota, a 380 MiB test cgroup and 100 records per batch. The same synthetic 10,000-record dataset and storage driver took 3.31 s on the earlier store and 5.42 s with pagination. In reverse order the times were 23.84 s and 48.48 s respectively. Both runs updated 10,000 dirty records, with no full list generation during ingestion. TEMP projection maintenance cost 1.89 s and 19.50 s respectively.

With the original synthetic sender, 10,000 records took 16.67 s initially and 147.22 s in a separate run. The first 50 items took 105 ms and 579 ms over the loopback API, each 39,040 bytes. CPU throttling occurred in 1,453 of 2,846 sampled periods on the repeat run. No OOM was observed. These are individual measurements and cannot establish a latency guarantee.

Track the 200 ms first-page target under sustained imports. Repeat paired runs in alternating order, log per-page commit and projection time, dirty count, CPU throttling, process I/O and memory pressure. Profile the cost of removing old aggregate contributions for new rows and of rescanning before a single-record delta. Preserve acknowledgement, annotation and expiry semantics. Keep the current SQLite and memory configuration pending further measurements.
