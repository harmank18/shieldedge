# Network path benchmark: x86_64-i5-1235u

Synthetic capture: 33,252 packets, 3,000 flows (16.96 MB), best of 3 runs.

| Stage | Throughput |
|---|---|
| Flow meter (pcap parse + flow building) | 77,414 packets/s |
| kNN flow model | 18,221 flows/s |
| Scan detector | 33,407 flows/s |
| Live guardian end to end | 13,619 packets/s (1,229 flows/s) |

Scan alerts raised: 1 (one port scan is planted).
