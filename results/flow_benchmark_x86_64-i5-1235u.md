# Network path benchmark: x86_64-i5-1235u

Synthetic capture: 33,252 packets, 4,600 flows (16.96 MB), best of 3 runs.

| Stage | Throughput |
|---|---|
| Flow meter (pcap parse + flow building) | 75,026 packets/s |
| kNN flow model | 17,699 flows/s |
| Scan detector | 47,675 flows/s |
| Live guardian end to end | 12,363 packets/s (1,710 flows/s) |

Scan alerts raised: 1 (one port scan is planted).
