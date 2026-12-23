# Family check speed: x86_64-i5-1235u

Server start-up (models loaded): 2345 ms. 30 timed requests per row, in-process (home Wi-Fi adds ~5-30 ms).

| Request | Median | 95th percentile | Max |
|---|---|---|---|
| Hindi scam SMS (hi) | 6.5 ms | 7.8 ms | 7.9 ms |
| Hindi scam SMS (en) | 5.8 ms | 7.0 ms | 7.7 ms |
| Hinglish scam SMS (hi) | 5.6 ms | 7.5 ms | 10.7 ms |
| Hinglish scam SMS (en) | 6.3 ms | 7.5 ms | 7.7 ms |
| English genuine bank SMS (hi) | 3.9 ms | 4.3 ms | 4.6 ms |
| English genuine bank SMS (en) | 4.0 ms | 4.8 ms | 5.5 ms |
| Phishing link (hi) | 11.0 ms | 14.0 ms | 15.1 ms |
| Phishing link (en) | 11.1 ms | 12.2 ms | 12.9 ms |
| UPI QR text (hi) | 1.8 ms | 2.6 ms | 3.4 ms |
| UPI QR text (en) | 1.8 ms | 2.3 ms | 3.3 ms |
| QR photo upload, decode and check (hi) | 8.4 ms | 15.7 ms | 17.9 ms |
