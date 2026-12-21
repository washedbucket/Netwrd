# Benchmarks

Compared with: reqwest, hyper, rustls and tokio-tungstenite.

Measured on Windows 11, 12 threads, 32 GB RAM, RTX 4050, with other programs running. Lower is better.

Loopback server, median per batch: 200 GETs of 64 KiB, 50 new connections, one 64 MiB download, 2000 WebSocket echoes. The reqwest side uses rustls with ring.

| case | ours | theirs |
|---|---|---|
| http-get | 11.031 ms, 10 MB, 2.0 s CPU | 25.549 ms, 10 MB, 3.7 s CPU |
| http-connect | 27.023 ms, 9 MB, 2.6 s CPU | 102.249 ms, 10 MB, 1.0 s CPU |
| http-large | 64.241 ms, 137 MB, 2.3 s CPU | 190.030 ms, 142 MB, 2.3 s CPU |
| https-get | 23.851 ms, 12 MB, 3.0 s CPU | 46.840 ms, 11 MB, 2.8 s CPU |
| https-handshake | 326.115 ms, 12 MB, 2.8 s CPU | 500.325 ms, 11 MB, 2.2 s CPU |
| https-large | 167.152 ms, 139 MB, 2.8 s CPU | 464.333 ms, 144 MB, 1.8 s CPU |
| ws-echo | 70.068 ms, 9 MB, 3.1 s CPU | 189.370 ms, 9 MB, 2.6 s CPU |
| serve-http | 27.110 ms, 11 MB, 3.2 s CPU | 37.893 ms, 10 MB, 3.1 s CPU |
| serve-https | 41.337 ms, 12 MB, 3.7 s CPU | 51.160 ms, 11 MB, 3.0 s CPU |
