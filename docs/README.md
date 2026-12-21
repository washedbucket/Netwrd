# Net

Netwrd is a network stack written from scratch, as a library of its own.

The source is the documentation: every file starts with a comment that says what it does, and the details are in the comments next to the code. Setup and build commands are in the [repository README](../README.md).

The newer modules (`net-protocols`, SFTP, the system certificate store) are documented in [crates](crates) instead.

| Protocol | Where |
|---|---|
| HTTP/1.1, HTTPS, WebSocket, SOCKS5, DNS over HTTPS and TLS | the crates named after them |
| HTTP/2, HTTP/0.9 | `net-protocols` (`http2`, `small`) |
| SSH, SFTP | `net-ssh` |
| FTP and FTPS | `net-protocols::ftp` |
| SMTP, POP3, IMAP | `net-protocols::mail` |
| MQTT 3.1.1 | `net-protocols::mqtt` |
| Xet downloads | `net-protocols::xet` |
| Gopher, Gemini, DICT, WHOIS, Telnet, TFTP, SNTP | `net-protocols::small` |

Not there: HTTP/3 and QUIC, SSL 3.0 and TLS 1.0/1.1, Xet uploads.
