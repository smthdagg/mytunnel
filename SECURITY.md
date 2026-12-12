# Security

Treat the link transport as experimental. It has not received an independent cryptographic audit. The TLS provider used here offers classical TLS 1.3. No post-quantum claim is made.

Use a private dedicated CA for links. Use a trusted certificate chain for public Hy2. Use a unique high-entropy password per deployment. Keep passwords, subscription URLs, private keys and live configuration files out of version control. Limit ingress to intended users and block internal networks, provider metadata and sensitive services at the host firewall. The application filters common non-public destinations after resolution and connects to the selected IP. This cannot account for every deployment-specific route or NAT translation.

The Hy2 server limits handshakes and active sessions to 64 slots, with up to 128 bidirectional streams and 32 UDP flows per connection. Use operating system resource caps and network rate limits. An authenticated user can consume bandwidth and originate traffic under the server IP. Denied authentication returns HTTP 404. Restrict log access.

Report security issues privately to the maintainer using GitHub private vulnerability reporting when available. Do not attach live secrets or sensitive packet captures to public issues.
