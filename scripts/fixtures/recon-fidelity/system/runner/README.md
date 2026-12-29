# Ledgerly runner

A daemon the customer installs on a machine inside their own network. Ledgerly does not host, patch or have access to it.

It watches a folder the customer's accounting software exports to and uploads each file to `POST https://api.ledgerly.example/runner/ledgers` with the `x-runner-token` header. The token is created in the web app and stored in `runner.toml` on the customer's machine. The runner makes outbound calls only; nothing connects to it.
