# Local networking

The default gateway binds IPv4 loopback on port 8080. Browsers that resolve names under .localhost to loopback can use it directly. Choose another port with `serve --port 9000`. Clients share the private Unix socket at `~/.minato/control.sock`. Set `--directory` consistently for a different location. State directories must be private (0700).

## Optional HTTPS

Run `setup` as your normal account, only on a development machine you administer. Review the exact plan first with `setup --dry-run`. It requires administrator approval for changes affecting all users. Use one gateway per machine for this mode. Check for conflicts with other .test resolvers before installation. Shut down the gateway before setup or removal.

- Linux requires systemd-resolved, iptables and update-ca-certificates. The installer adds a DNS routing domain and a systemd unit for the loopback redirects.
- macOS uses /etc/resolver/test and launchd to forward ports on a dedicated loopback alias.
- The gateway listens on 127.0.0.1 ports 47832 (HTTP), 47833 (HTTPS) and 53536 (UDP DNS). The .test zone points at 127.77.0.2. HTTP redirects only registered .test hosts to HTTPS. The .localhost HTTP listener moves to 47832.
- The CA is local to the gateway directory. The private key stays in ca/ca.key with mode 0600. Clients with their own trust store can use ca/ca.crt. Keep both files until you have successfully removed system trust with `setup --remove`. The command keeps the CA files for later reuse.
- If setup fails after a partial installation, inspect `setup --remove --dry-run` before retrying. Never remove another tool's resolver or trust entry.

## Embedding

Use `Config::new(product, directory)` and `Gateway::bind(config).await` to run a gateway in your own process. A client in another process can use `Client::new(config.socket())`. Names are case insensitive and exact. The first registration owns a name until it is removed. All clients with access to the socket are trusted peers and can remove entries. HTTP backends must be on 127.0.0.1. Unknown hosts receive HTTP 421 and unknown TLS server names fail the handshake.

The example binary uses its own name, home directory, service labels and CA identity. Pick a matching Cargo binary name to set the process name. For shared ports, run a single gateway and point clients at its socket.
