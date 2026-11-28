# atlas-agent

The Atlas agent runs network actions for [Atlas CMDB](https://github.com/atlas-cmdb) inside your own network: pinging subnets, probing ports, reading SNMP, and talking to BMCs over Redfish. Atlas never connects to your network. The agent opens every connection itself, over outbound HTTPS, and does only what its local policy allows.

- **Fixed catalog, no shell.** The agent runs eight typed actions and nothing else. Their parameters are defined by the JSON Schemas in [`schemas/`](schemas). A new protocol means a new agent release.
- **Local policy decides.** The policy lists the allowed actions and networks. Every target is checked again after DNS resolution and before each connection, so neither a hostname nor an HTTP redirect can reach past it. Without a policy the agent runs nothing.
- **Own identity.** `register` generates an ed25519 signing key and an X25519 encryption key on this machine. Atlas stores only the public halves.
- **Credentials sealed to the agent.** Atlas keeps credentials sealed: X25519 + HKDF-SHA256 + AES-256-GCM, a separate copy for each agent. Only this agent can open them. You can also keep a credential in the local config and reference it from Atlas as `local:<name>`.

## Actions (v1)

| Action          | What it does                                        | Credential                     |
| --------------- | --------------------------------------------------- | ------------------------------ |
| `net.ping`      | ICMP echo to addresses and CIDRs                    | none                           |
| `net.tcp_probe` | Tries TCP connects to hosts × ports                 | none                           |
| `net.arp_table` | Reads the host's neighbour table (Linux)            | none                           |
| `dns.lookup`    | A, AAAA, CNAME, MX, TXT, PTR                        | none                           |
| `snmp.get`      | SNMP GET of up to 64 OIDs                           | `snmp-community` or `snmp-v3`  |
| `snmp.walk`     | SNMP walk below an OID (row limit)                  | `snmp-community` or `snmp-v3`  |
| `http.request`  | One HTTP(S) request; redirects returned, not followed | optional `basic`, `bearer` or `header` (a header name and value, e.g. `Authorization: Token token=…`) |
| `redfish.get`   | Redfish resources, optionally with their members    | `basic`                        |

## Install

Download a binary from [Releases](https://github.com/atlas-cmdb/agent/releases), or use the image `ghcr.io/atlas-cmdb/agent` (see [`docker-compose.example.yml`](docker-compose.example.yml)).

1. In Atlas, go to **Organisation settings → Agents → Register agent**. It shows a one-time token, valid for 24 hours.
2. Register this machine:

   ```sh
   atlas-agent register --url https://atlas.example.com --token atlasr_… --tags dc1,mgmt
   ```

   This writes the keys and the agent id to `/var/lib/atlas-agent` (or `--state DIR`), readable only by this user. In containers (an init step that runs on every start, e.g. the Atlas Helm chart) add `--if-unregistered`: it does nothing once the state holds an agent, so the one-time token is used only once.

3. Write the policy to `/etc/atlas-agent/atlas-agent.toml` (or `--config FILE`), starting from [`atlas-agent.example.toml`](atlas-agent.example.toml). Check it:

   ```sh
   atlas-agent policy check
   ```

4. Run the agent, for example as a systemd service:

   ```sh
   atlas-agent run
   ```

`HTTPS_PROXY` and `NO_PROXY` are honoured for the connection to Atlas. Connections to targets never go through a proxy.

### ICMP permissions

`net.ping` uses unprivileged ICMP sockets. On Linux, the agent's group must be inside `net.ipv4.ping_group_range`, for example `sysctl -w net.ipv4.ping_group_range="0 2147483647"`. If it is not, the agent falls back to raw sockets, which need `CAP_NET_RAW`.

## Protocol

All endpoints are under `/api/v1/agents` on the Atlas URL (agent 1.0 called `/agent/v1`, which Atlas no longer serves). Every request carries `Authorization: AtlasAgent <JWT>`, signed with the agent's ed25519 key (EdDSA). The JWT is valid for at most 60 seconds and is bound to its request:

- `iss` is the agent id; `aud` is `atlas-agent`.
- `htm` and `htu` are the method and path.
- `bh` is the SHA-256 hex digest of the body.

| Endpoint                 | Purpose                                                                                                                  |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------ |
| `POST register`          | One-time token + public keys → agent id (no JWT)                                                                         |
| `POST jobs/claim`        | Reports version, actions and the effective policy (this is the heartbeat). Long-polls up to 25 s for jobs.               |
| `POST jobs/:id/chunks`   | `{ seq, results, log }`, idempotent per `seq`. Renews the 60 s lease. The answer is `{ cancel }`.                         |
| `POST jobs/:id/complete` | `{ status: succeeded \| failed, summary, error }`                                                                         |
| `GET events`             | Server-sent events: `job` (claim now) and `cancel` (stop job)                                                             |

Sealed credential format, implemented identically in Atlas (`src/lib/server/services/agents.service/seal.ts`) and here (`internal/seal`), with a shared test vector:

```
key    = HKDF-SHA256(X25519(eph, agent), salt = eph.public ‖ agent.public, info = "atlas-agent-credential-v1")
sealed = "v1." b64(eph.public) "." b64(nonce) "." b64(AES-256-GCM(key, nonce, json) ‖ tag)
```

## Development

```sh
go test -race ./...
go run ./cmd/atlas-agent register --allow-http --url http://localhost:5173 --token atlasr_… --state ./state
go run ./cmd/atlas-agent run --allow-http --state ./state --config ./atlas-agent.toml --debug
```

The schemas are generated from Atlas' catalog (`src/lib/server/services/agents.service/catalog.ts`). `TestSchemasMatchCatalog` keeps them in step with the actions here.

## License

MIT
