# NeuraShield IDS/IPS

IPv4 gateway monitoring: Scapy capture → bounded metadata queue → bidirectional
flow/rolling behavioral features → deterministic rules + binary ML → verified
iptables response → bounded PCAP evidence → SHA-256 ledger → API/dashboard/PDF.

## Build and verify

Use Python 3.14 on Linux; the pinned environment in `requirements.txt` is
verified for Python 3.14. The current workspace has a freshly installed
`.venv`.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip check
.venv/bin/python run_comprehensive_tests.py
.venv/bin/python smoke_test.py --output reports/a-new-replay-directory
```

Tests use temporary databases, mocked capture/firewall operations and disabled
model persistence. The replay processes actual Scapy packet structures through
the production queue/detectors/evidence/API, but sends **no attack traffic** and
changes **no host firewall rules**. Its receipt explicitly says OFFLINE, not live.
Choose a new output directory on every smoke run; no historical database is erased.

## Live gateway launch

Capture needs root/CAP_NET_RAW; iptables needs root/CAP_NET_ADMIN and a working
`iptables` binary. Run **one** server process on the gateway, not multiple Uvicorn
workers. The gateway must actually receive the traffic; IPS FORWARD rules cannot
protect traffic that bypasses it. IPv4 forwarding/routing/NAT must already be
configured for your topology. This workspace reports IPv4 forwarding enabled.

Start conservatively in monitor-only (IDS-only) mode on the default port 8080:

```bash
sudo .venv/bin/python run.py --port 8080
```

Monitor-only mode captures and analyzes traffic but does not install automatic
firewall blocks. Capture still needs root or `CAP_NET_RAW`. Once normal traffic
and your management allowlist are checked, enable privileged prevention:

```bash
sudo .venv/bin/python run.py --ips --port 8080 --management-allowlist 10.1.1.1/32
```

IPS mode needs root or `CAP_NET_ADMIN` in addition to capture privileges and
installs only NeuraShield-owned iptables rules. Enter sudo credentials and the
new admin API key **only in your local terminal**.
The key is held in process memory, not written to repository files or placed in
command arguments. In the dashboard's **Admin session** control, enter that same
key directly in the browser. Do not paste either credential into chat. The
published development key `neurashield-admin-key` is accepted only from
loopback/test clients for local development; it is never valid for a remote
bind. The launcher prompts for a private key for normal deployment.

Open **http://localhost:8080** on the gateway. For a remote browser, use an SSH
tunnel instead of exposing a privileged service over plain HTTP. Default binding
is loopback; a remote bind requires a private `NEURASHIELD_API_KEY` and never
accepts the published `neurashield-admin-key`. CTRL+C shuts down capture sockets, drains metadata and finalizes
flows. Active firewall quarantines remain owned/persisted and are reconciled on
restart; only NeuraShield-commented rules are ever removed.

Administrative requests should send the key in the `X-API-Key` header. The
legacy `api_key` query parameter remains available for compatibility, but never
put a secret in a URL: URLs can leak through browser history, referrers, shell
history, and proxy/server logs.

## How to prove live operation

1. `/api/status` must show ACTIVE, healthy analysis workers and ACTIVE interface
   records for ens33, ens37 and ens38 (or the configured interface list).
2. Generate ordinary authorized traffic between your own VMs—browse a local
   web service, make DNS queries, or ping another VM. Check increasing packet/
   byte counters and matching `/api/flows/active` source/destination tuples.
3. In IPS mode the dashboard must report enforcement available. An installed
   `iptables` binary alone is not proof. Failed installs, partial rollback and
   failed removals do not count as enforcement.
4. For an active block test, use a **disposable VM you own** and a short duration
   from the admin quarantine form. Confirm traffic is dropped, then confirm
   automatic unblock restores it. Never test with your management connection.
5. Every incident records detection method and actual action. Verify PCAP/record
   hashes in the evidence tab and download a PDF. Record-only evidence is clearly
   identified; a missing PCAP never silently falls back to a record hash.

No active attack traffic is generated automatically by tests or this launcher.
