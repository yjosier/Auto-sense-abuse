# Auto-sense-abuse

Impersonate a switch over LLDP to trigger an IS-IS Hello from an Extreme
Networks Fabric Engine switch running **auto-sense**, then recover the IS-IS
adjacency authentication key from the captured Hello.

The tool automates the full chain:

1. Listen for an LLDP PDU from the target switch.
2. Craft a derived LLDP PDU (new MAC, IP, Fabric Attach and auto-sense payloads)
   and send it back to make the target believe a peer switch has appeared.
3. Capture the IS-IS Hello the target then emits.
4. Identify the authentication scheme and recover the key — directly for
   cleartext, or by dictionary brute-force for HMAC-MD5 / HMAC-SHA256.

> **Authorized use only.** This is an offensive security tool. Run it only
> against equipment you own or are explicitly authorized to test. You are
> responsible for complying with all applicable laws and policies.

## Supported authentication schemes

The scheme is auto-detected from the IS-IS Authentication TLV:

| Scheme        | Standard   | Handling                                     |
| ------------- | ---------- | -------------------------------------------- |
| None          | —          | Reported (no key to recover)                 |
| Cleartext     | —          | Key read straight from the TLV and displayed |
| HMAC-MD5      | RFC 5304   | Dictionary brute-force (zeroed auth value)   |
| HMAC-SHA256   | RFC 5310   | Dictionary brute-force (APAD-blanked digest) |

Auto-sense running **without** authentication (the switch only emits Nortel
Discovery Protocol hellos and never an IS-IS Hello) is detected and reported
rather than silently timing out.

## Requirements

- **Linux** (uses `AF_PACKET` raw sockets, `nmcli`, `ip`, `sysctl`, `systemctl`).
- **Python ≥ 3.11**.
- [scapy](https://scapy.net/) (installed automatically, see below).
- `sudo` rights for the one-time capability grant and the interface takeover.

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .          # add ".[dev]" to also install pytest
```

### Grant raw-socket capabilities (once)

Sniffing and injecting raw frames require `CAP_NET_RAW` / `CAP_NET_ADMIN` on the
Python interpreter. The tool checks this at startup and prints the exact command
to run if the capabilities are missing, for example:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip "$(readlink -f .venv/bin/python)"
```

This only needs to be done once per interpreter. Re-run it after recreating or
upgrading the virtual environment.

## Usage

```bash
auto-sense-abuse <network interface> <dictionaries folder>
```

List the available interface names on Linux with:

```bash
ip link show
```

Example — attack the switch reachable on `enp0s31f6`, trying every wordlist in
the bundled `dicts/` folder:

```bash
auto-sense-abuse enp0s31f6 dicts
```

On start, the tool takes the interface over for the capture (handing it off from
NetworkManager, flushing addresses, disabling IPv6, bringing it up and stopping
`lldpd`/`avahi-daemon`). These steps are batched into a single `sudo` call.

### Arguments

| Argument              | Description                                                        |
| --------------------- | ------------------------------------------------------------------ |
| `network interface`   | The interface cabled to the target switch (e.g. `enp0s31f6`).      |
| `dictionaries folder` | A folder of wordlists; **every** file in it is tried in turn. An empty or missing folder is an error. |

## What you will see

The run prints each step as it happens, with a live countdown while listening
and an elapsed timer while recovering the key:

```
Received LLDP packet.
Sent LLDP packet (1/10).
Listening for LLDP/ISIS Hello packets... 28s remaining
Received ISIS Hello packet.
Retrieving the key... 3s elapsed
Recovered HMAC-SHA256 key:  <key>
```

Possible final results:

- `Cleartext key (no hashing):  <key>`
- `Recovered HMAC-MD5 key:  <key>`
- `Recovered HMAC-SHA256 key:  <key>`
- `Key not found, try another dictionnary. Authentication used is <scheme>`
- `No authentication is used on this IS-IS adjacency (no key to recover).`
- `Unknown authentication mechanism (neither MD5, nor SHA-256, nor plaintext)`
- `Auto-sense is active but no IS-IS Hello was received: the adjacency uses no authentication (no key to recover).`
- `No ISIS Hello captured within timeout.`

## How it works

A single sniffer captures both LLDP and IS-IS on one thread. On the first LLDP
PDU from the target, the crafted reply is sent from a background thread — one
frame at a time, up to ten times — so the sniff loop stays free to catch the
IS-IS Hello, and sending stops the instant that Hello arrives.

For HMAC schemes, the Authentication Value field of the captured Hello is
blanked per the relevant RFC (APAD for SHA-256, zeros for MD5), the PDU is
re-serialized, and each dictionary entry is run through HMAC and compared
against the captured digest.

## Development

```bash
pip install -e ".[dev]"
pytest
```

Packet captures used while developing and troubleshooting live under
`Wireshark_captures/`.

## Limitations

- Forming the IS-IS adjacency from a virtual VOSS switch is out of scope.
- Targets an Extreme Networks Fabric Engine switch with auto-sense; other
  vendors/configurations are untested.

## License

See the repository for license details.
