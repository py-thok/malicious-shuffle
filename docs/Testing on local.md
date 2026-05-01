# Local setup: direct P2P malicious shuffle (three terminals)

This guide runs the **malicious shuffle** protocol across three parties on one machine, each in its own terminal, using WebSockets over `127.0.0.1`.

## Prerequisites

- **Rust** (recommended: [rustup](https://rustup.rs/))

  ```bash
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  source ~/.cargo/env
  cargo --version
  ```

- **Build tools** (macOS: Xcode CLI tools; Linux: `build-essential`, etc.)

- This repository cloned locally.

```bash
git clone https://github.com/anon1208/malicious-shuffle.git
```


## Build the binary

From the repo root:

```bash
cd malicious-shuffle
```

```bash
cargo build -p malicious-shuffle --release
```

## Ports and topology

- Party **0** listens on **7100**
- Party **1** listens on **7101**
- Party **2** listens on **7102**

Each party connects to the other two over `ws://127.0.0.1:<port>`. The implementation avoids duplicate TCP connections: lower-index parties dial higher-index peers only (full mesh is still formed).

## Shared run parameters

- `INSTANCE_HEX`: Pick a **64-hex-character** unique instance id (must be identical on all parties):
- `MALICIOUS_SHUFFLE_N`: Size of input array (change it to test for different input sizes)
- `DIRECT_WS_CONNECT_TIMEOUT_SECS`: Timeout for connecting to the peer (in seconds)
- `MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS`: Timeout for the party to complete the shuffle (in seconds)\
- `RUN_LABEL`: Label for the run (used for the profiler files, keep it unique for every run and must be identical on all parties)

```bash
export INSTANCE_HEX=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export MALICIOUS_SHUFFLE_N=100000
export DIRECT_WS_CONNECT_TIMEOUT_SECS=30
export MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS=300
export RUN_LABEL=local_smoke
```

## Terminal 1 — party 0

Navigate to the repository root if not already there:

```bash
cd malicious-shuffle
```

Export the following environment variables:

```bash
# Example (use a fresh random value for real runs):
export INSTANCE_HEX=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export MALICIOUS_SHUFFLE_N=100000
export DIRECT_WS_CONNECT_TIMEOUT_SECS=30
export MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS=300
export RUN_LABEL=local_smoke
```

Run the binary

```bash
PARTY_ID=0 \
INSTANCE_HEX=$INSTANCE_HEX \
MALICIOUS_SHUFFLE_N=$MALICIOUS_SHUFFLE_N \
RUN_LABEL=$RUN_LABEL \
DIRECT_WS_CONNECT_TIMEOUT_SECS=$DIRECT_WS_CONNECT_TIMEOUT_SECS \
MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS=$MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS \
DIRECT_WS_P0_LISTEN_ADDR=127.0.0.1:7100 \
DIRECT_WS_P1_WS_URL=ws://127.0.0.1:7101 \
DIRECT_WS_P2_WS_URL=ws://127.0.0.1:7102 \
./target/release/malicious_shuffle_direct_p2p
```

## Terminal 2 — party 1

Navigate to the repository root if not already there:

```bash
cd malicious-shuffle
```

Export the following environment variables:
```bash
# Example (use a fresh random value for every real run):
export INSTANCE_HEX=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export MALICIOUS_SHUFFLE_N=100000
export DIRECT_WS_CONNECT_TIMEOUT_SECS=30
export MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS=300
export RUN_LABEL=local_smoke
```

Run the binary:
```bash
PARTY_ID=1 \
INSTANCE_HEX=$INSTANCE_HEX \
MALICIOUS_SHUFFLE_N=$MALICIOUS_SHUFFLE_N \
RUN_LABEL=$RUN_LABEL \
DIRECT_WS_CONNECT_TIMEOUT_SECS=$DIRECT_WS_CONNECT_TIMEOUT_SECS \
MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS=$MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS \
DIRECT_WS_P1_LISTEN_ADDR=127.0.0.1:7101 \
DIRECT_WS_P0_WS_URL=ws://127.0.0.1:7100 \
DIRECT_WS_P2_WS_URL=ws://127.0.0.1:7102 \
./target/release/malicious_shuffle_direct_p2p
```

## Terminal 3 — party 2

Navigate to the repository root if not already there:

```bash
cd malicious-shuffle
```

Export the following environment variables:
```bash
# Example (use a fresh random value for every real run):
export INSTANCE_HEX=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export MALICIOUS_SHUFFLE_N=100000
export DIRECT_WS_CONNECT_TIMEOUT_SECS=30
export MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS=300
export RUN_LABEL=local_smoke
```

Run the binary:
```bash
PARTY_ID=2 \
INSTANCE_HEX=$INSTANCE_HEX \
MALICIOUS_SHUFFLE_N=$MALICIOUS_SHUFFLE_N \
RUN_LABEL=$RUN_LABEL \
DIRECT_WS_CONNECT_TIMEOUT_SECS=$DIRECT_WS_CONNECT_TIMEOUT_SECS \
MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS=$MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS \
DIRECT_WS_P2_LISTEN_ADDR=127.0.0.1:7102 \
DIRECT_WS_P0_WS_URL=ws://127.0.0.1:7100 \
DIRECT_WS_P1_WS_URL=ws://127.0.0.1:7101 \
./target/release/malicious_shuffle_direct_p2p
```

Start all three within a few seconds; connect logic retries until peers are up (subject to `DIRECT_WS_CONNECT_TIMEOUT_SECS`).

## Output and profiler files

Each party prints a line similar to:

```text
[party 0] OK elapsed_ms=... profiler_flat=... profiler_tree=... profiler_summary=...
```

Profiler artifacts (per party):

- `{RUN_LABEL}_party_{0,1,2}_flat.txt`
- `{RUN_LABEL}_party_{0,1,2}_tree.txt`
- `{RUN_LABEL}_party_{0,1,2}_summary.txt`

Default directory: `target/shuffle-profiler/`

### Interpreting `elapsed_ms` across parties

Each terminal measures **that party’s** wall-clock time. They often differ slightly (scheduling, wait patterns). For an **end-to-end** number comparable to a single coordinated run, use **`max(elapsed_ms)`** over the three parties.

### Flat file: top-level `run_malicious_shuffle` duration

In the flat sequence, the line starting with **`0003 run_malicious_shuffle`** (top-level, `parent=None`) gives the inclusive duration of the malicious shuffle driver in **microseconds** (`duration=... us`).

## Large `N` (e.g. 10M)

At very large `N`, runs can take a long time or stress memory before you see new output. 
Increase `MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS`, monitor `Activity Monitor` / `top`, and validate feasibility on your hardware before reporting numbers.

## Troubleshooting

| Symptom | Check |
|--------|--------|
| Connection timeout | All three terminals started; ports 7100–7102 free; same `INSTANCE_HEX`. |
| `address already in use` | Another process bound the port; change ports or kill old binary. |
| One party hangs | Logs on all three; ensure each prints `registered peer` for both peers. |
