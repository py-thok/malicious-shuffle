# AWS deployment: direct P2P malicious shuffle on three EC2 instances

This guide deploys the **malicious shuffle** binary on **three servers** AWS `c5.9xlarge` instances, with **party-to-party** communication via WebSockets

## Architecture

- One **Rust binary per instance**: `malicious_shuffle_direct_p2p`.
- Each party binds a **TCP listen port** and dials the other two over **`ws://<peer-private-ip>:<port>`**.
- **Private IPs** (e.g. `10.0.x.x`) are used for peer URLs inside the VPC.
- **SSH** often uses a **public IP or bastion**; that address is **not** the same as the private IP used for P2P.

## 1. Create three EC2 instances

1. In the AWS console (or IaC), launch **three** instances of the same type (e.g. **c5.9xlarge**).
2. Place them in the **same VPC/subnet** (or ensure routing between subnets).
3. Attach an **IAM role** if you need SSM; not required for this binary.
4. Note each instance’s:
   - **Private IPv4** (for `ws://` URLs)
   - **Public IPv4 or DNS** (for SSH from your laptop)

### Security groups

- Allow **inbound TCP** between the three instances on the ports you choose (example: **7100, 7101, 7102**):

- Allow **SSH (22)** from your IP (or bastion) only.

- Optional: **ICMP** between instances if you want `ping` for latency checks.

## 2. Install dependencies on each server

SSH into each instance:

```bash
ssh ubuntu@<PUBLIC_IP>
```

Install dependencies:

```bash
sudo apt update
sudo apt install -y curl build-essential pkg-config libssl-dev git
```

Install Rust (**non-interactive**):

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source ~/.cargo/env
rustc --version
cargo --version
```

## 3. Get the code on each server

### `git clone` (HTTPS needs a PAT; SSH needs a deploy key)

```bash
git clone https://github.com/anon1208/malicious-shuffle.git
# or
git clone git@github.com:anon1208/malicious-shuffle.git
```

GitHub no longer accepts account passwords for HTTPS Git; use a **Personal Access Token** or **SSH keys**.

Adjust the remote path if your layout differs (e.g. `~/malicious-shuffle`).

## 4. Build on each server

```bash
cd malicious-shuffle   # or your actual path
cargo build -p malicious-shuffle --release
ls -l target/release/malicious_shuffle_direct_p2p
```

## 5. Network checks

### Private IPs

On each server:

```bash
hostname -I
```

Use the **10.x.x.x** (or VPC) address for peer `ws://` URLs.

### Connectivity

`Connection refused` **before** starting the parties is normal (nothing listening yet).

After starting one party in one instance, from another instance run the below command:

```bash
nc -vz <OTHER_PRIVATE_IP> <PORT>
```

Example matrix if P0 listens 7100, P1 on 7101, P2 on 7102:

- On P0: `nc -vz <P1_IP> 7101` and `nc -vz <P2_IP> 7102`
- On P1: `nc -vz <P0_IP> 7100` and `nc -vz <P2_IP> 7102`
- On P2: `nc -vz <P0_IP> 7100` and `nc -vz <P1_IP> 7101`

### Latency (`ping` between private IPs)

```bash
ping -c 20 <OTHER_PRIVATE_IP>
```

If ping fails, ICMP may be blocked; TCP checks with `nc` after listeners are up are still valid.

## 6. Run one experiment (three SSH sessions or one driver script)

Pick the same values on **all three** servers and export them as environment variables:

```bash
export INSTANCE_HEX=<64-hex-chars>   # identical on all three
export MALICIOUS_SHUFFLE_N=100000
export DIRECT_WS_CONNECT_TIMEOUT_SECS=60
export MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS=1200
export RUN_LABEL=paper_run_1
```

Replace `P0_IP`, `P1_IP`, `P2_IP` with **private** IPs. Replace `~/m-shuffle/malicious-shuffle` with your repo path.

### Server P0

```bash
cd ~/malicious-shuffle

PARTY_ID=0 \
INSTANCE_HEX=$INSTANCE_HEX \
MALICIOUS_SHUFFLE_N=$MALICIOUS_SHUFFLE_N \
RUN_LABEL=$RUN_LABEL \
DIRECT_WS_CONNECT_TIMEOUT_SECS=$DIRECT_WS_CONNECT_TIMEOUT_SECS \
MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS=$MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS \
DIRECT_WS_P0_LISTEN_ADDR=0.0.0.0:7100 \
DIRECT_WS_P1_WS_URL=ws://$P1_IP:7101 \
DIRECT_WS_P2_WS_URL=ws://$P2_IP:7102 \
./target/release/malicious_shuffle_direct_p2p
```

### Server P1

```bash
cd ~/malicious-shuffle

PARTY_ID=1 \
INSTANCE_HEX=$INSTANCE_HEX \
MALICIOUS_SHUFFLE_N=$MALICIOUS_SHUFFLE_N \
RUN_LABEL=$RUN_LABEL \
DIRECT_WS_CONNECT_TIMEOUT_SECS=$DIRECT_WS_CONNECT_TIMEOUT_SECS \
MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS=$MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS \
DIRECT_WS_P1_LISTEN_ADDR=0.0.0.0:7101 \
DIRECT_WS_P0_WS_URL=ws://$P0_IP:7100 \
DIRECT_WS_P2_WS_URL=ws://$P2_IP:7102 \
./target/release/malicious_shuffle_direct_p2p
```

### Server P2

```bash
cd ~/malicious-shuffle

PARTY_ID=2 \
INSTANCE_HEX=$INSTANCE_HEX \
MALICIOUS_SHUFFLE_N=$MALICIOUS_SHUFFLE_N \
RUN_LABEL=$RUN_LABEL \
DIRECT_WS_CONNECT_TIMEOUT_SECS=$DIRECT_WS_CONNECT_TIMEOUT_SECS \
MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS=$MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS \
DIRECT_WS_P2_LISTEN_ADDR=0.0.0.0:7102 \
DIRECT_WS_P0_WS_URL=ws://$P0_IP:7100 \
DIRECT_WS_P1_WS_URL=ws://$P1_IP:7101 \
./target/release/malicious_shuffle_direct_p2p
```

Start all three within a short window; connect logic retries until the mesh is ready (within `DIRECT_WS_CONNECT_TIMEOUT_SECS`).


## 7. Collect results

Each party prints `elapsed_ms` and profiler paths. Default profiler directory: `target/shuffle-profiler/` (override with `SHUFFLE_PROFILER_OUTPUT_DIR`).

From your laptop:

```bash
scp ubuntu@<P0_PUBLIC>:~/malicious-shuffle/target/shuffle-profiler/${RUN_LABEL}_party_0_flat.txt .
# repeat for parties 1 and 2, and flat/tree if needed
```

## 8. Benchmark automation (optional)

A bash driver on your laptop can loop over `N` and trials, `ssh` to start each party, wait for `OK elapsed_ms=` in logs, `scp` flat/summary files, and compute averages. Use **`awk`** (not GNU-only `sed`) if you parse logs on macOS.

For **malicious shuffle duration from flat files**, parse the line:

```text
0003 run_malicious_shuffle ... duration=XXXXX us ...
```

(`0003` is the sequence index for the top-level malicious shuffle in typical runs; verify against your flat file if the sequence number shifts.)

## 9. Documenting hardware / instance type (for papers)

On each instance:

```bash
# Instance type (IMDSv1; use IMDSv2 token if required)
curl -s http://169.254.169.254/latest/meta-data/instance-type

free -h
lscpu | egrep 'Model name|CPU\(s\)|Thread|Core|Socket|MHz'
uname -r
```

## 10. Troubleshooting

| Issue | What to check |
|--------|----------------|
| `cargo: command not found` | Install rustup; `source ~/.cargo/env`. |
| `Connection refused` on `nc` | Start parties first; then re-test; verify SG rules. |
| Git clone auth failed | Use SSH key or HTTPS + PAT (not GitHub password). |
| Hang at large `N` | Raise `MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS`; check CPU/RSS with `ps`/`top`; very large `N` may be impractical without further optimization. |
| `free -h` shows plenty of RAM but no progress | Likely stuck on connectivity or protocol wait; check logs and that all three parties use the same `INSTANCE_HEX` and correct peer URLs. |

## 11. `INSTANCE_HEX` examples

Generate a fresh 32-byte hex string (any machine with Python):

```bash
python3 - <<'PY'
import os, binascii
print(binascii.hexlify(os.urandom(32)).decode())
PY
```

Use the **same** value on all three servers for one protocol run.
