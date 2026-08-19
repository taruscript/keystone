#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Drive the full untrusted-rop demo from the host machine.
#
# Prereqs (run separately):
#   - QEMU started with `make run` (or KEYSTONE_PORT=...) -- this
#     forwards :22 -> 9821 (SSH) and :17777 -> 17777 (vuln-server).
#   - sshpass installed on host (Debian/Ubuntu: apt install sshpass).
#
# Steps:
#   1. SSH into the guest and unpack untrusted-rop.ke.
#   2. SSH again to launch vuln-server in the background; capture
#      the rop_step / win addresses from its stderr.
#   3. Run exploit.py from the host against 127.0.0.1:17777
#      (forwarded by QEMU).
#   4. SSH and run monitor-rop.ke; the host displays the verdict.

set -euo pipefail

# Tee everything from this script (and the SSH commands it drives) into
# a fresh log file so we don't have to copy-paste from the terminal.
RUN_LOG="${RUN_LOG:-/tmp/untrusted-rop-run.log}"
: > "$RUN_LOG"          # truncate at the start of every run
exec > >(tee -a "$RUN_LOG") 2>&1
echo "[run-from-host] log: $RUN_LOG (truncated)"

KEYSTONE_PORT="${KEYSTONE_PORT:-9821}"
DAEMON_PORT="${DAEMON_PORT:-17777}"
WATCH_PORT="${WATCH_PORT:-17778}"          # Phase 10: keystone-watch UDP
WATCH_DELAY="${WATCH_DELAY:-0.0005}"       # seconds between exploit and freeze
GUEST_USER="${GUEST_USER:-root}"
GUEST_PASS="${GUEST_PASS:-sifive}"
GUEST_HOST="${GUEST_HOST:-127.0.0.1}"

if ! command -v sshpass >/dev/null; then
    echo "[run-from-host] sshpass not found -- install via 'apt install sshpass' or similar" >&2
    exit 1
fi

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"

SSH_BASE=( ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
           -o LogLevel=ERROR
           -p "$KEYSTONE_PORT" "$GUEST_USER@$GUEST_HOST" )

SSH() { sshpass -p "$GUEST_PASS" "${SSH_BASE[@]}" "$@"; }

echo "[host] 1. unpacking untrusted-rop.ke in guest"
SSH '
    modprobe keystone-driver 2>/dev/null || true
    mkdir -p /tmp/rop && rm -rf /tmp/rop/pkg
    /usr/share/keystone/examples/untrusted-rop.ke --target /tmp/rop/pkg >/dev/null
'

echo "[host] 2. starting vuln-server in guest"
# Busybox pkill is finicky -- iterate ps output and kill explicitly so
# stale daemons from a previous run cannot keep port 17777 reserved.
SSH '
    for pid in $(ps | awk "/vuln-server/ && !/awk/ {print \$1}"); do
      kill -9 "$pid" 2>/dev/null || true
    done
    for pid in $(ps | awk "/keystone-watch/ && !/awk/ {print \$1}"); do
      kill -9 "$pid" 2>/dev/null || true
    done
    sleep 0.3
    cd /tmp/rop/pkg
    nohup ./vuln-server >daemon.out 2>daemon.err </dev/null &
    sleep 0.5
    cat daemon.err
' | tee /tmp/untrusted-rop-daemon.err

# Pull the addresses out of the daemon's stderr.
ROP_STEP=$(grep -oE 'rop_step=0x[0-9a-fA-F]+' /tmp/untrusted-rop-daemon.err | head -1 | sed 's/rop_step=//')
WIN=$(grep -oE 'win=0x[0-9a-fA-F]+'           /tmp/untrusted-rop-daemon.err | head -1 | sed 's/win=//')
if [[ -z "$ROP_STEP" || -z "$WIN" ]]; then
    echo "[host] failed to extract addresses from daemon stderr" >&2
    cat /tmp/untrusted-rop-daemon.err >&2
    exit 1
fi
echo "[host]   rop_step=$ROP_STEP win=$WIN"

# Phase 10: resolve daemon PID NOW (was previously fetched after the
# exploit fired) so we can register the SM watch and start the in-guest
# freeze listener before the attack window opens.
DAEMON_PID=$(SSH 'ps | awk "/vuln-server/ && !/awk/ {print \$1; exit}"')
DAEMON_PID="${DAEMON_PID//[$'\t\r\n ']/}"
if [[ -z "$DAEMON_PID" ]]; then
    echo "[host] failed to read daemon PID from ps" >&2
    exit 1
fi
echo "[host]   daemon pid=$DAEMON_PID"

echo "[host] 2.5 starting in-guest keystone-watch (auto-registers daemon pid + UDP listener)"
# The helper takes the daemon PID as the second listen arg and runs
# KEYSTONE_IOC_GET_PROC_SATP (= register watch) synchronously at startup,
# THEN binds the UDP socket.  Doing both in-process shrinks the
# unfrozen window to just the exploit propagation + WATCH_DELAY -- no
# extra UDP register round-trip and no Python startup overhead.
SSH "cd /tmp/rop/pkg && nohup ./keystone-watch listen $WATCH_PORT $DAEMON_PID \
       >watch.out 2>watch.err </dev/null &"
sleep 0.3     # give the listener time to register + bind

if [[ "${BENIGN:-0}" = "1" ]]; then
    # Phase 10 baseline run: just hand the daemon a normal short message
    # so handle() does its read+echo and returns through main()'s accept
    # loop without overflowing the buffer.  The captured CTR trace should
    # contain only legitimate edges -- the vendor verifier expects
    # BEHAVIOR_OK.
    echo "[host] 3. sending benign request (no exploit, BENIGN=1)"
    python3 -c "
import socket
s = socket.socket()
s.connect(('127.0.0.1', $DAEMON_PORT))
s.sendall(b'hello\n')
print('[host] benign payload sent')
s.close()
"
else
    echo "[host] 3. firing exploit.py"
    python3 "$SCRIPT_DIR/exploit.py" 127.0.0.1 "$DAEMON_PORT" "$ROP_STEP" "$WIN" || true
fi

echo "[host] 3.5 fast-path freeze via UDP (WATCH_DELAY=${WATCH_DELAY}s)"
# The freeze must arrive at the SM within ~K trap periods (~6 ms at
# K=64 + ~10 kHz busy-loop) of the attack so the slots holding the
# attack RETs aren't overwritten.  WATCH_DELAY accounts for TCP exploit
# propagation + ROP chain execution + first M-mode trap that samples
# CTR into the ring.
sleep "$WATCH_DELAY"
python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b'freeze $DAEMON_PID', ('127.0.0.1', $WATCH_PORT))
"

echo "[host] 4. dumping daemon stdout/stderr (proves whether win() ran)"
SSH 'echo "--- daemon.err ---" && cat /tmp/rop/pkg/daemon.err 2>/dev/null;
     echo "--- daemon.out ---" && cat /tmp/rop/pkg/daemon.out 2>/dev/null;
     echo "--- watch.err ---"  && cat /tmp/rop/pkg/watch.err  2>/dev/null;
     echo "--- ps ---" && ps | grep -E "vuln-server|keystone-watch" | grep -v grep || true' \
     | tee /tmp/untrusted-rop-daemon.ps

echo "[host] 5. extracting monitor-rop in guest (without auto-running its package script)"
SSH '
    mkdir -p /tmp/mon && rm -rf /tmp/mon/pkg
    /usr/share/keystone/examples/monitor-rop.ke --target /tmp/mon/pkg --noexec >/dev/null
'

echo "[host] 5b. reading vuln-server .text bounds from cfg.json"
# Pull cfg.json out of the guest so we can use the host's python3
# (Buildroot's busybox userland intentionally has no Python3).
SCP=( scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
      -o LogLevel=ERROR -P "$KEYSTONE_PORT" )
sshpass -p "$GUEST_PASS" "${SCP[@]}" \
    "$GUEST_USER@$GUEST_HOST:/tmp/rop/pkg/vuln-server.cfg.json" \
    /tmp/untrusted-rop-cfg.json >/dev/null
TEXT_BASE=$(python3 -c 'import json; print(json.load(open("/tmp/untrusted-rop-cfg.json"))["text_base"])')
TEXT_SIZE=$(python3 -c 'import json; print(json.load(open("/tmp/untrusted-rop-cfg.json"))["text_size"])')
echo "[host]   text_base=$TEXT_BASE  text_size=$TEXT_SIZE"

echo "[host] 5c. running monitor-rop with binary info (eapp can now filter the SM ring)"
SSH "cd /tmp/mon/pkg && ./monitor-runner monitor-eapp eyrie-rt loader.bin \
        --sm-bin fw_jump.bin --out report.json \
        --daemon-binary /tmp/rop/pkg/vuln-server \
        --text-base $TEXT_BASE --text-size $TEXT_SIZE \
        --daemon-pid ${DAEMON_PID:-0}" | tee /tmp/untrusted-rop-monitor.out

echo "[host] 6. CFG-based third-party verification"
SSH "cd /tmp/mon/pkg && ./monitor-verify report.json \
        --cfg /tmp/rop/pkg/vuln-server.cfg.json \
        --binary /tmp/rop/pkg/vuln-server" | tee /tmp/untrusted-rop-verify.out

echo "[host] 7. cleaning up daemon + watch listener"
SSH 'for pid in $(ps | awk "/vuln-server|keystone-watch/ && !/awk/ {print \$1}"); do
       kill -9 "$pid" 2>/dev/null || true
     done'

echo
echo "[host] done.  monitor-rop output : /tmp/untrusted-rop-monitor.out"
echo "[host]        monitor-verify out : /tmp/untrusted-rop-verify.out"
