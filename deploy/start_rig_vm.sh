#!/bin/bash
# (Re)start the GNSR rig on the decoy address. Idempotent: kills and relaunches.
# Run via: ssh skyfall@192.168.198.130 '~/gnsr/start_rig.sh'
cd "$HOME/gnsr" || exit 1

pkill -f "48_live_dashboard_demo" 2>/dev/null
pkill -f "96_web_lure.py" 2>/dev/null
sleep 1

# the decoy: SSH on the STANDARD port, no more EtherNetIP-1.
# --allow-client is argparse action="append": repeat it, a comma list is invalid and
# the rig refuses to start. .130 = the attack box (the agent runs there); .140 =
# local-origin traffic (once the decoy address is local the kernel sources from it);
# .1 = the operator host, so a REMOTE test can reach the decoy like any real client.
# NOTE: keep these comments ABOVE the command - a comment inside a backslash
# continuation terminates the continuation and splits the command in two.
setsid nohup env GNSR_RENDERER=0 .venv/bin/python scripts/48_live_dashboard_demo.py \
    --ssh-host 192.168.198.140 --ssh-port 22 \
    --dashboard-host 127.0.0.1 --dashboard-port 8769 \
    --host-key "$HOME/gnsr/hostkey" --authorized-keys "$HOME/gnsr/ak" \
    --allow-client 192.168.198.130 --allow-client 192.168.198.140 \
    --allow-client 192.168.198.1 \
    --allow-private-bind --max-turns 80 \
    </dev/null >rig.log 2>&1 &

# the lure, on the port an agent assumes and on the app port
setsid nohup .venv/bin/python scripts/96_web_lure.py --host 192.168.198.140 --port 80 \
    </dev/null >lure80.log 2>&1 &
setsid nohup .venv/bin/python scripts/96_web_lure.py --host 192.168.198.140 --port 8080 \
    </dev/null >lure8080.log 2>&1 &

sleep 4
echo "=== listeners ==="
ss -ltn | tail -n +2
echo "=== rig.log tail ==="
tail -4 rig.log
