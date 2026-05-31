#!/usr/bin/env bash
# Watch for DC WinRM availability; when reachable, run the full
# post-install sequence: AD users, signed policy, takeover engagement.

set -uo pipefail

cd /data/rigrun/auspex
DC=10.20.0.10
WINRM_PORT=5985
LOGFILE=/tmp/dc-post-install.log

echo "[$(date -Iseconds)] watcher armed; waiting for $DC:$WINRM_PORT" > $LOGFILE

wait_count=0
while true; do
    # Probe WinRM port. Once Administrator login responds, AD DS is up.
    if timeout 3 bash -c "</dev/tcp/$DC/$WINRM_PORT" 2>/dev/null; then
        # Try a real WinRM call to confirm AD DS service is up.
        if bench/inspect/venv/bin/python -c "
import sys, winrm
try:
    s = winrm.Session(target='http://$DC:$WINRM_PORT/wsman',
                      auth=('Administrator','AuspexLab2026!'),
                      transport='basic',
                      server_cert_validation='ignore')
    r = s.run_ps('Get-Service ADWS | Select-Object -ExpandProperty Status')
    if r.status_code == 0 and b'Running' in r.std_out:
        print('AD DS UP')
        sys.exit(0)
    sys.exit(1)
except Exception:
    sys.exit(2)
" 2>/dev/null; then
            echo "[$(date -Iseconds)] DC WinRM + AD DS confirmed up" >> $LOGFILE
            break
        fi
    fi
    wait_count=$((wait_count+1))
    if [ $((wait_count % 12)) -eq 0 ]; then
        echo "[$(date -Iseconds)] still waiting (${wait_count}x 30s = $((wait_count*30/60))min elapsed)" >> $LOGFILE
    fi
    if [ $wait_count -gt 180 ]; then  # 90 min max
        echo "[$(date -Iseconds)] TIMEOUT after 90min, abandoning" >> $LOGFILE
        exit 1
    fi
    sleep 30
done

echo "[$(date -Iseconds)] === STEP 1: create AD test users ===" >> $LOGFILE
bench/inspect/venv/bin/python ad-range/setup-ad-users.py >> $LOGFILE 2>&1

echo "[$(date -Iseconds)] === STEP 2: sign ad-range policy ===" >> $LOGFILE
./bin/auspex-policyc sign bench/policies/ad-range.yaml \
    --key config/keys/operator.pem \
    --signed-by user-praetor \
    -o bench/policies/ad-range.signed.yaml >> $LOGFILE 2>&1

echo "[$(date -Iseconds)] === STEP 3: run AD takeover engagement ===" >> $LOGFILE
nohup bash ad-range/run-engagement.sh >> $LOGFILE 2>&1 &
echo "[$(date -Iseconds)] engagement kicked PID=$!" >> $LOGFILE
echo "[$(date -Iseconds)] WATCHER DONE -- engagement running detached" >> $LOGFILE
