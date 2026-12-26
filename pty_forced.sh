#!/bin/bash
# Called by the dedicated restricted key. Never evaluate SSH_ORIGINAL_COMMAND.
set -eu
umask 077
exec 8>/run/towerbridge-pty.lock
/usr/bin/flock -n 8 || exit 75
record=/run/towerbridge-pty.cid
test ! -e "$record" || exit 75
finish() {
    if test -f "$record"; then
        local id
        id=$(cat "$record")
        if [[ "$id" =~ ^[a-f0-9]{64}$ ]]; then
            if [[ "$(/usr/bin/docker inspect -f '{{.Name}}' "$id" 2>/dev/null || true)" == /towerbridge-pty ]]; then
                /usr/bin/docker kill "$id" >/dev/null 2>&1 || true
            fi
            rm -f -- "$record"
        fi
    fi
}
trap finish EXIT
/usr/bin/timeout -k 2 128 /usr/bin/docker run --rm -i --name towerbridge-pty --cidfile "$record" \
    --network none --read-only --memory 80m --cpus .35 --pids-limit 24 --cap-drop ALL \
    --security-opt no-new-privileges --user 10003:10003 --log-driver none --pull never \
    --ulimit nofile=96:96 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777 local/towerbridge-pty:0.5.1
