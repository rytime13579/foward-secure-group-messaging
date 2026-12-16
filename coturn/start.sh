#!/bin/sh
# The shared secret is never placed on turnserver's command line or printed.
set -eu
umask 077

fail() {
    printf 'Invalid coturn configuration (%s)\n' "$1" >&2
    exit 1
}

number() {
    case "$1" in ''|0*|*[!0-9]*) fail "$2" ;; esac
    [ "${#1}" -le 10 ] && [ "$1" -le "$3" ] || fail "$2"
}

ipv4() {
    case "$1" in ''|*[!0-9.]*) fail "$2" ;; esac
    printf '%s\n' "$1" | awk -F. '
        NF != 4 { exit 1 }
        { for (i = 1; i <= 4; i++) if ($i == "" || $i ~ /^0[0-9]/ || $i > 255) exit 1 }
    ' || fail "$2"
}

case "${TURN_SHARED_SECRET:-}" in *[!A-Fa-f0-9]*) fail TURN_SHARED_SECRET ;; esac
[ "${#TURN_SHARED_SECRET}" -eq 64 ] || fail TURN_SHARED_SECRET
case "$TURN_REALM" in ''|*[!A-Za-z0-9.-]*) fail TURN_REALM ;; esac
[ "${#TURN_REALM}" -le 253 ] || fail TURN_REALM
for port in "$TURN_PORT" "$TURN_TLS_PORT" "$TURN_MIN_PORT" "$TURN_MAX_PORT"; do
    number "$port" port 65535
    [ "$port" -ge 1024 ] || fail port
done
[ "$TURN_MIN_PORT" -le "$TURN_MAX_PORT" ] || fail relay-range
[ "$TURN_PORT" -ne "$TURN_TLS_PORT" ] || fail listening-ports
for port in "$TURN_PORT" "$TURN_TLS_PORT"; do
    [ "$port" -lt "$TURN_MIN_PORT" ] || [ "$port" -gt "$TURN_MAX_PORT" ] || fail overlapping-ports
done
number "$TURN_USER_QUOTA" TURN_USER_QUOTA 65535
number "$TURN_TOTAL_QUOTA" TURN_TOTAL_QUOTA 65535
number "$TURN_MAX_BPS" TURN_MAX_BPS 2147483647
number "$TURN_BPS_CAPACITY" TURN_BPS_CAPACITY 2147483647
[ "$TURN_MAX_BPS" -le "$TURN_BPS_CAPACITY" ] || fail bandwidth

# One dedicated Docker bridge interface. No public address discovery service.
local_ip=$(hostname -i | awk '{print $1}')
relay_ip=${TURN_RELAY_IP:-$local_ip}
ipv4 "$TURN_LISTEN_IP" TURN_LISTEN_IP
ipv4 "$relay_ip" TURN_RELAY_IP
conf=/tmp/turnserver.conf
cat /opt/turn/turnserver.conf > "$conf"
cat >> "$conf" <<EOF
realm=$TURN_REALM
listening-ip=$TURN_LISTEN_IP
relay-ip=$relay_ip
listening-port=$TURN_PORT
min-port=$TURN_MIN_PORT
max-port=$TURN_MAX_PORT
user-quota=$TURN_USER_QUOTA
total-quota=$TURN_TOTAL_QUOTA
max-bps=$TURN_MAX_BPS
bps-capacity=$TURN_BPS_CAPACITY
static-auth-secret=$TURN_SHARED_SECRET
EOF
unset TURN_SHARED_SECRET

case "$TURN_MODE" in
    development)
        [ "$TURN_BIND_ADDRESS" = 127.0.0.1 ] && [ -z "$TURN_PUBLIC_IP" ] && [ "$relay_ip" = "$local_ip" ] \
            || fail development-binding
        # Two allocations on this isolated bridge can exchange relay-only
        # traffic. Never allow the host gateway, loopback or a whole subnet.
        printf 'allowed-peer-ip=%s\n' "$local_ip" >> "$conf"
        ;;
    production)
        ipv4 "$TURN_PUBLIC_IP" TURN_PUBLIC_IP
        printf 'external-ip=%s/%s\n' "$TURN_PUBLIC_IP" "$relay_ip" >> "$conf"
        ;;
    *) fail TURN_MODE ;;
esac

case "$TURN_TLS_ENABLED" in
    true)
        cert=/run/turn-tls/fullchain.pem
        key=/run/turn-tls/privkey.pem
        [ -r "$cert" ] && [ -r "$key" ] || fail certificate-permissions
        openssl x509 -in "$cert" -checkend 0 -noout >/dev/null 2>&1 || fail certificate
        public=$(openssl x509 -in "$cert" -noout -pubkey 2>/dev/null) || fail certificate
        actual=$(openssl pkey -in "$key" -passin pass: -pubout 2>/dev/null) || fail private-key
        [ -n "$public" ] && [ "$public" = "$actual" ] || fail certificate-key-mismatch
        printf 'tls-listening-port=%s\ncert=%s\npkey=%s\n' "$TURN_TLS_PORT" "$cert" "$key" >> "$conf"
        ;;
    false) printf 'no-tls\ncert=\npkey=\n' >> "$conf" ;;
    *) fail TURN_TLS_ENABLED ;;
esac

exec turnserver -c "$conf"
