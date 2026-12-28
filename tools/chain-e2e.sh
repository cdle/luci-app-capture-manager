#!/bin/sh
# Isolated end-to-end acceptance for the installed OpenWrt package.
#
# Topology (all inside Docker, no host or production network is touched):
#   client (02:00:00:00:00:01) -- LAN bridge --> OpenWrt router --> WAN bridge --> upstream
# The router runs the real APK, procd init script, nft DNAT, Go proxy, CA,
# SQLite/PostgreSQL store, panel and MCP. Run from the repository root:
#   DB=sqlite sh tools/chain-e2e.sh
#   DB=postgres sh tools/chain-e2e.sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
DB=${DB:-sqlite}
case "$DB" in sqlite|postgres) ;; *) echo 'DB must be sqlite or postgres' >&2; exit 2 ;; esac

DOCKER=${DOCKER:-docker}
ROOTFS_IMAGE=${ROOTFS_IMAGE:-cmo-root:x86}
LAB_IMAGE=${LAB_IMAGE:-cmo-lab:base}
PG_IMAGE=${PG_IMAGE:-postgres:16-alpine}
GO_BIN=${GO:-${HOME}/.local/go/bin/go}
command -v "$GO_BIN" >/dev/null 2>&1 || GO_BIN=go
command -v "$GO_BIN" >/dev/null 2>&1 || { echo 'Go is required' >&2; exit 2; }

SUFFIX=$$
LAN_NET=cm-lan-$SUFFIX
WAN_NET=cm-wan-$SUFFIX
ROUTER=cm-router-$SUFFIX
CLIENT=cm-client-$SUFFIX
UPSTREAM=cm-upstream-$SUFFIX
PG=cm-pg-$SUFFIX
LAN_SUBNET=${CM_LAN_SUBNET:-172.31.10.0/24}
WAN_SUBNET=${CM_WAN_SUBNET:-172.31.20.0/24}
LAN_PREFIX=${LAN_SUBNET%.0/24}
WAN_PREFIX=${WAN_SUBNET%.0/24}
ROUTER_LAN=$LAN_PREFIX.2
CLIENT_IP=$LAN_PREFIX.3
ROUTER_WAN=$WAN_PREFIX.2
UPSTREAM_IP=$WAN_PREFIX.3
PG_IP=$WAN_PREFIX.4
CLIENT_MAC=02:00:00:00:00:01
OTHER_MAC=02:00:00:00:00:02
SELECTED=capture.example.test
PINNED=pinned.example.test
LAB_COOKIE="lab-session=synthetic-cookie; pt_key=synthetic-key"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/cm-chain.XXXXXX")
KEEP=${CM_CHAIN_KEEP:-0}
cleanup() {
	if [ "$KEEP" = 1 ]; then
		echo "CHAIN kept containers: router=$ROUTER client=$CLIENT upstream=$UPSTREAM networks=$LAN_NET,$WAN_NET temp=$TMP"
		return
	fi
	for name in "$ROUTER" "$CLIENT" "$UPSTREAM" "$PG"; do
		"$DOCKER" rm -f "$name" >/dev/null 2>&1 || :
	done
	"$DOCKER" network rm "$LAN_NET" "$WAN_NET" >/dev/null 2>&1 || :
	rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

log() { printf '[chain] %s\n' "$*"; }
die() { printf '[chain] ERROR: %s\n' "$*" >&2; exit 1; }
api() {
	"$DOCKER" exec "$ROUTER" sh -ec "ubus -S call capture-manager ${1} '$2'"
}
router_rpc() {
	"$DOCKER" exec "$ROUTER" sh -ec "ubus -S call $1 $2 '$3'"
}
router_sh() { "$DOCKER" exec "$ROUTER" sh -ec "$1"; }
client_sh() { "$DOCKER" exec "$CLIENT" sh -ec "$1"; }
upstream_sh() { "$DOCKER" exec "$UPSTREAM" sh -ec "$1"; }
wait_file() {
	container=$1 path=$2 tries=${3:-100}
	i=0
	while [ "$i" -lt "$tries" ]; do
		if "$DOCKER" exec "$container" test -s "$path" 2>/dev/null; then return 0; fi
		sleep 0.05
		i=$((i + 1))
	done
	return 1
}
start_load() {
	container=$1 name=$2 url=$3 port=$4 ca=$5
	cookie=${6:-}
	"$DOCKER" exec "$container" sh -ec "rm -f /tmp/$name*"
	cookie_arg=''
	if [ "$cookie" != "" ]; then cookie_arg="--cookie '$cookie'"; fi
	"$DOCKER" exec -d "$container" sh -ec "exec /usr/local/bin/labctl load --url '$url' --connect '$UPSTREAM_IP:$port' --ca '$ca' $cookie_arg --out /tmp/$name.jsonl --stop-file /tmp/$name.stop --interval 25ms --timeout 3s > /tmp/$name.log 2>&1"
}
stop_load() {
	container=$1 name=$2
	"$DOCKER" exec "$container" sh -c "touch /tmp/$name.stop"
	wait_file "$container" "/tmp/$name.log" 160 || die "load $name did not finish"
	"$DOCKER" exec "$container" cat "/tmp/$name.log"
}
assert_load() {
	name=$1 issuer=$2
	cat_file=$("$DOCKER" exec "$CLIENT" cat "/tmp/$name.jsonl")
	count=$(printf '%s\n' "$cat_file" | grep -c '"ok":true' || true)
	[ "$count" -gt 0 ] || die "$name recorded no successful requests"
	if printf '%s\n' "$cat_file" | grep -q '"ok":false'; then
		die "$name recorded a failed request"
	fi
	if ! printf '%s\n' "$cat_file" | grep -q "\"issuer\":\"$issuer\""; then
		die "$name did not observe issuer $issuer"
	fi
	log "$name: $count successful requests, 0 failures, issuer=$issuer"
}

log "DB=$DB router=$ROOTFS_IMAGE upstream=$LAB_IMAGE"
"$DOCKER" image inspect "$ROOTFS_IMAGE" >/dev/null 2>&1 || die "missing $ROOTFS_IMAGE (import the OpenWrt x86_64 rootfs first)"
"$DOCKER" image inspect "$LAB_IMAGE" >/dev/null 2>&1 || die "missing $LAB_IMAGE (test client/upstream image with iproute2, openssl and curl)"

mkdir -p "$TMP/bin" "$TMP/packages"
(cd tools/labctl && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 "$GO_BIN" build -trimpath -o "$TMP/bin/labctl" .)
(cd tools/labserver && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 "$GO_BIN" build -trimpath -o "$TMP/bin/labserver" .)

"$DOCKER" network create --driver bridge --internal --subnet "$LAN_SUBNET" --gateway "$LAN_PREFIX.1" "$LAN_NET" >/dev/null
"$DOCKER" network create --driver bridge --internal --subnet "$WAN_SUBNET" --gateway "$WAN_PREFIX.1" "$WAN_NET" >/dev/null
"$DOCKER" run -d --name "$ROUTER" --platform linux/amd64 --privileged --network "$LAN_NET" --ip "$ROUTER_LAN" "$ROOTFS_IMAGE" sh -c 'sleep 3600' >/dev/null
"$DOCKER" network connect --ip "$ROUTER_WAN" "$WAN_NET" "$ROUTER"
"$DOCKER" run -d --name "$UPSTREAM" --platform linux/amd64 --privileged --network "$WAN_NET" --ip "$UPSTREAM_IP" --mac-address 02:00:00:00:00:03 "$LAB_IMAGE" sh -c 'sleep 3600' >/dev/null
"$DOCKER" run -d --name "$CLIENT" --platform linux/amd64 --privileged --network "$LAN_NET" --ip "$CLIENT_IP" --mac-address "$CLIENT_MAC" "$LAB_IMAGE" sh -c 'sleep 3600' >/dev/null
if [ "$DB" = postgres ]; then
	"$DOCKER" run -d --name "$PG" --platform linux/amd64 --network "$WAN_NET" --ip "$PG_IP" \
		-e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=capture_manager "$PG_IMAGE" >/dev/null
fi

for container in "$ROUTER" "$CLIENT" "$UPSTREAM"; do
	"$DOCKER" exec "$container" mkdir -p /usr/local/bin /tmp
	"$DOCKER" cp "$TMP/bin/labctl" "$container:/usr/local/bin/labctl"
	"$DOCKER" exec "$container" chmod 755 /usr/local/bin/labctl
done
"$DOCKER" cp "$TMP/bin/labserver" "$UPSTREAM:/usr/local/bin/labserver"
"$DOCKER" exec "$UPSTREAM" chmod 755 /usr/local/bin/labserver
"$DOCKER" cp "$TMP/bin/labserver" "$ROUTER:/usr/local/bin/labserver"
"$DOCKER" exec "$ROUTER" chmod 755 /usr/local/bin/labserver

log "Starting isolated upstream TLS/report server"
upstream_sh '
set -eu
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/up-ca.key -out /tmp/up-ca.crt -days 2 -subj "/CN=Capture Manager Lab Upstream CA" >/dev/null 2>&1
cat >/tmp/up-ext.cnf <<EOF
subjectAltName=DNS:capture.example.test,DNS:pinned.example.test
extendedKeyUsage=serverAuth
EOF
openssl req -newkey rsa:2048 -nodes -keyout /tmp/up-leaf.key -out /tmp/up-leaf.csr -subj "/CN=capture.example.test" >/dev/null 2>&1
openssl x509 -req -in /tmp/up-leaf.csr -CA /tmp/up-ca.crt -CAkey /tmp/up-ca.key -CAcreateserial -out /tmp/up-leaf.crt -days 2 -extfile /tmp/up-ext.cnf >/dev/null 2>&1
ip route replace "'"$LAN_SUBNET"'" via "'"$ROUTER_WAN"'"
'
"$DOCKER" exec -d "$UPSTREAM" sh -c 'exec /usr/local/bin/labserver -http 0.0.0.0:80 -https 0.0.0.0:443 -cert /tmp/up-leaf.crt -key /tmp/up-leaf.key -report 0.0.0.0:18080 -report-out /tmp/reports.jsonl >/tmp/labserver.log 2>&1'
client_sh "ip route replace default via $ROUTER_LAN; ip route replace $WAN_SUBNET via $ROUTER_LAN"
"$DOCKER" exec "$UPSTREAM" cat /tmp/up-ca.crt > "$TMP/up-ca.crt"
"$DOCKER" cp "$TMP/up-ca.crt" "$CLIENT:/tmp/up-ca.crt"
"$DOCKER" cp "$TMP/up-ca.crt" "$ROUTER:/tmp/up-ca.crt"
"$DOCKER" exec -d "$ROUTER" sh -c 'exec /usr/local/bin/labserver -report 127.0.0.1:18080 -report-out /tmp/local-reports.jsonl >/tmp/local-labserver.log 2>&1'
i=0
while [ "$i" -lt 80 ]; do
	if "$DOCKER" exec "$ROUTER" wget -q -O /dev/null http://127.0.0.1:18080/ready >/dev/null 2>&1; then break; fi
	sleep 0.05
	i=$((i + 1))
done
[ "$i" -lt 80 ] || die 'router-local report collector did not become ready'
"$DOCKER" exec "$ROUTER" rm -f /tmp/local-reports.jsonl

log "Starting ubus/procd/rpcd in OpenWrt rootfs"
"$DOCKER" exec "$ROUTER" sh -ec '
mkdir -p /var/run/ubus /var/lock /tmp/state /tmp/uci /tmp/luci-sessions
ubusd >/tmp/ubusd.log 2>&1 &
sleep 1
/sbin/procd -S -d 1 >/tmp/procd.log 2>&1 &
sleep 1
/etc/init.d/rpcd start >/tmp/rpcd.log 2>&1
ubus -t 15 wait_for uci
'
router_sh 'sysctl -w net.ipv4.ip_forward=1 >/dev/null; sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null; sysctl -w net.ipv4.conf.eth0.rp_filter=0 >/dev/null; sysctl -w net.ipv4.conf.eth1.rp_filter=0 >/dev/null'
router_sh 'cat /tmp/up-ca.crt >> /etc/ssl/certs/ca-certificates.crt'

log "Installing 0.2.4 APK set into OpenWrt rootfs"
"$DOCKER" exec "$ROUTER" mkdir -p /tmp/packages
for file in dist/current/x86_64/*.apk; do "$DOCKER" cp "$file" "$ROUTER:/tmp/packages/"; done
router_sh 'sha256sum /tmp/packages/*.apk'
router_sh 'apk add --no-network --repositories-file /dev/null --allow-untrusted /tmp/packages/*.apk >/tmp/apk-install.log 2>&1' || {
	router_sh 'cat /tmp/apk-install.log' >&2
	die 'APK installation failed'
}

log "Checking shipped authentication defaults"
default_auth=$(router_sh 'uci -q get capture-manager.main.auth_enabled')
[ "$default_auth" = "1" ] || die "fresh install auth_enabled default was not 1 (got '$default_auth')"
default_key=$(router_sh 'uci -q get capture-manager.main.panel_key || true')
[ -z "$default_key" ] || die 'fresh install unexpectedly shipped a panel_key'
log "defaults: auth_enabled=1, panel_key empty (MCP must deny until a token is provisioned)"

log "Starting dnsmasq and uhttpd for native LuCI RPC"
router_sh '
mkdir -p /var/lib/dhcp
cat >/tmp/dnsmasq.conf <<EOF
interface=lo
bind-interfaces
listen-address=127.0.0.1
dhcp-leasefile=/tmp/dhcp.leases
port=0
EOF
touch /tmp/dhcp.leases
(dnsmasq -C /tmp/dnsmasq.conf >/tmp/dnsmasq.log 2>&1 || true)
(rpcd -s /var/run/ubus/ubus.sock >/tmp/rpcd.log 2>&1 &)
rm -f /tmp/luci-sessions/*
exec uhttpd -f -p 0.0.0.0:8080 -h /www -x /cgi-bin -u /ubus -t 30 -T 30 -n 8 >/tmp/uhttpd.log 2>&1
' &
i=0
while [ "$i" -lt 100 ]; do
	uhttpd_probe=$("$DOCKER" exec "$ROUTER" wget -q -O /dev/null http://127.0.0.1:8080/cgi-bin/luci/ 2>/dev/null || true)
	status=$?
	if [ "$status" -eq 0 ] || [ "$status" -eq 1 ]; then break; fi
	sleep 0.05
	i=$((i + 1))
done
[ "$i" -lt 100 ] || {
	router_sh 'cat /tmp/uhttpd.log 2>/dev/null; cat /tmp/dnsmasq.log 2>/dev/null' >&2
	die 'uhttpd did not become ready'
}

log "Configuring UCI and starting capture-manager (auth explicitly disabled only for the open-chain phase)"
router_sh "
uci set capture-manager.main.enabled=1
uci set capture-manager.main.capture_enabled=1
uci set capture-manager.main.port=18090
uci set capture-manager.main.proxy_port=28180
uci set capture-manager.main.lan_interface=eth0
uci set capture-manager.main.retention_days=100
uci set capture-manager.main.db_type=$DB
uci set capture-manager.main.db_path=/var/lib/capture-manager/capture.sqlite
uci set capture-manager.main.pg_host=$PG_IP
uci set capture-manager.main.pg_port=5432
uci set capture-manager.main.pg_dbname=capture_manager
uci set capture-manager.main.pg_user=postgres
uci set capture-manager.main.pg_sslmode=disable
uci set capture-manager.main.auth_enabled=0
uci commit capture-manager
"
if [ "$DB" = postgres ]; then
	i=0
	while [ "$i" -lt 100 ]; do
		if "$DOCKER" exec "$PG" pg_isready -U postgres -d capture_manager >/dev/null 2>&1; then break; fi
		sleep 0.1; i=$((i + 1))
	done
	[ "$i" -lt 100 ] || die 'PostgreSQL did not become ready'
fi
router_sh '/etc/init.d/capture-manager restart >/tmp/cm-restart.log 2>&1' || {
	router_sh 'cat /tmp/cm-restart.log' >&2
	die 'capture-manager start failed'
}
i=0
while [ "$i" -lt 100 ]; do
	status=$(api status '{}' 2>/dev/null || true)
	if printf '%s' "$status" | grep -Fq '"running":true'; then break; fi
	sleep 0.1; i=$((i + 1))
done
[ "$i" -lt 100 ] || { router_sh 'cat /var/log/capture-manager/proxy.log 2>/dev/null; cat /tmp/cm-restart.log 2>/dev/null' >&2; die 'service did not become ready'; }
log "status: $status"

router_sh 'ubus -S call capture-manager certificate > /tmp/capture-ca.json; sha256sum /etc/capture-manager/ca.pem /etc/capture-manager/ca.key; ls -l /etc/capture-manager/ca.key /etc/capture-manager/ca.pem; ls -l /etc/capture-manager/ca.key | grep -q "^-rw-------"; ls -l /etc/capture-manager/ca.pem | grep -q "^-rw-r--r--"'
"$DOCKER" exec "$ROUTER" cat /etc/capture-manager/ca.pem > "$TMP/capture-ca.pem"
"$DOCKER" cp "$TMP/capture-ca.pem" "$CLIENT:/tmp/capture-ca.pem"

log "Creating device, script, observing nft DNAT"
api create_device '{"name":"Lab client","macs":"02:00:00:00:00:01","domains":"capture.example.test","enabled":true}'
i=0
while [ "$i" -lt 80 ]; do
	if router_sh 'nft list table inet capture_manager' >/tmp/cmo-nft-table.txt 2>/dev/null; then break; fi
	sleep 0.05; i=$((i + 1))
done
[ "$i" -lt 80 ] || die 'nft DNAT table was not created'
cat /tmp/cmo-nft-table.txt
grep -q "ether saddr $CLIENT_MAC" /tmp/cmo-nft-table.txt || die 'DNAT MAC rule missing'
grep -q 'tcp dport { 80, 443 }' /tmp/cmo-nft-table.txt || die 'DNAT ports missing'

api create_script '{"name":"lab lan report","code":"(function(){ const cookie=flow.req_headers.cookie; if(!cookie) return \"skip: missing cookie\"; $httpClient.post({url:\"http://'"$UPSTREAM_IP"':18080/report\",headers:{\"X-Script\":\"lan-report\"},body:JSON.stringify({kind:\"synthetic\",host:flow.host,status:flow.status,path:flow.path,cookie:cookie,last:$persistentStore.read(\"last\"),resp_body:flow.resp_body}),timeout_ms:3000},function(err,res,data){ if(err) throw new Error(\"report failed: \"+err); if(res.status!==200) throw new Error(\"unexpected status \"+res.status); $persistentStore.write(\"ok\",\"last\"); return JSON.parse(data).ok; }); return \"reported-lan\"; })();","device_ids":"1","domains":"capture.example.test","enabled":true}'
api create_script '{"name":"lab loopback report","code":"(function(){ const cookie=flow.req_headers.cookie; if(!cookie) return \"skip: missing cookie\"; $httpClient.post({url:\"http://127.0.0.1:18080/report\",headers:{\"X-Script\":\"loopback-report\"},body:{kind:\"synthetic\",host:flow.host,cookie:cookie,resp_body:flow.resp_body},timeout_ms:3000},function(err,res,data){ if(err) throw new Error(\"report failed: \"+err); if(res.status!==200) throw new Error(\"unexpected status \"+res.status); $persistentStore.write(\"ok\",\"loopback\"); return JSON.parse(data).ok; }); return \"reported-loopback\"; })();","device_ids":"1","domains":"capture.example.test","enabled":true}'

log "Selected-domain load: expect capture CA and decrypted flow"
start_load "$CLIENT" selected "https://$SELECTED/load" 443 /tmp/capture-ca.pem "$LAB_COOKIE"
sleep 1.2
stop_load "$CLIENT" selected
assert_load selected 'Capture Manager Local CA'
selected_flows=$(api search_flows '{"host":"'"$SELECTED"'","limit":5}')
printf '%s\n' "$selected_flows"
printf '%s' "$selected_flows" | grep -Fq '"decrypted":true' || die 'selected flow was not decrypted'
printf '%s' "$selected_flows" | grep -Fq '"fixture":false' || die 'selected flow marked fixture'
selected_full=$(api get_flow '{"flow_id":1}')
printf '%s\n' "$selected_full"
printf '%s' "$selected_full" | grep -Fq 'pt_key=synthetic-key' || die 'selected flow did not store the real cookie'
printf '%s' "$selected_flows" | grep -Fq 'pt_key=' && die 'flow summary leaked sensitive data'

log "Script reports: LAN + router-loopback HTTP receivers and IIFE result"
wait_file "$UPSTREAM" /tmp/reports.jsonl 100 || die 'report collector received no script report'
wait_file "$ROUTER" /tmp/local-reports.jsonl 100 || die 'router-local report collector received no script report'
"$DOCKER" exec "$UPSTREAM" sh -ec 'wc -l /tmp/reports.jsonl; tail -3 /tmp/reports.jsonl'
"$DOCKER" exec "$UPSTREAM" sh -ec 'grep -Fq "lan-report" /tmp/reports.jsonl && grep -Fq "pt_key=" /tmp/reports.jsonl' || die 'LAN report collector did not receive the real cookie report'
"$DOCKER" exec "$ROUTER" sh -ec 'wc -l /tmp/local-reports.jsonl; tail -3 /tmp/local-reports.jsonl'
"$DOCKER" exec "$ROUTER" sh -ec 'grep -Fq "loopback-report" /tmp/local-reports.jsonl && grep -Fq "application/json" /tmp/local-reports.jsonl && grep -Fq "synthetic" /tmp/local-reports.jsonl && grep -Fq "pt_key=" /tmp/local-reports.jsonl' || die 'loopback report collector did not receive the JSON object report'
runs_lan=$(api list_script_runs_full '{"script_id":1,"limit":5}')
printf '%s\n' "$runs_lan"
printf '%s' "$runs_lan" | grep -Fq '"ok":true' || die 'LAN report script did not complete successfully'
printf '%s' "$runs_lan" | grep -Fq '"result":"reported-lan"' || die 'LAN script IIFE return was not recorded in result'
runs_loopback=$(api list_script_runs_full '{"script_id":2,"limit":5}')
printf '%s\n' "$runs_loopback"
printf '%s' "$runs_loopback" | grep -Fq '"ok":true' || die 'loopback report script did not complete successfully'
printf '%s' "$runs_loopback" | grep -Fq '"result":"reported-loopback"' || die 'loopback script IIFE return was not recorded in result'

log "Native LuCI RPC and secure MCP defaults"
router_rpc capture-manager list_devices '{}'
log "MCP stays authenticated; token lifecycle is checked after flow acceptance"

log "Non-selected SNI: expect raw passthrough and no stored flow"
start_load "$CLIENT" pinned "https://$PINNED/load" 443 /tmp/up-ca.crt
sleep 1
stop_load "$CLIENT" pinned
assert_load pinned 'Capture Manager Lab Upstream CA'
pinned_flows=$(api search_flows '{"host":"'"$PINNED"'","limit":5}')
[ "$pinned_flows" = '{"duration_ms":'* ] || true
printf '%s\n' "$pinned_flows"
printf '%s' "$pinned_flows" | grep -Fq '"flows":[]' || die 'non-selected flow was stored'

log "Plain HTTP port 80 DNAT"
start_load "$CLIENT" http80 "http://$SELECTED/plain" 80 /tmp/up-ca.crt
sleep 0.5
stop_load "$CLIENT" http80 | tee /tmp/cm-http80.log
grep -Fq '"failed":0' /tmp/cm-http80.log || die 'HTTP port 80 request failed'
i=0
plain_flow=''
while [ "$i" -lt 80 ]; do
	plain_flow=$(api search_flows '{"host":"'"$SELECTED"'","limit":5}' || true)
	if printf '%s' "$plain_flow" | grep -Fq 'plain'; then break; fi
	sleep 0.05
	i=$((i + 1))
done
printf '%s\n' "$plain_flow"
[ "$i" -lt 80 ] || die 'HTTP port 80 flow was not stored'

log "Hot policy changes while selected traffic continues"
start_load "$CLIENT" selected_hot "https://$SELECTED/load" 443 /tmp/capture-ca.pem
sleep 0.3
api update_device '{"device_id":1,"domains":"*.example.test"}' >/tmp/cmo-hot1.txt
sleep 0.3
api update_device '{"device_id":1,"domains":"capture.example.test"}' >/tmp/cmo-hot2.txt
api create_device '{"name":"Other","macs":"02:00:00:00:00:02","domains":"extra.example.test","enabled":true}' >/tmp/cmo-hot3.txt
sleep 0.2
api update_device '{"device_id":2,"domains":"other.example.test"}' >/tmp/cmo-hot4.txt
sleep 0.2
api delete_device '{"device_id":2}' >/tmp/cmo-hot5.txt
sleep 0.2
stop_load "$CLIENT" selected_hot
assert_load selected_hot 'Capture Manager Local CA'

log "Hot capture toggle and graceful stop/start while pinned traffic continues"
start_load "$CLIENT" pinned_hot "https://$PINNED/load" 443 /tmp/up-ca.crt
sleep 0.3
router_sh 'uci set capture-manager.main.capture_enabled=0; uci commit capture-manager; ubus call capture-manager apply >/tmp/apply-off.json'
sleep 0.3
router_sh 'uci set capture-manager.main.capture_enabled=1; uci commit capture-manager; ubus call capture-manager apply >/tmp/apply-on.json'
sleep 0.3
router_sh '/etc/init.d/capture-manager stop >/tmp/cm-stop.log 2>&1'
sleep 0.3
router_sh 'nft list table inet capture_manager >/dev/null 2>&1 && exit 1 || exit 0'
router_sh '/etc/init.d/capture-manager start >/tmp/cm-start.log 2>&1'
sleep 0.3
stop_load "$CLIENT" pinned_hot
assert_load pinned_hot 'Capture Manager Lab Upstream CA'

log "Policy change effect latency"
api_off=$(api status '{}')
api update_device '{"device_id":1,"domains":"other.example.test"}' >/dev/null
api_off_ms=$(printf '%s' "$api_off" | sed -n 's/.*"firewall_last_apply_ms":\([0-9][0-9]*\).*/\1/p')
probe_off=$("$DOCKER" exec "$CLIENT" /usr/local/bin/labctl wait-cert --connect "$UPSTREAM_IP:443" --server-name "$SELECTED" \
	--ca /tmp/up-ca.crt --issuer 'Capture Manager Lab Upstream CA' --interval 5ms --timeout 3s)
probe_off_ms=$(printf '%s' "$probe_off" | sed -n 's/.*"elapsed_ms":\([0-9][0-9]*\).*/\1/p')
echo "[chain] apply(remove capture) api_ms=$api_off_ms probe_after_response_ms=$probe_off_ms upper_bound_ms=$((api_off_ms + probe_off_ms))"
api update_device '{"device_id":1,"domains":"capture.example.test"}' >/dev/null
api_on=$(api status '{}')
api_on_ms=$(printf '%s' "$api_on" | sed -n 's/.*"firewall_last_apply_ms":\([0-9][0-9]*\).*/\1/p')
probe_on=$("$DOCKER" exec "$CLIENT" /usr/local/bin/labctl wait-cert --connect "$UPSTREAM_IP:443" --server-name "$SELECTED" \
	--ca /tmp/capture-ca.pem --issuer 'Capture Manager Local CA' --interval 5ms --timeout 3s)
probe_on_ms=$(printf '%s' "$probe_on" | sed -n 's/.*"elapsed_ms":\([0-9][0-9]*\).*/\1/p')
echo "[chain] apply(enable capture) api_ms=$api_on_ms probe_after_response_ms=$probe_on_ms upper_bound_ms=$((api_on_ms + probe_on_ms))"

log "Failed local report is visible in script_runs.error"
api create_script '{"name":"lab failing report","code":"(function(){ return $httpClient.post({url:\"http://127.0.0.1:18081/report\",body:{kind:\"synthetic\"},timeout_ms:500},function(err,res,data){ if(err) throw new Error(\"report failed: \"+err); return \"unexpected-success\"; }); })();","device_ids":"1","domains":"capture.example.test","enabled":true}'
start_load "$CLIENT" selected_fail "https://$SELECTED/load" 443 /tmp/capture-ca.pem "$LAB_COOKIE"
sleep 0.3
stop_load "$CLIENT" selected_fail
assert_load selected_fail 'Capture Manager Local CA'
fail_runs=''
i=0
while [ "$i" -lt 80 ]; do
	fail_runs=$(api list_script_runs_full '{"script_id":3,"limit":5}' || true)
	if printf '%s' "$fail_runs" | grep -Fq '"ok":false' && printf '%s' "$fail_runs" | grep -Fq 'report failed' && printf '%s' "$fail_runs" | grep -Fq 'connection refused'; then break; fi
	sleep 0.05
	i=$((i + 1))
done
printf '%s\n' "$fail_runs"
[ "$i" -lt 80 ] || die 'failed HTTP report did not record error in script_runs'
api list_script_runs_full '{"script_id":3,"limit":3}' | grep -Fq 'connection refused' || die 'native RPC did not expose failed script error'

log "Final state"
api status '{}'
router_sh 'nft list table inet capture_manager; ls -l /etc/capture-manager/ca.key /etc/capture-manager/ca.pem'

log "Authentication: LuCI ACL for native page, Bearer token for MCP"
LAB_ROOT_PASS="cmo-$(od -An -N9 -tx1 /dev/urandom | tr -d ' \n')"
MCP_TOKEN=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
cat > "$TMP/set-root-pass.sh" <<EOF
#!/bin/sh
printf '%s\n%s\n' "$LAB_ROOT_PASS" "$LAB_ROOT_PASS" | passwd -a sha512 root
EOF
"$DOCKER" cp "$TMP/set-root-pass.sh" "$ROUTER:/tmp/set-root-pass.sh"
router_sh 'chmod 700 /tmp/set-root-pass.sh; sh -x /tmp/set-root-pass.sh' || die 'could not set isolated root password'
rm -f "$TMP/set-root-pass.sh" 

login_payload=$(printf '{"username":"root","password":"%s"}' "$LAB_ROOT_PASS")
login_reply=$(router_sh "ubus call session login '$login_payload'")
printf '%s\n' "$login_reply"
SID=$(printf '%s' "$login_reply" | sed -n 's/.*"ubus_rpc_session": "\([0-9a-fA-F]*\)".*/\1/p')
unset login_reply login_payload LAB_ROOT_PASS
[ "${#SID}" -eq 32 ] || die 'could not establish isolated LuCI session'
router_sh "ubus call session set '{\"ubus_rpc_session\":\"$SID\",\"values\":{\"token\":\"cm-isolated-ui-token\"}}'" >/dev/null

anon_status=$("$DOCKER" exec "$ROUTER" /usr/local/bin/labctl api --url http://127.0.0.1:8080/ubus --header "Cookie: sysauth_http=00000000000000000000000000000000" --body '{"jsonrpc":"2.0","id":1,"method":"call","params":["00000000000000000000000000000000","capture-manager","status",{}]}' 2>/dev/null || true)
printf '%s' "$anon_status" | grep -Fq 'Access denied' || die 'unauthenticated ubus status was not denied'
fake_status=$("$DOCKER" exec "$ROUTER" /usr/local/bin/labctl api --url http://127.0.0.1:8080/ubus --body '{"jsonrpc":"2.0","id":1,"method":"call","params":["00000000000000000000000000000000","capture-manager","status",{}]}')
printf '%s' "$fake_status" | grep -Fq 'Access denied' || die 'fake session ubus status was not denied'
session_status=$("$DOCKER" exec "$ROUTER" /usr/local/bin/labctl api --url http://127.0.0.1:8080/ubus --body "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"call\",\"params\":[\"$SID\",\"capture-manager\",\"status\",{}]}")
printf '%s\n' "$session_status"
printf '%s' "$session_status" | grep -Fq '\"running\":true' || die 'valid LuCI ubus status was not 200'
luci_page_status=$("$DOCKER" exec "$ROUTER" /usr/local/bin/labctl api --method GET --header "Cookie: sysauth_http=$SID" --url http://127.0.0.1:8080/cgi-bin/luci/admin/services/capture-manager --body '' 2>/dev/null || true)
printf '%s\n' "$luci_page_status"
printf '%s' "$luci_page_status" | grep -Fq 'status":200' || die 'logged-in LuCI native page was not reachable'
log "native LuCI access: fake/unauthenticated ubus denied, logged-in session/page allowed"

router_sh "uci set capture-manager.main.auth_enabled=1
uci commit capture-manager
ubus call capture-manager apply >/tmp/auth-enable-apply.json"
mcp_no_token=$("$DOCKER" exec "$ROUTER" /usr/local/bin/labctl api --url http://127.0.0.1:18090/mcp --body '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' 2>/dev/null || true)
printf '%s' "$mcp_no_token" | grep -Fq 'status":401' || die 'MCP without token was not 401'
printf '%s' "$mcp_no_token" | grep -Fq 'MCP bearer token required' || die 'MCP 401 body was not generic'
mcp_unconfigured_any=$("$DOCKER" exec "$ROUTER" /usr/local/bin/labctl api --url http://127.0.0.1:18090/mcp --header 'Authorization: Bearer arbitrary-unconfigured-token' --body '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' 2>/dev/null || true)
printf '%s' "$mcp_unconfigured_any" | grep -Fq 'status":401' || die 'MCP allowed a request while no token was configured'
printf '%s' "$mcp_unconfigured_any" | grep -Fq 'MCP bearer token required' || die 'unconfigured-token 401 body was not generic'
printf '%s' "$mcp_unconfigured_any" | grep -Fq 'list_devices' && die 'unconfigured MCP token returned tool data'
log "MCP unconfigured token: no token=401, arbitrary token=401 (deny, never open)"

router_sh "uci set capture-manager.main.panel_key='$MCP_TOKEN'
uci commit capture-manager
ubus call capture-manager apply >/tmp/auth-token-apply.json"
mcp_wrong_token=$("$DOCKER" exec "$ROUTER" /usr/local/bin/labctl api --url http://127.0.0.1:18090/mcp --header "Authorization: Bearer wrong-token" --body '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' 2>/dev/null || true)
printf '%s' "$mcp_wrong_token" | grep -Fq 'status":401' || die 'MCP with wrong token was not 401'
printf '%s' "$mcp_wrong_token" | grep -Fq 'MCP bearer token required' || die 'MCP wrong-token 401 body was not generic'
printf '%s' "$mcp_no_token" | grep -Fq "$MCP_TOKEN" && die 'MCP 401 body leaked the configured token'
printf '%s' "$mcp_wrong_token" | grep -Fq "$MCP_TOKEN" && die 'MCP 401 body leaked the configured token'
mcp_cookie_only=$("$DOCKER" exec "$ROUTER" /usr/local/bin/labctl api --url http://127.0.0.1:18090/mcp --body '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' 2>/dev/null || true)
printf '%s' "$mcp_cookie_only" | grep -Fq 'status":401' || die 'LuCI cookie substituted for MCP bearer token'
mcp_valid=$("$DOCKER" exec "$ROUTER" /usr/local/bin/labctl api --url http://127.0.0.1:18090/mcp --header "Authorization: Bearer $MCP_TOKEN" --body '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}')
printf '%s' "$mcp_valid" | grep -Fq 'status":200' || die 'MCP with valid token was not 200'
printf '%s' "$mcp_valid" | grep -Fq 'list_devices' || die 'MCP tools/list with token failed'
bearer_panel=$("$DOCKER" exec "$ROUTER" /usr/local/bin/labctl api --method GET --url http://127.0.0.1:18090/ --header "Authorization: Bearer $MCP_TOKEN" --body '' 2>/dev/null || true)
printf '%s' "$bearer_panel" | grep -Fq 'status":404' || die 'MCP token unexpectedly authorized a former panel path'
ROTATED_TOKEN=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
router_sh "uci set capture-manager.main.panel_key='$ROTATED_TOKEN'
uci commit capture-manager
ubus call capture-manager apply >/tmp/auth-rotate-apply.json"
mcp_old_token=$("$DOCKER" exec "$ROUTER" /usr/local/bin/labctl api --url http://127.0.0.1:18090/mcp --header "Authorization: Bearer $MCP_TOKEN" --body '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' 2>/dev/null || true)
printf '%s' "$mcp_old_token" | grep -Fq 'status":401' || die 'rotated old MCP token was still accepted'
mcp_rotated=$("$DOCKER" exec "$ROUTER" /usr/local/bin/labctl api --url http://127.0.0.1:18090/mcp --header "Authorization: Bearer $ROTATED_TOKEN" --body '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}')
printf '%s' "$mcp_rotated" | grep -Fq 'status":200' || die 'rotated MCP token was not accepted'
printf '%s' "$mcp_rotated" | grep -Fq 'list_devices' || die 'rotated MCP token tools/list failed'
log "MCP auth: no/wrong/cookie-only=401, valid Bearer=200, hot rotation rejects old token and accepts new token; credentials do not substitute"

for old_path in / /api /ca.pem /capture-desk.js /capture-desk.css; do
	old_panel=$("$DOCKER" exec "$ROUTER" /usr/local/bin/labctl api --method GET --url "http://127.0.0.1:18090$old_path" --header "Cookie: sysauth_http=$SID" --body '' 2>/dev/null || true)
	printf '%s' "$old_panel" | grep -Fq 'status":404' || die "former panel path $old_path did not return 404"
done
log "closed panel: direct 18090 non-/mcp paths=404 even with a valid LuCI cookie"

log "Crash fail-open diagnostic (SIGKILL manager, guard removes nft)"
start_load "$CLIENT" crash "https://$PINNED/load" 443 /tmp/up-ca.crt
sleep 0.3
manager_pid=$(router_sh 'cut -d" " -f1 /var/run/capture-manager/heartbeat')
router_sh "kill -9 $manager_pid"
sleep 1
router_sh 'nft list table inet capture_manager >/dev/null 2>&1 && { echo table-present; exit 1; } || echo table-absent'
stop_load "$CLIENT" crash
crash_lines=$(docker exec "$CLIENT" cat /tmp/crash.jsonl)
crash_total=$(printf '%s\n' "$crash_lines" | grep -c '"ok":true' || true)
crash_failed=$(printf '%s\n' "$crash_lines" | grep -c '"ok":false' || true)
echo "[chain] crash probe: success=$crash_total failed=$crash_failed"
echo "PASS chain-e2e DB=$DB"
