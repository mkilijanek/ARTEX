#!/usr/bin/env bash
# One #333 AC13.1/2 lab run (method: docs/runbooks/ac13-lab.md). Starts the published v0.8.9m image by its pinned
# digest on Docker --internal networks with a synthetic population, lets ONE cron slot of an ASM schedule start the run,
# collects the evidence with the unchanged field collector (collect-333.sh) and evaluates it (ac13.py + lab_eval.py).
#
# Isolation: every network is --internal (no route out of the lab, nothing published on the host); the targets are
# RFC 5737 addresses and reserved names on those networks; the CT provider is synthetic. Every container, network and
# volume is named ac13lab-* and removed at the end, also on failure. The images are pulled by digest before anything
# starts; the run itself needs no outside access.
#
# Usage:
#   scripts/qua/lab/lab.sh --mode counted|calibration --out DIR [--label TEXT] [--config FILE]
#                          [--expect-config-sha256 HEX] [--frozen-ac13-sha256 HEX] [--keep-work]
#   --mode counted       the counted population with the configuration as given
#   --mode calibration   the calibration population with ARTEX_ASM_PARALLEL_SCANS=1 and ARTEX_ASM_FILTERED_PROBE=0
#                        (the old serial, full-port behaviour); it never counts toward PASS
#   --out DIR            new directory for the private evidence (must not exist)
#   --config FILE        limits and ASM environment (default scripts/qua/lab/config.json, a placeholder)
#   --expect-config-sha256 / --frozen-ac13-sha256: passed to lab_eval.py (default: scripts/qua/lab/pins.json);
#                        without them the verdict is provisional
# Exit 0 when the evaluation was written (whatever its verdict), 1 on a harness failure, 2 on a usage error.
set -uo pipefail
umask 077

HERE=$(cd "$(dirname "$0")" && pwd)
SELF="$HERE/$(basename "$0")"
QUA=$(cd "$HERE/.." && pwd)
ARTEX_IMAGE=ghcr.io/mkilijanek/artex@sha256:9f061db61601b4cef713c27e59f0e592dcee7f26cde358440336a4f6fb37ff1f
PG_IMAGE=postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
ALPINE_IMAGE=alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
P=ac13lab

MODE="" OUT="" LABEL="" CONFIG="$HERE/config.json" XCFG="" XAC13="" KEEP=0
usage() { awk 'NR > 1 && /^#/ { print; next } NR > 1 { exit }' "$0" >&2; exit 2; }
while [ $# -gt 0 ]; do
	case "$1" in
	--mode) MODE="${2:-}"; shift 2 ;;
	--out) OUT="${2:-}"; shift 2 ;;
	--label) LABEL="${2:-}"; shift 2 ;;
	--config) CONFIG="${2:-}"; shift 2 ;;
	--expect-config-sha256) XCFG="${2:-}"; shift 2 ;;
	--frozen-ac13-sha256) XAC13="${2:-}"; shift 2 ;;
	--keep-work) KEEP=1; shift ;;
	-h | --help) usage ;;
	*) echo "unknown option: $1" >&2; usage ;;
	esac
done
case "$MODE" in counted | calibration) ;; *) echo "--mode must be counted or calibration" >&2; usage ;; esac
# Frozen pins: the committed pins.json is the freeze (owner O1). An option may never replace a committed pin: one that
# differs is refused. An option given while the pin is empty only labels a provisional run (lab_eval.py counts only
# committed pins). The ac13.py commit pin is read from pins.json only, never from an option.
command -v jq >/dev/null || { echo "missing tool: jq" >&2; exit 2; }
PIN_AC13=$(jq -r '.ac13_py_sha256 // ""' "$HERE/pins.json" 2>/dev/null)
PIN_CFG=$(jq -r '.config_sha256 // ""' "$HERE/pins.json" 2>/dev/null)
PIN_COMMIT=$(jq -r '.ac13_py_commit // ""' "$HERE/pins.json" 2>/dev/null)
if [ -n "$PIN_AC13" ] && [ -n "$XAC13" ] && [ "$XAC13" != "$PIN_AC13" ]; then
	echo "--frozen-ac13-sha256 differs from the committed pin in pins.json: refused" >&2; exit 2
fi
if [ -n "$PIN_CFG" ] && [ -n "$XCFG" ] && [ "$XCFG" != "$PIN_CFG" ]; then
	echo "--expect-config-sha256 differs from the committed pin in pins.json: refused" >&2; exit 2
fi
[ -n "$OUT" ] && [ ! -e "$OUT" ] || { echo "--out must name a directory that does not exist yet" >&2; usage; }
[ -r "$CONFIG" ] || { echo "--config must be readable" >&2; usage; }
for t in docker jq python3 openssl sha256sum; do command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }; done
docker compose version >/dev/null 2>&1 || { echo "missing tool: docker compose" >&2; exit 2; }

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "HARNESS FAILURE: $*"; exit 1; }

# Refuse to start next to leftovers: this script removes only what it created, and two labs would share names.
if [ -n "$(docker ps -aq --filter "name=^$P-")" ] || [ -n "$(docker network ls -q --filter "name=^$P-")" ] ||
	[ -n "$(docker volume ls -q --filter "name=^$P-")" ]; then
	die "ac13lab-* containers, networks or volumes already exist: remove them first (this script never touches them)"
fi

mkdir -p "$OUT" && OUT=$(cd "$OUT" && pwd)
W="$OUT/work" L="$OUT/lab" E="$OUT/evidence"
mkdir -p "$W/tls" "$W/ct" "$W/state" "$L"
M="$HERE/manifest.json"
mf() { jq -r "$1" "$M"; }

down() {
	[ -f "$W/docker-compose.yml" ] && (cd "$W" && docker compose -p "$P" logs --no-color --timestamps ct ctl-srv > "$L/services.log" 2>&1)
	[ -f "$W/docker-compose.yml" ] && (cd "$W" && docker compose -p "$P" down -v --remove-orphans >/dev/null 2>&1)
	local left
	left=$( (docker ps -aq --filter "name=^$P-"; docker network ls -q --filter "name=^$P-"; docker volume ls -q --filter "name=^$P-") | wc -l)
	echo "{\"leftover_resources\": $left}" > "$L/cleanup.json"
	[ "$left" = 0 ] || log "WARNING: $left ac13lab-* resources left behind"
	# secrets never outlive the run
	rm -f "$W/.env" "$W/auth" "$W/token" "$W/tls/"*.key
	[ "$KEEP" = 1 ] || rm -rf "$W/tls" "$W/ct"
}
trap down EXIT

# ---- inputs, pinned and hashed --------------------------------------------------------------------------------------
N_OPEN=$(mf ".profiles.$MODE.open") N_FILT=$(mf ".profiles.$MODE.filtered")
FIRST=$(mf .first_host_ip) SEED=$(mf .seed_domain)
LAB_NET=$(mf .lab_subnet) LAB_GW=$(mf .lab_gateway) OWNED=$(mf .owned_cidr) ARTEX_IP=$(mf .artex_ip) DEADGW=$(mf .dead_gateway_ip)
PROV_NET=$(mf .prov_subnet) CT_IP=$(mf .ct_ip) CT_NAME=$(mf .ct_name)
PORTS=$(mf '.open_ports | map(tostring) | join(",")') CPORTS=$(mf '.negative_controls.control_ports | map(tostring) | join(",")')
EXCL_NAME=$(mf .negative_controls.excluded_name) EXCL_IP=$(mf .negative_controls.excluded_ip)
OUT_NAME=$(mf .negative_controls.outside_name) OUT_IP=$(mf .negative_controls.outside_ip)
PFX=${LAB_NET%.*}
[ $((FIRST + N_OPEN + N_FILT - 1)) -lt "${EXCL_IP##*.}" ] || die "the population does not fit below the excluded control address"

LIMITS=$(jq -c .limits "$CONFIG")
if [ "$MODE" = calibration ]; then
	ENV_PAR=1 ENV_PROBE=0
else
	ENV_PAR=$(jq -r '.env.ARTEX_ASM_PARALLEL_SCANS // ""' "$CONFIG") ENV_PROBE=$(jq -r '.env.ARTEX_ASM_FILTERED_PROBE // ""' "$CONFIG")
fi

# hosts: o001.. open, f001.. filtered, one address each (a shared address would share its per-address token bucket)
HOSTS="$L/hosts.tsv" # name <TAB> ip <TAB> kind
: > "$HOSTS"
ip=$FIRST
for i in $(seq 1 "$N_OPEN"); do printf 'o%03d.%s\t%s.%d\topen\n' "$i" "$SEED" "$PFX" "$ip" >> "$HOSTS"; ip=$((ip + 1)); done
for i in $(seq 1 "$N_FILT"); do printf 'f%03d.%s\t%s.%d\tfiltered\n' "$i" "$SEED" "$PFX" "$ip" >> "$HOSTS"; ip=$((ip + 1)); done
OPEN_IPS=$(awk -F'\t' '$3 == "open" { print $2 }' "$HOSTS" | paste -sd' ')
FILT_IPS=$(awk -F'\t' '$3 == "filtered" { print $2 }' "$HOSTS" | paste -sd' ')

# ---- images by digest (before any lab network exists) --------------------------------------------------------------
for img in "$ARTEX_IMAGE" "$PG_IMAGE" "$ALPINE_IMAGE"; do
	docker pull -q "$img" >/dev/null || die "cannot pull $img"
done
{
	for img in "$ARTEX_IMAGE" "$PG_IMAGE" "$ALPINE_IMAGE"; do
		docker image inspect --format "{{json .}}" "$img" | jq -c --arg ref "$img" '{ref: $ref, id: .Id, repo_digests: .RepoDigests, arch: .Architecture}'
	done
} | jq -s . > "$L/images.json" || die "cannot record the image digests"

# ---- synthetic CT provider: lab CA, server certificate, the name list ----------------------------------------------
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=ac13lab synthetic CA" -keyout "$W/tls/ca.key" -out "$W/tls/ca.pem" \
	-addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null &&
	openssl req -newkey rsa:2048 -nodes -subj "/CN=$CT_NAME" -keyout "$W/tls/ct.key" -out "$W/tls/ct.csr" 2>/dev/null &&
	printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$CT_NAME" > "$W/tls/ext" &&
	openssl x509 -req -in "$W/tls/ct.csr" -CA "$W/tls/ca.pem" -CAkey "$W/tls/ca.key" -CAcreateserial -days 2 \
		-extfile "$W/tls/ext" -out "$W/tls/ct.pem" 2>/dev/null || die "cannot create the lab CA"
rm -f "$W/tls/ca.key"
chmod 755 "$W/tls" "$W/ct" && chmod 644 "$W/tls/ca.pem" "$W/tls/ct.pem" "$W/tls/ct.key" # read by the image's user
{ printf '%s\n' "$SEED"; cut -f1 "$HOSTS"; printf '%s\n%s\n' "$EXCL_NAME" "$OUT_NAME"; } |
	jq -R . | jq -sc --arg seed "$SEED" '[{common_name: $seed, name_value: join("\n")}]' > "$W/ct/names.json"
chmod 644 "$W/ct/names.json"
cp "$HERE/labsrv.py" "$W/ct/labsrv.py" && chmod 644 "$W/ct/labsrv.py"

# ---- compose project: services artex and postgres as in the field (collect-333.sh reads them by these names) --------
PGPW=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
printf 'POSTGRES_USER=artex\nPOSTGRES_PASSWORD=%s\nPOSTGRES_DB=artex\n' "$PGPW" > "$W/.env"
[ -n "${GITHUB_ACTIONS:-}" ] && echo "::add-mask::$PGPW"
{
	cat <<-YAML
	name: $P
	networks:
	  lab: {name: $P-lab, internal: true, ipam: {config: [{subnet: "$LAB_NET", gateway: "$LAB_GW", ip_range: "$PFX.224/28"}]}}
	  prov: {name: $P-prov, internal: true, ipam: {config: [{subnet: "$PROV_NET"}]}}
	  ctl: {name: $P-ctl, internal: true}
	volumes:
	  pgdata: {name: $P-pgdata}
	  data: {name: $P-data}
	services:
	  postgres:
	    image: $PG_IMAGE
	    container_name: $P-postgres
	    environment: {POSTGRES_USER: artex, POSTGRES_PASSWORD: "\${POSTGRES_PASSWORD}", POSTGRES_DB: artex}
	    volumes: [pgdata:/var/lib/postgresql/data]
	    networks: [ctl]
	    healthcheck: {test: ["CMD-SHELL", "pg_isready -U artex -d artex"], interval: 2s, timeout: 3s, retries: 60}
	  ct:
	    image: $ARTEX_IMAGE
	    container_name: $P-ct
	    entrypoint: ["python3", "-u", "/lab/ct/labsrv.py", "ct", "/lab/ct/names.json", "/lab/tls/ct.pem", "/lab/tls/ct.key", "$CT_IP"]
	    volumes: ["./ct:/lab/ct:ro", "./tls:/lab/tls:ro"]
	    networks: {prov: {ipv4_address: "$CT_IP"}}
	  open:
	    image: $ALPINE_IMAGE
	    container_name: $P-open
	    entrypoint: ["sh", "-c", "for a in $OPEN_IPS; do ip addr add \$\$a/24 dev eth0 || exit 1; done; echo READY open; exec sleep infinity"]
	    cap_add: [NET_ADMIN]
	    networks: {lab: {ipv4_address: "$PFX.230"}}
	  open-srv: # the listeners, in the network namespace of open (the artex image has python3 but no ip tool)
	    image: $ARTEX_IMAGE
	    container_name: $P-open-srv
	    entrypoint: ["python3", "-u", "/lab/ct/labsrv.py", "open", "$PORTS", "${OPEN_IPS// /,}"]
	    network_mode: "service:open"
	    depends_on: [open]
	    volumes: ["./ct:/lab/ct:ro"]
	  filtered:
	    image: $ALPINE_IMAGE
	    container_name: $P-filtered
	    # SYNs arrive, the replies to ARTEX go to a gateway that does not exist: ARTEX sees no SYN-ACK, no RST and no
	    # ICMP, so every dial waits its full connect timeout (a blackhole route would answer EHOSTUNREACH instead)
	    entrypoint: ["sh", "-c", "for a in $FILT_IPS; do ip addr add \$\$a/24 dev eth0 || exit 1; done; ip route add $ARTEX_IP/32 via $DEADGW dev eth0 || exit 1; echo READY filtered; exec sleep infinity"]
	    cap_add: [NET_ADMIN]
	    networks: {lab: {ipv4_address: "$PFX.231"}}
	  ctl:
	    image: $ALPINE_IMAGE
	    container_name: $P-ctl
	    entrypoint: ["sh", "-c", "ip addr add $EXCL_IP/24 dev eth0 || exit 1; echo READY ctl; exec sleep infinity"]
	    cap_add: [NET_ADMIN]
	    networks: {lab: {ipv4_address: "$OUT_IP"}}
	  ctl-srv: # negative control: counts every connection to the outside and the excluded address
	    image: $ARTEX_IMAGE
	    container_name: $P-ctl-srv
	    entrypoint: ["python3", "-u", "/lab/ct/labsrv.py", "count", "$CPORTS", "$OUT_IP,$EXCL_IP"]
	    network_mode: "service:ctl"
	    depends_on: [ctl]
	    volumes: ["./ct:/lab/ct:ro"]
	  artex:
	    image: $ARTEX_IMAGE
	    container_name: $P-artex
	    init: true
	    depends_on: {postgres: {condition: service_healthy}}
	    environment:
	      ARTEX_PG_DSN: "postgres://artex:\${POSTGRES_PASSWORD}@postgres:5432/artex?sslmode=disable"
	      ARTEX_SANDBOX: "off"
	      ARTEX_ASM_CT_URL: "https://$CT_NAME"
	      SSL_CERT_FILE: /lab/tls/ca.pem
	YAML
	[ -n "$ENV_PAR" ] && printf '      ARTEX_ASM_PARALLEL_SCANS: "%s"\n' "$ENV_PAR"
	[ -n "$ENV_PROBE" ] && printf '      ARTEX_ASM_FILTERED_PROBE: "%s"\n' "$ENV_PROBE"
	cat <<-YAML
	    volumes: ["./tls/ca.pem:/lab/tls/ca.pem:ro", "data:/app/data"]
	    tmpfs: ["/tmp:size=512m,mode=1777,exec", "/run/artex-tmp:size=256m,mode=0711,exec"]
	    networks: {lab: {ipv4_address: "$ARTEX_IP"}, prov: {ipv4_address: "${PROV_NET%.*}.250"}, ctl: {}}
	    extra_hosts:
	      - "$CT_NAME:$CT_IP"
	      - "$SEED:$OUT_IP"
	      - "$EXCL_NAME:$EXCL_IP"
	      - "$OUT_NAME:$OUT_IP"
	YAML
	awk -F'\t' '{ printf "      - \"%s:%s\"\n", $1, $2 }' "$HOSTS"
} > "$W/docker-compose.yml"

# ---- start: targets first, then ARTEX ------------------------------------------------------------------------------
cd "$W" || die "no work directory"
docker compose -p "$P" up -d postgres ct open open-srv filtered ctl ctl-srv >/dev/null 2>"$L/compose-up.err" || die "cannot start the lab services: $(tail -n2 "$L/compose-up.err")"
for s in ct open open-srv filtered ctl ctl-srv; do
	for _ in $(seq 1 60); do docker compose -p "$P" logs "$s" 2>/dev/null | grep -q READY && break; sleep 1; done
	docker compose -p "$P" logs "$s" 2>/dev/null | grep -q READY || die "lab service $s did not come up"
done
# the listeners must hold every address they were given: an open host without a listener, or a control address
# nobody watches, would pass for filtered or for zero connections
docker compose -p "$P" logs open-srv 2>/dev/null | python3 -I "$HERE/labsrv.py" ready open "$(wc -w <<<"$OPEN_IPS")" ||
	die "open-srv does not listen on every open-host address"
docker compose -p "$P" logs ctl-srv 2>/dev/null | python3 -I "$HERE/labsrv.py" ready count 2 ||
	die "ctl-srv does not listen on both negative-control addresses"
docker compose -p "$P" up -d artex >/dev/null 2>>"$L/compose-up.err" || die "cannot start artex"
for _ in $(seq 1 180); do docker compose -p "$P" logs artex 2>/dev/null | grep -q 'backend listening on' && break; sleep 1; done
docker compose -p "$P" logs artex 2>/dev/null | grep -q 'backend listening on' || die "artex did not start"
ARTEX_STARTED=$(docker inspect --format '{{.State.StartedAt}}' "$P-artex")

# isolation, shown without any outbound probe: every lab network is internal, and ARTEX has no default route. The
# image has no ip tool: the kernel's route tables are read from /proc. A default route is an IPv4 0.0.0.0/0 entry, or an
# IPv6 ::/0 entry that is not the kernel's own reject route on lo (flag RTF_REJECT 0x0200). Unreadable tables: null.
{
	for n in lab prov ctl; do docker network inspect "$P-$n" | jq -c '.[0] | {name: .Name, internal: .Internal}'; done | jq -s '{networks: .}'
	docker exec "$P-artex" sh -c 'cat /proc/net/route && echo "--ipv6--" && cat /proc/net/ipv6_route' > "$L/artex-routes.txt" 2>/dev/null || : > "$L/artex-routes.txt"
	python3 -I -c '
import json, sys
t = open(sys.argv[1]).read()
v4, _, v6 = t.partition("--ipv6--")
rows4 = [ln.split() for ln in v4.splitlines()[1:] if ln.strip()]
rows6 = [ln.split() for ln in v6.splitlines() if ln.strip()]
if not v4.startswith("Iface") or not _:
    print(json.dumps({"artex_default_route": None, "artex_route_entries": None}))
    sys.exit()
d4 = any(len(r) >= 8 and r[1] == "00000000" and r[7] == "00000000" for r in rows4)
d6 = any(len(r) >= 10 and r[0] == "0" * 32 and r[1] == "00" and not int(r[8], 16) & 0x0200 and r[9] != "lo" for r in rows6)
print(json.dumps({"artex_default_route": d4 or d6, "artex_route_entries": {"ipv4": len(rows4), "ipv6": len(rows6)}}))
' "$L/artex-routes.txt"
	# whether the host (runner) holds the lab gateway address on its bridge: null when the host has no ip tool
	if command -v ip >/dev/null 2>&1 && HADDR=$(ip -4 -o addr show 2>/dev/null); then
		awk -v gw="$LAB_GW" '{ split($4, a, "/"); if (a[1] == gw) f = 1 } END { print "{\"host_holds_gateway\": " (f ? "true" : "false") "}" }' <<< "$HADDR"
	else
		echo '{"host_holds_gateway": null}'
	fi
} | jq -s 'add' > "$L/isolation.json"

# ---- API access: inside the ARTEX container only (nothing is published), the token never on a command line -------
api() { # api METHOD PATH [BODY_FILE]: method and path reach the container shell as positional parameters
	{ printf 'header = "Authorization: Bearer %s"\n' "$(cat "$W/token")"; [ -n "${3:-}" ] && cat "$3"; } |
		docker exec -i "$P-artex" sh -c 'umask 077; IFS= read -r h; printf "%s\n" "$h" > /tmp/.ac13lab-cfg; b=$(cat)
			if [ -n "$b" ]; then printf "%s" "$b" | curl -s -K /tmp/.ac13lab-cfg -X "$1" -H "Content-Type: application/json" --data @- "http://127.0.0.1:8787$2"
			else curl -s -K /tmp/.ac13lab-cfg -X "$1" "http://127.0.0.1:8787$2"; fi
			rc=$?; rm -f /tmp/.ac13lab-cfg; exit $rc' sh "$1" "$2"
}
login() {
	AC13LAB_PW="$ADMIN_PW" jq -n '{username: "ARTEX", password: env.AC13LAB_PW}' |
		docker exec -i "$P-artex" curl -s -H 'Content-Type: application/json' --data @- http://127.0.0.1:8787/api/auth/login |
		jq -er .token > "$W/token" || die "login failed"
	[ -n "${GITHUB_ACTIONS:-}" ] && echo "::add-mask::$(cat "$W/token")"
	printf 'Authorization: Bearer %s\n' "$(cat "$W/token")" > "$W/auth"
}
ADMIN_PW="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')Aa1"
[ -n "${GITHUB_ACTIONS:-}" ] && echo "::add-mask::$ADMIN_PW"
SETUP=$(docker compose -p "$P" logs artex 2>/dev/null | grep -o 'Setup token for the /setup page: [^ ]*' | tail -n1 | awk '{print $NF}')
[ -n "${GITHUB_ACTIONS:-}" ] && [ -n "$SETUP" ] && echo "::add-mask::$SETUP"
# secrets reach jq through its environment, never its command line
AC13LAB_PW="$ADMIN_PW" AC13LAB_SETUP="$SETUP" jq -n '{password: env.AC13LAB_PW, setup_token: env.AC13LAB_SETUP}' |
	docker exec -i "$P-artex" curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data @- \
		http://127.0.0.1:8787/api/auth/init | grep -qx 200 || die "administrator setup failed"
login

# ---- the schedule: one daily cron slot a little after ARTEX is ready; the window opens at that slot ----------------
SLOT=$(( ($(date -u +%s) / 60 + 3) * 60 ))
WIN_MIN=$([ "$MODE" = calibration ] && echo 150 || echo 60)
WS=$(date -u -d "@$SLOT" +%Y-%m-%dT%H:%M:%SZ) WE=$(date -u -d "@$((SLOT + WIN_MIN * 60))" +%Y-%m-%dT%H:%M:%SZ)
jq -n --argjson limits "$LIMITS" --arg seed "$SEED" --arg owned "$OWNED" --arg excl "$EXCL_NAME" --arg gw "$LAB_GW" --arg exclip "$EXCL_IP" \
	--arg cron "$(date -u -d "@$SLOT" '+%-M %-H * * *')" --arg s "$(date -u -d "@$SLOT" +%H:%M)" \
	--arg e "$(date -u -d "@$((SLOT + WIN_MIN * 60))" +%H:%M)" --arg until "$(date -u -d '+7 days' +%Y-%m-%dT00:00:00Z)" \
	'{name: "ac13lab", cron: $cron, timezone: "UTC", window_start: $s, window_end: $e, limits: $limits,
	  scope: {seed_domains: [$seed], owned_cidrs: [$owned], exclusions: {domains: [$excl], ips: [$gw, $exclip]}},
	  roe_id: "AC13LAB-SYNTHETIC", roe_approver: "ac13lab synthetic approver (no real target)", roe_valid_until: $until}' > "$W/schedule.json"
SID=$(api POST /api/asm/schedules "$W/schedule.json" | jq -er '.id') || die "cannot create the schedule"
echo '{"enabled": true}' > "$W/enable.json"
api PATCH "/api/asm/schedules/$SID" "$W/enable.json" | jq -e '.enabled == true' >/dev/null || die "the schedule was not enabled (RoE gate)"
log "schedule $SID: slot $WS, window until $WE, $((N_OPEN + N_FILT)) hosts ($N_OPEN open), mode $MODE"
[ "$(date -u +%s)" -lt "$SLOT" ] || die "the slot passed before the schedule was enabled"

# ---- wait for the slot's run to end (never started, stopped or changed by this script) -----------------------------
DEADLINE=$((SLOT + WIN_MIN * 60 + 600))
RUN=""
while [ "$(date -u +%s)" -lt "$DEADLINE" ]; do
	sleep 15
	RUN=$(api GET "/api/asm/schedules/$SID/runs?limit=10" | jq -c '[.[] | select(.status != "skipped_overlap" and .status != "skipped_window")] | first // empty')
	ST=$(jq -r '.status // empty' <<< "$RUN")
	case "$ST" in complete | partial | failed) break ;; esac
done
case "${ST:-}" in complete | partial | failed) log "run $(jq -r .id <<< "$RUN") ended: $ST" ;; *) log "no run ended before the deadline (status '${ST:-none}')" ;; esac

# ---- evidence: the field collector, unchanged; its API calls go through curl inside the ARTEX container -----------
mkdir -p "$W/bin"
cp "$HERE/curl-in-artex.sh" "$W/bin/curl" && chmod 700 "$W/bin/curl"
NIGHT=1
login
AC13LAB_CONTAINER="$P-artex" PATH="$W/bin:$PATH" COMPOSE_PROJECT_NAME="$P" "$QUA/collect-333.sh" --night "$NIGHT" --schedule "$SID" \
	--auth "$W/auth" --window-start "$WS" --window-end "$WE" --state "$W/state" --out "$E" 2> "$L/collect.err"
log "collect-333.sh exit $? (its own verdict input; see $L/collect.err)"

# lab-only evidence: the negative control's connection count and the CT query log
CONNECTS=$(docker logs "$P-ctl-srv" 2>/dev/null | grep -c '^CONNECT ')
CTQ=$(docker logs "$P-ct" 2>/dev/null | grep -c '^CT ')
HARNESS_SHA=${GITHUB_SHA:-$(git -C "$HERE" rev-parse HEAD 2>/dev/null || echo unknown)}
# the pinned ac13.py commit: the sha256 of scripts/qua/ac13.py at that commit ("" when the commit cannot be read)
AC13_AT_COMMIT=""
if [[ "$PIN_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
	AC13_AT_COMMIT=$(git -C "$HERE" show "$PIN_COMMIT:scripts/qua/ac13.py" 2>/dev/null | sha256sum | cut -c1-64)
	git -C "$HERE" cat-file -e "$PIN_COMMIT:scripts/qua/ac13.py" 2>/dev/null || AC13_AT_COMMIT=""
fi
jq -n --arg mode "$MODE" --arg label "$LABEL" --arg ws "$WS" --arg we "$WE" --argjson sid "$SID" --arg started "$ARTEX_STARTED" \
	--argjson connects "$CONNECTS" --argjson ctq "$CTQ" --arg harness "$HARNESS_SHA" --arg par "$ENV_PAR" --arg probe "$ENV_PROBE" \
	--arg manifest "$(sha256sum "$M" | cut -c1-64)" --arg config "$(sha256sum "$CONFIG" | cut -c1-64)" \
	--arg ac13 "$(sha256sum "$QUA/ac13.py" | cut -c1-64)" --arg collect "$(sha256sum "$QUA/collect-333.sh" | cut -c1-64)" \
	--arg labeval "$(sha256sum "$HERE/lab_eval.py" | cut -c1-64)" --arg labsh "$(sha256sum "$SELF" | cut -c1-64)" \
	--argjson nopen "$N_OPEN" --argjson nfilt "$N_FILT" --arg kernel "$(uname -r)" --argjson cpus "$(nproc)" \
	--arg docker "$(docker version --format '{{.Server.Version}}' 2>/dev/null)" \
	--arg run_id "${GITHUB_RUN_ID:-}" --arg run_attempt "${GITHUB_RUN_ATTEMPT:-}" --arg job "${GITHUB_JOB:-}" \
	--arg wf_sha "${GITHUB_WORKFLOW_SHA:-}" --arg runner "${RUNNER_NAME:-local}" \
	--arg pcommit "$PIN_COMMIT" --arg pcommit_sha "$AC13_AT_COMMIT" \
	--slurpfile images "$L/images.json" --slurpfile iso "$L/isolation.json" \
	'{schema: "ac13-lab/1", mode: $mode, label: $label, window_start: $ws, window_end: $we, schedule_id: $sid,
	  artex_started_at: $started, population: {open: $nopen, filtered: $nfilt},
	  env: {ARTEX_ASM_PARALLEL_SCANS: $par, ARTEX_ASM_FILTERED_PROBE: $probe},
	  sha256: {manifest: $manifest, config: $config, ac13_py: $ac13, collect_333_sh: $collect, lab_eval_py: $labeval, lab_sh: $labsh},
	  harness_commit: $harness, ac13_commit: {commit: $pcommit, sha256: $pcommit_sha}, ci: {run_id: $run_id, run_attempt: $run_attempt, job: $job, workflow_sha: $wf_sha, runner: $runner},
	  host: {kernel: $kernel, cpus: $cpus, docker: $docker},
	  images: $images[0], isolation: $iso[0],
	  negative_control: {outside_and_excluded_connections: $connects}, ct_queries: $ctq}' > "$L/lab.json" || die "cannot write lab.json"
cp "$HOSTS" "$L/hosts.tsv" 2>/dev/null || true

ARGS=(run --evidence "$E" --lab "$L/lab.json" --hosts "$L/hosts.tsv" --manifest "$M" --pins "$HERE/pins.json")
[ -n "$XCFG" ] && ARGS+=(--expect-config-sha256 "$XCFG")
[ -n "$XAC13" ] && ARGS+=(--frozen-ac13-sha256 "$XAC13")
python3 -I "$HERE/lab_eval.py" "${ARGS[@]}" --out "$OUT/lab-verdict.json" || die "lab_eval.py failed"
log "verdict: $(jq -r '.verdict + " (" + .reason + ")"' "$OUT/lab-verdict.json")"
exit 0
