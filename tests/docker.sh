#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT=$(git rev-parse --show-toplevel)
PROJECT_NAME=$(git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)(\.git)?$|\1|' | sed 's/\.git$//')
PROJECT_ORG=$(git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)/[^/]+(\.git)?$|\1|')
PROJECT_NAME=${PROJECT_NAME:-$(basename "$PROJECT_ROOT")}
PROJECT_ORG=${PROJECT_ORG:-$(basename "$(dirname "$PROJECT_ROOT")")}
BIN_DIR=${BINDIR:-binaries}
RELEASE_DIR=${RELDIR:-releases}
if [[ "$BIN_DIR" = /* ]]; then
	BIN_PATH=$BIN_DIR
else
	BIN_PATH="$PROJECT_ROOT/$BIN_DIR"
fi
SERVER_BINARY="$BIN_PATH/$PROJECT_NAME"
CLIENT_BINARY="$BIN_PATH/$PROJECT_NAME-cli"

if ! command -v docker >/dev/null 2>&1; then
	echo "Docker is required for the binary smoke suite." >&2
	exit 127
fi

if [[ ! -x "$SERVER_BINARY" || ! -x "$CLIENT_BINARY" ]]; then
	(cd "$PROJECT_ROOT" && make build BINDIR="$BIN_DIR" RELDIR="$RELEASE_DIR")
fi

container_suffix=$(printf '%08x' "$RANDOM$RANDOM")
container_name="$PROJECT_NAME-$container_suffix"

# Variables in the container script are expanded by its shell.
# shellcheck disable=SC2016
timeout -k 30 3600 docker run --rm --no-healthcheck \
	--name "$container_name" \
	--memory=2g --cpus=2 \
	--volume "$BIN_PATH:/app:ro" \
	--env PROJECT_NAME="$PROJECT_NAME" \
	--env PROJECT_ORG="$PROJECT_ORG" \
	--env DOMAIN=mail.example.com \
	--env TOR_WAIT="${TOR_WAIT:-300}" \
	--env I2P_WAIT="${I2P_WAIT:-600}" \
	--env REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" \
	alpine:latest sh -ec '
    apk add --no-cache bash curl file jq tor i2pd tzdata ca-certificates >/dev/null
    binary="/app/$PROJECT_NAME"
    client="/app/$PROJECT_NAME-cli"
    "$binary" --version
    "$binary" --help >/dev/null
    "$client" --version
    "$client" --help >/dev/null
    cp "$binary" /tmp/renamed-server
    chmod 755 /tmp/renamed-server
    /tmp/renamed-server --help 2>&1 | grep -q renamed-server

    export CONFIG_DIR="/tmp/apimgr/$PROJECT_NAME/config"
    export DATA_DIR="/tmp/apimgr/$PROJECT_NAME/data"
    export CACHE_DIR="/tmp/apimgr/$PROJECT_NAME/cache"
    export LOG_DIR="/tmp/apimgr/$PROJECT_NAME/log"
    export BACKUP_DIR="/tmp/apimgr/$PROJECT_NAME/backups"
    export DATABASE_DIR="/tmp/apimgr/$PROJECT_NAME/db"
    export LISTEN=127.0.0.1
    export PORT=64500
    mkdir -p "$CONFIG_DIR" "$DATA_DIR" "$CACHE_DIR" "$LOG_DIR" "$BACKUP_DIR" "$DATABASE_DIR"
    cat >"$CONFIG_DIR/server.yml" <<EOF
server:
  tor:
    expose: true
  i2p:
    expose: true
EOF
    "$binary" >/tmp/mail-server.log 2>&1 &
    server_pid=$!
    cleanup() {
      kill "$server_pid" 2>/dev/null || true
      wait "$server_pid" 2>/dev/null || true
    }
    trap cleanup EXIT INT TERM

    ready=false
    for attempt in $(seq 1 40); do
      if curl --silent --fail -H "Accept: application/json" \
        http://127.0.0.1:64500/api/v1/server/healthz >/tmp/health.json; then
        ready=true
        break
      fi
      kill -0 "$server_pid" 2>/dev/null || break
      sleep 0.5
    done
    [ "$ready" = true ] || { echo "server did not become healthy" >&2; exit 1; }
    grep -q "healthy" /tmp/health.json

    check_overlay_contract() {
      if ! jq -e ".features.tor.enabled == true and (.features.tor.status == \"disabled\" or .features.tor.status == \"starting\" or .features.tor.status == \"healthy\" or .features.tor.status == \"unavailable\") and .features.i2p.enabled == true and (.features.i2p.provider == \"i2pd\" or .features.i2p.provider == \"sam\" or .features.i2p.provider == \"none\") and (.features.i2p.status == \"disabled\" or .features.i2p.status == \"starting\" or .features.i2p.status == \"healthy\" or .features.i2p.status == \"unavailable\")" "$1" >/dev/null; then
        jq -c ".features.tor, .features.i2p" "$1" >&2
        return 1
      fi
      if ! jq -e "[.. | strings] | all(test(\"(^|[^A-Za-z0-9])/(tmp|data|etc|var|root|home|proc|sys|run|config|mnt|opt|usr|srv|app|workspace|work)/\") | not)" "$1" >/dev/null; then
        echo "health response exposed a filesystem path" >&2
        return 1
      fi
    }
    check_overlay_contract /tmp/health.json || { echo "overlay health contract is invalid" >&2; exit 1; }

    tor_wait=${TOR_WAIT:-300}
    i2p_wait=${I2P_WAIT:-600}
    case "$tor_wait" in
      ""|*[!0-9]*|0)
        echo "invalid overlay test timeout or REQUIRE_OVERLAY value" >&2
        exit 2
        ;;
    esac
    case "$i2p_wait" in
      ""|*[!0-9]*|0)
        echo "invalid overlay test timeout or REQUIRE_OVERLAY value" >&2
        exit 2
        ;;
    esac
    case "${REQUIRE_OVERLAY:-0}" in
      0|1) ;;
      *) echo "REQUIRE_OVERLAY must be 0 or 1" >&2; exit 2 ;;
    esac
    [ "$tor_wait" -le 3600 ] && [ "$i2p_wait" -le 3600 ] || { echo "overlay test timeouts must not exceed 3600 seconds" >&2; exit 2; }

    tor_healthy=false
    i2p_healthy=false
    tor_network_skip=false
    i2p_network_skip=false
    overlay_wait=$(( tor_wait > i2p_wait ? tor_wait : i2p_wait ))
    for attempt in $(seq 1 "$overlay_wait"); do
      curl --silent --fail -H "Accept: application/json" \
        http://127.0.0.1:64500/api/v1/server/healthz >/tmp/health.json || true
      check_overlay_contract /tmp/health.json || { echo "overlay health contract is invalid" >&2; exit 1; }
      if jq -e ".features.tor.status == \"healthy\" and (.features.tor.hostname | endswith(\".onion\")) and .checks.tor == \"ok\"" /tmp/health.json >/dev/null; then tor_healthy=true; fi
      if jq -e ".features.i2p.status == \"healthy\" and .features.i2p.provider == \"i2pd\" and (.features.i2p.hostname | endswith(\".b32.i2p\")) and .checks.i2p == \"ok\"" /tmp/health.json >/dev/null; then i2p_healthy=true; fi

      tor_state=$(jq -r ".features.tor.state" /tmp/health.json)
      i2p_state=$(jq -r ".features.i2p.state" /tmp/health.json)
      if [ "$tor_healthy" != true ] && { [ "$tor_state" = unavailable ] || [ "$tor_state" = error ]; }; then
        if grep -Eiq "Tor hidden service unavailable:.*(bootstrap timeout|context deadline exceeded|network is unreachable|no route to host|i/o timeout)" /tmp/mail-server.log; then
          tor_network_skip=true
        else
          echo "Tor provider failed before becoming healthy ($tor_state)" >&2
          exit 1
        fi
      fi
      if [ "$i2p_healthy" != true ] && { [ "$i2p_state" = error ] || [ "$i2p_state" = no_provider ]; }; then
        if [ "$i2p_state" = error ] && grep -Eiq "I2P eepsite unavailable:.*(bootstrap timeout|context deadline exceeded|network is unreachable|no route to host|i/o timeout)" /tmp/mail-server.log; then
          i2p_network_skip=true
        else
          echo "I2P provider failed before becoming healthy ($i2p_state)" >&2
          exit 1
        fi
      fi

      [ "$tor_healthy" = true ] || [ "$tor_network_skip" = true ] || [ "$attempt" -lt "$tor_wait" ] || { echo "Tor did not become healthy within TOR_WAIT=${tor_wait}s" >&2; exit 1; }
      [ "$i2p_healthy" = true ] || [ "$i2p_network_skip" = true ] || [ "$attempt" -lt "$i2p_wait" ] || { echo "I2P did not become healthy within I2P_WAIT=${i2p_wait}s" >&2; exit 1; }
      if { [ "$tor_healthy" = true ] || [ "$tor_network_skip" = true ]; } && { [ "$i2p_healthy" = true ] || [ "$i2p_network_skip" = true ]; }; then break; fi
      sleep 1
    done
    overlay_summary=$(jq -c "{tor:{status:.features.tor.status,state:.features.tor.state},i2p:{status:.features.i2p.status,state:.features.i2p.state,provider:.features.i2p.provider}}" /tmp/health.json)
    if { [ "$tor_network_skip" = true ] || [ "$i2p_network_skip" = true ]; } && [ "${REQUIRE_OVERLAY:-0}" = 1 ]; then
      echo "required overlay bootstrap did not complete: $overlay_summary" >&2
      exit 1
    fi
    [ "$tor_network_skip" != true ] || echo "SKIP: Tor bootstrap is unavailable on this network"
    [ "$i2p_network_skip" != true ] || echo "SKIP: I2P bootstrap is unavailable on this network"
    [ -s "$DATA_DIR/tor/hostname" ] || [ "$tor_healthy" != true ] || { echo "Tor hostname was not persisted" >&2; exit 1; }
    [ -s "$DATA_DIR/i2p/site/site-keys.dat" ] || [ "$i2p_healthy" != true ] || { echo "I2P destination key was not persisted" >&2; exit 1; }

    status_exit=0
    "$binary" --status >/tmp/status.txt 2>&1 || status_exit=$?
    if [ "$tor_network_skip" = true ] || [ "$i2p_network_skip" = true ]; then
      [ "$status_exit" -eq 1 ] || { echo "--status exit code = $status_exit, want 1 for degraded overlay health" >&2; exit 1; }
    else
      [ "$status_exit" -eq 0 ] || { echo "--status exit code = $status_exit, want 0 for healthy overlays" >&2; exit 1; }
    fi
    [ "$tor_network_skip" != true ] || grep -q "Tor Hidden Service: unavailable" /tmp/status.txt || { echo "--status omitted the Tor unavailable state" >&2; exit 1; }
    [ "$i2p_network_skip" != true ] || grep -q "I2P Eepsite: error" /tmp/status.txt || { echo "--status omitted the I2P error state" >&2; exit 1; }
    if ! "$client" --server http://127.0.0.1:64500 status --output json | jq -e . >/dev/null; then
      echo "client status command did not return JSON" >&2
      exit 1
    fi

    for page in / /server/about /server/privacy /server/contact /server/help \
      /server/help/mcp /server/terms /server/dpo /server/security \
      /server/security/policy /server/security/thanks /server/preferences \
      /server/preferences/sync \
      /server/docs/swagger /server/docs/graphql; do
      status=$(curl --silent --show-error -o /tmp/page.html -w "%{http_code}" \
        -H "Accept: text/html" "http://127.0.0.1:64500$page")
      case "$status" in
        200|503)
          if ! grep -q "<main id=\"main-content\">" /tmp/page.html; then
            echo "page $page (HTTP $status) is missing the shared main-content shell" >&2
            exit 1
          fi
          ;;
        *) echo "unexpected status $status for $page" >&2; exit 1 ;;
      esac
    done

    curl --silent --show-error --fail -H "Accept: text/html" \
      http://127.0.0.1:64500/server/healthz | grep "<main id=\"main-content\">" >/dev/null
    curl --silent --show-error --fail -H "Accept: text/plain" \
      http://127.0.0.1:64500/server/healthz | grep -i healthy >/dev/null
    curl --silent --show-error --fail http://127.0.0.1:64500/api/v1/server/about | jq -e . >/dev/null
    curl --silent --show-error --fail http://127.0.0.1:64500/static/css/app.css | grep "color-scheme" >/dev/null
    curl --silent --show-error --fail http://127.0.0.1:64500/robots.txt | grep "Sitemap:" >/dev/null
    curl --silent --show-error --fail http://127.0.0.1:64500/sitemap.xml | grep "<urlset" >/dev/null
    curl --silent --show-error --fail http://127.0.0.1:64500/feed.xml | grep "<feed" >/dev/null
    curl --silent --show-error --fail http://127.0.0.1:64500/rss.xml | grep "<rss" >/dev/null
    curl --silent --show-error --fail http://127.0.0.1:64500/.well-known/security.txt | grep "Contact:" >/dev/null
    curl --silent --show-error --fail http://127.0.0.1:64500/.well-known/llms.txt | grep "# Mail" >/dev/null
    curl --silent --show-error --fail http://127.0.0.1:64500/api/v1/server/preferences/sync | jq -e ".data.url and .data.code" >/dev/null
    curl --silent --show-error --fail -H "Accept: text/html" http://127.0.0.1:64500/ | grep "id=\"cookie-consent\"" >/dev/null

    echo "Docker smoke tests passed for $PROJECT_NAME ($PROJECT_ORG)."
  '
