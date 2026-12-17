#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

POLICY=""
ASNS=()
ASN_ACTION="allow"
DEFAULT_ACTION=""
OUTPUT=""
NGINX_BIN="${NGINX_BIN:-nginx}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
DRY_RUN=0
NO_RELOAD=0
CHECK_SHADOWS=0
REQUIRE_NGINX=0

usage() {
    cat <<'EOF'
Usage: deploy_acl.sh [OPTIONS]

Generate an NGINX ACL with NetShield, validate with `nginx -t`, and reload NGINX.

Options:
  -p, --policy PATH       Path to JSON policy file
  --asn ASN               ASN to include (repeatable)
  --asn-action ACTION     Action for --asn rules: allow | deny (default: allow)
  --default ACTION        Override default policy: allow | deny
  -o, --output PATH       Target NGINX ACL file (required unless --dry-run)
  --nginx-bin BIN         NGINX binary path (default: nginx)
  --python-bin BIN        Python binary path (default: python3)
  --check-shadows         Warn on shadowed rules
  --dry-run               Print generated ACL to stdout without writing
  --no-reload             Validate config but skip `nginx -s reload`
  --require-nginx         Fail if nginx binary is not installed
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -p|--policy)
            POLICY="${2:-}"; shift 2 ;;
        --asn)
            ASNS+=("${2:-}"); shift 2 ;;
        --asn-action)
            ASN_ACTION="${2:-}"; shift 2 ;;
        --default)
            DEFAULT_ACTION="${2:-}"; shift 2 ;;
        -o|--output)
            OUTPUT="${2:-}"; shift 2 ;;
        --nginx-bin)
            NGINX_BIN="${2:-}"; shift 2 ;;
        --python-bin)
            PYTHON_BIN="${2:-}"; shift 2 ;;
        --check-shadows)
            CHECK_SHADOWS=1; shift ;;
        --dry-run)
            DRY_RUN=1; shift ;;
        --no-reload)
            NO_RELOAD=1; shift ;;
        --require-nginx)
            REQUIRE_NGINX=1; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2 ;;
    esac
done

if [[ -z "$POLICY" && ${#ASNS[@]} -eq 0 ]]; then
    echo "error: specify at least --policy or --asn" >&2
    exit 2
fi

if [[ "$DRY_RUN" -eq 0 && -z "$OUTPUT" ]]; then
    echo "error: --output is required unless --dry-run is set" >&2
    exit 2
fi

TMP_ACL="$(mktemp)"
TMP_BACKUP=""
cleanup() {
    rm -f "$TMP_ACL"
    if [[ -n "$TMP_BACKUP" && -f "$TMP_BACKUP" ]]; then
        rm -f "$TMP_BACKUP"
    fi
}
trap cleanup EXIT

CMD=("$PYTHON_BIN" -m netshield generate --asn-action "$ASN_ACTION")
if [[ -n "$POLICY" ]]; then
    CMD+=(--policy "$POLICY")
fi
for asn in "${ASNS[@]}"; do
    CMD+=(--asn "$asn")
done
if [[ -n "$DEFAULT_ACTION" ]]; then
    CMD+=(--default "$DEFAULT_ACTION")
fi
if [[ "$CHECK_SHADOWS" -eq 1 ]]; then
    CMD+=(--check-shadows)
fi
CMD+=(--output "$TMP_ACL")

PYTHONPATH="${REPO_ROOT}${PYTHONPATH:+:${PYTHONPATH}}" "${CMD[@]}"

if [[ "$DRY_RUN" -eq 1 ]]; then
    cat "$TMP_ACL"
    exit 0
fi

if [[ -f "$OUTPUT" ]] && cmp -s "$TMP_ACL" "$OUTPUT"; then
    echo "ACL unchanged at $OUTPUT; skipping deploy and reload."
    exit 0
fi

mkdir -p "$(dirname "$OUTPUT")"
HAD_EXISTING=0
if [[ -f "$OUTPUT" ]]; then
    HAD_EXISTING=1
    TMP_BACKUP="$(mktemp)"
    cp -p "$OUTPUT" "$TMP_BACKUP"
fi

cp "$TMP_ACL" "$OUTPUT"
echo "Wrote ACL to $OUTPUT"

if command -v "$NGINX_BIN" >/dev/null 2>&1; then
    if ! "$NGINX_BIN" -t; then
        echo "error: nginx -t failed; rolling back $OUTPUT" >&2
        if [[ "$HAD_EXISTING" -eq 1 ]]; then
            cp -p "$TMP_BACKUP" "$OUTPUT"
        else
            rm -f "$OUTPUT"
        fi
        exit 1
    fi

    if [[ "$NO_RELOAD" -eq 0 ]]; then
        "$NGINX_BIN" -s reload
        echo "Reloaded NGINX."
    fi
else
    if [[ "$REQUIRE_NGINX" -eq 1 ]]; then
        echo "error: nginx binary '$NGINX_BIN' not found" >&2
        if [[ "$HAD_EXISTING" -eq 1 ]]; then
            cp -p "$TMP_BACKUP" "$OUTPUT"
        else
            rm -f "$OUTPUT"
        fi
        exit 1
    fi
    echo "warning: '$NGINX_BIN' not found; skipped syntax check and reload." >&2
fi
