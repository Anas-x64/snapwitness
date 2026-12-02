#!/usr/bin/env bash
#
# snapwitness - live-response evidence collection for Linux.
#
# Collects the volatile state of the host first (processes, network,
# sessions), then persistence, accounts and logs. It never modifies the
# host outside of its own output folder.
#
# Every output file is hashed with SHA-256 and listed in manifest.json,
# together with the exact command that produced it. The manifest format is
# defined in schema/manifest.schema.json and is shared with the Windows
# collector.
#
# Usage: snapwitness.sh [-o output_dir]
# Run as root for a full collection.

# No `set -e`: one failing artifact must not stop the collection.
set -u
set -o pipefail

# Parse command output the same way on every host, whatever its language.
export LC_ALL=C
# The output holds sensitive data: readable by the operator only.
umask 077

readonly TOOL_VERSION='0.1.0'

usage() {
    printf 'Usage: %s [-o output_dir]\n' "${0##*/}"
}

OUTPUT_PATH=$PWD
while getopts ':o:h' option; do
    case $option in
        o) OUTPUT_PATH=$OPTARG ;;
        h) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

# --- Helpers -----------------------------------------------------------------

utc_now() {
    date -u +%Y-%m-%dT%H:%M:%SZ
}

log_line() {
    local level=$1 message=$2
    # Keep one entry per line.
    message=${message//$'\n'/ }
    printf '%s [%s] %s\n' "$(utc_now)" "$level" "$message" >> "$LOG_FILE"
}

# Prints a value as a JSON string, escaped.
json_string() {
    local s=$1
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\n'/\\n}
    s=${s//$'\r'/\\r}
    s=${s//$'\t'/\\t}
    # Other control characters are not valid inside a JSON string. They are
    # rare in this data, so drop them rather than encode them.
    s=${s//[$'\001'-$'\037']/}
    printf '"%s"' "$s"
}

# Prints a JSON string, or null for an empty value.
json_string_or_null() {
    if [[ -n $1 ]]; then json_string "$1"; else printf 'null'; fi
}

# Prints an integer, or null if the value is not one.
json_number() {
    if [[ $1 =~ ^-?[0-9]+$ ]]; then printf '%s' "$1"; else printf 'null'; fi
}

# Prints one JSON object on one line.
# Usage: json_record key1 value1 key2 value2 ...
# Values must already be JSON (json_string, json_number, true, false, null).
json_record() {
    local out='' separator=''
    while (($# >= 2)); do
        out+="$separator\"$1\": $2"
        separator=', '
        shift 2
    done
    printf '{%s}\n' "$out"
}

# Reads one JSON object per line and prints them as a JSON array.
to_json_array() {
    local line first=1
    printf '['
    while IFS= read -r line; do
        ((first)) || printf ','
        printf '\n  %s' "$line"
        first=0
    done
    if ((first)); then printf ']\n'; else printf '\n]\n'; fi
}

sha256_of() {
    local hash _
    read -r hash _ < <(sha256sum -- "$1")
    printf '%s' "$hash"
}

# For items that cannot be read inside an artifact that otherwise works,
# e.g. a file of another user without root.
artifact_warning() {
    ARTIFACT_WARNINGS=$((ARTIFACT_WARNINGS + 1))
    log_line WARN "$1"
}

ARTIFACT_ENTRIES=()
ARTIFACT_WARNINGS=0

# Runs one collection step and records it in the manifest. A failing step
# is logged and the collection carries on.
#
# The collect function prints one JSON object per line; they are saved as
# a JSON array in <category>/<id>.json.
save_artifact() {
    local id=$1 category=$2 command=$3 collect=$4
    local started relative full errors exit_code
    local status='ok' error='' sha256='' size=''

    started=$(utc_now)
    relative="$category/$id.json"
    full="$COLLECTION_ROOT/$relative"
    errors="$COLLECTION_ROOT/.stderr.tmp"
    mkdir -p -- "$COLLECTION_ROOT/$category"
    ARTIFACT_WARNINGS=0

    # Run in the current shell, not a subshell, so that warnings counted by
    # the collect function are kept.
    "$collect" > "$full.tmp" 2> "$errors"
    exit_code=$?

    if ((exit_code == 0)); then
        to_json_array < "$full.tmp" > "$full"
        sha256=$(sha256_of "$full")
        size=$(stat -c %s -- "$full")
        if ((ARTIFACT_WARNINGS > 0)); then
            error="Partial: $ARTIFACT_WARNINGS item(s) could not be read, see collection.log"
        fi
        log_line INFO "Collected $id"
    else
        status='error'
        error="Exited with code $exit_code: $(head -c 500 -- "$errors")"
        relative=''
        log_line ERROR "Failed to collect $id: $error"
    fi
    rm -f -- "$full.tmp" "$errors"
    [[ $status == 'ok' ]] || rm -f -- "$full"

    ARTIFACT_ENTRIES+=("$(json_record \
        id "$(json_string "$id")" \
        category "$(json_string "$category")" \
        command "$(json_string "$command")" \
        output_path "$(json_string_or_null "$relative")" \
        sha256 "$(json_string_or_null "$sha256")" \
        size_bytes "$(json_number "$size")" \
        started_utc "$(json_string "$started")" \
        finished_utc "$(json_string "$(utc_now)")" \
        status "$(json_string "$status")" \
        exit_code "$(json_number "$exit_code")" \
        error "$(json_string_or_null "$error")")")
}

new_uuid() {
    if [[ -r /proc/sys/kernel/random/uuid ]]; then
        cat /proc/sys/kernel/random/uuid
        return
    fi
    # Fallback: a random identifier in UUID format.
    local hex
    hex=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    printf '%s-%s-4%s-%s-%s\n' "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" "${hex:16:4}" "${hex:20:12}"
}

get_timezone() {
    local tz=''
    if command -v timedatectl > /dev/null 2>&1; then
        tz=$(timedatectl show --property=Timezone --value 2> /dev/null)
    fi
    if [[ -z $tz && -L /etc/localtime ]]; then
        tz=$(readlink /etc/localtime)
        tz=${tz#*zoneinfo/}
    fi
    if [[ -z $tz && -r /etc/timezone ]]; then
        tz=$(< /etc/timezone)
    fi
    tz=${tz//[[:space:]]/}
    # Last resort: the current offset, e.g. UTC+01:00.
    printf '%s' "${tz:-UTC$(date +%:z)}"
}

get_os_version() {
    local pretty=''
    # Parse os-release instead of sourcing it: sourcing a file from a host
    # under investigation would run whatever an attacker put in it.
    if [[ -r /etc/os-release ]]; then
        pretty=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | head -n 1)
        pretty=${pretty#\"}
        pretty=${pretty%\"}
    fi
    printf '%s (kernel %s)' "${pretty:-$(uname -s)}" "$(uname -r)"
}

get_boot_time_utc() {
    local btime
    btime=$(awk '/^btime/ { print $2 }' /proc/stat 2> /dev/null)
    [[ -n $btime ]] && date -u -d "@$btime" +%Y-%m-%dT%H:%M:%SZ
}

write_manifest() {
    local finished=$1
    local manifest="$COLLECTION_ROOT/manifest.json"
    local boot_time host_extra='' i

    # The schema allows boot_time_utc to be missing, not to be null.
    boot_time=$(get_boot_time_utc)
    if [[ -n $boot_time ]]; then
        host_extra=$',\n    "boot_time_utc": '"$(json_string "$boot_time")"
    fi

    {
        printf '{\n'
        printf '  "schema_version": "1.0",\n'
        printf '  "tool": {"name": "snapwitness", "version": %s, "platform": "linux"},\n' "$(json_string "$TOOL_VERSION")"
        printf '  "collection": {\n'
        printf '    "id": %s,\n' "$(json_string "$(new_uuid)")"
        printf '    "started_utc": %s,\n' "$(json_string "$STARTED_UTC")"
        printf '    "finished_utc": %s,\n' "$(json_string "$finished")"
        printf '    "operator": %s,\n' "$(json_string "$(id -un)")"
        printf '    "privileged": %s,\n' "$IS_ROOT"
        printf '    "mode": %s\n' "$(json_string "$MODE")"
        printf '  },\n'
        printf '  "host": {\n'
        printf '    "hostname": %s,\n' "$(json_string "$(uname -n)")"
        printf '    "os_family": "linux",\n'
        printf '    "os_version": %s,\n' "$(json_string "$(get_os_version)")"
        printf '    "timezone": %s%s\n' "$(json_string "$(get_timezone)")" "$host_extra"
        printf '  },\n'
        printf '  "artifacts": ['
        for ((i = 0; i < ${#ARTIFACT_ENTRIES[@]}; i++)); do
            ((i == 0)) || printf ','
            printf '\n    %s' "${ARTIFACT_ENTRIES[i]}"
        done
        printf '\n  ]\n'
        printf '}\n'
    } > "$manifest"

    # The manifest cannot contain its own hash.
    (cd -- "$COLLECTION_ROOT" && sha256sum manifest.json > manifest.sha256)
}

# --- Setup -------------------------------------------------------------------

if ((EUID == 0)); then
    IS_ROOT=true
    MODE='full'
else
    IS_ROOT=false
    MODE='degraded'
fi

# Read the clock once, so the folder name and the manifest agree.
start_epoch=$(date -u +%s)
STARTED_UTC=$(date -u -d "@$start_epoch" +%Y-%m-%dT%H:%M:%SZ)
folder_name="$(uname -n)_$(date -u -d "@$start_epoch" +%Y%m%dT%H%M%SZ)"

COLLECTION_ROOT="$OUTPUT_PATH/$folder_name"
if [[ -e $COLLECTION_ROOT ]]; then
    printf 'Output folder already exists: %s\n' "$COLLECTION_ROOT" >&2
    exit 1
fi
mkdir -p -- "$COLLECTION_ROOT" || exit 1
LOG_FILE="$COLLECTION_ROOT/collection.log"

log_line INFO "snapwitness $TOOL_VERSION started on $(uname -n)"
log_line INFO "Operator: $(id -un), mode: $MODE"
if [[ $IS_ROOT == false ]]; then
    log_line WARN 'Not running as root: some artifacts will be missing.'
fi

# --- Collection --------------------------------------------------------------
# Ordered by volatility: what disappears first is collected first.

collect_system_time() {
    local now
    # Keep the nanoseconds, so local_time and utc_time are the same instant.
    now=$(date +%s.%N)
    json_record \
        local_time "$(json_string "$(date -d "@$now" +%Y-%m-%dT%H:%M:%S.%3N%:z)")" \
        utc_time "$(json_string "$(date -u -d "@$now" +%Y-%m-%dT%H:%M:%S.%3NZ)")" \
        timezone_id "$(json_string "$(get_timezone)")" \
        utc_offset "$(json_string "$(date -d "@$now" +%:z)")"
}
save_artifact system_time context 'date; timedatectl show --property=Timezone' collect_system_time

log_line INFO 'Collection finished'
write_manifest "$(utc_now)"
printf '%s\n' "$COLLECTION_ROOT"
