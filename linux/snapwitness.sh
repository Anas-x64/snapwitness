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
# Run as root for a full collection. Needs bash 4.2 or later.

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

# Prints the SHA-256 of a file, or fails if it cannot be read. The file is
# read on stdin: sha256sum escapes unusual file names in its output.
sha256_of() {
    local out
    out=$(sha256sum < "$1") || return 1
    printf '%s' "${out%% *}"
}

# Prints seconds since the epoch as an ISO 8601 UTC timestamp. printf is a
# builtin: no process is started, which matters inside long loops.
epoch_to_utc() {
    [[ $1 =~ ^[0-9]+$ ]] || return 1
    TZ=UTC0 printf '%(%Y-%m-%dT%H:%M:%SZ)T' "$1"
}

# Drops bytes that are not valid UTF-8 (e.g. a file name in Latin-1): one
# such byte would make the whole JSON file unreadable.
clean_utf8() {
    if command -v iconv > /dev/null 2>&1; then
        iconv -f UTF-8 -t UTF-8 -c
    else
        cat
    fi
}

# Fails with a message if a command is missing, so the artifact is
# reported as an error rather than as an empty list.
require_command() {
    if ! command -v "$1" > /dev/null 2>&1; then
        printf '%s not found on this host\n' "$1" >&2
        return 127
    fi
}

# Account names by UID, read once. getent also sees accounts from LDAP or
# other directories, which may own processes.
declare -A USER_BY_UID=()
load_user_names() {
    local name _ uid
    while IFS=: read -r name _ uid _; do
        [[ -n $name && $uid =~ ^[0-9]+$ ]] && USER_BY_UID[$uid]=$name
    done < <(getent passwd 2> /dev/null || cat /etc/passwd 2> /dev/null)
}

# Prints "user<TAB>home" for each local account whose home folder exists,
# each folder once. /etc/passwd is parsed, never sourced.
list_homes() {
    local name home seen=' '
    while IFS=: read -r name _ _ _ _ home _; do
        [[ -n $home && -d $home && $seen != *" $home "* ]] || continue
        seen+="$home "
        printf '%s\t%s\n' "$name" "$home"
    done < /etc/passwd
}

# A folder we cannot enter is not the same as a folder without the file
# we look for: report it.
can_enter() {
    if [[ -d $1 && ! -x $1 ]]; then
        artifact_warning "Could not access $1: permission denied"
        return 1
    fi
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
# With the default extension, json, the collect function prints one JSON
# object per line; they are saved as a JSON array in <category>/<id>.json.
# With any other extension, it is given the output file path and writes
# the file itself (e.g. a log archive).
save_artifact() {
    local id=$1 category=$2 command=$3 collect=$4 extension=${5:-json}
    local started relative full errors exit_code
    local status='ok' error='' sha256='' size=''

    started=$(utc_now)
    relative="$category/$id.$extension"
    full="$COLLECTION_ROOT/$relative"
    errors="$COLLECTION_ROOT/.stderr.tmp"
    mkdir -p -- "$COLLECTION_ROOT/$category"
    ARTIFACT_WARNINGS=0

    # Run in the current shell, not a subshell, so that warnings counted by
    # the collect function are kept.
    if [[ $extension == 'json' ]]; then
        "$collect" > "$full.tmp" 2> "$errors"
        exit_code=$?
        ((exit_code == 0)) && to_json_array < "$full.tmp" | clean_utf8 > "$full"
    else
        "$collect" "$full" > /dev/null 2> "$errors"
        exit_code=$?
        if ((exit_code == 0)) && [[ ! -f $full ]]; then
            printf 'The collection step did not write its output file.' > "$errors"
            exit_code=1
        fi
    fi

    if ((exit_code == 0)); then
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

# Records an artifact that was not attempted, e.g. one that does not exist
# on Linux. Different from an error: nothing failed.
skip_artifact() {
    local id=$1 category=$2 command=$3 reason=$4 now
    now=$(utc_now)
    ARTIFACT_ENTRIES+=("$(json_record \
        id "$(json_string "$id")" \
        category "$(json_string "$category")" \
        command "$(json_string "$command")" \
        output_path null \
        sha256 null \
        size_bytes null \
        started_utc "$(json_string "$now")" \
        finished_utc "$(json_string "$now")" \
        status '"skipped"' \
        exit_code null \
        error "$(json_string "$reason")")")
    log_line INFO "Skipped $id: $reason"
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
# Absolute, so the listing of /tmp can leave out the collection itself
# whatever -o was given.
COLLECTION_ROOT=$(cd -- "$COLLECTION_ROOT" && pwd) || exit 1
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

load_user_names

# Read from /proc rather than ps: same fields on every distribution, and
# command lines are not cut.
collect_process_list() {
    local clk btime dir pid stat rest comm arg exe cmdline uid key value owner started
    local -a fields args
    clk=$(getconf CLK_TCK 2> /dev/null)
    [[ $clk =~ ^[0-9]+$ ]] || clk=100
    btime=$(awk '/^btime/ { print $2 }' /proc/stat 2> /dev/null)

    for dir in /proc/[0-9]*; do
        pid=${dir#/proc/}
        # The process may exit while we read it: skip it then.
        { read -r stat < "$dir/stat"; } 2> /dev/null || continue
        # The name, in parentheses, may itself contain spaces or ")".
        rest=${stat##*) }
        read -r -a fields <<< "$rest"
        # fields[0] is field 3 of stat (state): ppid is field 4, session
        # field 6, starttime field 22 (clock ticks after boot).
        started=''
        if [[ $btime =~ ^[0-9]+$ && ${fields[19]:-} =~ ^[0-9]+$ ]]; then
            TZ=UTC0 printf -v started '%(%Y-%m-%dT%H:%M:%SZ)T' "$((btime + fields[19] / clk))"
        fi

        comm=''
        { read -r comm < "$dir/comm"; } 2> /dev/null
        # Arguments are separated by NUL bytes.
        args=()
        while IFS= read -r -d '' arg; do
            args+=("$arg")
        done 2> /dev/null < "$dir/cmdline"
        cmdline="${args[*]}"
        # Other users' executables can only be read as root.
        exe=$(readlink -- "$dir/exe" 2> /dev/null)

        uid=''
        while read -r key value _; do
            if [[ $key == 'Uid:' ]]; then uid=$value; break; fi
        done 2> /dev/null < "$dir/status"
        owner=''
        [[ -n $uid ]] && owner=${USER_BY_UID[$uid]:-$uid}

        json_record \
            pid "$(json_number "$pid")" \
            ppid "$(json_number "${fields[1]:-}")" \
            name "$(json_string_or_null "$comm")" \
            executable_path "$(json_string_or_null "$exe")" \
            command_line "$(json_string_or_null "$cmdline")" \
            created_utc "$(json_string_or_null "$started")" \
            session_id "$(json_number "${fields[3]:-}")" \
            owner "$(json_string_or_null "$owner")"
    done
}
save_artifact process_list volatile 'read /proc/<pid>/{stat,comm,cmdline,status}; readlink /proc/<pid>/exe' collect_process_list

collect_process_executables() {
    local dir pid path source sha256 size mtime pids_json in_memory deleted
    local -a pid_list
    local -A pids_by_path=()
    for dir in /proc/[0-9]*; do
        path=$(readlink -- "$dir/exe" 2> /dev/null) || continue
        [[ -n $path ]] && pids_by_path[$path]+="${dir#/proc/} "
    done

    for path in "${!pids_by_path[@]}"; do
        read -r -a pid_list <<< "${pids_by_path[$path]}"
        # Read through /proc/<pid>/exe, not the path: it still works when
        # the file was deleted from disk or never was on it (memfd).
        source=''
        for pid in "${pid_list[@]}"; do
            if sha256=$(sha256_of "/proc/$pid/exe" 2> /dev/null); then
                source="/proc/$pid/exe"
                break
            fi
        done
        if [[ -z $source ]]; then
            artifact_warning "Could not read executable $path"
            continue
        fi
        size='' mtime=''
        read -r size mtime < <(stat -L -c '%s %Y' -- "$source" 2> /dev/null)

        # A binary run from memory, e.g. "/memfd:name (deleted)": fileless
        # execution. A deleted binary still running is also worth a look.
        in_memory=false
        [[ $path == /memfd:* ]] && in_memory=true
        deleted=false
        [[ $path == *' (deleted)' ]] && deleted=true
        pids_json=$(printf '%s,' "${pid_list[@]}")

        json_record \
            path "$(json_string "$path")" \
            pids "[${pids_json%,}]" \
            sha256 "$(json_string "$sha256")" \
            size_bytes "$(json_number "$size")" \
            modified_utc "$(json_string_or_null "$(epoch_to_utc "$mtime")")" \
            deleted "$deleted" \
            in_memory "$in_memory"
    done
}
save_artifact process_executables volatile 'sha256sum, stat -L on /proc/<pid>/exe (each running executable)' collect_process_executables

# Splits "address:port" as printed by ss into two variables. Handles
# "[::1]:22", "[fe80::1]%eth0:546", "127.0.0.53%lo:53" and "*:*".
split_endpoint() {
    local endpoint=$1 address port
    port=${endpoint##*:}
    address=${endpoint%:*}
    # The zone comes after the bracket: "[fe80::1]%eth0".
    address=${address//[\[\]]/}
    [[ $port == '*' ]] && port=''
    printf -v "$2" '%s' "$address"
    printf -v "$3" '%s' "$port"
}

collect_network_connections() {
    require_command ss || return
    local netid state local_endpoint peer_endpoint process
    local local_address local_port remote_address remote_port pid name
    # e.g. users:(("sshd",pid=812,fd=3)): keep the first process.
    local process_re='\(\("([^"]*)",pid=([0-9]+)'
    # No -H: older ss versions (e.g. CentOS 7) do not have it. Skip the
    # header line instead.
    while read -r netid state _ _ local_endpoint peer_endpoint process; do
        [[ $netid == 'Netid' ]] && continue
        split_endpoint "$local_endpoint" local_address local_port
        split_endpoint "$peer_endpoint" remote_address remote_port
        pid='' name=''
        if [[ $process =~ $process_re ]]; then
            name=${BASH_REMATCH[1]}
            pid=${BASH_REMATCH[2]}
        fi
        json_record \
            protocol "$(json_string "$netid")" \
            local_address "$(json_string_or_null "$local_address")" \
            local_port "$(json_number "$local_port")" \
            remote_address "$(json_string_or_null "$remote_address")" \
            remote_port "$(json_number "$remote_port")" \
            state "$(json_string_or_null "$state")" \
            pid "$(json_number "$pid")" \
            process_name "$(json_string_or_null "$name")" \
            created_utc null
    done < <(ss -tuanp)
}
save_artifact network_connections volatile 'ss -tuanp' collect_network_connections

collect_network_addresses() {
    require_command ip || return
    local index name rest family cidr scope origin
    local -A mac_by_index=()
    local mac_re='link/[a-z0-9]+ ([0-9a-f:]+)'
    while read -r index name rest; do
        [[ $rest =~ $mac_re ]] && mac_by_index[${index%:}]=${BASH_REMATCH[1]}
    done < <(ip -o link show)

    while read -r index name family cidr rest; do
        index=${index%:}
        case $family in
            inet) family='IPv4' ;;
            inet6) family='IPv6' ;;
            *) continue ;;
        esac
        scope=''
        [[ $rest =~ scope\ ([a-z]+) ]] && scope=${BASH_REMATCH[1]}
        # "dynamic": from DHCP or router advertisements.
        origin='static'
        [[ " $rest " == *' dynamic '* ]] && origin='dynamic'
        json_record \
            interface_alias "$(json_string "$name")" \
            interface_index "$(json_number "$index")" \
            mac_address "$(json_string_or_null "${mac_by_index[$index]:-}")" \
            address_family "$(json_string "$family")" \
            ip_address "$(json_string "${cidr%/*}")" \
            prefix_length "$(json_number "${cidr#*/}")" \
            origin "$(json_string "$origin")" \
            scope "$(json_string_or_null "$scope")"
    done < <(ip -o addr show)
}
save_artifact network_addresses volatile 'ip -o link show; ip -o addr show' collect_network_addresses

collect_network_routes() {
    require_command ip || return
    local version family type destination via dev metric table i
    local -a tokens
    for version in 4 6; do
        family="IPv$version"
        while read -r -a tokens; do
            ((${#tokens[@]})) || continue
            type='unicast'
            case ${tokens[0]} in
                local | broadcast | anycast | multicast | unreachable | blackhole | prohibit | throw | nat | unicast)
                    type=${tokens[0]}
                    tokens=("${tokens[@]:1}")
                    ;;
            esac
            # Same notation as Windows: 0.0.0.0/0, not "default".
            destination=${tokens[0]}
            if [[ $destination == 'default' ]]; then
                if ((version == 4)); then destination='0.0.0.0/0'; else destination='::/0'; fi
            elif [[ $destination != */* ]]; then
                if ((version == 4)); then destination+='/32'; else destination+='/128'; fi
            fi
            via='' dev='' metric='' table='main'
            for ((i = 1; i < ${#tokens[@]} - 1; i++)); do
                case ${tokens[i]} in
                    via) via=${tokens[i + 1]} ;;
                    dev) dev=${tokens[i + 1]} ;;
                    metric) metric=${tokens[i + 1]} ;;
                    table) table=${tokens[i + 1]} ;;
                esac
            done
            json_record \
                destination "$(json_string "$destination")" \
                next_hop "$(json_string_or_null "$via")" \
                interface_alias "$(json_string_or_null "$dev")" \
                metric "$(json_number "$metric")" \
                address_family "$(json_string "$family")" \
                type "$(json_string "$type")" \
                table "$(json_string "$table")"
        done < <(ip -"$version" route show table all)
    done
}
save_artifact network_routes volatile 'ip -4 route show table all; ip -6 route show table all' collect_network_routes

collect_network_neighbors() {
    require_command ip || return
    local dev mac i
    local -a tokens
    # The ARP / NDP cache: hosts this machine talked to recently on the LAN.
    while read -r -a tokens; do
        ((${#tokens[@]})) || continue
        dev='' mac=''
        for ((i = 1; i < ${#tokens[@]} - 1; i++)); do
            case ${tokens[i]} in
                dev) dev=${tokens[i + 1]} ;;
                lladdr) mac=${tokens[i + 1]} ;;
            esac
        done
        json_record \
            ip_address "$(json_string "${tokens[0]}")" \
            mac_address "$(json_string_or_null "$mac")" \
            state "$(json_string_or_null "${tokens[${#tokens[@]} - 1]}")" \
            interface_alias "$(json_string_or_null "$dev")"
    done < <(ip neigh show)
}
save_artifact network_neighbors volatile 'ip neigh show' collect_network_neighbors

skip_artifact dns_cache volatile 'none' 'Linux has no standard DNS cache to read'

# Prints a local date such as "2026-12-06 21:28:29" as a UTC timestamp.
local_to_utc() {
    local epoch
    [[ -n $1 ]] || return 1
    # Not date -u -d: -u would also read the input as UTC.
    epoch=$(date -d "$1" +%s 2> /dev/null) || return 1
    epoch_to_utc "$epoch"
}

collect_logged_on_sessions() {
    local id _ key value user type class service tty remote remote_host when
    # systemd-logind knows the session type and where it comes from. Hosts
    # without it (containers, older systems) fall back to who.
    if command -v loginctl > /dev/null 2>&1 && loginctl list-sessions --no-legend > /dev/null 2>&1; then
        while read -r id _; do
            [[ -n $id ]] || continue
            user='' type='' class='' service='' tty='' remote='' remote_host='' when=''
            while IFS='=' read -r key value; do
                case $key in
                    Name) user=$value ;;
                    Type) type=$value ;;
                    Class) class=$value ;;
                    Service) service=$value ;;
                    TTY) tty=$value ;;
                    Remote) remote=$value ;;
                    RemoteHost) remote_host=$value ;;
                    # e.g. "Sun 2026-12-06 21:28:29 CET", in local time: keep
                    # the date and time, the abbreviation is ambiguous.
                    Timestamp) read -r _ when value _ <<< "$value"; when+=" $value" ;;
                esac
            done < <(loginctl show-session "$id" -p Name -p Type -p Class -p Service -p TTY -p Remote -p RemoteHost -p Timestamp 2> /dev/null)
            [[ $remote == 'yes' ]] && remote=true || remote=false
            json_record \
                logon_id "$(json_string "$id")" \
                logon_type "$(json_string_or_null "$type")" \
                user "$(json_string_or_null "$user")" \
                service "$(json_string_or_null "$service")" \
                class "$(json_string_or_null "$class")" \
                tty "$(json_string_or_null "$tty")" \
                remote "$remote" \
                remote_host "$(json_string_or_null "$remote_host")" \
                started_utc "$(json_string_or_null "$(local_to_utc "${when# }")")"
        done < <(loginctl list-sessions --no-legend)
        return 0
    fi

    require_command who || return
    local a b c rest
    while read -r user tty a b c rest; do
        # The date is "2026-12-06 21:28" or "Dec  6 21:28" depending on the
        # locale and the coreutils version.
        if [[ $a == ????-??-?? ]]; then
            when="$a $b"
            rest="$c $rest"
        else
            when="$a $b $c"
        fi
        remote_host=''
        [[ $rest =~ \(([^\)]*)\) ]] && remote_host=${BASH_REMATCH[1]}
        # "(:0)" is a local graphical session, not a remote host.
        remote=false
        [[ -n $remote_host && $remote_host != :* ]] && remote=true
        json_record \
            logon_id null \
            logon_type null \
            user "$(json_string "$user")" \
            service null \
            class null \
            tty "$(json_string_or_null "$tty")" \
            remote "$remote" \
            remote_host "$(json_string_or_null "$remote_host")" \
            started_utc "$(json_string_or_null "$(local_to_utc "$when")")"
    done < <(who)
}
save_artifact logged_on_sessions volatile 'loginctl list-sessions; loginctl show-session <id> (or who)' collect_logged_on_sessions

# Prints the unit names listed by systemctl, each once. "systemctl
# list-units" marks some units with a bullet ("*" in the C locale).
list_systemd_units() {
    local unit rest
    local -A seen=()
    while read -r unit rest; do
        [[ $unit == '*' || $unit == '●' ]] && read -r unit _ <<< "$rest"
        [[ -n $unit && -z ${seen[$unit]:-} ]] || continue
        seen[$unit]=1
        printf '%s\n' "$unit"
    done < <("$@")
}

# Prints the values of the "key=value" parts of a systemd property such as
# ExecStart or TimersCalendar: "{ path=/x ; argv[]=/x -d ; ... }". Several
# entries are joined with " ; ". With with_key as $3, prints "key=value".
systemd_property_parts() {
    local value=$1 key=$2 with_key=${3:-} out='' part re
    re="($key)=([^;]*[^; ]) ;"
    while [[ $value =~ $re ]]; do
        part=${BASH_REMATCH[2]}
        [[ -n $with_key ]] && part="${BASH_REMATCH[1]}=$part"
        out+="${out:+ ; }$part"
        value=${value#*"${BASH_REMATCH[0]}"}
    done
    printf '%s' "$out"
}

collect_services() {
    require_command systemctl || return
    local -a units=()
    local unit key value
    local id description active sub file_state exec fragment drop_ins user main_pid
    # Unit files include services that are installed but not running.
    # Templates (name@.service) cannot be queried; their instances, listed
    # by list-units, can.
    while read -r unit; do
        [[ $unit == *.service && $unit != *@.service ]] && units+=("$unit")
    done < <(
        list_systemd_units systemctl list-unit-files --type=service --no-legend --no-pager
        list_systemd_units systemctl list-units --type=service --all --no-legend --no-pager --plain
    )
    ((${#units[@]})) || return 0

    emit_service() {
        [[ -n $id ]] || return 0
        ((main_pid > 0)) || main_pid=''
        json_record \
            name "$(json_string "$id")" \
            display_name "$(json_string_or_null "$description")" \
            state "$(json_string_or_null "$active")" \
            sub_state "$(json_string_or_null "$sub")" \
            start_mode "$(json_string_or_null "$file_state")" \
            binary_path "$(json_string_or_null "$exec")" \
            unit_file "$(json_string_or_null "$fragment")" \
            drop_ins "$(json_string_or_null "$drop_ins")" \
            account "$(json_string_or_null "$user")" \
            pid "$(json_number "$main_pid")"
    }

    reset_service() {
        id='' description='' active='' sub='' file_state='' exec=''
        fragment='' drop_ins='' user='' main_pid=0
    }

    # One block of properties per unit, separated by an empty line. The
    # order of the properties inside a block is not documented.
    reset_service
    while IFS='=' read -r key value; do
        case $key in
            '') emit_service; reset_service ;;
            Id) id=$value ;;
            Description) description=$value ;;
            ActiveState) active=$value ;;
            SubState) sub=$value ;;
            UnitFileState) file_state=$value ;;
            ExecStart) exec+="${exec:+ ; }$(systemd_property_parts "$value" 'argv\[\]')" ;;
            FragmentPath) fragment=$value ;;
            # Override files (e.g. override.conf) can replace ExecStart.
            DropInPaths) drop_ins=$value ;;
            User) user=$value ;;
            MainPID) main_pid=$value ;;
        esac
    done < <(systemctl show --no-pager -p Id -p Description -p ActiveState -p SubState \
        -p UnitFileState -p ExecStart -p FragmentPath -p DropInPaths -p User -p MainPID -- "${units[@]}")
    emit_service
}
save_artifact services persistence 'systemctl list-unit-files --type=service; systemctl list-units --type=service --all; systemctl show <units>' collect_services

# Prints one scheduled task.
task_record() {
    json_record \
        source "$(json_string "$1")" \
        path "$(json_string_or_null "$2")" \
        name "$(json_string_or_null "$3")" \
        state "$(json_string_or_null "$4")" \
        run_as "$(json_string_or_null "$5")" \
        schedule "$(json_string_or_null "$6")" \
        command "$(json_string_or_null "$7")"
}

# Prints the jobs of a crontab. System crontabs (/etc/crontab, /etc/cron.d)
# have a user field; a user's crontab runs as its owner, given as $2.
parse_crontab() {
    local file=$1 owner=${2:-} line schedule run_as command f1 f2 f3 f4 f5 rest
    if [[ ! -r $file ]]; then
        artifact_warning "Could not read $file: permission denied"
        return
    fi
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line#"${line%%[![:space:]]*}"}
        [[ -z $line || $line == '#'* ]] && continue
        # Environment settings, e.g. PATH=/usr/bin or MAILTO="".
        [[ $line =~ ^[A-Za-z_][A-Za-z0-9_]*[[:space:]]*= ]] && continue
        if [[ $line == @* ]]; then
            read -r f1 rest <<< "$line"
            schedule=$f1
        else
            read -r f1 f2 f3 f4 f5 rest <<< "$line"
            schedule="$f1 $f2 $f3 $f4 $f5"
        fi
        if [[ -n $owner ]]; then
            run_as=$owner command=$rest
        else
            read -r run_as command <<< "$rest"
        fi
        task_record crontab "$file" '' '' "$run_as" "$schedule" "$command"
    done < "$file"
}

collect_scheduled_tasks() {
    local file dir period unit key value line last
    local id unit_triggered state fragment calendar monotonic

    [[ -f /etc/crontab ]] && parse_crontab /etc/crontab
    for file in /etc/cron.d/*; do
        [[ -f $file ]] && parse_crontab "$file"
    done
    # Users' crontabs: /var/spool/cron/crontabs on Debian, /var/spool/cron
    # on Red Hat. Only root can open these folders.
    for dir in /var/spool/cron/crontabs /var/spool/cron; do
        [[ -d $dir ]] && can_enter "$dir" || continue
        for file in "$dir"/*; do
            [[ -f $file ]] && parse_crontab "$file" "${file##*/}"
        done
    done
    # Scripts run by run-parts: the file itself is the job.
    for period in hourly daily weekly monthly; do
        for file in "/etc/cron.$period"/*; do
            [[ -f $file && ${file##*/} != .placeholder ]] || continue
            task_record cron_script "$file" "${file##*/}" '' root "$period" "$file"
        done
    done

    # at jobs: /var/spool/cron/atjobs on Debian, /var/spool/at on Red Hat.
    # Each job is a shell script; its command is the last line.
    for dir in /var/spool/cron/atjobs /var/spool/at; do
        [[ -d $dir ]] && can_enter "$dir" || continue
        for file in "$dir"/*; do
            [[ -f $file && ${file##*/} != .SEQ ]] || continue
            if [[ ! -r $file ]]; then
                artifact_warning "Could not read $file: permission denied"
                continue
            fi
            last=''
            while IFS= read -r line || [[ -n $line ]]; do
                [[ -n ${line//[[:space:]]/} ]] && last=$line
            done < "$file"
            task_record at_job "$file" "${file##*/}" '' "$(stat -c %U -- "$file" 2> /dev/null)" '' "$last"
        done
    done

    command -v systemctl > /dev/null 2>&1 || return 0
    local -a timers=()
    while read -r unit; do
        [[ $unit == *.timer && $unit != *@.timer ]] && timers+=("$unit")
    done < <(list_systemd_units systemctl list-unit-files --type=timer --no-legend --no-pager)
    ((${#timers[@]})) || return 0

    emit_timer() {
        [[ -n $id ]] || return 0
        local schedule
        schedule=$(systemd_property_parts "$calendar" 'OnCalendar' with_key)
        monotonic=$(systemd_property_parts "$monotonic" 'On[A-Za-z]+Sec' with_key)
        [[ -n $monotonic ]] && schedule+="${schedule:+ ; }$monotonic"
        task_record systemd_timer "$fragment" "$id" "$state" '' "$schedule" "$unit_triggered"
    }
    reset_timer() {
        id='' unit_triggered='' state='' fragment='' calendar='' monotonic=''
    }
    reset_timer
    while IFS='=' read -r key value; do
        case $key in
            '') emit_timer; reset_timer ;;
            Id) id=$value ;;
            # The service the timer starts: see the services artifact.
            Unit) unit_triggered=$value ;;
            ActiveState) state=$value ;;
            FragmentPath) fragment=$value ;;
            TimersCalendar) calendar+=" $value" ;;
            TimersMonotonic) monotonic+=" $value" ;;
        esac
    done < <(systemctl show --no-pager -p Id -p Unit -p ActiveState -p FragmentPath \
        -p TimersCalendar -p TimersMonotonic -- "${timers[@]}")
    emit_timer
}
save_artifact scheduled_tasks persistence 'read crontabs (/etc/crontab, /etc/cron.d, /var/spool/cron), /etc/cron.{hourly,daily,weekly,monthly}, at spool; systemctl show <timers>' collect_scheduled_tasks

# Files bigger than this are listed without their content.
readonly MAX_CONTENT_BYTES=65536

# Prints one autostart file: its hash and date, and its content, since an
# attacker's line is usually appended to an existing file.
autostart_record() {
    local location=$1 file=$2 value sha256 size mtime content='' line
    [[ -f $file ]] || return 0
    if [[ ! -r $file ]]; then
        artifact_warning "Could not read $file: permission denied"
        return 0
    fi
    sha256=$(sha256_of "$file" 2> /dev/null)
    read -r size mtime < <(stat -c '%s %Y' -- "$file" 2> /dev/null)
    ((${size:-0} <= MAX_CONTENT_BYTES)) && content=$(< "$file")
    # For a desktop entry, the command it runs.
    value=$file
    if [[ $file == *.desktop ]]; then
        while IFS= read -r line; do
            if [[ $line == Exec=* ]]; then value=${line#Exec=}; break; fi
        done < "$file"
    fi
    json_record \
        location "$(json_string "$location")" \
        name "$(json_string "${file##*/}")" \
        value "$(json_string "$value")" \
        sha256 "$(json_string_or_null "$sha256")" \
        modified_utc "$(json_string_or_null "$(epoch_to_utc "$mtime")")" \
        content "$(json_string_or_null "$content")"
}

collect_autostart_entries() {
    local file user home dir
    # Read by login shells, or by every interactive shell, of every user.
    for file in /etc/profile /etc/bash.bashrc /etc/bashrc /etc/environment \
        /etc/zsh/zshenv /etc/zsh/zprofile /etc/zsh/zshrc /etc/zsh/zlogin /etc/rc.local; do
        autostart_record "${file%/*}" "$file"
    done
    for file in /etc/profile.d/*; do
        autostart_record /etc/profile.d "$file"
    done
    # Desktop sessions start these at logon.
    for file in /etc/xdg/autostart/*.desktop; do
        autostart_record /etc/xdg/autostart "$file"
    done

    while IFS=$'\t' read -r user home; do
        can_enter "$home" || continue
        for file in .profile .bash_profile .bash_login .bashrc .bash_logout \
            .zshenv .zprofile .zshrc .zlogin; do
            autostart_record "$home" "$home/$file"
        done
        dir="$home/.config/autostart"
        [[ -d $dir ]] && can_enter "$dir" || continue
        for file in "$dir"/*.desktop; do
            autostart_record "$dir" "$file"
        done
    done < <(list_homes)
}
save_artifact autostart_entries persistence 'read /etc/profile, /etc/profile.d, /etc/bash.bashrc, /etc/zsh, /etc/rc.local, xdg autostart, and shell startup files in each home' collect_autostart_entries

collect_preload_hooks() {
    local file line
    # Libraries listed in /etc/ld.so.preload are loaded into every
    # dynamically linked program, as root too: a classic rootkit hook.
    file=/etc/ld.so.preload
    if [[ -e $file && ! -r $file ]]; then
        artifact_warning "Could not read $file: permission denied"
    elif [[ -f $file ]]; then
        while IFS= read -r line || [[ -n $line ]]; do
            [[ -z ${line//[[:space:]]/} || $line == '#'* ]] && continue
            json_record \
                location "$(json_string "$file")" \
                name '"ld.so.preload"' \
                value "$(json_string "$line")"
        done < "$file"
    fi
    # The same through the environment of every session.
    file=/etc/environment
    if [[ -r $file ]]; then
        while IFS= read -r line || [[ -n $line ]]; do
            [[ $line =~ ^[[:space:]]*(export[[:space:]]+)?(LD_PRELOAD|LD_LIBRARY_PATH)= ]] || continue
            json_record \
                location "$(json_string "$file")" \
                name "$(json_string "${BASH_REMATCH[2]}")" \
                value "$(json_string "$line")"
        done < "$file"
    fi
}
save_artifact preload_hooks persistence 'read /etc/ld.so.preload; LD_PRELOAD and LD_LIBRARY_PATH in /etc/environment' collect_preload_hooks

collect_local_users() {
    local name password uid gid gecos home shell last_change
    local state changed
    local -A password_by_name=() change_by_name=()
    local shadow_readable=false
    # Only root can read /etc/shadow.
    if [[ -r /etc/shadow ]]; then
        shadow_readable=true
        while IFS=: read -r name password last_change _; do
            password_by_name[$name]=$password
            change_by_name[$name]=$last_change
        done < /etc/shadow
    fi

    # /etc/passwd, not getent: local accounts only, like Get-LocalUser.
    while IFS=: read -r name _ uid gid gecos home shell; do
        [[ -n $name ]] || continue
        state='' changed=''
        if [[ $shadow_readable == true ]]; then
            password=${password_by_name[$name]-}
            # "!" or "*" first: no password login. Empty: no password needed.
            case $password in
                '') state='empty' ;;
                '!'* | '*'*) state='locked' ;;
                *) state='set' ;;
            esac
            # Days since the epoch; 0 forces a change at next logon.
            last_change=${change_by_name[$name]-}
            if [[ $last_change =~ ^[0-9]+$ ]] && ((last_change > 0)); then
                changed=$(epoch_to_utc "$((last_change * 86400))")
            fi
        fi
        json_record \
            name "$(json_string "$name")" \
            uid "$(json_number "$uid")" \
            gid "$(json_number "$gid")" \
            description "$(json_string_or_null "$gecos")" \
            home "$(json_string_or_null "$home")" \
            shell "$(json_string_or_null "$shell")" \
            password_state "$(json_string_or_null "$state")" \
            password_last_set_utc "$(json_string_or_null "$changed")" \
            source '"local"'
    done < /etc/passwd
}
save_artifact local_users accounts 'read /etc/passwd, /etc/shadow' collect_local_users

collect_privileged_members() {
    local group gid members member name primary_gid file line
    local -a list
    # Members of these groups can become root: sudo (Debian), wheel (Red
    # Hat), admin (old Ubuntu), and docker and lxd, which give root through
    # a container.
    local -A privileged=([root]=1 [sudo]=1 [wheel]=1 [admin]=1 [docker]=1 [lxd]=1)
    local -A gid_of=()
    # Without these files the result would be an empty list, which would
    # wrongly read as "nobody is privileged".
    for file in /etc/group /etc/passwd; do
        if [[ ! -r $file ]]; then
            printf 'Could not read %s
' "$file" >&2
            return 1
        fi
    done

    while IFS=: read -r group _ gid members; do
        [[ -n ${privileged[$group]:-} ]] || continue
        gid_of[$gid]=$group
        IFS=',' read -r -a list <<< "$members"
        for member in "${list[@]}"; do
            [[ -n $member ]] || continue
            json_record \
                group "$(json_string "$group")" \
                gid "$(json_number "$gid")" \
                member "$(json_string "$member")" \
                member_type '"user"' \
                rule null \
                source '"/etc/group"'
        done
    done < /etc/group

    # Accounts whose primary group is privileged are not listed in
    # /etc/group.
    while IFS=: read -r name _ _ primary_gid _; do
        group=${gid_of[$primary_gid]:-}
        [[ -n $group ]] || continue
        json_record \
            group "$(json_string "$group")" \
            gid "$(json_number "$primary_gid")" \
            member "$(json_string "$name")" \
            member_type '"user"' \
            rule null \
            source '"/etc/passwd (primary group)"'
    done < /etc/passwd

    # sudo rules, readable by root only. "#include" and "#includedir" are
    # directives, not comments.
    for file in /etc/sudoers /etc/sudoers.d/*; do
        [[ -e $file ]] || continue
        if [[ ! -r $file ]]; then
            artifact_warning "Could not read $file: permission denied"
            continue
        fi
        [[ -f $file ]] || continue
        while IFS= read -r line || [[ -n $line ]]; do
            line=${line#"${line%%[![:space:]]*}"}
            [[ -z $line || $line == Defaults* ]] && continue
            [[ $line == '#'* && $line != '#include'* ]] && continue
            json_record \
                group null \
                gid null \
                member null \
                member_type '"sudoers_rule"' \
                rule "$(json_string "$line")" \
                source "$(json_string "$file")"
        done < "$file"
    done
}
save_artifact privileged_members accounts 'read /etc/group (root, sudo, wheel, admin, docker, lxd), /etc/passwd, /etc/sudoers, /etc/sudoers.d' collect_privileged_members

collect_ssh_authorized_keys() {
    local user home file line line_number
    while IFS=$'\t' read -r user home; do
        can_enter "$home" && can_enter "$home/.ssh" || continue
        # authorized_keys2 is deprecated but still read by default on some
        # distributions.
        for file in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
            [[ -e $file ]] || continue
            if [[ ! -r $file ]]; then
                artifact_warning "Could not read $file: permission denied"
                continue
            fi
            line_number=0
            while IFS= read -r line || [[ -n $line ]]; do
                line_number=$((line_number + 1))
                [[ -z ${line//[[:space:]]/} || $line =~ ^[[:space:]]*# ]] && continue
                json_record \
                    path "$(json_string "$file")" \
                    line_number "$line_number" \
                    key "$(json_string "$line")"
            done < "$file"
        done
    done < <(list_homes)
}
save_artifact ssh_authorized_keys accounts 'read ~/.ssh/authorized_keys, ~/.ssh/authorized_keys2 in each home' collect_ssh_authorized_keys

collect_shell_history() {
    local user home name file line line_number timestamp
    # zsh with EXTENDED_HISTORY: ": <start>:<duration>;<command>".
    local zsh_re='^: ([0-9]+):[0-9]+;(.*)$'
    while IFS=$'\t' read -r user home; do
        can_enter "$home" || continue
        for name in .bash_history .zsh_history .sh_history .ash_history .history \
            .local/share/fish/fish_history .python_history .mysql_history .psql_history; do
            file="$home/$name"
            [[ -e $file ]] || continue
            if [[ ! -r $file ]]; then
                artifact_warning "Could not read $file: permission denied"
                continue
            fi
            line_number=0 timestamp=''
            while IFS= read -r line || [[ -n $line ]]; do
                line_number=$((line_number + 1))
                # bash writes "#<epoch>" before each command when
                # HISTTIMEFORMAT is set.
                if [[ $name == .bash_history && $line =~ ^#([0-9]{9,})$ ]]; then
                    timestamp=${BASH_REMATCH[1]}
                    continue
                fi
                if [[ $name == .zsh_history && $line =~ $zsh_re ]]; then
                    timestamp=${BASH_REMATCH[1]}
                    line=${BASH_REMATCH[2]}
                fi
                json_record \
                    path "$(json_string "$file")" \
                    line_number "$line_number" \
                    command "$(json_string "$line")" \
                    timestamp_utc "$(json_string_or_null "$(epoch_to_utc "$timestamp")")"
                timestamp=''
            done < "$file"
        done
    done < <(list_homes)
}
save_artifact shell_history history 'read shell, Python, MySQL and PostgreSQL history files in each home' collect_shell_history

# Prints the paths that exist, without the leading "/", for tar -C /.
existing_paths() {
    local path
    for path in "$@"; do
        [[ -e $path ]] && printf '%s\n' "${path#/}"
    done
}

# Archives log files as they are, with their dates and owners, like the
# raw .evtx export on Windows. Called by save_artifact with the output file
# and, through LOG_PATHS, the files to archive.
LOG_PATHS=()
archive_logs() {
    local output=$1 errors rc line
    errors=$(tar -czf "$output" -C / --ignore-failed-read -- "${LOG_PATHS[@]}" 2>&1)
    rc=$?
    # Exit code 1: a file changed while it was read. Expected for logs
    # still being written; the archive is complete up to that point.
    if ((rc > 1)); then
        printf '%s\n' "$errors" >&2
        return "$rc"
    fi
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        if [[ $line == *'file changed as we read it'* ]]; then
            log_line INFO "tar: $line"
        else
            artifact_warning "tar: $line"
        fi
    done <<< "$errors"
    return 0
}

# Text logs: auth.log on Debian and Ubuntu, secure on Red Hat. wtmp and
# btmp record logons and failed logons, lastlog the last logon of each
# account; read them with last, lastb and lastlog.
mapfile -t LOG_PATHS < <(existing_paths /var/log/auth.log* /var/log/secure* \
    /var/log/wtmp* /var/log/btmp* /var/log/lastlog)
logs_command="tar -czf <output file> -C / ${LOG_PATHS[*]:-var/log/auth.log* var/log/secure* var/log/wtmp* var/log/btmp* var/log/lastlog}"
if ((${#LOG_PATHS[@]})); then
    save_artifact auth_logs logs "$logs_command" archive_logs tar.gz
else
    skip_artifact auth_logs logs "$logs_command" 'No authentication log file on this host; on journald-only systems these events are in system_logs'
fi

# The systemd journal is copied as raw files: read it with
# journalctl --directory=<folder>.
mapfile -t LOG_PATHS < <(existing_paths /var/log/syslog* /var/log/messages* \
    /var/log/kern.log* /var/log/journal /run/log/journal)
logs_command="tar -czf <output file> -C / ${LOG_PATHS[*]:-var/log/syslog* var/log/messages* var/log/kern.log* var/log/journal run/log/journal}"
if ((${#LOG_PATHS[@]})); then
    save_artifact system_logs logs "$logs_command" archive_logs tar.gz
else
    skip_artifact system_logs logs "$logs_command" 'No system log file or journal on this host'
fi

skip_artifact sysmon_logs logs 'none' 'Sysmon for Linux writes to syslog: its events are in system_logs'
skip_artifact powershell_logs logs 'none' 'No PowerShell event log on Linux: pwsh writes to syslog, see system_logs'

collect_staging_dirs_listing() {
    local folder size mtime mode owner path sha256 errors line runnable
    # Hashing every temporary file would be slow; hash what can be run.
    local runnable_re='\.(sh|py|pl|rb|php|so|elf|bin|jar|run|appimage)$'
    local max_hash_size=$((50 * 1024 * 1024))
    errors="$COLLECTION_ROOT/.find_errors.tmp"
    for folder in /tmp /var/tmp /dev/shm; do
        [[ -d $folder ]] || continue
        # 3 levels: the same depth as on Windows, and still sees tools
        # unpacked into a subfolder.
        while IFS= read -r -d '' size && IFS= read -r -d '' mtime &&
            IFS= read -r -d '' mode && IFS= read -r -d '' owner &&
            IFS= read -r -d '' path; do
            # Executable for anyone, or a script or library by its name.
            runnable=false
            if ((8#$mode & 8#111)) || [[ ${path,,} =~ $runnable_re ]]; then
                runnable=true
            fi
            sha256=''
            if [[ $runnable == true ]] && ((size <= max_hash_size)); then
                if ! sha256=$(sha256_of "$path" 2> /dev/null); then
                    artifact_warning "Could not hash $path"
                    sha256=''
                fi
            fi
            json_record \
                folder "$(json_string "$folder")" \
                path "$(json_string "$path")" \
                size_bytes "$(json_number "$size")" \
                owner "$(json_string_or_null "$owner")" \
                created_utc null \
                modified_utc "$(json_string_or_null "$(epoch_to_utc "${mtime%.*}")")" \
                sha256 "$(json_string_or_null "$sha256")"
        done < <(find "$folder" -maxdepth 3 -path "$COLLECTION_ROOT" -prune -o -type f \
            -printf '%s\0%T@\0%m\0%u\0%p\0' 2> "$errors")
        while IFS= read -r line; do
            artifact_warning "$line"
        done < "$errors"
    done
    rm -f -- "$errors"
}
save_artifact staging_dirs_listing files 'find /tmp /var/tmp /dev/shm -maxdepth 3 -type f; sha256sum of runnable files up to 50 MB' collect_staging_dirs_listing

log_line INFO 'Collection finished'
write_manifest "$(utc_now)"
printf '%s\n' "$COLLECTION_ROOT"
