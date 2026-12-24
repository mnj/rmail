#!/usr/bin/env bash
# Run a command where it can reach nothing but itself: for the demo, and for
# any other server that is only started to look at it.
#
#   isolate.sh [--write DIR]... [--read DIR]... -- COMMAND [ARGUMENT]...
#
# Inside there is a loopback interface and no other, every name is unknown
# (no_names.py), and all files are read-only except those under the DIRs to
# write to. /run, /tmp, /var/tmp, ~/.gnupg and ~/.ssh are empty, but for this
# repository and the DIRs. That is tried before COMMAND starts. When it ends,
# however it ends, everything that it started is gone too. The exit code is that
# of COMMAND.
#
# The sockets of servers elsewhere, in the home for example, are covered as far
# as they are known. One still answers if its server bound it by a relative
# name, runs in another network namespace, or starts later.
#
# It takes a kernel that lets users make namespaces (some distributions and
# most containers do not), and stops with code 77 where that is not so.
#
# TMPDIR and HOME are in the first DIR to write to. How to go in from another
# terminal is printed at the start.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
readonly not_available=77
# Where the servers of this machine and of its user have their sockets, which
# answer whatever the network is: name service, message buses, agents, virtual
# machines. What else there will be is not known, so all of it goes.
stop() { echo "isolate.sh: $*" >&2; exit "${not_available}"; }
mapfile -t private < <(realpath -m -- /run /tmp /var/tmp "${HOME}/.gnupg" "${HOME}/.ssh")
readonly private
((${#private[@]} == 5)) || stop "realpath does not say which folders are to be hidden."

outside() {
  local writable=() readable=()
  while (($#)); do
    case "$1" in
      --write | --read)
        [[ -d "${2:-}" ]] || { echo "isolate.sh: no such folder: ${2:-}" >&2; exit 2; }
        if [[ "$1" == --write ]]; then writable+=("$(cd "$2" && pwd -P)"); else readable+=("$(cd "$2" && pwd -P)"); fi
        shift 2 ;;
      --) shift; break ;;
      *) echo "isolate.sh: what is $1?" >&2; exit 2 ;;
    esac
  done
  (($# && ${#writable[@]})) || { sed -n '2,/^set /{/^set /d;s/^# \{0,1\}//;p}' "$0" >&2; exit 2; }
  local dir hidden tool
  for dir in "${writable[@]}"; do
    [[ "${dir}" != *[$'\n':,\\]* ]] || { echo "isolate.sh: a folder may not have a colon, comma, backslash or line break in its name: ${dir}" >&2; exit 2; }
    for hidden in "${private[@]}" /dev/shm; do
      [[ "${hidden}/" != "${dir%/}"/* ]] || { echo "isolate.sh: ${dir} cannot be written to as a whole, as ${hidden} is hidden: name a folder in it." >&2; exit 2; }
    done
  done
  for tool in unshare setpriv findmnt mount ip python3; do
    command -v "${tool}" >/dev/null || stop "${tool} is missing (util-linux, iproute2 and python3 are needed)."
  done
  local flags=(--user --map-root-user --mount --net --pid --uts --ipc --fork --mount-proc)
  local why
  why="$(unshare "${flags[@]}" true 2>&1)" || stop "this system does not let a user make namespaces (${why:-no reason given})."

  # Where else a server listens now, by the names that the kernel has: inside,
  # only the sockets of there are listed.
  local sockets
  mapfile -t sockets < <(sed -n 's/^[^/]* \(\/.*\)$/\1/p' /proc/net/unix | sort -u)

  # In the background, so that a signal is answered at once and not when the
  # command has ended; its input is only passed on there when that is said. The
  # first process inside takes all the others with it.
  setpriv --pdeathsig KILL unshare "${flags[@]}" --kill-child=KILL \
    bash "${here}/isolate.sh" --inside "${#writable[@]}" "${writable[@]}" "${#readable[@]}" "${readable[@]}" \
    "${#sockets[@]}" "${sockets[@]}" "$@" <&0 &
  local child=$! code=0 signal
  for signal in HUP:129 INT:130 TERM:143; do
    # shellcheck disable=SC2064 # The process is the one of now.
    trap "ended ${child} ${signal#*:}" "${signal%:*}"
  done
  # Number 1 inside is there a moment later.
  local inner tries=0
  until inner="$(first "${child}")" || ((++tries > 50)) || ! kill -0 "${child}" 2>/dev/null; do sleep 0.1; done
  [[ -z "${inner}" ]] || echo "To go in from another terminal: nsenter -t ${inner} -U -m -n -p -u -i --preserve-credentials --wdns=/ bash"
  wait "${child}" || code=$?
  exit "${code}"
}

# End what runs inside. unshare, which is $1, waits until the last of it is gone.
ended() {
  trap '' HUP INT TERM
  kill -KILL "$(first "$1" || echo "$1")" 2>/dev/null || true
  wait "$1" 2>/dev/null || true
  exit "$2"
}

# The process that unshare started: it is number 1 inside.
first() {
  local children
  { read -r children _ < "/proc/$1/task/$1/children"; } 2>/dev/null || true
  [[ -n "${children:-}" ]] && echo "${children}"
}

# Put an empty folder in place of $1; of what was in it, the others stay.
hide() {
  local at="$1" folder open; shift
  local -A kept=()
  for folder in "$@"; do
    [[ "${folder}" == "${at}"/* ]] || continue
    exec {open}<"${folder}"
    kept["${folder}"]="${open}"
  done
  mount -t tmpfs -o nosuid,nodev,mode=1777 tmpfs "${at}"
  for folder in "${!kept[@]}"; do
    open="${kept[${folder}]}"
    mkdir -p "${folder}"
    mount --no-canonicalize --rbind "/proc/self/fd/${open}" "${folder}"
    exec {open}<&-
  done
}

refuse() { echo "isolate.sh: NOT ISOLATED: $*" >&2; exit 1; }

# The mounts that can be seen, with their options: one that lies under another
# is still listed, and nothing can reach it.
visible_mounts() {
  python3 - <<'PY'
import os, re, sys

for line in open("/proc/self/mountinfo", "rb"):
    mount, _, _, _, target, options = line.split()[:6]
    target = re.sub(rb"\\([0-7]{3})", lambda code: bytes([int(code[1], 8)]), target)
    try:
        place = os.open(target, os.O_PATH | os.O_NOFOLLOW)
    except (FileNotFoundError, NotADirectoryError):
        continue
    except OSError:
        pass  # Not known, so it counts.
    else:
        with open(f"/proc/self/fdinfo/{place}", "rb") as info:
            seen = re.search(rb"mnt_id:\s*(\d+)", info.read())[1]
        os.close(place)
        if seen != mount:
            continue
    sys.stdout.buffer.write(options + b" " + target.replace(b"\n", b"?") + b"\n")
PY
}

# Whether all that is so, by trying it.
check() {
  local target options dir mounts
  [[ -z "$(ip -o link | grep -v ': lo:' || true)" ]] || refuse "there is another network interface."
  if (exec 3<>/dev/tcp/192.0.2.1/25) 2>/dev/null; then refuse "another machine can be reached."; fi
  if getent ahosts example.com >/dev/null; then refuse "example.com has an address."; fi

  mounts="$(visible_mounts)" && [[ -n "${mounts}" ]] || refuse "the mounts could not be listed."
  while read -r options target; do
    for dir in /proc /dev/shm "${@:2}"; do [[ "${target}/" != "${dir}"/* ]] || continue 2; done
    [[ ",${options}," == *,ro,* ]] || refuse "${target} can be written to."
  done <<< "${mounts}"
  for dir in / "${private[@]}" "${home}" "$1" "$1/.git"; do
    for target in /dev/shm "${@:2}"; do [[ "${dir}/" != "${target}"/* ]] || continue 2; done
    [[ -d "${dir}" ]] || continue
    if (: > "${dir}/.isolate-test-$$") 2>/dev/null; then
      rm -f -- "${dir}/.isolate-test-$$"
      refuse "a file could be written in ${dir}."
    fi
  done
  for dir in "${@:2}"; do
    (: > "${dir}/.isolate-test-$$") 2>/dev/null || refuse "nothing can be written in ${dir}."
    rm -f -- "${dir}/.isolate-test-$$"
  done
}

inside() {
  # The mounts of this machine are not touched, also when root tries.
  [[ $$ == 1 ]] || { echo "isolate.sh: --inside is for itself." >&2; exit 2; }
  local count="$1"; shift
  local writable=("${@:1:count}"); shift "${count}"
  count="$1"; shift
  local readable=("${@:1:count}"); shift "${count}"
  count="$1"; shift
  local sockets=("${@:1:count}"); shift "${count}"
  local place="${PWD}" root home="${HOME}"
  root="$(cd "${here}/../.." && pwd -P)"
  mount --make-rprivate /

  # What stays writable gets a mount of its own, which the next step passes over.
  local dir target options
  for dir in "${writable[@]}"; do mount --rbind "${dir}" "${dir}"; done
  while read -r target options; do
    target="$(printf '%b' "${target}")"
    for dir in /proc "${writable[@]}"; do [[ "${target}/" != "${dir}"/* ]] || continue 2; done
    # With the options that it has: a user may not take those away.
    options=",${options},"; options="${options/,rw,/,ro,}"; options="${options#,}"
    mount -o "remount,bind,${options%,}" "${target}" 2>/dev/null || true
  done < <(findmnt -rn -o TARGET,VFS-OPTIONS)

  # Chromium needs shared memory, and that is a new one.
  for dir in "${private[@]}" /dev/shm; do
    [[ -d "${dir}" ]] || continue
    hide "${dir}" "${root}" "${writable[@]}" "${readable[@]}"
    [[ "${dir}" == /dev/shm ]] || mount -o remount,bind,ro "${dir}"
  done
  # Over the whole folder, as /etc/resolv.conf is often a link to somewhere else.
  local etc=/dev/shm/isolate-etc below
  below="$(findmnt -rn -o TARGET | grep '^/etc/' | sort -u | tr '\n' ' ' || true)"
  mkdir "${etc}"
  echo 'nameserver 127.0.0.1' > "${etc}/resolv.conf"
  printf '127.0.0.1 localhost\n::1 localhost\n' > "${etc}/hosts"
  printf 'passwd: files\ngroup: files\nshadow: files\nhosts: files dns\n' > "${etc}/nsswitch.conf"
  mount -t overlay -o "ro,lowerdir=${etc}:/etc" overlay /etc 2>/dev/null || {
    [[ -z "${below}" ]] || stop "something is mounted in /etc, and no overlay can be put on that: ${below% }"
    stop "this kernel does not let a user put an overlay on /etc (Linux 5.11 or later is needed)."
  }
  # After that, as an overlay has nothing of what is mounted below.
  for target in "${sockets[@]}"; do
    [[ -S "${target}" ]] || continue
    mount --bind /dev/null "${target}" 2>/dev/null || true
    [[ ! -S "${target}" ]] || refuse "a server of this machine can be reached at ${target}."
  done
  hostname mail.example.com
  ip link set lo up
  python3 "${here}/no_names.py" </dev/null

  export TMPDIR="${writable[0]}/tmp" HOME="${writable[0]}/home"
  mkdir -p "${TMPDIR}" "${HOME}"
  unset DBUS_SESSION_BUS_ADDRESS SSH_AUTH_SOCK GNUPGHOME DISPLAY WAYLAND_DISPLAY XDG_RUNTIME_DIR XDG_CONFIG_HOME XDG_CACHE_HOME XDG_DATA_HOME
  check "${root}" "${writable[@]}"
  cd "${place}" 2>/dev/null || { echo "isolate.sh: ${place} is hidden inside: start in another folder, or name it." >&2; exit 2; }
  echo "Isolated: loopback only, no names, and nothing can be written but in ${writable[*]}"
  # A child and not in place of this shell, which looks after what is left behind.
  # It has no rights to undo any of this.
  setpriv --bounding-set=-all --inh-caps=-all --no-new-privs "$@"
}

if [[ "${1:-}" == --inside ]]; then shift; inside "$@"; else outside "$@"; fi
