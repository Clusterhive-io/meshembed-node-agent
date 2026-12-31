#!/usr/bin/env bash
# MeshEmbed Node - Linux installer (Ubuntu, Debian, RHEL, Arch...)
# Usage: bash install.sh [invite_token]
#
# Installs into a dedicated venv. The Python runtime is provisioned via `uv`
# (a standalone manager): on modern/minimal images the system Python is often
# 3.13+ (no torch/numpy<2 wheels) or has no pip, so uv can download a clean,
# pinned Python 3.12. If a usable system Python is present you're asked whether
# to keep it or provision a fresh one (override non-interactively with
# MESHEMBED_PYTHON=uv|system|/path/to/python).
set -euo pipefail

# ── OS check ─────────────────────────────────────────────────────────────────
if [[ "$(uname -s)" != "Linux" ]]; then
    echo "This script is Linux-only."
    echo "  macOS:   bash install-mac.sh"
    echo "  Windows: .\\install.ps1"
    exit 1
fi

# The operator dashboard pipes `curl ... | INVITE='token' BACKEND='url' bash`
# so honor those env vars first; fall back to positional $1 + the
# MESHEMBED_* env vars that older docs reference.
BACKEND_URL="${BACKEND:-${MESHEMBED_BACKEND:-https://meshembed.clusterhive.io}}"
INVITE_TOKEN="${1:-${INVITE:-${MESHEMBED_INVITE:-}}}"

# --- Production guard rail (ROGUE_LAB ISSUE A) ------------------------------
# BACKEND defaults to production when unset, which is correct for the
# documented operator one-liner but dangerous for test/lab installs: a
# forgotten BACKEND silently enrolls the box onto PRODUCTION. Test harnesses
# export MESHEMBED_REFUSE_PROD=1 once, and any install that would land on prod
# then aborts instead of quietly succeeding.
case "$BACKEND_URL" in
    *meshembed.clusterhive.io*)
        case "$BACKEND_URL" in
            *sandbox*) IS_PROD_BACKEND=0 ;;
            *)         IS_PROD_BACKEND=1 ;;
        esac ;;
    *) IS_PROD_BACKEND=0 ;;
esac
if [ "${MESHEMBED_REFUSE_PROD:-0}" = "1" ] && [ "$IS_PROD_BACKEND" = "1" ]; then
    echo "REFUSING TO INSTALL: backend resolves to PRODUCTION ($BACKEND_URL)" >&2
    echo "  MESHEMBED_REFUSE_PROD=1 is set, so this looks like a test install." >&2
    echo "  Set BACKEND explicitly, e.g." >&2
    echo "    BACKEND='https://sandbox-meshembed.clusterhive.io'" >&2
    exit 2
fi


bold=$(tput bold 2>/dev/null || true)
reset=$(tput sgr0 2>/dev/null || true)
green='\033[0;32m'; red='\033[0;31m'; yellow='\033[0;33m'; nc='\033[0m'

info() { echo "${bold}[meshembed]${reset} $*"; }
ok()   { echo -e "${green}✓${nc} $*"; }
warn() { echo -e "${yellow}!${nc} $*"; }
units_note() {   # IC-3b F3: ONE tagged line per exit of the unit installers; the root updater keeps these lines (and only these)
    printf 'MESHEMBED_UNITS %s %s\n' "$1" "$2"
}
fail() { echo -e "${red}✗${nc} $*"; exit 1; }

# ── The REAL pause (DESIGN_H1 blocker 0.1; auditor design GO 2026-10-23 14:38Z, P-a..P-c) ──
# An elevated pause stops + disables the node AND writes a root marker; the daemon refuses to run while it exists.
# P-b: NOTHING in this installer removes or rewrites the marker, and while it exists the installer never starts,
# restarts or re-enables the node.
PAUSE_MARKER=/etc/meshembed-node/paused
node_paused() { [ -e "$PAUSE_MARKER" ] || [ -L "$PAUSE_MARKER" ]; }
# OLDVENV-1 (v0.3.85; design rev 1 03f77e2d, auditor D1-D3 2026-11-11T18:09:17Z, GO 18:12:21Z): a ROOT run that moved the
# daemon onto VENV_DIR RETIRES the venv the unit ran from before (a de-rooted node's $HOME/.meshembed/.venv was left
# behind, group-writable: gpu-ubuntu 2026-11-11). It is moved aside, never deleted, and made root-only; any check that
# fails leaves it in place and says why. The move and the owner / mode change happen in ONE helper, relative to a
# directory fd on the parent opened with O_NOFOLLOW (D1: the parent is user-writable, so no path-based chown / chmod),
# run with the INSTALLER's root-owned venv python, never with the retired venv's.
# $1 = the previous ExecStart venv, $2 = the venv in use now. RETIRE_UID / RETIRE_GID exist for the tests only.
retire_prev_venv() {
    local prev="${1%/}" cur="${2%/}" parent real name new rc
    [ -n "$prev" ] && [ "$prev" != "$cur" ] || return 0
    case "$prev" in /opt/meshembed-node/*) return 0 ;; esac
    if [ -L "$prev" ] || [ ! -d "$prev" ]; then info "previous venv left in place: $prev is not a real directory"; return 0; fi
    parent="$(dirname -- "$prev")"; name="$(basename -- "$prev")"
    real="$(realpath -e -- "$parent" 2>/dev/null || true)"
    # D2: the parent's REAL path must be under a home directory, and be that path itself (no symlinked parent)
    case "$real" in /home/?*|/root|/root/*) ;; *) info "previous venv left in place: its parent is not under a home directory"; return 0 ;; esac
    [ "$real" = "$parent" ] || { info "previous venv left in place: its parent is a symlink ($parent)"; return 0; }
    if ! compgen -G "$prev/lib/python3*/site-packages/meshembed_node*.dist-info" >/dev/null; then
        info "previous venv left in place: $prev holds no meshembed_node install"; return 0
    fi
    # anchored (auditor 18:10:16Z): a process FROM the venv starts with this path; this shell's own argv never does
    if pgrep -f -- "^$prev/bin/" >/dev/null 2>&1; then info "previous venv left in place: a process still runs from $prev"; return 0; fi
    new="$name.retired-$(date -u +%Y%m%d)"
    # OV-1 (auditor 18:18:35Z): this function runs under the installer's errexit (it is the LAST command of the restart's
    # && list), so a refusal exit of the helper must be CAUGHT here, never abort the installer after a good restart
    rc=0
    "$VENV_PY" -I - "$parent" "$name" "$new" "${RETIRE_UID:-0}" "${RETIRE_GID:-0}" <<'PY' || rc=$?
import os, stat, sys
parent, name, new, uid, gid = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
try:
    pfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
except OSError:
    sys.exit(3)                                              # the parent is a link / not a directory now
try:
    st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
    if not stat.S_ISDIR(st.st_mode):
        sys.exit(3)                                          # swapped to a link / a file since the shell's checks
    try:
        os.stat(new, dir_fd=pfd, follow_symlinks=False)
        sys.exit(4)                                          # the retired name is taken: never overwrite
    except FileNotFoundError:
        pass
    os.rename(name, new, src_dir_fd=pfd, dst_dir_fd=pfd)
    try:
        fd = os.open(new, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=pfd)
    except OSError:
        sys.exit(5)                                          # moved, but what landed is not a real directory
    try:
        os.fchown(fd, uid, gid)
        os.fchmod(fd, 0o700)
    except OSError:
        sys.exit(6)
    finally:
        os.close(fd)
finally:
    os.close(pfd)
PY
    case "$rc" in
        0) RETIRED_VENV="$parent/$new"
           ok "previous venv retired: $prev -> $parent/$new (root-only; delete it when you no longer need it)" ;;
        3) info "previous venv left in place: $prev is not a real directory (changed during the checks)" ;;
        4) info "previous venv left in place: $parent/$new already exists" ;;
        *) warn "previous venv moved to $parent/$new but NOT made root-only (rc $rc): check it by hand" ;;
    esac
    return 0
}
# SV-1 (auditor 2026-11-02 08:05:21Z): serve traffic never comes from a process tree that can become root. Prints why
# the node daemon user may NOT host the serve launcher, or nothing when it may: the dedicated de-rooted user of a
# hardened unit (not root, ProtectSystem=strict, NoNewPrivileges=yes, in no admin group, no sudoers entry).
# SV-1a: the EFFECTIVE values (systemctl show), never the unit file alone: a drop-in can override User= or ProtectSystem=.
serve_unit_val() { systemctl show -p "$1" --value meshembed-node.service 2>/dev/null; }
serve_user_refusal() {
    local u
    [ "$(serve_unit_val LoadState)" = loaded ] || { echo "no node unit (meshembed-node.service is not loaded)"; return 0; }
    [ "$(serve_unit_val NeedDaemonReload)" != yes ] || { echo "the node unit changed on disk: run systemctl daemon-reload first"; return 0; }
    u="$(serve_unit_val User)"
    if [ -z "$u" ] || [ "$u" = root ]; then echo "the node daemon runs as root"; return 0; fi
    if [ "$(serve_unit_val ProtectSystem)" != strict ] || [ "$(serve_unit_val NoNewPrivileges)" != yes ]; then
        echo "the node unit is not hardened (needs ProtectSystem=strict and NoNewPrivileges=yes, as run): de-root it first (node-agent/scripts/deroot-node.sh)"
        return 0
    fi
    if id -nG "$u" 2>/dev/null | tr ' ' '\n' | grep -qxE 'sudo|wheel|admin|adm'; then
        echo "the node user $u is in an admin group"; return 0
    fi
    if sudo -n -l -U "$u" 2>/dev/null | grep -q 'may run the following'; then
        echo "the node user $u has a sudoers entry"; return 0
    fi
    return 0
}
install_pause_tool() {
    [ "$(id -u)" -eq 0 ] || return 0
    install -d -m 0755 -o root -g root /usr/local/sbin
    cat > /usr/local/sbin/meshembed-node-pause << 'PAUSE'
#!/bin/sh
# MeshEmbed node: the REAL pause (DESIGN_H1 blocker 0.1). Root only.
#   meshembed-node-pause pause <code>   stop + disable the node, write the root marker; the daemon refuses to run
#   meshembed-node-pause resume         remove the marker, enable + start the node (the ONLY way the marker goes)
#   meshembed-node-pause status         paused | paused (marker NOT admin-owned) | running | stopped
set -eu
M=/etc/meshembed-node/paused
U=meshembed-node.service
[ "$(id -u)" -eq 0 ] || { echo "refused: run as root (sudo)"; exit 2; }
case "${1:-status}" in
  pause)
    code="${2:-}"
    printf '%s' "$code" | grep -qE '^[a-z_]{1,40}$' || { echo "usage: meshembed-node-pause pause <code: a-z and _>"; exit 2; }
    install -d -m 0755 -o root -g root /etc/meshembed-node
    umask 022
    printf 'code=%s\nat=%s\n' "$code" "$(date -u +%FT%TZ)" > "$M.tmp"
    chown root:root "$M.tmp"; chmod 0644 "$M.tmp"; mv -f "$M.tmp" "$M"
    systemctl disable --now "$U" >/dev/null 2>&1 || true
    i=0; while systemctl is-active --quiet "$U" && [ "$i" -lt 60 ]; do sleep 1; i=$((i+1)); done
    if systemctl is-active --quiet "$U"; then echo "pause_incomplete (marker set, the node is still active)"; exit 1; fi
    echo paused ;;
  resume)
    rm -f "$M"
    systemctl enable --now "$U" >/dev/null 2>&1 && echo running || { echo "resume_failed"; exit 1; } ;;
  status)
    if [ -e "$M" ] || [ -L "$M" ]; then
      if [ "$(stat -c %u "$M" 2>/dev/null || echo x)" = 0 ] && [ ! -L "$M" ]; then echo paused; else echo "paused (marker NOT admin-owned)"; fi
    elif systemctl is-active --quiet "$U"; then echo running; else echo stopped; fi ;;
  *) echo "usage: meshembed-node-pause pause <code> | resume | status"; exit 2 ;;
esac
PAUSE
    chown root:root /usr/local/sbin/meshembed-node-pause; chmod 0755 /usr/local/sbin/meshembed-node-pause
}

# ── Privilege-separated updater for HARDENED installs (v0.3.73; auditor design GO
# 2026-10-12, docs/DESIGN_NODE_PRIVSEP_UPDATER.md). A hardened daemon (User=<svc>,
# ProtectSystem=strict, /opt read-only) cannot update itself; it only writes a tag
# to <svc home>/.meshembed/update-request, and this root oneshot -- with a FIXED
# environment and NO EnvironmentFile (the daemon's .env never reaches root) --
# validates it and runs the signed installer. Root installs only.
# HT-5: the venv a ROOT unit may run: exactly the root install's /opt venv, root-owned, with no file in it owned by
# another user or writable by group/other.
_root_venv_ok() {
    local v="$1" p t l
    [ "$v" = /opt/meshembed-node/.venv ] && [ -d "$v" ] && [ ! -L "$v" ] || return 1
    _root_only() { [ "$(stat -c %u "$1")" = 0 ] && [ $(( 0$(stat -c %a "$1") & 022 )) -eq 0 ]; }
    # HT-5a (auditor 2026-11-03 14:01:53Z): every PARENT up to / is root-owned and not group/other-writable, so the
    # daemon user cannot rename the venv away and plant its own between this check and a later root run
    p="$v"; while :; do _root_only "$p" || return 1; [ "$p" = / ] && break; p="$(dirname "$p")"; done
    # the venv itself: nothing owned by another user or writable by group/other
    [ -z "$(find "$v" \( ! -user root -o -perm -g+w -o -perm -o+w \) ! -type l -print -quit 2>/dev/null)" ] || return 1
    # HT-5b: every SYMLINK resolves to a target that is root-owned and not group/other-writable (bin/python ->
    # /usr/bin/python3.x is fine; a link into a user-writable place is not)
    while IFS= read -r -d '' l; do
        t="$(readlink -f "$l")" || return 1
        [ -e "$t" ] && _root_only "$t" || return 1
    done < <(find "$v" -type l -print0 2>/dev/null)
    return 0
}

# U1 (auditor GO 2026-11-21T10:23:55Z, design Rev 1 a12b90d1 + U1R-d..U1R-g): the published 0.3.86 updater unit sets NoNewPrivileges=yes with
# RestrictSUIDSGID=yes, and inside it root cannot change its uid by ANY tool (runuser rc 1, setpriv EPERM: the 11-20 row). The FIRST update
# to a new release runs the NEW installer under that OLD unit, so nothing in a unit file can help it. Rule: root TESTS first and switches
# user only when something is MISSING; every switch goes through as_user (the ONLY place); when no switch is possible root writes
# NOTHING in the user's tree, prints one closed MESHEMBED_UNITS line, and the install CONTINUES. The daemon creates what is deferred.
AS_USER_DEFERRED=77            # as_user's status for "no switch possible, nothing run" (a real command's rc is never 77 here)
_AS_USER_MODE=""               # cached per run for ONE user: runuser | setpriv | none
_AS_USER_FOR=""
as_user_probe() {              # as_user_probe <user>: FUNCTIONAL probe (U1R-e): `id -u` run as the user must print the user's uid
    local u="$1" want gid got
    _AS_USER_MODE=none; _AS_USER_FOR="$u"
    want="$(id -u "$u" 2>/dev/null)" || return 0
    gid="$(id -g "$u" 2>/dev/null)" || return 0
    got="$(runuser -u "$u" -- id -u 2>/dev/null)" || got=""
    if [ "$got" = "$want" ]; then _AS_USER_MODE=runuser; return 0; fi
    got="$(setpriv --reuid="$want" --regid="$gid" --init-groups -- id -u 2>/dev/null)" || got=""
    if [ "$got" = "$want" ]; then _AS_USER_MODE=setpriv; fi
    return 0
}
as_user() {                    # as_user <user> <command...>; returns the command's rc, or AS_USER_DEFERRED without running anything
    local u="$1" uid gid uh; shift
    if [ "$_AS_USER_FOR" != "$u" ] || [ -z "$_AS_USER_MODE" ]; then as_user_probe "$u"; fi
    # U1-b (auditor 10:49:41Z): the command runs under a FIXED environment in both modes. root's environment (an interactive `sudo bash
    # install.sh` may carry enrolment tokens or keys) would otherwise be readable by the node user from /proc/<pid>/environ.
    uh="$(getent passwd "$u" 2>/dev/null | cut -d: -f6)"; [ -n "$uh" ] || uh=/nonexistent
    case "$_AS_USER_MODE" in
        runuser) runuser -u "$u" -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 HOME="$uh" "$@" ;;
        setpriv) uid="$(id -u "$u")"; gid="$(id -g "$u")"
                 setpriv --reuid="$uid" --regid="$gid" --init-groups -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 HOME="$uh" "$@" ;;
        *) return "$AS_USER_DEFERRED" ;;
    esac
}

ensure_user_dir() {
    # ensure_user_dir <user> <dir> <mode>: the directory exists, is the user's, and has the mode; ROOT NEVER WRITES IN IT
    # IC3B-H1 (auditor 2026-11-13T17:23:11Z, HIGH, pre-existing since B3): root ran `install -d -m 0700 -o "$u" -g "$u" "$h/.meshembed"`
    # inside the daemon-owned home. GNU `install -d` FOLLOWS a symlink, so a daemon user who swapped .meshembed for a link to /etc, /root
    # or the root venv had root re-mode and chown the TARGET (daemon user -> root, on the next root installer run: every self-update).
    # The rule (F2's, applied here too): create and re-mode AS THE USER (runuser: it can only touch what it may touch anyway); root only
    # TESTS (-L, -d, owner). Returns 1, with a warning, for a symlink, a non-directory or a directory the user does not own.
    # U1: returns 3 (silently; the caller prints the closed line) when the dir/mode needs a user switch and none is possible.
    local u="$1" d="$2" m="$3" rc
    if [ -L "$d" ]; then warn "$d is a symlink: left as it is (remove it and re-run the installer)"; return 1; fi
    if [ ! -e "$d" ]; then
        rc=0; as_user "$u" mkdir -m "$m" -- "$d" 2>/dev/null || rc=$?
        [ "$rc" -ne "$AS_USER_DEFERRED" ] || return 3
        [ "$rc" -eq 0 ] || { warn "could not create $d as $u"; return 1; }
    fi
    if [ -L "$d" ] || [ ! -d "$d" ] || [ "$(stat -c %U -- "$d" 2>/dev/null)" != "$u" ]; then
        warn "$d is not a directory owned by $u: left as it is"; return 1
    fi
    if [ "$(stat -c %a -- "$d" 2>/dev/null)" != "${m#0}" ]; then           # stat prints 700 for 0700
        rc=0; as_user "$u" chmod "$m" -- "$d" 2>/dev/null || rc=$?                    # B3: only the daemon's user + root
        [ "$rc" -ne "$AS_USER_DEFERRED" ] || return 3
        [ "$rc" -eq 0 ] || { warn "could not set mode $m on $d as $u"; return 1; }
    fi
    return 0
}

install_updater_units() {
    local u="$1" h="$2" v="$3"
    [ "$(id -u)" -eq 0 ] || return 0
    [ -n "$u" ] && [ -n "$h" ] && [ -x "$v/bin/python" ] || { warn "updater units skipped (unit layout not recognised)"; units_note updater skipped:layout_not_recognised; return 0; }
    local _urc=0; ensure_user_dir "$u" "$h/.meshembed" 0700 || _urc=$?     # B3: only the daemon's user + root; created AS the user (IC3B-H1)
    if [ "$_urc" -eq 3 ]; then units_note updater deferred:state_dir; return 0; fi    # U1: no user switch possible; the daemon makes it
    [ "$_urc" -eq 0 ] || { units_note updater skipped:state_dir; return 0; }
    install -d -m 0755 -o root -g root /var/lib/meshembed-node-updater
    cat > /etc/systemd/system/meshembed-node-update.service << UNIT
[Unit]
Description=MeshEmbed node updater (privilege-separated: signed installer for a requested newer tag)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=3600
StartLimitBurst=6

[Service]
# ABRT-CORE (auditor 2026-11-03 13:04:26Z, A3): no core dumps from any MeshEmbed unit
LimitCORE=0
Type=oneshot
User=root
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
Environment=LANG=C.UTF-8
ExecStart=$v/bin/python -I -m meshembed_node.updater --request $h/.meshembed/update-request --owner $u --venv $v
TimeoutStartSec=900
PrivateTmp=yes
NoNewPrivileges=yes
RestrictSUIDSGID=yes
UNIT
    cat > /etc/systemd/system/meshembed-node-update.path << UNIT
[Unit]
Description=Watch the MeshEmbed daemon's update request

[Path]
# 0.3.87 U4 (PATH-TRIGGER, as the split launcher in 0.3.86): level-triggered. The daemon writes the request by tmp + rename, and a rename
# over an existing watched file raises no PathModified start on systemd 255 / Ubuntu 26.04; the updater now consumes the request by unlink,
# so PathExists= starts it whenever a request is present (and never when it is not).
PathExists=$h/.meshembed/update-request
Unit=meshembed-node-update.service

[Install]
WantedBy=multi-user.target
UNIT
    chmod 0644 /etc/systemd/system/meshembed-node-update.service /etc/systemd/system/meshembed-node-update.path
    # PATH-LIMIT heal timer (auditor 2026-11-03 13:38:41Z, HT-1..HT-4): a burst can trip a launcher service's start
    # limit, and the .path unit then stays failed (OTA would stop until a reboot). This root oneshot heals only FAILED
    # units from a fixed list, node-update.path at most once per hour, and stops (reported) after 3 heals in 24 h.
    # HT-5 (13:58:00Z): it runs the venv's python AS ROOT, so only from the root-owned /opt venv that the daemon user
    # cannot edit; anything else would hand root to the daemon user (N5).
    if ! _root_venv_ok "$v"; then
        warn "path heal timer skipped: $v is not the root-owned /opt/meshembed-node/.venv (a root unit never runs code the daemon user can edit)"
        systemctl daemon-reload
        systemctl enable --now meshembed-node-update.path >/dev/null 2>&1 && systemctl restart meshembed-node-update.path >/dev/null 2>&1 || true   # U4: an already-active path unit keeps its OLD directive until restarted (re-run on a member)
        if systemctl is-active meshembed-node-update.path >/dev/null 2>&1; then
            ok "updater installed: hardened node can self-update (meshembed-node-update.path)"; units_note updater installed_without_heal
        else
            warn "could not enable meshembed-node-update.path"; units_note updater skipped:enable_failed
        fi
        return 0
    fi
    install -d -m 0755 -o root -g root /var/lib/meshembed-path-heal
    cat > /etc/systemd/system/meshembed-path-heal.service << UNIT
[Unit]
Description=MeshEmbed .path self-heal (fixed list, failed units only)

[Service]
# ABRT-CORE (auditor 2026-11-03 13:04:26Z, A3): no core dumps from any MeshEmbed unit
LimitCORE=0
Type=oneshot
User=root
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
Environment=LANG=C.UTF-8
ExecStart=$v/bin/python -I -m meshembed_node.path_heal
TimeoutStartSec=120
PrivateTmp=yes
NoNewPrivileges=yes
RestrictSUIDSGID=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/meshembed-path-heal
IPAddressDeny=any
UNIT
    cat > /etc/systemd/system/meshembed-path-heal.timer << UNIT
[Unit]
Description=MeshEmbed .path self-heal, every 10 min

[Timer]
OnBootSec=5min
OnUnitActiveSec=10min
Unit=meshembed-path-heal.service

[Install]
WantedBy=timers.target
UNIT
    chmod 0644 /etc/systemd/system/meshembed-path-heal.service /etc/systemd/system/meshembed-path-heal.timer
    systemctl daemon-reload
    systemctl enable --now meshembed-path-heal.timer >/dev/null 2>&1 || warn "could not enable meshembed-path-heal.timer"
    systemctl enable --now meshembed-node-update.path >/dev/null 2>&1 && systemctl restart meshembed-node-update.path >/dev/null 2>&1 || true   # U4: an already-active path unit keeps its OLD directive until restarted (re-run on a member)
    if systemctl is-active meshembed-node-update.path >/dev/null 2>&1; then
        ok "updater installed: hardened node can self-update (meshembed-node-update.path)"; units_note updater installed
    else
        warn "could not enable meshembed-node-update.path"; units_note updater skipped:enable_failed
    fi
}

# The upgrade path knows only the existing unit: install the updater when THAT unit
# is hardened (non-root User= + ProtectSystem=strict).
install_updater_units_from_unit() {
    local l u h
    l="$(_node_unit_layout)"
    if [ -z "$l" ]; then units_note updater skipped:layout_not_recognised; return 0; fi
    u="${l%% *}"; h="${l#* }"
    install_updater_units "$u" "$h" "$(dirname "$(dirname "$VENV_PY")")"
}

# IOP-4 (IO-CAP proof 2026-11-01; auditor ruling 19:46:20Z): an upgrade-only run (every OTA: updater.py and the
# daemon's self-update both take it) refreshes the units this installer owns, with the same guards (the IOB-5 symlink
# refusal + warning, root-owned targets). Only units that already exist: a node never gains a feature it did not have.
# UNITS_REFRESH=1 makes the installers rewrite + daemon-reload + try-restart only (a stopped unit stays stopped).
_systemd_dir() {   # /etc/systemd/system; a test hook only under MESHEMBED_INSTALLER_TEST_MODE=1
    if [ "${MESHEMBED_INSTALLER_TEST_MODE:-}" = 1 ] && [ -n "${MESHEMBED_SYSTEMD_DIR_OVERRIDE:-}" ]; then
        printf '%s' "$MESHEMBED_SYSTEMD_DIR_OVERRIDE"; else printf '%s' /etc/systemd/system; fi
}
_node_unit_layout() {   # prints "user home" of a hardened meshembed-node.service, or nothing
    # IC-3b F1 (the 2026-11-13 IC-3 finding): read the MERGED unit, drop-ins included (systemctl show), not a grep of the one
    # main file, which skipped the refresh without a word when a line lived in a drop-in. Both the updater refresh and the
    # limits refresh use THIS reader, so they can never disagree. The tests' systemd-dir override keeps the file grep
    # (MESHEMBED_TEST_LAYOUT_SYSTEMCTL=1 forces the systemctl branch with a stubbed systemctl).
    local f u h ps
    f="$(_systemd_dir)/meshembed-node.service"
    [ -f "$f" ] || return 0
    if [ "${MESHEMBED_INSTALLER_TEST_MODE:-}" = 1 ] && [ "${MESHEMBED_TEST_LAYOUT_SYSTEMCTL:-0}" != 1 ]; then
        u=$(sed -n 's/^User=//p' "$f" | head -1)
        h=$(sed -n 's/^Environment=HOME=//p' "$f" | head -1)
        ps=$(grep -q '^ProtectSystem=strict' "$f" && echo strict || echo no)
    else
        u=$(systemctl show -p User --value meshembed-node.service 2>/dev/null || true)
        ps=$(systemctl show -p ProtectSystem --value meshembed-node.service 2>/dev/null || true)
        h=$(systemctl show -p Environment --value meshembed-node.service 2>/dev/null | tr ' ' '\n' | sed -n 's/^HOME=//p' | head -1 || true)   # || true: errexit + pipefail (OV-1)
    fi
    [ "$ps" = strict ] && [ -n "$u" ] && [ "$u" != root ] && [ -n "$h" ] || return 0
    printf '%s %s\n' "$u" "$h"
}
refresh_owned_units_from_unit() {
    local l u h v sd nidf=/etc/meshembed-node/node-id
    sd="$(_systemd_dir)"
    install_needrestart_rule     # the rule does not depend on the layout: before the early return below (auditor MAIN 04:00:46Z, 1a)
    if [ "${MESHEMBED_INSTALLER_TEST_MODE:-}" = 1 ] && [ -n "${MESHEMBED_NODE_ID_FILE_OVERRIDE:-}" ]; then nidf="$MESHEMBED_NODE_ID_FILE_OVERRIDE"; fi
    l="$(_node_unit_layout)"
    if [ -z "$l" ]; then units_note limits skipped:layout_not_recognised; return 0; fi
    u="${l%% *}"; h="${l#* }"; v="$(dirname "$(dirname "$VENV_PY")")"
    if [ -f "$sd/meshembed-limits-apply.service" ]; then
        UNITS_REFRESH=1 install_limits_units "$u" "$h" "$v"
    else
        # IOCAP-UPG (auditor 2026-11-08T18:57:48Z, IC-3): a node installed before IO-CAP never had the applier, and an
        # upgrade only refreshed what existed, so its owner's caps were never enforced. Install it now (enabled, like a
        # fresh root install), unless the opt-out was recorded (install_limits_units checks the marker).
        install_limits_units "$u" "$h" "$v"
    fi
    if [ -f "$sd/meshembed-serve-launch.service" ] && [ -s "$nidf" ]; then
        UNITS_REFRESH=1 MESHEMBED_ENABLE_SERVE=1 install_serve_units "$u" "$h" "$v" "$(head -1 "$nidf")"
    fi
}

# ── GPU detection (drives the [gpu] extra) ────────────────────────────────────
# Detecting the GPU is not enough: the torch BUILD must match the installed
# driver. The default (PyPI) torch is a CUDA-12 build and needs driver >= 525.
# On an older driver it installs fine, imports fine, and then reports
# `torch.cuda.is_available() == False` -- so the daemon silently falls back to
# CPU, the benchmark measures CPU speed, and max_chunks_auto is calibrated down.
# Entirely invisible unless someone reads the node's journal.
#
# Seen on prod: a Tesla M60 on driver 470 (CUDA 11.4) ran CPU-only for a week
# ("NVIDIA GPU detected (Tesla M60) but torch.cuda can't use it -- driver likely
# too old. Falling back to CPU."), capping that node at 2 chunks.
#
# So: read the driver version and pick the matching wheel index. CUDA 11.x has
# minor-version compatibility (any 11.x runtime works on driver >= 450.80.02),
# which is why cu118 is the right target for the 450-524 range.
CUDA_INDEX_URL=""          # empty = default PyPI (CUDA 12 build)
GPU_DRIVER_VER=""
if command -v nvidia-smi &>/dev/null; then
    GPU=$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1 || echo "NVIDIA")
    GPU_DRIVER_VER=$(nvidia-smi --query-gpu=driver_version --format=csv,noheader 2>/dev/null | head -1 | tr -d ' ')
    ok "NVIDIA GPU detected: $GPU (driver ${GPU_DRIVER_VER:-unknown})"
    INSTALL_EXTRAS="[gpu]"
    _drv_major="${GPU_DRIVER_VER%%.*}"
    if [ -n "$_drv_major" ] && [ "$_drv_major" -lt 525 ] 2>/dev/null; then
        CUDA_INDEX_URL="https://download.pytorch.org/whl/cu118"
        warn "  Driver ${GPU_DRIVER_VER} is older than 525: the default CUDA-12"
        warn "  torch cannot use this GPU and would silently run on CPU."
        warn "  Installing the CUDA 11.8 build instead."
    fi
else
    info "No NVIDIA GPU detected - CPU mode will be used"
    INSTALL_EXTRAS=""
fi

# ── Upgrade-vs-fresh-install detection ───────────────────────────────────────
# When the daemon's auto-update channel fires, _perform_self_update execs this
# script with the daemon's env (MESHEMBED_NODE_API_KEY + MESHEMBED_NODE_ID) but
# no INVITE. Detect that and short-circuit to "upgrade the existing venv, then
# exit" — skip the invite prompt, register, .env write, and unit reinstall.
EXISTING_ENV="$HOME/.meshembed/.env"
UPGRADE_ONLY=0
if [ -f "$EXISTING_ENV" ] && grep -q '^MESHEMBED_NODE_API_KEY=' "$EXISTING_ENV"; then
    UPGRADE_ONLY=1
elif [ -n "${MESHEMBED_NODE_API_KEY:-}" ] && [ -n "${MESHEMBED_NODE_ID:-}" ]; then
    UPGRADE_ONLY=1
elif command -v systemctl >/dev/null 2>&1 \
        && systemctl cat meshembed-node.service >/dev/null 2>&1; then
    info "Existing meshembed-node.service detected -- treating as upgrade."
    UPGRADE_ONLY=1
fi
# OLDVENV-1 F1: on a ROOT run, the venv the unit runs from NOW, read before anything rewrites the unit
PREV_VENV=""
RETIRED_VENV=""   # F4: set by retire_prev_venv on success, recorded by write_install_manifest
if [ "$(id -u)" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
    PREV_VENV="$(systemctl show -p ExecStart --value meshembed-node.service 2>/dev/null | grep -oE '/[^ ]*/\.venv' | head -1 || true)"
fi

# An explicit INVITE, or REENROLL=1, OVERRIDES all of the above.
#
# Passing an invite IS the instruction to enrol. The detection above used to win
# anyway, so an operator who had deleted a node from the dashboard and re-ran the
# documented one-liner WITH a fresh token got "UPGRADE-ONLY mode (no re-register)"
# and a node that silently kept its old identity -- which /get_job then
# auto-registered straight back, undoing the deletion within seconds.
#
# The auto-update path is unaffected: _perform_self_update execs this script with
# the daemon's env and deliberately NO invite, so it still takes the upgrade path.
if [ "$UPGRADE_ONLY" -eq 1 ] \
        && { [ -n "$INVITE_TOKEN" ] || [ "${REENROLL:-0}" = "1" ]; }; then
    if [ -n "$INVITE_TOKEN" ]; then
        info "INVITE supplied -- re-enrolling (overrides upgrade-only detection)."
    else
        info "REENROLL=1 -- forcing a clean re-enrollment."
    fi
    # Move the old credentials aside rather than deleting them: if registration
    # fails the operator still has the previous identity to fall back on, and a
    # node that has lost its key and gained nothing is worse than one that never
    # tried.
    if [ -f "$EXISTING_ENV" ]; then
        _bak="${EXISTING_ENV}.replaced-$(date +%Y%m%d-%H%M%S)"
        mv "$EXISTING_ENV" "$_bak"
        info "Previous credentials saved to $_bak"
    fi
    # These are exported into the auto-update path's environment; clear them or
    # Config() would pick the OLD identity back up after registration.
    unset MESHEMBED_NODE_API_KEY MESHEMBED_NODE_ID

    # STOP THE OLD DAEMON NOW, and remember where it lived.
    #
    # Re-enrolling replaces this box's identity. The already-running daemon still
    # holds the OLD credentials in memory, and the backend has just given its
    # node row away -- so every poll it makes from here is dead traffic against an
    # identity that no longer exists. Leaving it running is what produced two
    # hours of `get_job failed` on 2026-08-08.
    #
    # Capturing the old ExecStart matters because the daemon may live in a
    # DIFFERENT venv from the one we are about to create; without this the box
    # ends up with two installs and systemd pointing at the stale one.
    OLD_VENV=""
    if command -v systemctl >/dev/null 2>&1; then
        OLD_EXEC=$(systemctl show -p ExecStart --value meshembed-node.service 2>/dev/null || true)
        OLD_VENV=$(printf '%s' "$OLD_EXEC" | grep -oE '/[^ ]*/\.venv' | head -1 || true)
        info "Stopping the existing daemon before re-enrolling..."
        systemctl stop meshembed-node.service 2>/dev/null \
            || sudo -n systemctl stop meshembed-node.service 2>/dev/null \
            || info "  (could not stop it automatically -- it will unenroll itself on 401)"
    fi
    UPGRADE_ONLY=0
fi

# The serve launcher on an EXISTING node (W3b, 2026-11-02): a root re-run with MESHEMBED_ENABLE_SERVE=1 adds it on the
# upgrade path, keeping the node's id, key and pool. Refused HERE, before anything is changed, unless the daemon user
# passes SV-1. Never on the daemon's own self-update (MESHEMBED_PACKAGE_URL): the opt-in is the operator's root run.
if [ "$UPGRADE_ONLY" -eq 1 ] && [ "${MESHEMBED_ENABLE_SERVE:-0}" = "1" ] && [ -z "${MESHEMBED_PACKAGE_URL:-}" ]; then
    { [ "$(id -u)" -eq 0 ] && [ "$(uname -s)" = Linux ]; } \
        || fail "MESHEMBED_ENABLE_SERVE=1 on an existing node: Linux root runs only (sudo). Nothing was changed."
    _sv1="$(serve_user_refusal)"
    [ -z "$_sv1" ] || fail "MESHEMBED_ENABLE_SERVE=1 refused: $_sv1. The serve launcher runs only under the dedicated de-rooted node user. Nothing was changed."
fi

# The split launcher on an EXISTING node (SPLIT-UPGRADE, auditor option A 2026-11-16T11:37:21Z): until now install_split_units ran
# only on a fresh install, so an enrolled node had no route to it (the upgrade path exits before that section). Same shape as W3b:
# a root re-run with MESHEMBED_ENABLE_SPLIT=1 adds it on the upgrade path, keeping the node's id, key and pool; refused HERE, before
# anything is changed, unless the daemon user passes SV-1 (the launcher is the privilege separation: root re-verifies what the
# daemon writes, so a daemon that is root, unhardened or sudo-capable has nothing to be separated from). Never on the daemon's own
# self-update (MESHEMBED_PACKAGE_URL): the opt-in is the operator's root run.
if [ "$UPGRADE_ONLY" -eq 1 ] && [ "${MESHEMBED_ENABLE_SPLIT:-0}" = "1" ] && [ -z "${MESHEMBED_PACKAGE_URL:-}" ]; then
    { [ "$(id -u)" -eq 0 ] && [ "$(uname -s)" = Linux ]; } \
        || fail "MESHEMBED_ENABLE_SPLIT=1 on an existing node: Linux root runs only (sudo). Nothing was changed."
    _sp1="$(serve_user_refusal)"
    [ -z "$_sp1" ] || fail "MESHEMBED_ENABLE_SPLIT=1 refused: $_sp1. The split launcher runs only under the dedicated de-rooted node user. Nothing was changed."
fi

# ── Invite token ──────────────────────────────────────────────────────────────
if [ "$UPGRADE_ONLY" -eq 1 ]; then
    info "Existing enrollment detected -- running in UPGRADE-ONLY mode (no re-register)."
elif [ -z "$INVITE_TOKEN" ]; then
    if [ -t 0 ]; then
        echo ""
        read -rp "Invite token (get one from the operator dashboard): " INVITE_TOKEN
    else
        fail "Invite token required. Use: curl ... | INVITE='your_token' bash    or pass it as arg 1."
    fi
fi
if [ "$UPGRADE_ONLY" -ne 1 ]; then
    [ -n "$INVITE_TOKEN" ] || fail "Invite token required"
fi

# NOTE: this literal is only a fallback for a bare `curl | bash` install. Any
# OTA passes MESHEMBED_RELEASE_TAG explicitly (see worker._perform_self_update),
# because a stale literal here silently broke every self-update: the post-install
# guard below compared the freshly-installed version against THIS value.
RELEASE_TAG="${MESHEMBED_RELEASE_TAG:-v0.3.96}"
REPO="Clusterhive-io/meshembed-node-agent"
PACKAGE_URL="${MESHEMBED_PACKAGE_URL:-https://github.com/${REPO}/archive/refs/tags/${RELEASE_TAG}.tar.gz}"

# (defined here: the signature check below may need it before the venv step does)
# Pinned (auditor 2026-10-04): the uv installer is fetched by version, not "latest".
UV_INSTALLER_VERSION="0.11.19"
# uv goes to a FIXED path that the install manifest records, so maintenance never
# has to guess where it is (docs/DESIGN_NODE_MAINTENANCE_2026-10-14.md). An uv that
# is already on PATH is kept and recorded as found.
# uv is executable code fetched from outside: the release tarball is verified against
# a PINNED sha256 before anything in it runs, fail-closed (auditor 2026-10-14 22:00Z;
# replaces piping astral's install script into sh). Values from the 0.11.19 release's
# published .sha256 files, cross-checked by download on 189.
UV_FIXED_DIR="${MESHEMBED_UV_DIR:-$HOME/.meshembed/bin}"
uv_pinned_sha() {   # <target triple> -> sha256 of uv-<target>.tar.gz for UV_INSTALLER_VERSION
    case "$1" in
        x86_64-unknown-linux-gnu)  echo 7035608168e106375b36d0c818d537a889c51a8625fe7f8f7cad5e62b947c368 ;;
        aarch64-unknown-linux-gnu) echo 83b13ab184a45b7d9a3b0e4b10eaebd50ad41e66cb16dcce8e60aa7be13ae399 ;;
        *) echo "" ;;
    esac
}
ensure_uv() {
    export PATH="$UV_FIXED_DIR:$PATH"
    if command -v uv >/dev/null 2>&1; then return; fi
    local _t _want _tmp
    case "$(uname -m)" in
        x86_64)        _t="x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) _t="aarch64-unknown-linux-gnu" ;;
        *) fail "no pinned uv build for $(uname -m) -- install uv ${UV_INSTALLER_VERSION} yourself and re-run." ;;
    esac
    _want="$(uv_pinned_sha "$_t")"
    info "Installing uv ${UV_INSTALLER_VERSION} (${_t}, sha256-pinned) into ${UV_FIXED_DIR}..."
    _tmp="$(mktemp -d -t meshembed-uv.XXXXXX)"
    curl -LsSf -o "$_tmp/uv.tar.gz" \
        "https://github.com/astral-sh/uv/releases/download/${UV_INSTALLER_VERSION}/uv-${_t}.tar.gz" \
        || { rm -rf "$_tmp"; fail "uv download failed -- need network access to github.com."; }
    if [ "$(sha256sum "$_tmp/uv.tar.gz" | cut -d' ' -f1)" != "$_want" ]; then
        rm -rf "$_tmp"
        fail "uv ${UV_INSTALLER_VERSION} download does not match its pinned sha256 -- refusing to run it."
    fi
    tar -xzf "$_tmp/uv.tar.gz" -C "$_tmp" || { rm -rf "$_tmp"; fail "uv archive could not be unpacked."; }
    mkdir -p "$UV_FIXED_DIR"
    install -m 0755 "$_tmp/uv-${_t}/uv" "$_tmp/uv-${_t}/uvx" "$UV_FIXED_DIR/" \
        || { rm -rf "$_tmp"; fail "could not place uv in ${UV_FIXED_DIR}."; }
    rm -rf "$_tmp"
    command -v uv >/dev/null 2>&1 || fail "uv not on PATH after install."
}

# The interpreter of the process that launched this script. During a self-update that is
# the daemon (worker._perform_self_update runs `bash <installer>`), and its Python has
# `cryptography`: it is a node dependency, and the daemon has just verified this installer
# with it. Daemons before vN do not pass MESHEMBED_DAEMON_PYTHON, so this is how their
# update verifies with no user step (operator 2026-10-04). argv[0], not /proc/<pid>/exe:
# exe resolves a venv's python symlink to the base interpreter, which cannot see the venv.
_parent_python() {
    [ -n "${MESHEMBED_PACKAGE_URL:-}" ] || return 0
    local a0=""
    IFS= read -r -d '' a0 < "/proc/$PPID/cmdline" 2>/dev/null || true
    case "$a0" in /*) ;; *) return 0 ;; esac
    case "${a0##*/}" in python*) printf '%s' "$a0" ;; esac
}

# Releases from v0.3.66 on publish a signed SHA256SUMS that lists the tarball. For those, a
# missing SHA256SUMS or an unlisted tarball is an attack or an outage -- never a reason to
# install unverified code (auditor 2026-10-04: reachable on every self-update since the
# block runs there too). Only an explicitly older MESHEMBED_RELEASE_TAG keeps the old
# warn-and-continue behaviour. An unparseable tag counts as new (fails closed).
SUMS_REQUIRED_FROM="v0.3.66"
_tag_at_least() {  # _tag_at_least vA.B.C vX.Y.Z -> true when A.B.C >= X.Y.Z
    local IFS=. i p q
    local -a x y
    x=(${1#v}); y=(${2#v})
    for i in 0 1 2; do
        p="${x[$i]:-0}"; q="${y[$i]:-0}"
        case "$p$q" in ''|*[!0-9]*) return 0 ;; esac
        if [ "$((10#$p))" -gt "$((10#$q))" ]; then return 0; fi
        if [ "$((10#$p))" -lt "$((10#$q))" ]; then return 1; fi
    done
    return 0
}

# ── Verify release signature ────────────────────────────────────────────────
# This file had NO verification at all, while COUNTERMEASURES.md claimed it
# verified against a pinned key. OTA self-update IS strictly verified (see
# worker._perform_self_update); the FIRST install was not, on any platform.
#
# Fail-closed once published: a missing SHA256SUMS warns, a present-but-invalid
# one aborts. SHA256SUMS is not published yet (measured 404 at v0.3.49/v0.3.50),
# so making it mandatory today would break every install -- see
# docs/RELEASE_SIGNING_STATE.md for the required order.
# Pinned release keys, space-separated (H6 rotation 2026-10-05: a138d7d0cf3d361a = old, f36c830ffd678cf4 = new).
# The release keys (auditor 2026-10-23 18:39Z): MESHEMBED_RELEASE_PUBKEY_OVERRIDE is a TEST hook, honoured ONLY under
# MESHEMBED_INSTALLER_TEST_MODE=1 (the e2e harnesses); on a real install it is ignored (K-2: no trust-root hook in the
# default path).
if [ "${MESHEMBED_INSTALLER_TEST_MODE:-}" = 1 ] && [ -n "${MESHEMBED_RELEASE_PUBKEY_OVERRIDE:-}" ]; then
    RELEASE_PUBKEY_HEX="$MESHEMBED_RELEASE_PUBKEY_OVERRIDE"
    echo "[meshembed] TEST MODE: release key override in use (never on a real install)" >&2
else
    [ -z "${MESHEMBED_RELEASE_PUBKEY_OVERRIDE:-}" ] \
        || echo "[meshembed] MESHEMBED_RELEASE_PUBKEY_OVERRIDE ignored (honoured only with MESHEMBED_INSTALLER_TEST_MODE=1)" >&2
    RELEASE_PUBKEY_HEX="110ca603f1b4d850b5a956fbe34a9f4ba21e271afd10cb02baef6cf242236408 6c25a6c5349bf71046b575e75fabaa220ab3e67a0706963896093b0eef11b248"
fi
# SHA256SUMS lives in the tag's RELEASE ASSETS, not the tag's tree. It must
# hash the tag's own tarball, and a file inside the tree would change the very
# bytes it hashes -- circular, which is why it was never published while this
# URL pointed at the tree (docs/RELEASE_SIGNING_STATE.md). Assets are attached
# AFTER tagging, so no circularity; their mutability doesn't matter because
# trust comes from the ed25519 signature over SHA256SUMS, never from the URL.
# The tag-tree URL stays as a fallback for any tag that predates assets.
SUMS_ASSET_URL="https://github.com/${REPO}/releases/download/${RELEASE_TAG}/SHA256SUMS"
SUMS_URL="https://raw.githubusercontent.com/${REPO}/refs/tags/${RELEASE_TAG}/SHA256SUMS"
# Also during a SELF-UPDATE (auditor 2026-10-04): the daemon verifies this installer's own
# signature, but the code it then pip-installs was bound to SHA256SUMS only on a first
# install -- a self-update installed GitHub's archive unchecked. The block now runs on
# every install; a self-update verifies with the daemon's own interpreter, which has
# `cryptography` (a node dependency) -- see _VERIFY_PY below.
if [ -n "$RELEASE_PUBKEY_HEX" ]; then
    TMPSIG=$(mktemp -d)
    _SUMS_SRC=""
    if curl -fsSL "$SUMS_ASSET_URL" -o "$TMPSIG/SHA256SUMS" 2>/dev/null; then
        _SUMS_SRC="$SUMS_ASSET_URL"
    elif curl -fsSL "$SUMS_URL" -o "$TMPSIG/SHA256SUMS" 2>/dev/null; then
        _SUMS_SRC="$SUMS_URL"
    fi
    if [ -n "$_SUMS_SRC" ]; then
        curl -fsSL "${_SUMS_SRC}.sig" -o "$TMPSIG/SHA256SUMS.sig" \
            || fail "SHA256SUMS published but SHA256SUMS.sig missing -- refusing to install unverified code"
        # Which Python checks the signature is never the user's problem (operator
        # 2026-10-04: updates need zero user steps). In order: the one the daemon passes
        # (vN+), the one running the daemon that launched us (older daemons), a python3
        # that has `cryptography`. Failing all three, a throwaway venv inside $TMPSIG gets
        # `cryptography` as wheels only, in a bounded range: nothing is installed into the
        # system Python or the daemon's before the release is verified.
        _VERIFY_PY=""
        for _c in "${MESHEMBED_DAEMON_PYTHON:-}" "$(_parent_python)" "$(command -v python3 2>/dev/null || true)"; do
            if [ -n "$_c" ] && [ -x "$_c" ] && "$_c" -c 'import cryptography' >/dev/null 2>&1; then
                _VERIFY_PY="$_c"; break
            fi
        done
        if [ -z "$_VERIFY_PY" ]; then
            info "  no Python with 'cryptography' here -- preparing a throwaway one for the signature check"
            ensure_uv
            { uv venv -q "$TMPSIG/verify-venv" \
                && uv pip install -q --python "$TMPSIG/verify-venv/bin/python" --only-binary :all: "cryptography>=42,<47"; } >/dev/null 2>&1 \
                || fail "could not prepare 'cryptography' for the signature check -- refusing to install unverified code"
            _VERIFY_PY="$TMPSIG/verify-venv/bin/python"
        fi
        info "  verifying with $_VERIFY_PY"
        "$_VERIFY_PY" - "$TMPSIG/SHA256SUMS" "$TMPSIG/SHA256SUMS.sig" "$RELEASE_PUBKEY_HEX" <<'PYEOF' \
            || fail "release signature verification FAILED -- aborting install"
import sys, hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
sums, sig, pub_hex = sys.argv[1], sys.argv[2], sys.argv[3]
# SHA256SUMS.sig is the line sign-release.py writes (meshembed_node.release_verify):
# "meshembed-relsig-v1 <key_id> <signature hex>", key_id = sha256(pubkey)[:16]. Reading
# the file as a raw signature could never verify (found 2026-10-04: every installer check
# of a published SHA256SUMS failed since v0.3.66).
# Several pinned keys (H6 rotation, 2026-10-05): space- or comma-separated hex; the
# line's key_id picks which one must verify. An unknown key_id is refused.
pubs = [bytes.fromhex(h) for h in pub_hex.replace(",", " ").split()]
parts = open(sig).read().split()
match = [p for p in pubs if len(parts) == 3 and parts[1] == hashlib.sha256(p).hexdigest()[:16]]
if len(parts) != 3 or parts[0] != "meshembed-relsig-v1" or not match:
    print("INVALID: not a meshembed-relsig-v1 line for a pinned key", file=sys.stderr); sys.exit(1)
pub_raw = match[0]
try:
    Ed25519PublicKey.from_public_bytes(pub_raw).verify(bytes.fromhex(parts[2]), open(sums, "rb").read())
    print("ok")
except (InvalidSignature, ValueError):
    print("INVALID", file=sys.stderr); sys.exit(1)
PYEOF
        info "release signature valid"
        # Bind the pip TARBALL to the now-authenticated SHA256SUMS. Verifying
        # the SUMS signature only proves the LIST is genuine; the artifact we
        # actually install must match a hash IN it -- otherwise a
        # signature-verified installer script still `pip install`s an unchecked
        # archive (the gap this closes). Download it, compare its sha256 to the
        # entry for its archive name, install from the verified LOCAL copy. Not
        # listed -> warn and fall back to the URL install (graceful); listed but
        # MISMATCHED -> tampering -> abort. The tarball is GitHub's on-demand
        # source archive, so sign-release.py must hash the same bytes GitHub
        # serves for ${RELEASE_TAG} (see docs/RELEASE_SIGNING_STATE.md).
        # (bound on a self-update too -- see the block header)
        _TARBALL_NAME="${RELEASE_TAG}.tar.gz"
        _WANT_SHA=$(awk -v f="$_TARBALL_NAME" '$2==f {print $1}' "$TMPSIG/SHA256SUMS" | head -1)
        if [ -n "$_WANT_SHA" ]; then
            _VTMP=$(mktemp -d)
            # Prefer the tarball uploaded as a release ASSET: those bytes
            # are frozen at publish time, while GitHub's on-demand archive
            # can be re-generated with different compression years later --
            # which would turn this hash check into a spurious outage.
            # Fall back to the archive URL for tags without the asset; the
            # hash check below treats both identically.
            _TARBALL_ASSET_URL="https://github.com/${REPO}/releases/download/${RELEASE_TAG}/${_TARBALL_NAME}"
            curl -fsSL "$_TARBALL_ASSET_URL" -o "$_VTMP/$_TARBALL_NAME" 2>/dev/null \
                || curl -fsSL "$PACKAGE_URL" -o "$_VTMP/$_TARBALL_NAME" \
                || fail "could not download the release tarball to verify it"
            _GOT_SHA=$(sha256sum "$_VTMP/$_TARBALL_NAME" | awk '{print $1}')
            [ "$_GOT_SHA" = "$_WANT_SHA" ] \
                || fail "release TARBALL sha256 mismatch -- refusing to install tampered code (expected $_WANT_SHA, got $_GOT_SHA)"
            info "release tarball verified against SHA256SUMS"
            PACKAGE_URL="file://$_VTMP/$_TARBALL_NAME"
        elif _tag_at_least "$RELEASE_TAG" "$SUMS_REQUIRED_FROM"; then
            fail "SHA256SUMS for ${RELEASE_TAG} does not list ${_TARBALL_NAME} -- refusing to install unverified code"
        else
            info "SHA256SUMS does not list ${_TARBALL_NAME}; tarball hash NOT verified (pre-${SUMS_REQUIRED_FROM} tag)"
        fi
    elif _tag_at_least "$RELEASE_TAG" "$SUMS_REQUIRED_FROM"; then
        fail "SHA256SUMS for ${RELEASE_TAG} could not be fetched -- refusing to install unverified code"
    else
        info "release signature verification SKIPPED: no SHA256SUMS for ${RELEASE_TAG} (pre-${SUMS_REQUIRED_FROM} tag)"
        info "  (the installer script itself is still signature-verified on a self-update)"
    fi
    rm -rf "$TMPSIG"
fi

# Canonical venv location: /opt for root, ~/.meshembed for unprivileged.
if [ "$(id -u)" -eq 0 ]; then
    VENV_DIR="${MESHEMBED_VENV_DIR:-/opt/meshembed-node/.venv}"
    # UM-1 (2026-11-02, 187): the de-rooted daemon user must traverse the venv's parent; made here with an explicit
    # mode, so a root caller's restrictive umask (027/077) cannot leave it 0700 root (ExecStartPre 203). Only the
    # mode is explicit: the tree stays root-owned, readable, not writable by the daemon user.
    # UM-1a: install -d re-modes an EXISTING directory too, so only our own default parent or a new one is set; a
    # parent someone chose through MESHEMBED_VENV_DIR (it may be shared: /tmp would lose its sticky bit) is never
    # changed, only checked for o+x.
    _venv_parent="$(dirname "$VENV_DIR")"
    if [ ! -e "$_venv_parent" ] || [ "$_venv_parent" = /opt/meshembed-node ]; then
        install -d -m 0755 -o root -g root "$_venv_parent"
    elif [ "$(( 0$(stat -c %a "$_venv_parent" 2>/dev/null || echo 0) & 1 ))" -eq 0 ]; then
        fail "the venv parent $_venv_parent (MESHEMBED_VENV_DIR) is not traversable by other users, so the node's service user could not reach its venv. Not changing a directory this installer did not create: give it o+x, or choose another MESHEMBED_VENV_DIR."
    fi
else
    VENV_DIR="${MESHEMBED_VENV_DIR:-$HOME/.meshembed/.venv}"
fi

# The uv-managed interpreter MUST live BESIDE the venv, not under uv's default
# $HOME/.local/share/uv/python. For a ROOT install $HOME is /root, and the unit
# drops to the meshembed user with ProtectHome=true -- which masks /root, so the
# venv's bin/python (a symlink into /root) cannot be exec'd: status=203/EXEC, an
# endless crash-loop (the 2026-10-10 Helsinki incident, N-1736297). Pinning uv's
# python dir to the venv's parent puts the interpreter under /opt (root) or
# ~/.meshembed (unprivileged, no ProtectHome) -- exec-able under the SAME
# hardening, relocated NOT loosened. `uv venv --python <system-py>` is unaffected
# (it symlinks to /usr); this only redirects the uv-downloaded 3.12.
export UV_PYTHON_INSTALL_DIR="${MESHEMBED_UV_PYTHON_DIR:-$(dirname "$VENV_DIR")/uv-python}"


# ── Resolve the venv interpreter ──────────────────────────────────────────────
if [ "$UPGRADE_ONLY" -eq 1 ]; then
    # Install into the interpreter the daemon ACTUALLY runs from. This is the
    # crux of the 2026-06-16 "updates don't flow" incident: the unit's
    # ExecStart is often a console script (e.g. <venv>/bin/meshembed-node), not
    # `python -m`. The old resolver tried `<console-script> -c 'import sys'`
    # (which fails -- a console script can't run -c), then fell back to a
    # canonical venv path that didn't match, then to the SYSTEM python -- so the
    # upgrade landed in the wrong interpreter and the daemon kept running old
    # code from its venv. Now: if ExecStart's first token is itself a usable
    # Python, use it; otherwise treat it as a console script and use the sibling
    # `python`/`python3` in the SAME bin/ dir (the venv interpreter). System
    # python3 stays the last resort only.
    VENV_PY=""
    if command -v systemctl >/dev/null 2>&1; then
        UNIT_BIN=$(systemctl cat meshembed-node.service 2>/dev/null \
            | awk -F= '/^ExecStart=/{print $2}' | awk '{print $1}' | head -1)
        if [ -n "${UNIT_BIN:-}" ]; then
            if "$UNIT_BIN" -c 'import sys' >/dev/null 2>&1; then
                VENV_PY="$UNIT_BIN"                          # ExecStart is a python
            else
                # ExecStart is a console script -> the venv python is its sibling.
                _bindir=$(dirname "$UNIT_BIN")
                for _cand in python python3; do
                    if [ -x "$_bindir/$_cand" ] && "$_bindir/$_cand" -c 'import sys' >/dev/null 2>&1; then
                        VENV_PY="$_bindir/$_cand"; break
                    fi
                done
            fi
        fi
    fi
    [ -z "$VENV_PY" ] && [ -x "$VENV_DIR/bin/python" ] && VENV_PY="$VENV_DIR/bin/python"
    [ -z "$VENV_PY" ] && VENV_PY="$(command -v python3 || true)"
    [ -n "$VENV_PY" ] || fail "Upgrade mode but no existing interpreter found."
    info "Upgrade mode: target interpreter $VENV_PY (resolved from the systemd unit)"
else
    # Fresh install: choose the base Python (warn if one already exists), then
    # build the venv with uv (uv can base it on a system python OR download 3.12).
    SYS_PY="$(command -v python3 2>/dev/null || true)"
    CHOICE="${MESHEMBED_PYTHON:-}"   # uv | system | /path | (empty = auto)
    if [ -z "$CHOICE" ]; then
        if [ -n "$SYS_PY" ]; then
            SYMIN=$("$SYS_PY" -c 'import sys;print(sys.version_info.minor)' 2>/dev/null || echo 0)
            SYSVER=$("$SYS_PY" --version 2>&1 || echo "python3")
            echo ""
            warn "A Python distribution is already installed on this node: ${SYSVER} (${SYS_PY})."
            if [ "$SYMIN" -ge 10 ] && [ "$SYMIN" -le 12 ]; then
                info "  It is compatible. You can KEEP it, or have the installer provision a"
                info "  clean, pinned Python 3.12 (isolated in a venv -- more reproducible)."
                DEFAULT="system"
            else
                warn "  It is NOT compatible: MeshEmbed needs Python 3.10-3.12 (torch/numpy have"
                warn "  no wheels on 3.13+). Recommended: provision a clean Python 3.12."
                DEFAULT="uv"
            fi
            if [ -t 0 ]; then
                read -rp "  Provision a fresh Python 3.12 [uv] or keep the existing one [system]? [${DEFAULT}]: " CHOICE
                CHOICE="${CHOICE:-$DEFAULT}"
            else
                CHOICE="$DEFAULT"
                info "  Non-interactive: choosing '${DEFAULT}'. Override with MESHEMBED_PYTHON=uv|system."
            fi
        else
            info "No system Python found -- provisioning a clean Python 3.12 via uv."
            CHOICE="uv"
        fi
    fi

    case "$CHOICE" in
        system) BASE_PY="$SYS_PY"; [ -n "$BASE_PY" ] || fail "MESHEMBED_PYTHON=system but no python3 found." ;;
        uv)     BASE_PY="3.12" ;;
        /*)     BASE_PY="$CHOICE" ;;
        *)      BASE_PY="3.12" ;;
    esac

    ensure_uv
    # RE-1 (2026-11-02): a re-enrolment into the SAME path (an invite on a host whose node already lives in
    # $VENV_DIR, e.g. a root node re-enrolled as root) found the venv there; "uv venv" refused it, the run failed
    # AFTER the old daemon had been stopped, and the node stayed down. A usable 3.10-3.12 venv is reused (the package
    # is installed into it below, as on an upgrade); anything else at that path is refused, never removed.
    # RE1-a (auditor 2026-11-02 16:34:32Z): as ROOT, never execute an interpreter from a tree another user could have
    # written (the PART75 class). The venv's parent and every entry in it must be root-owned, and nothing in it
    # group/other-writable (symlinks are exempt from the mode test, as every symlink reads 0777, not from the owner test).
    # One named exemption: uv's own "$VENV_DIR/.lock" (uv creates it 0666; it is a lock file, never executed; made
    # 0644 after the uv steps since RE-1, so the exemption is for venvs made before that).
    # RE1-b: the PARENT must not be group/other-writable either: another user could swap the venv directory between
    # this check and the run.
    if [ "$(id -u)" -eq 0 ] && [ -e "$VENV_DIR" ]; then
        [ "$(stat -c %u "$(dirname "$VENV_DIR")")" = 0 ] \
            && [ -z "$(find "$(dirname "$VENV_DIR")" -maxdepth 0 -perm /022)" ] \
            && [ -z "$(find "$VENV_DIR" ! -path "$VENV_DIR/.lock" \( ! -user 0 -o \( ! -type l -perm /022 \) \) -print -quit 2>/dev/null)" ] \
            || fail "${VENV_DIR} is not a root-owned virtualenv (an owner, or a group/other-writable file, in it): move it aside, then re-run. Nothing was run from it or removed."
    fi
    if [ -x "$VENV_DIR/bin/python" ] \
            && "$VENV_DIR/bin/python" -c 'import sys; sys.exit(0 if (3, 10) <= sys.version_info[:2] <= (3, 12) else 1)' 2>/dev/null; then
        info "Reusing the existing virtualenv at ${VENV_DIR} (a re-enrolment into the same path)"
    else
        [ ! -e "$VENV_DIR" ] \
            || fail "${VENV_DIR} exists but is not a usable Python 3.10-3.12 virtualenv. Move it aside, then re-run. Nothing was removed."
        info "Creating virtualenv at ${VENV_DIR} (base: ${BASE_PY})..."
        mkdir -p "$(dirname "$VENV_DIR")"
        uv venv --seed --python "$BASE_PY" "$VENV_DIR" \
            || fail "venv creation failed (base=${BASE_PY}). Try MESHEMBED_PYTHON=uv."
    fi
    VENV_PY="$VENV_DIR/bin/python"
fi

# ── Install the package into the venv ─────────────────────────────────────────
ensure_uv   # no-op if already present; needed for `uv pip` below

# Always maintainable: pip in the node's interpreter as the fallback tool (a uv venv
# has none unless seeded; the Z400 fix of 2026-10-14 met "No module named pip").
if ! "$VENV_PY" -m pip --version >/dev/null 2>&1; then
    if "$VENV_PY" -m ensurepip --upgrade >/dev/null 2>&1; then
        ok "pip seeded into ${VENV_PY} (maintenance fallback)"
    else
        warn "could not seed pip into ${VENV_PY} (no ensurepip in this Python) -- maintenance uses uv"
    fi
fi
info "Installing meshembed-node from ${RELEASE_TAG}..."

# CPU-only nodes: install the CPU PyTorch wheel (~200 MB) from PyTorch's CPU
# index FIRST, so the default install doesn't drag in the CUDA build (~2.5 GB
# of nvidia-* libs) that fills small cloud disks and is useless without a GPU.
# Done only on fresh CPU installs; GPU nodes (and upgrades) keep their torch.
if [ "$UPGRADE_ONLY" -ne 1 ] && [ -z "$INSTALL_EXTRAS" ]; then
    info "  CPU mode: installing CPU-only PyTorch (small download)..."
    # torch ONLY — never torchvision. MeshEmbed does text embeddings; torchvision
    # is unused, and a torchvision resolved from PyPI's default index against this
    # CPU-index torch crashes transformers with `operator torchvision::nms does
    # not exist`, silently disabling embedding (the node then reports 0 models
    # and the scheduler routes it no work).
    uv pip install --python "$VENV_PY" torch \
        --index-url https://download.pytorch.org/whl/cpu \
        || fail "CPU PyTorch install failed -- see output above."
fi

# GPU node on a pre-525 driver: install the CUDA 11.8 torch BEFORE the package,
# so the dependency resolution below leaves it in place (--upgrade-package keeps
# an already-installed torch) instead of pulling the unusable CUDA-12 default.
# torch ONLY, never torchvision -- a mismatched torchvision breaks transformers
# and the node reports 0 models.
if [ "$UPGRADE_ONLY" -ne 1 ] && [ -n "$CUDA_INDEX_URL" ]; then
    info "  GPU mode: installing CUDA 11.8 PyTorch for driver ${GPU_DRIVER_VER}..."
    uv pip install --python "$VENV_PY" torch \
        --index-url "$CUDA_INDEX_URL" \
        || fail "CUDA 11.8 PyTorch install failed -- see output above."
fi

info "  Installing the agent + remaining deps; first run takes 2-5 min."
# --upgrade-package (not bare --upgrade) so an already-installed torch (e.g. the
# CPU build above) is left in place rather than re-resolved to the CUDA wheel.
# --break-system-packages: nodes installed by older installers run off the
# SYSTEM python (unit ExecStart=/usr/bin/python3), which modern Debian/Ubuntu
# mark "externally managed" (PEP 668) -- uv then refuses to install and the
# whole upgrade fails (the confirmed root cause of the stuck-OTA incident). The
# flag lets uv install into that interpreter (matching how the node was first
# set up); it's a harmless no-op on the venv path used by fresh installs.
uv pip install --python "$VENV_PY" --break-system-packages --upgrade-package meshembed-node \
    "meshembed-node${INSTALL_EXTRAS} @ ${PACKAGE_URL}" \
    || fail "package install failed -- see output above."

# ── Optional: batch LLM inference runtime (docs/LLM_BATCH_PHASE1.md) ──────────
# OFF by default and installed only when the operator asks for it with
# MESHEMBED_ENABLE_LLM=1. Two reasons it is a choice rather than a default:
#
#   1. A Python wheel is EXECUTABLE CODE. Model weights are data, and a node
#      only ever runs bytes matching a SHA-256 in its signed catalogue. The
#      invariant that made us choose GGUF over torch + trust_remote_code is
#      that no third-party code executes on an operator's machine, so pulling
#      a wheel is a decision the operator makes, in the signed installer,
#      rather than something the daemon does to them at runtime.
#   2. Most nodes will never serve generation, and a node without the runtime
#      simply advertises no LLM models -- the scheduler then never routes
#      generation to it. Absence is safe, not broken.
#
# Prebuilt py3-none wheels exist for linux/macos/windows on the project's own
# index (NOT on PyPI, which is why --only-binary against PyPI alone finds
# nothing). Measured: 14s, no compiler, no cmake.
# Pinned: the fleet's LLM canaries carry answers generated on this exact
# runtime version (docs/LLM_DETERMINISM.md). A node on a different point
# release could produce a different token and be scored for it.
# CPU-feature guard (docs/DESIGN_CPU_FEATURE_GUARD_2026-10-14.md): the x86 runtime
# needs AVX2/FMA/F16C. On a CPU without them its import dies with SIGILL -- the Z400
# crash-looped 12,172 times and lost embeddings too. Such a node never gets the
# runtime, loses it if a previous install put it there, and remembers the decision.
_llm_cpu_missing() {   # prints the missing features (x86 only); empty = fine or unknown
    case "$(uname -m)" in x86_64|i?86) ;; *) return 0 ;; esac
    local _f
    _f=" $(grep -m1 '^flags' "${MESHEMBED_TEST_CPUINFO:-/proc/cpuinfo}" 2>/dev/null | cut -d: -f2) "
    [ "$_f" = "  " ] && return 0
    for _x in avx2 fma f16c; do
        case "$_f" in *" $_x "*) ;; *) printf '%s ' "$_x" ;; esac
    done
}
_node_home() {   # the daemon's HOME: the unit's Environment=HOME= on root installs
    local _h=""
    command -v systemctl >/dev/null 2>&1 \
        && _h=$(systemctl cat meshembed-node.service 2>/dev/null | sed -n 's/^Environment=HOME=//p' | head -1)
    echo "${_h:-$HOME}"
}
# Install manifest (docs/DESIGN_NODE_MAINTENANCE_2026-10-14.md): where the node's
# Python and package tools are, what got installed and why not. Owner-only, no
# secrets; `meshembed-node maintenance` and the poll read it as a HINT.
write_install_manifest() {   # <config dir> <owner on root installs, or ""> <kind>
    local _dir="$1" _own="$2" _kind="$3"
    [ -d "$_dir" ] || return 0
    # U1R-d (auditor 10:23:55Z): this was a FIFTH site. install_manifest.write ran AS ROOT inside the user's tree (it follows a symlink at
    # install.json.tmp: write_text + chmod) and the chown below follows install.json. Now, when the dir is a service user's, the module runs
    # AS that user (so nothing root-owned is written there and no chown is needed); no switch possible = defer, the update goes on.
    local _mrc=0 _uvp; _uvp="$(command -v uv 2>/dev/null || true)"
    if [ "$EUID" -eq 0 ] && [ -n "$_own" ]; then
        as_user "$_own" "$VENV_PY" -I -m meshembed_node.install_manifest --dir "$_dir" --kind "$_kind" \
            --tag "$RELEASE_TAG" --base "${CHOICE:-existing}" --llm-build "${_LLM_IDX:-}" \
            --llm-skipped "$LLM_SKIPPED" --uv "$_uvp" --retired "${RETIRED_VENV:-}" >/dev/null 2>&1 || _mrc=$?
        if [ "$_mrc" -eq "$AS_USER_DEFERRED" ]; then units_note manifest deferred:install_manifest; return 0; fi
        [ "$_mrc" -eq 0 ] || { warn "could not write the install manifest in ${_dir}"; return 0; }
        ok "install manifest: ${_dir}/install.json"; return 0
    fi
    "$VENV_PY" -I -m meshembed_node.install_manifest --dir "$_dir" --kind "$_kind" \
        --tag "$RELEASE_TAG" --base "${CHOICE:-existing}" --llm-build "${_LLM_IDX:-}" \
        --llm-skipped "$LLM_SKIPPED" --uv "$_uvp" --retired "${RETIRED_VENV:-}" >/dev/null 2>&1 \
        || { warn "could not write the install manifest in ${_dir}"; return 0; }
    ok "install manifest: ${_dir}/install.json"
}
LLM_SKIPPED=""
LLM_CPU_MISSING="$(_llm_cpu_missing)"
if [ -n "$LLM_CPU_MISSING" ]; then
    LLM_SKIPPED="cpu_unsupported:$(echo $LLM_CPU_MISSING | tr ' ' ',')"
    if [ "${MESHEMBED_ENABLE_LLM:-0}" = "1" ]; then
        warn "This CPU lacks ${LLM_CPU_MISSING}-- it cannot run the inference runtime. Embeddings only."
    fi
    MESHEMBED_ENABLE_LLM=0
    if "$VENV_PY" -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('llama_cpp') else 1)" 2>/dev/null; then
        uv pip uninstall --python "$VENV_PY" --break-system-packages llama-cpp-python >/dev/null 2>&1 \
            && ok "removed the inference runtime: this CPU cannot run it (it crashed the daemon)" \
            || warn "could not remove llama-cpp-python from ${VENV_PY}"
    fi
    _nenv="$(_node_home)/.meshembed/.env"
    if [ -f "$_nenv" ] && grep -q '^MESHEMBED_ENABLE_LLM=' "$_nenv"; then
        sed -i 's/^MESHEMBED_ENABLE_LLM=.*/MESHEMBED_ENABLE_LLM=0/' "$_nenv" 2>/dev/null || true
    fi
fi

# IH-4 (RT-HASH, auditor 2026-11-07T07:15:37Z; design docs/DESIGN_IH4_RUNTIME_HASH_PINNING_2026-11-07.md): the
# runtime is EXECUTABLE CODE, so every byte of it is pinned here, in the signed installer: one row per (variant,
# platform), fetched by its upstream URL and installed only when its sha256 matches; the two packages it adds (jinja2,
# diskcache) pinned the same way from PyPI only. No extra index, no fall-through, no resolver fetch (--no-deps). The
# same table is in install.ps1 and install-mac.sh (a test compares them). No row for this machine = no runtime.
LLM_PIN_URL="https://github.com/abetlen/llama-cpp-python/releases/download"
_llm_pin() {   # $1 = variant, $2 = machine -> "<url> <sha256>", or nothing when this pair is not pinned
    case "$1/$2" in
        cpu/x86_64)    echo "${LLM_PIN_URL}/v0.3.35/llama_cpp_python-0.3.35-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl d172f3d3c8cdd194c3c47c71cb077ed6e61354a2d0f939ceeac0c8fd29999596" ;;
        cpu/aarch64)   echo "${LLM_PIN_URL}/v0.3.35/llama_cpp_python-0.3.35-py3-none-manylinux2014_aarch64.manylinux_2_17_aarch64.whl b5a4abd4d1d506d6f06b997c21d0532670a3f5350c9e6cfb3e54c33bf1322584" ;;
        cu121/x86_64)  echo "${LLM_PIN_URL}/v0.3.35-cu121/llama_cpp_python-0.3.35-py3-none-manylinux_2_35_x86_64.whl 42dbf9adfde6bca98741980788035446fd5540747b86f5c42b9b810a52113a5d" ;;
        cu124/x86_64)  echo "${LLM_PIN_URL}/v0.3.35-cu124/llama_cpp_python-0.3.35-py3-none-manylinux_2_35_x86_64.whl 62fc788a4ecee5a579f40708ccfe0c4d566dd5c9959497bdc0544dbba94d82aa" ;;
    esac
}
LLM_DEP_PINS="jinja2==3.1.6 --hash=sha256:85ece4451f492d0c13c5dd7c13a64681a86afae63a5f347908daf103ce6d2f67
diskcache==5.6.3 --hash=sha256:5e31b2d5fbad117cc363ebaf6b689474db18a1f6438bc82358b024abd4c2ca19"
_llm_install_pinned() {   # $1 = variant. 0 = installed, 1 = the install failed, 2 = no pin for this machine
    local _pin _req _rc
    _pin=$(_llm_pin "$1" "$(uname -m)")
    [ -n "$_pin" ] || return 2
    _req=$(mktemp -d) || return 1
    printf '%s\n' "llama-cpp-python @ ${_pin% *} --hash=sha256:${_pin#* }" "$LLM_DEP_PINS" > "$_req/runtime.txt"
    # IH4-2: a reinstall / OTA reuses the venv, which may hold an OLD unhashed install: force the replacement
    uv pip install --python "$VENV_PY" --break-system-packages --require-hashes --no-deps --only-binary :all: \
        --reinstall-package llama-cpp-python --reinstall-package jinja2 --reinstall-package diskcache \
        --index-url https://pypi.org/simple -r "$_req/runtime.txt"
    _rc=$?
    rm -rf "$_req"
    [ "$_rc" = 0 ] || return 1
}

# RUNTIME HOLD (auditor 2026-11-08T19:07:51Z, RH-1..RH-4): a node whose runtime has no pinned build for its driver
# (gpu-ubuntu: M60, driver 470, no CUDA-11 row) would have its CUDA runtime swapped for the pinned CPU one by the
# IH4-UPG replacement below on every upgrade / OTA. The operator can HOLD it, per node, by a root act only:
#  RH-1 the marker counts only as /etc/meshembed-node/llm-runtime-hold, a regular file owned by uid 0, not group /
#       world writable; anything else = no hold. Written only by a root run with MESHEMBED_LLM_RUNTIME_HOLD=1 and no
#       MESHEMBED_PACKAGE_URL (never the OTA path; the root updater's environment is built from nothing), or by hand.
#       MESHEMBED_LLM_RUNTIME_HOLD=0 (root) removes it.
#  RH-2 a held runtime is recorded as llm_skipped=runtime_held_unverified (install.json -> the poll's hw.install).
#  RH-3 it applies ONLY to the replace-only path with a runtime present; the opt-in (MESHEMBED_ENABLE_LLM=1) replaces.
#  RH-4 an operator-accepted residual per node, until a pinned build for that driver has its per-build GO.
_llm_hold_file() {
    if [ "${MESHEMBED_INSTALLER_TEST_MODE:-}" = 1 ] && [ -n "${MESHEMBED_LLM_HOLD_FILE_OVERRIDE:-}" ]; then
        printf '%s' "$MESHEMBED_LLM_HOLD_FILE_OVERRIDE"; else printf '%s' /etc/meshembed-node/llm-runtime-hold; fi
}
_llm_hold_valid() {   # 0 = a valid hold (RH-1); prints its one-line reason
    local f want=0 m
    f="$(_llm_hold_file)"
    if [ "${MESHEMBED_INSTALLER_TEST_MODE:-}" = 1 ] && [ -n "${MESHEMBED_TEST_ROOT_UID:-}" ]; then want="$MESHEMBED_TEST_ROOT_UID"; fi
    [ -f "$f" ] && [ ! -L "$f" ] || return 1
    [ "$(stat -c %u "$f" 2>/dev/null)" = "$want" ] || { warn "  runtime hold IGNORED: $f is not owned by root"; return 1; }
    m="$(stat -c %a "$f" 2>/dev/null)"
    case "$m" in *[2367]?|*[2367]) warn "  runtime hold IGNORED: $f is group / world writable ($m)"; return 1 ;; esac
    head -n 1 "$f" 2>/dev/null | tr -cd '[:print:]' | cut -c1-160
    return 0
}
if [ -n "${MESHEMBED_LLM_RUNTIME_HOLD:-}" ]; then
    if [ "$EUID" -ne 0 ] || [ -n "${MESHEMBED_PACKAGE_URL:-}" ]; then
        warn "  MESHEMBED_LLM_RUNTIME_HOLD is honoured only on a root run by hand (not an update); ignored."
    elif [ "$MESHEMBED_LLM_RUNTIME_HOLD" = 1 ]; then
        _hf="$(_llm_hold_file)"
        install -d -m 0755 "$(dirname "$_hf")"
        printf '%s operator hold: %s\n' "$(date -u +%FT%TZ)" "${MESHEMBED_LLM_RUNTIME_HOLD_REASON:-no pinned runtime build for this driver}" \
            | tr -cd '[:print:]\n' > "$_hf.tmp.$$" && chmod 0644 "$_hf.tmp.$$" && mv -f "$_hf.tmp.$$" "$_hf" \
            && info "  runtime hold recorded in $_hf" || warn "  could not record the runtime hold"
    elif [ "$MESHEMBED_LLM_RUNTIME_HOLD" = 0 ]; then
        rm -f "$(_llm_hold_file)" && info "  runtime hold removed"
    fi
fi

# IH4-UPG (auditor 2026-11-08T17:07:54Z, MEDIUM): a runtime already in this venv (an earlier opt-in, maybe an older
# installer's unhashed one) is replaced by the pinned one on EVERY install / upgrade, flag or not; if that cannot be
# verified it is removed (llm_skipped=runtime_unverified). The node's opt-in setting is not changed by this.
_LLM_ON="${MESHEMBED_ENABLE_LLM:-0}"; _LLM_REPLACE_ONLY=0
if [ "$_LLM_ON" != "1" ] && "$VENV_PY" -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('llama_cpp') else 1)" 2>/dev/null; then
    if _hold_reason="$(_llm_hold_valid)"; then
        warn "  An inference runtime from an earlier install is HELD by the operator (not verified, not replaced): ${_hold_reason}"
        LLM_SKIPPED="runtime_held_unverified"
    else
        info "  An inference runtime from an earlier install is in this venv: replacing it with the hash-pinned one (or removing it)."
        _LLM_ON=1; _LLM_REPLACE_ONLY=1
    fi
fi
if [ "$_LLM_ON" = "1" ]; then
    # Which build of the runtime. CUDA needs a driver new enough for the CUDA
    # the wheel was built against (cu124: >= 550, cu121: >= 525); anything
    # older -- or no card -- gets the CPU build. Prebuilt wheels exist for
    # cu121/cu124 on Linux x86_64 only; nothing for CUDA 11, so a card on
    # driver 470 stays CPU. MESHEMBED_LLM_BACKEND=cpu|cuda|auto overrides.
    _LLM_IDX="cpu"
    _BACKEND="${MESHEMBED_LLM_BACKEND:-auto}"
    if [ "$_BACKEND" != "cpu" ] && command -v nvidia-smi >/dev/null 2>&1; then
        _DRV=$(nvidia-smi --query-gpu=driver_version --format=csv,noheader 2>/dev/null | head -1 | cut -d. -f1)
        case "$(uname -m)" in x86_64) _ARCH_OK=1 ;; *) _ARCH_OK=0 ;; esac
        if [ "$_ARCH_OK" = 1 ] && [ -n "$_DRV" ] && [ "$_DRV" -ge 550 ] 2>/dev/null; then _LLM_IDX="cu124"
        elif [ "$_ARCH_OK" = 1 ] && [ -n "$_DRV" ] && [ "$_DRV" -ge 525 ] 2>/dev/null; then _LLM_IDX="cu121"
        else info "  NVIDIA driver ${_DRV:-unknown} is below what the CUDA wheels need (525) -- CPU runtime."; fi
    fi
    info "  Installing the batch-inference runtime (operator opted in): ${_LLM_IDX} build, pinned by sha256."
    _llm_install_pinned "$_LLM_IDX" && _LLM_RC=0 || _LLM_RC=$?   # &&/||: set -e must not abort here
    if [ "$_LLM_RC" = 1 ] && [ "$_LLM_IDX" != "cpu" ]; then
        warn "  ${_LLM_IDX} runtime install failed -- falling back to the CPU build."
        _llm_install_pinned cpu && _LLM_RC=0 || _LLM_RC=$?
    fi
    case "$_LLM_RC" in
        1) warn "llama-cpp-python install failed -- the node will serve embeddings only." ;;
        2) warn "no pinned inference runtime for this machine ($(uname -m)) -- the node will serve embeddings only." ;;
    esac
    # IH4-2: on a reused venv an OLD unhashed runtime may still be there: anything but a verified install removes it
    if [ "$_LLM_RC" != 0 ]; then
        uv pip uninstall --python "$VENV_PY" --break-system-packages llama-cpp-python >/dev/null 2>&1 || true
    fi
    # IH4-1: the closure is CHECKED, not assumed: the pinned set is installed --no-deps, so the base venv must
    # already hold what it needs (numpy, typing-extensions, MarkupSafe). A failed check removes the runtime.
    if [ "$_LLM_RC" = 0 ] && ! uv pip check --python "$VENV_PY" >/dev/null 2>&1; then
        warn "the inference runtime's dependencies are incomplete -- removing it; the node will serve embeddings only."
        uv pip uninstall --python "$VENV_PY" --break-system-packages llama-cpp-python >/dev/null 2>&1 || true
        _LLM_RC=3
    fi
    # The manifest says WHY there is no runtime when the install did not land.
    if ! "$VENV_PY" -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('llama_cpp') else 1)" 2>/dev/null; then
        case "$_LLM_RC" in
            2) LLM_SKIPPED="runtime_unpinned_platform" ;;
            3) LLM_SKIPPED="runtime_deps_missing" ;;
            *) LLM_SKIPPED="runtime_install_failed" ;;
        esac
        [ "$_LLM_REPLACE_ONLY" = 1 ] && LLM_SKIPPED="runtime_unverified"
        _LLM_IDX=""
    fi
fi

# Belt-and-suspenders: a torchvision left by a pre-0.3.28 install (or dragged in
# transitively) is the #1 cause of `torchvision::nms` import crashes that make
# the encoder report zero models. We never use it, so remove it if present.
uv pip uninstall --python "$VENV_PY" torchvision >/dev/null 2>&1 || true

# RE-1 .lock finding (auditor 2026-11-02 16:49:00Z): uv creates the venv's lock file 0666, so on a ROOT install any
# local user could hold it and block a later uv step. After the last uv step it is root's only.
_venv_lock="$(dirname "$(dirname "$VENV_PY")")/.lock"
if [ "$(id -u)" -eq 0 ] && [ -f "$_venv_lock" ] && [ ! -L "$_venv_lock" ]; then
    chmod 0644 "$_venv_lock"
fi

# ── GUARD: confirm the upgrade landed in the interpreter the daemon RUNS ───────
# Prevents the entire class of "installed but daemon still runs old code" bug
# (2026-06-16 incident): if VENV_PY was mis-resolved to a different interpreter
# than the unit's, the daemon would silently keep the old version forever. We
# assert the resolved interpreter now reports the target version and FAIL LOUDLY
# otherwise, so a wrong-target install can never pass silently again.
_WANT="${RELEASE_TAG#v}"
_GOT=$("$VENV_PY" -c 'import importlib.metadata as m; print(m.version("meshembed-node"))' 2>/dev/null || echo "")
if [ -z "$_GOT" ]; then
    fail "post-install check: meshembed-node not importable from $VENV_PY after install."
fi
if [ -n "$_WANT" ] && [ "$_GOT" != "$_WANT" ]; then
    fail "post-install check: $VENV_PY reports meshembed-node $_GOT, expected $_WANT. The upgrade did not land in the daemon's interpreter -- not restarting."
fi
ok "meshembed-node $_GOT installed + verified in the daemon's interpreter (${VENV_PY})"

# ── D-4 / PB-V (v0.3.80): the INSTALLED package must be able to START ─────────
# v0.3.79 passed every check here and could not start on Windows (an import on the start path). The self-check imports
# every module and evaluates the start guards with the daemon's own interpreter, isolated (-I): no network, no key, no
# file, no thread. A failure stops the install HERE: nothing is registered and the daemon is not (re)started on it.
_SC=$("$VENV_PY" -I -m meshembed_node selfcheck 2>&1 | tail -n 1) \
    || fail "post-install selfcheck: ${_SC:-no output} -- the installed node cannot start; not restarting it."
ok "$_SC"

# IOP-UPG-1 (2026-11-02): defined ABOVE the top-level upgrade-only block below, which calls them through
# refresh_owned_units_from_unit and ends with exit 0; defined below it they would not exist there (rc 127 under
# set -e: the next OTA would abort on every node with the limits or serve units).
# IO-CAP IOB-5 (auditor 2026-10-31 19:12Z): a request file the daemon writes and a root unit reads is made AS the
# daemon user, never by root through a path the user controls ("install ... /dev/null <file>" as root would follow a
# symlink left there and truncate + chown its target). A symlink is left alone; a path swapped to one after this
# check can only reach a file the user can already write.
make_user_request_file() {
    local u="$1" f="$2" d
    d="$(dirname "$f")"
    # IC-3b F2 (auditor D1, 2026-11-13): ROOT NEVER creates, chowns or chmods anything inside the node user's tree. The directory and
    # the file are created AS THE USER (ensure_user_dir, then a runuser write); root only tests. The old version created the file but
    # never its directory, so a missing <home>/.meshembed made the limits applier skip with a warning the root updater threw away.
    # U1R-a: TEST FIRST. A request file that is already a regular file owned by the user, mode 600, one link: nothing is done, no switch.
    local rc set
    if [ -L "$f" ]; then warn "$f is a symlink: left as it is (remove it and re-run the installer)"; return 0; fi
    if [ -e "$f" ] && [ ! -f "$f" ]; then warn "$f is not a regular file: left as it is"; return 0; fi   # a FIFO would block the user's write
    if [ -f "$f" ] && [ "$(stat -c '%U %a %h' -- "$f" 2>/dev/null)" = "$u 600 1" ]; then return 0; fi
    rc=0; ensure_user_dir "$u" "$d" 0700 || rc=$?
    if [ "$rc" -eq 3 ]; then units_note updater deferred:state_dir; return 0; fi
    [ "$rc" -eq 0 ] || return 0
    rc=0; as_user "$u" sh -c 'umask 077; : >> "$1" && chmod 0600 "$1"' sh "$f" 2>/dev/null || rc=$?
    if [ "$rc" -eq "$AS_USER_DEFERRED" ]; then
        case "$(basename "$f")" in limits-request) set=limits;; serve-request) set=serve;; *) set=request;; esac
        units_note "$set" deferred:request_file; return 0
    fi
    [ "$rc" -eq 0 ] || warn "could not create $f as $u"
}

# SU-1 (auditor 2026-11-16T11:40:59Z): the opt-in lines (MESHEMBED_ENABLE_SPLIT / MESHEMBED_SERVE / MESHEMBED_AGENT_HOST) were appended to the
# node user's .env AS ROOT. On an upgrade the de-rooted daemon user has owned $h/.meshembed for days: a symlink planted at it or at .env made
# root append a fixed line into any file. Now: refuse unless $h/.meshembed is a real directory and .env a real file, neither a symlink, both
# owned by $u; and the append is done AS $u (runuser, like make_user_request_file), so even a swap between the check and the write can only
# write what the node user could write anyway. The existing-line test is read the same way. Returns 1 (and warns) when it writes nothing.
append_node_env_flag() {
    local u="$1" h="$2" key="$3" d f
    d="$h/.meshembed"; f="$h/.meshembed/.env"
    if [ -L "$d" ] || [ ! -d "$d" ] || [ "$(stat -c %U "$d" 2>/dev/null)" != "$u" ] \
            || [ -L "$f" ] || [ ! -f "$f" ] || [ "$(stat -c %U "$f" 2>/dev/null)" != "$u" ]; then
        warn "$key NOT written: $d and $f must be a real directory and file owned by $u (no symlinks)"
        return 1
    fi
    # U1R-a / auditor Q-1: TEST FIRST with a bounded no-follow read (python -I, dirfd of the checked dir, openat O_NOFOLLOW|O_NONBLOCK, fstat
    # regular + owner + one link, at most 64 KiB, exit code only, nothing printed). 0 = the line is there: write nothing, no switch.
    # 1 = absent: the as_user append below (its own grep -q stays, so a wrong "absent" is today's behaviour). 2 = refused: write nothing.
    local rc=0 set
    "${VENV_PY:-/usr/bin/python3}" -I -c '
import os, stat, sys
d, key, uid = sys.argv[1], sys.argv[2], int(sys.argv[3])
try:
    dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    if os.fstat(dfd).st_uid != uid:
        sys.exit(2)
    fd = os.open(".env", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1:
        sys.exit(2)
    data = os.read(fd, 65536)
except OSError:
    sys.exit(2)
sys.exit(0 if any(l.startswith(key.encode() + b"=") for l in data.splitlines()) else 1)
' "$d" "$key" "$(id -u "$u")" 2>/dev/null || rc=$?
    if [ "$rc" -eq 0 ]; then return 0; fi
    if [ "$rc" -ne 1 ]; then warn "$key NOT written: $f could not be read safely (no-follow, regular, owned by $u, one link)"; return 1; fi
    rc=0; as_user "$u" sh -c 'grep -q "^$1=" "$2" 2>/dev/null || printf "%s=1\n" "$1" >> "$2"' sh "$key" "$f" || rc=$?
    if [ "$rc" -eq "$AS_USER_DEFERRED" ]; then
        case "$key" in MESHEMBED_SERVE) set=serve;; MESHEMBED_ENABLE_SPLIT) set=split;; MESHEMBED_AGENT_HOST) set=agent;; *) set=env;; esac
        units_note "$set" deferred:env_opt_in; return 0
    fi
    [ "$rc" -eq 0 ] || { warn "$key could not be written to $f as $u"; return 1; }
}

# ── M2 #5a: privilege-separated split launcher (opt-in, Linux, root installs only) ──
# The daemon can only WRITE a signed plan to $h/.meshembed/split-request; this root oneshot
# re-verifies it with root-owned code, a ROOT-owned nonce store and the ROOT-owned node id
# below, and (re)starts the mesh-di stage (docs/DESIGN_DI_CHAIN_FORMATION.md, build #5 plan).
# Needs the mesh-di kit (ops/di/mesh-di-enrol.sh) for the stage itself; without it the
# launcher reports not-ready and the node never advertises split.
install_split_units() {
    local u="$1" h="$2" v="$3" nid="$4"
    [ "${MESHEMBED_ENABLE_SPLIT:-0}" = "1" ] || return 0
    [ "$(id -u)" -eq 0 ] && [ "$(uname -s)" = Linux ] || { warn "split launcher: Linux root installs only"; return 0; }
    [ -n "$u" ] && [ -n "$h" ] && [ -x "$v/bin/python" ] && [ -n "$nid" ] || { warn "split launcher skipped (layout not recognised)"; return 0; }
    install -d -m 0755 -o root -g root /etc/meshembed-node /var/lib/meshembed-split-launch
    # overlay automation: the node's WireGuard key pair is generated by the launcher (root) here
    install -d -m 0700 -o root -g root /etc/meshembed-node/wg
    command -v wg >/dev/null 2>&1 && command -v nft >/dev/null 2>&1 \
        || warn "split launcher: wireguard-tools / nftables missing -- the node reports not-ready (wireguard_unavailable)"
    printf '%s\n' "$nid" > /etc/meshembed-node/node-id
    chown root:root /etc/meshembed-node/node-id; chmod 0644 /etc/meshembed-node/node-id
    append_node_env_flag "$u" "$h" MESHEMBED_ENABLE_SPLIT
    cat > /etc/systemd/system/meshembed-split-launch.service << UNIT
[Unit]
Description=MeshEmbed split launcher (privilege-separated: re-verifies a signed plan, starts the mesh-di stage)
# PATH-LIMIT (auditor 2026-11-03 12:55:28Z (b)): 20/600 s let a relay burst trip the limit and kill the .path unit for
# good (bed, both nodes); each pass is idempotent and bounded (TimeoutStartSec), so a generous burst, never no limit
StartLimitIntervalSec=60
StartLimitBurst=60

[Service]
# ABRT-CORE (auditor 2026-11-03 13:04:26Z, A3): no core dumps from any MeshEmbed unit
LimitCORE=0
Type=oneshot
User=root
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
Environment=LANG=C.UTF-8
ExecStart=$v/bin/python -I -m meshembed_node.split_launch --request $h/.meshembed/split-request --revoke $h/.meshembed/split-revoke --owner $u
TimeoutStartSec=600
PrivateTmp=yes
NoNewPrivileges=yes
RestrictSUIDSGID=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/meshembed-split-launch -/var/lib/mesh-di-stage /etc/meshembed-node/wg -/etc/mesh-di -/etc/systemd/system/meshembed-di-stage.service.d -/etc/systemd/system/meshembed-di-coordinator.service.d -/etc/systemd/system/meshembed-di-engine.service.d -/etc/systemd/system/meshembed-di-serve-probe.service.d -/etc/systemd/system/meshembed-di-serve-coord.service.d $h/.meshembed
UNIT
    cat > /etc/systemd/system/meshembed-split-launch.path << UNIT
[Unit]
Description=Watch the MeshEmbed daemon's split-plan request

[Path]
# PATH-TRIGGER (0.3.86): level-triggered. A rename over an existing watched file raises no PathModified start on systemd 255 /
# 26.04 (host tests T1 yes / T2 no, 2026-11-19), so the launcher CONSUMES both files by unlink and the daemon creates the name only
# when it is absent (tmp + rename): PathExists= starts the launcher whenever a request or a revocation is present.
PathExists=$h/.meshembed/split-request
PathExists=$h/.meshembed/split-revoke
Unit=meshembed-split-launch.service

[Install]
WantedBy=multi-user.target
UNIT
    # PATH-TRIGGER (0.3.86; probes #2/#3 on 2026-11-19: the .path unit did not start the launcher for a request the daemon wrote,
    # only the 5-min timer did, after the daemon's wait was over). Same safety net as the serve launcher (F-3, E3a-1): a request
    # written while a pass runs, or a watch that misses a change, raises no new start, so a pass every 30 s after the last one ends
    # (a no-op when nothing waits) also tears down an expired plan's meshdi0 + nft table. The daemon waits 90 s for the launcher.
    cat > /etc/systemd/system/meshembed-split-launch.timer << UNIT
[Unit]
Description=MeshEmbed split launcher safety net and housekeeping (a request the .path unit missed; tear down an expired plan's overlay)

[Timer]
OnBootSec=60s
OnUnitInactiveSec=30s
AccuracySec=1s
Unit=meshembed-split-launch.service

[Install]
WantedBy=timers.target
UNIT
    chmod 0644 /etc/systemd/system/meshembed-split-launch.service /etc/systemd/system/meshembed-split-launch.path \
        /etc/systemd/system/meshembed-split-launch.timer
    systemctl daemon-reload
    systemctl enable --now meshembed-split-launch.timer >/dev/null 2>&1 || warn "could not enable meshembed-split-launch.timer"
    systemctl restart meshembed-split-launch.timer >/dev/null 2>&1 || true   # an already-active timer keeps its OLD schedule until restarted (re-run on a member)
    systemctl enable --now meshembed-split-launch.path >/dev/null 2>&1 \
        && systemctl restart meshembed-split-launch.path >/dev/null 2>&1 \
        && systemctl start meshembed-split-launch.service >/dev/null 2>&1 \
        && ok "split launcher installed (meshembed-split-launch.path); readiness in /var/lib/meshembed-split-launch/ready.json" \
        || warn "could not enable meshembed-split-launch.path"
}

# ── S-D: the serve launcher (opt-in: MESHEMBED_ENABLE_SERVE=1, Linux root installs only) ──
# docs/DESIGN_S_D_NODE_SERVE_DUTY_2026-10-27.md (auditor design GO 2026-10-27 19:53Z, SD-a..SD-e). Like the split
# launcher: the daemon only WRITES a request ($h/.meshembed/serve-request); this root oneshot re-verifies the signed
# serve plan and starts or stops meshembed-serve. The serve units themselves and their runtime (/srv/mesh-di) come
# with the mesh-di kit (per-host GO); without them the launcher's starts fail and the node never reports ready.
# SD-e: drop-ins bind the serve units to this daemon (BindsTo: the pause tool, an exit or a crash stops serving) and
# refuse to start them while the pause marker exists.
# IOP-4b (auditor 2026-11-01 19:54:48Z): every unit file the limits / serve installers own is written atomically
# (a temp file in the target directory, then rename), and NEVER through a symlink: a symlinked target or directory,
# or a directory not owned by root, is refused with a warning (also to the journal) and the old file is left as it
# is; the install goes on. Test hook (MESHEMBED_INSTALLER_TEST_MODE=1 only): the owner uid that counts as root.
_write_unit_atomic() {
    local f="$1" d tmp want=0
    if [ "${MESHEMBED_INSTALLER_TEST_MODE:-}" = 1 ] && [ -n "${MESHEMBED_TEST_ROOT_UID:-}" ]; then want="$MESHEMBED_TEST_ROOT_UID"; fi
    d="$(dirname "$f")"
    if [ -L "$f" ] || [ -L "$d" ] || [ ! -d "$d" ] || [ "$(stat -c %u "$d" 2>/dev/null)" != "$want" ]; then
        cat > /dev/null
        warn "refused to write $f (a symlinked or non-root target): left as it is"
        logger -t meshembed-install "refused to write $f (a symlinked or non-root target)" 2>/dev/null || true
        return 0
    fi
    tmp="$(mktemp "$d/.$(basename "$f").XXXXXX" 2>/dev/null)" || { cat > /dev/null; warn "could not write $f"; return 0; }
    if cat > "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$f"; then return 0; fi
    rm -f -- "$tmp"
    warn "could not write $f: left as it is"
    return 0
}

install_serve_units() {
    local u="$1" h="$2" v="$3" nid="$4" d
    [ "${MESHEMBED_ENABLE_SERVE:-0}" = "1" ] || return 0
    [ "$(id -u)" -eq 0 ] && [ "$(uname -s)" = Linux ] || { warn "serve launcher: Linux root installs only"; return 0; }
    printf '%s' "$u" | grep -qE '^[a-z_][a-z0-9_-]{0,31}$' || { warn "serve launcher skipped (service user not recognised)"; return 0; }
    [ -n "$h" ] && [ -x "$v/bin/python" ] && [ -n "$nid" ] || { warn "serve launcher skipped (layout not recognised)"; return 0; }
    # U1 (auditor Q-2): the serve-launch units list the request file in ReadWritePaths (no "-"): on a REFRESH, if it is not a regular file
    # and cannot be made now (deferred: no user switch on the old updater unit), KEEP the old units (the same guard as the limits applier).
    if [ "${UNITS_REFRESH:-0}" = 1 ]; then
        make_user_request_file "$u" "$h/.meshembed/serve-request"
        if [ -L "$h/.meshembed/serve-request" ] || [ ! -f "$h/.meshembed/serve-request" ]; then
            warn "serve launcher refresh skipped (no regular request file at $h/.meshembed/serve-request)"
            units_note serve skipped:no_request_file; return 0
        fi
    fi
    getent group mesh-serve >/dev/null || groupadd --system mesh-serve || { warn "serve launcher: no mesh-serve group"; return 0; }
    getent passwd mesh-serve >/dev/null || useradd --system --gid mesh-serve --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin mesh-serve || { warn "serve launcher: no mesh-serve user"; return 0; }
    usermod -a -G mesh-serve "$u" || { warn "serve launcher: could not add $u to mesh-serve (socket access)"; return 0; }
    install -d -m 0755 -o root -g root /etc/meshembed-node /var/lib/meshembed-serve-launch /srv/mesh-di/models
    printf '%s\n' "$nid" > /etc/meshembed-node/node-id
    chown root:root /etc/meshembed-node/node-id; chmod 0644 /etc/meshembed-node/node-id
    for d in meshembed-serve meshembed-serve-nodraft; do
        install -d -m 0755 -o root -g root "/etc/systemd/system/$d.service.d"
        _write_unit_atomic "/etc/systemd/system/$d.service.d/10-node.conf" << 'UNIT'
# S-D SD-e (auditor 2026-10-27 19:56Z): serving lives and dies with the node daemon, and never starts while paused.
[Unit]
BindsTo=meshembed-node.service
After=meshembed-node.service
ConditionPathExists=!/etc/meshembed-node/paused
# ABRT-CORE (auditor 2026-11-03 13:04:26Z, A3): a llama-server core would hold hidden states and prompt text
[Service]
LimitCORE=0
UNIT
        chmod 0644 "/etc/systemd/system/$d.service.d/10-node.conf"
    done
    # SD-c: fixed argv, no shell, no EnvironmentFile; SD-a: systemd's start limit on top of the launcher's own 60 s.
    # F-3: the 30 s safety-net timer alone starts it 10 times per 300 s, so the burst leaves room for the path
    # triggers on top; a tripped limit would refuse every start, a STOP included.
    _write_unit_atomic /etc/systemd/system/meshembed-serve-launch.service << UNIT
[Unit]
Description=MeshEmbed serve launcher (privilege-separated: re-verifies a signed serve plan, starts or stops meshembed-serve)
StartLimitIntervalSec=300
StartLimitBurst=30

[Service]
# ABRT-CORE (auditor 2026-11-03 13:04:26Z, A3): no core dumps from any MeshEmbed unit
LimitCORE=0
Type=oneshot
User=root
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
Environment=LANG=C.UTF-8
# systemd makes these folders itself, before the launcher starts (LIMITS-DIR-MISSING, systemd's own options)
StateDirectory=meshembed-serve-launch
ConfigurationDirectory=systemd/system/meshembed-serve.service.d systemd/system/meshembed-serve-nodraft.service.d
ExecStart=$v/bin/python -I -m meshembed_node.serve_launch --request $h/.meshembed/serve-request --owner $u
TimeoutStartSec=900
PrivateTmp=yes
NoNewPrivileges=yes
RestrictSUIDSGID=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/meshembed-serve-launch /srv/mesh-di/models -/etc/mesh-di /etc/systemd/system/meshembed-serve.service.d /etc/systemd/system/meshembed-serve-nodraft.service.d $h/.meshembed/serve-request
ReadOnlyPaths=$h/.meshembed/serve-models
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
UNIT
    _write_unit_atomic /etc/systemd/system/meshembed-serve-launch.path << UNIT
[Unit]
Description=Watch the MeshEmbed daemon's serve request

[Path]
PathModified=$h/.meshembed/serve-request
Unit=meshembed-serve-launch.service

[Install]
WantedBy=multi-user.target
UNIT
    # F-3 (E3a-1 finding 2026-10-28): a request written while the launcher runs raises no new PathModified start, so
    # the launcher loops until the request is empty AND this timer re-runs it every 30 s (a no-op when nothing waits)
    _write_unit_atomic /etc/systemd/system/meshembed-serve-launch.timer << UNIT
[Unit]
Description=Re-check the MeshEmbed daemon's serve request (safety net for a request written during a launcher run)

[Timer]
OnBootSec=60s
OnUnitInactiveSec=30s
Unit=meshembed-serve-launch.service

[Install]
WantedBy=timers.target
UNIT
    chmod 0644 /etc/systemd/system/meshembed-serve-launch.service /etc/systemd/system/meshembed-serve-launch.path \
        /etc/systemd/system/meshembed-serve-launch.timer
    make_user_request_file "$u" "$h/.meshembed/serve-request"
    append_node_env_flag "$u" "$h" MESHEMBED_SERVE
    systemctl daemon-reload
    if [ "${UNITS_REFRESH:-0}" = 1 ]; then                   # IOP-4 (upgrade-only): never start a stopped unit
        systemctl try-restart meshembed-serve-launch.path meshembed-serve-launch.timer >/dev/null 2>&1 || true
        ok "serve launcher units refreshed (upgrade)"
        return 0
    fi
    systemctl enable --now meshembed-serve-launch.path >/dev/null 2>&1 \
        && ok "serve launcher installed (meshembed-serve-launch.path); the serve units come with the mesh-di kit" \
        || warn "could not enable meshembed-serve-launch.path"
    systemctl enable --now meshembed-serve-launch.timer >/dev/null 2>&1 \
        || warn "could not enable meshembed-serve-launch.timer"
}

# The same launcher on the UPGRADE path (W3b): the daemon user, home and node id come from the existing unit and .env.
# SV-1 was checked before anything changed (above); checked again here, since this runs as root.
install_serve_units_from_unit() {
    [ "${MESHEMBED_ENABLE_SERVE:-0}" = "1" ] || return 0
    local u h nid why
    why="$(serve_user_refusal)"
    [ -z "$why" ] || { warn "serve launcher NOT installed: $why"; return 0; }
    u="$(serve_unit_val User)"
    h="$(serve_unit_val Environment | tr ' ' '\n' | sed -n 's/^HOME=//p' | head -1)"
    nid=$(sed -n 's/^MESHEMBED_NODE_ID=//p' "$h/.meshembed/.env" 2>/dev/null | head -1)
    [ -n "$h" ] && [ -n "$nid" ] || { warn "serve launcher NOT installed (unit layout not recognised)"; return 0; }
    install_serve_units "$u" "$h" "$(dirname "$(dirname "$VENV_PY")")" "$nid"
}

# The same for the SPLIT launcher on the UPGRADE path: the daemon user, home and node id come from the existing unit and .env.
# SV-1 was checked before anything changed (above); checked again here, since this runs as root. install_split_units appends
# MESHEMBED_ENABLE_SPLIT=1 to the daemon's .env; the restart that follows on this path makes the daemon read it.
install_split_units_from_unit() {
    [ "${MESHEMBED_ENABLE_SPLIT:-0}" = "1" ] || return 0
    local u h nid why
    why="$(serve_user_refusal)"
    [ -z "$why" ] || { warn "split launcher NOT installed: $why"; return 0; }
    u="$(serve_unit_val User)"
    h="$(serve_unit_val Environment | tr ' ' '\n' | sed -n 's/^HOME=//p' | head -1)"
    nid=$(sed -n 's/^MESHEMBED_NODE_ID=//p' "$h/.meshembed/.env" 2>/dev/null | head -1)
    [ -n "$h" ] && [ -n "$nid" ] || { warn "split launcher NOT installed (unit layout not recognised)"; return 0; }
    install_split_units "$u" "$h" "$(dirname "$(dirname "$VENV_PY")")" "$nid"
}

# ── IO-CAP: the root limits applier (Linux root installs; MESHEMBED_ENABLE_LIMITS=0 skips it) ──
# The daemon only WRITES the effective disk/memory/CPU caps to $h/.meshembed/limits-request; this root oneshot
# re-validates them against compiled-in floors and writes ONE drop-in, 99-limits.conf, per managed unit, then the
# same values with set-property --runtime (docs/DESIGN_IO_CAP_2026-10-31.md, auditor IC-1..IC-5, IOA-1..IOA-6). A
# second path unit re-applies (--reconcile) whenever any drop-in of those units changes, so a later tighter source
# is honoured at once (N3). Without it the daemon reports every IO cap as "applier_not_installed", never in force.
_limits_disabled_marker() {   # IOCAP-UPG: where a root opt-out of the limits applier is recorded
    if [ "${MESHEMBED_INSTALLER_TEST_MODE:-}" = 1 ] && [ -n "${MESHEMBED_LIMITS_MARKER_OVERRIDE:-}" ]; then
        printf '%s' "$MESHEMBED_LIMITS_MARKER_OVERRIDE"; else printf '%s' /etc/meshembed-node/limits-disabled; fi
}
# NEEDRESTART-RULE (auditor MAIN 03:42:26Z; the rule of developer's draft, sum d6963490717b): the system's own tool must not
# restart our units by itself (the node restarts itself, #705; the chat runs with it; the split units end with their plan).
# Root only; only where needrestart's folder exists; the file is checked with perl before it takes the place; mode 0644.
install_needrestart_rule() {
    # test mode may point the folder and the temporary file elsewhere (the tests run as a user, not root)
    if [ "${MESHEMBED_INSTALLER_TEST_MODE:-}" != 1 ]; then [ "$(id -u)" -eq 0 ] || return 0; fi
    local dir=/etc/needrestart/conf.d tmp=/etc/needrestart/.90-meshembed.conf.new
    if [ "${MESHEMBED_INSTALLER_TEST_MODE:-}" = 1 ]; then
        dir="${MESHEMBED_NEEDRESTART_DIR:-$dir}"; tmp="${MESHEMBED_NEEDRESTART_TMP:-$tmp}"
    fi
    if [ ! -d "$dir" ]; then units_note needrestart_rule no_folder; return 0; fi
    # every failure ends in the tagged line, never in the installer's exit (set -e): the write sits inside the test
    if { cat > "$tmp" <<'NRRULE'
# MeshEmbed: the node restarts itself (#705), the chat runs with it, and the split units end with their plan (six hours at most).
$nrconf{override_rc}{qr(^meshembed-(node|serve|serve-nodraft|di-serve-coord|di-serve-probe|di-engine|di-stage)\.service$)} = 0;
1;
NRRULE
       } 2>/dev/null && perl -c "$tmp" >/dev/null 2>&1 && chmod 0644 "$tmp" && mv -f "$tmp" "$dir/90-meshembed.conf"; then
        units_note needrestart_rule written
    else
        rm -f "$tmp" 2>/dev/null || true
        units_note needrestart_rule failed
        warn "needrestart rule not installed (the file could not be written or did not pass perl -c)"
    fi
}

install_limits_units() {
    local u="$1" h="$2" v="$3" d mk
    [ "$(id -u)" -eq 0 ] && [ "$(uname -s)" = Linux ] || return 0
    # IOCAP-UPG (auditor 2026-11-08T18:57:48Z): an opt-out (MESHEMBED_ENABLE_LIMITS=0) is RECORDED, so a later upgrade,
    # which now installs the applier where it is absent, honours it; an explicit MESHEMBED_ENABLE_LIMITS=1 opts back in.
    mk="$(_limits_disabled_marker)"
    if [ "${MESHEMBED_ENABLE_LIMITS:-1}" != "1" ]; then
        install -d -m 0755 "$(dirname "$mk")" && install -m 0644 /dev/null "$mk" \
            && info "limits applier not installed (MESHEMBED_ENABLE_LIMITS=0, recorded in $mk)" \
            || warn "limits applier not installed; could not record the opt-out in $mk"
        units_note limits opted_out
        return 0
    fi
    if [ -e "$mk" ]; then
        if [ "${MESHEMBED_ENABLE_LIMITS+set}" = set ]; then rm -f "$mk"
        else info "limits applier not installed (opted out earlier: $mk)"; units_note limits skipped:opted_out_earlier; return 0; fi
    fi
    printf '%s' "$u" | grep -qE '^[a-z_][a-z0-9_-]{0,31}$' || { warn "limits applier skipped (service user not recognised)"; units_note limits skipped:user_not_recognised; return 0; }
    [ -n "$h" ] && [ -x "$v/bin/python" ] || { warn "limits applier skipped (layout not recognised)"; units_note limits skipped:layout_not_recognised; return 0; }
    # IO-N1: both units list the request file in ReadWritePaths (no "-"); without it they fail at namespace setup and
    # every serve start is refused. So no file = no applier units (a warning), never units that cannot start.
    make_user_request_file "$u" "$h/.meshembed/limits-request"
    if [ -L "$h/.meshembed/limits-request" ] || [ ! -f "$h/.meshembed/limits-request" ]; then
        warn "limits applier skipped (no regular request file at $h/.meshembed/limits-request)"
        units_note limits skipped:no_request_file; return 0
    fi
    install -d -m 0755 -o root -g root /etc/meshembed-node /var/lib/meshembed-limits-apply
    for d in meshembed-node meshembed-serve meshembed-serve-nodraft; do
        install -d -m 0755 -o root -g root "/etc/systemd/system/$d.service.d"
    done
    local rw="/var/lib/meshembed-limits-apply /etc/systemd/system/meshembed-node.service.d /etc/systemd/system/meshembed-serve.service.d /etc/systemd/system/meshembed-serve-nodraft.service.d $h/.meshembed/limits-request"
    local mode extra
    for mode in apply reconcile; do
    extra=""
    if [ "$mode" = reconcile ]; then extra=" --reconcile"; fi
    _write_unit_atomic "/etc/systemd/system/meshembed-limits-$mode.service" << UNIT
[Unit]
Description=MeshEmbed limits applier, $mode (privilege-separated: re-validates the daemon's caps, writes 99-limits.conf)
StartLimitIntervalSec=300
StartLimitBurst=30

[Service]
Type=oneshot
# ABRT-CORE (auditor 2026-11-03 13:04:26Z, A3): no core dumps from any MeshEmbed unit
LimitCORE=0
User=root
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
Environment=LANG=C.UTF-8
# systemd makes these folders itself, before the applier starts (LIMITS-DIR-MISSING, systemd's own options)
StateDirectory=meshembed-limits-apply
ConfigurationDirectory=systemd/system/meshembed-node.service.d systemd/system/meshembed-serve.service.d systemd/system/meshembed-serve-nodraft.service.d
ExecStart=$v/bin/python -I -m meshembed_node.limits_apply --request $h/.meshembed/limits-request --owner $u$extra
TimeoutStartSec=120
PrivateTmp=yes
NoNewPrivileges=yes
RestrictSUIDSGID=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=$rw
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
UNIT
    done
    _write_unit_atomic /etc/systemd/system/meshembed-limits-apply.path << UNIT
[Unit]
Description=Watch the MeshEmbed daemon's limits request

[Path]
PathModified=$h/.meshembed/limits-request
Unit=meshembed-limits-apply.service

[Install]
WantedBy=multi-user.target
UNIT
    # F-3 pattern: a request written during a run raises no new start; the applier loops until the file is empty and
    # this timer re-runs it every 30 s (a no-op when nothing waits; it also retries a parked loosening)
    _write_unit_atomic /etc/systemd/system/meshembed-limits-apply.timer << UNIT
[Unit]
Description=Re-check the MeshEmbed daemon's limits request (safety net)

[Timer]
OnBootSec=60s
OnUnitInactiveSec=30s
Unit=meshembed-limits-apply.service

[Install]
WantedBy=timers.target
UNIT
    # N3: any drop-in change of a managed unit (its own .d, the prefix and type drop-ins) -> a reconcile. The applier
    # rewrites its 99-limits.conf only when it changes, so its own write triggers one more pass at most.
    # IOA-N6: a hand cap on a managed unit goes in a drop-in (honoured as a source); a hand
    # "systemctl set-property --runtime" on it is overwritten by the applier's own runtime values.
    _write_unit_atomic /etc/systemd/system/meshembed-limits-reconcile.path << UNIT
[Unit]
Description=Re-apply the MeshEmbed limits when a drop-in of a managed unit changes

[Path]
PathChanged=/etc/systemd/system/meshembed-node.service.d
PathChanged=/etc/systemd/system/meshembed-serve.service.d
PathChanged=/etc/systemd/system/meshembed-serve-nodraft.service.d
PathChanged=/etc/systemd/system/meshembed-.service.d
PathChanged=/etc/systemd/system/service.d
Unit=meshembed-limits-reconcile.service

[Install]
WantedBy=multi-user.target
UNIT
    chmod 0644 /etc/systemd/system/meshembed-limits-apply.service /etc/systemd/system/meshembed-limits-apply.path \
        /etc/systemd/system/meshembed-limits-apply.timer /etc/systemd/system/meshembed-limits-reconcile.service \
        /etc/systemd/system/meshembed-limits-reconcile.path
    systemctl daemon-reload
    if [ "${UNITS_REFRESH:-0}" = 1 ]; then
        # IOP-4 (upgrade-only): the unit files are rewritten above with the same guards; restart only what runs
        # (try-restart never starts a stopped unit) and start no reconcile pass of our own
        systemctl try-restart meshembed-limits-apply.path meshembed-limits-apply.timer \
            meshembed-limits-reconcile.path >/dev/null 2>&1 || true
        ok "limits applier units refreshed (upgrade)"
        units_note limits refreshed
        return 0
    fi
    if systemctl enable --now meshembed-limits-apply.path >/dev/null 2>&1; then
        ok "limits applier installed (meshembed-limits-apply.path)"; units_note limits installed
    else
        warn "could not enable meshembed-limits-apply.path"; units_note limits skipped:enable_failed
    fi
    systemctl enable --now meshembed-limits-apply.timer >/dev/null 2>&1 \
        || warn "could not enable meshembed-limits-apply.timer"
    systemctl enable --now meshembed-limits-reconcile.path >/dev/null 2>&1 \
        || warn "could not enable meshembed-limits-reconcile.path"
    # IC-1: this run rewrote unit files and drop-ins; re-apply the last caps against them as they are now, in the
    # reconcile unit's own confinement (IOB-1), like every other reconcile
    systemctl start meshembed-limits-reconcile.service >/dev/null 2>&1 \
        || warn "limits applier: reconcile failed (the next request re-applies)"
}

# ── Upgrade path: harden the unit, restart the running daemon, then exit ──────
if [ "$UPGRADE_ONLY" -eq 1 ]; then
    info "Skipping register / .env reinstall: existing enrollment."
    if command -v systemctl >/dev/null 2>&1 && systemctl cat meshembed-node.service >/dev/null 2>&1; then
        # Uptime hardening: SURGICALLY bump Restart=on-failure -> Restart=always
        # so the daemon also comes back after a clean exit (e.g. post-self-update)
        # and after reboot. We edit only that one directive + `enable` -- we do
        # NOT rewrite the unit, to preserve custom ExecStart / EnvironmentFile
        # layouts (some nodes run a console-script venv at a non-standard path).
        # $1 = "" when this installer runs as root, or "sudo -n" on the passwordless-sudo path:
        # the SAME edits either way. Until v0.3.76 the sudo path only bumped Restart= and never
        # moved the credentials out of the unit, so a node updated by its own user kept its API
        # key in the world-readable unit (187, found by verify-coloc 2026-10-17).
        _harden_unit() {
            local f=/etc/systemd/system/meshembed-node.service S="${1:-}"
            # A unit path from the environment is a TEST hook only (auditor 2026-10-20 17:31Z): honoured only
            # under MESHEMBED_INSTALLER_TEST_MODE=1, never on a real install (sed -i runs as root here).
            if [ "${MESHEMBED_INSTALLER_TEST_MODE:-}" = 1 ] && [ -n "${MESHEMBED_UNIT_FILE_OVERRIDE:-}" ]; then
                f="$MESHEMBED_UNIT_FILE_OVERRIDE"
            fi
            [ -f "$f" ] || return 0
            if [ -z "$S" ]; then [ -w "$f" ] || return 0; fi
            if grep -q '^Restart=on-failure' "$f"; then
                $S sed -i 's|^Restart=on-failure|Restart=always|' "$f" 2>/dev/null \
                    && info "Unit hardened: Restart=always (survives clean exit + reboot)."
            fi
            # Secrets out of the world-readable unit (2026-09-24: the node API
            # key was readable by any local user through `systemctl show`).
            # Only when the 0600 .env at the unit's own HOME already holds all
            # three values -- otherwise the daemon would lose its credentials,
            # and custom layouts are left exactly as they are.
            if grep -q '^Environment=MESHEMBED_NODE_API_KEY=' "$f"; then
                local _uh _envf
                _uh=$(sed -n 's/^Environment=HOME=//p' "$f" | head -1)
                _envf="$_uh/.meshembed/.env"
                if [ -n "$_uh" ] && [ -f "$_envf" ] \
                   && grep -q '^MESHEMBED_NODE_API_KEY=' "$_envf" \
                   && grep -q '^MESHEMBED_NODE_ID=' "$_envf" \
                   && grep -q '^MESHEMBED_BACKEND=' "$_envf"; then
                    if $S sed -i -e '/^Environment=MESHEMBED_NODE_API_KEY=/d' \
                                 -e '/^Environment=MESHEMBED_NODE_ID=/d' \
                                 -e '/^Environment=MESHEMBED_BACKEND=/d' "$f" 2>/dev/null; then
                        grep -q '^EnvironmentFile=' "$f" \
                            || $S sed -i "/^Environment=HOME=/a EnvironmentFile=-$_envf" "$f" 2>/dev/null || true
                        info "Unit hardened: credentials now read from $_envf (0600), no longer in the unit."
                    else
                        warn "The node API key is still inline in $f (world-readable): could not edit the unit${S:+ via sudo}. Re-run this installer as root to move it into $_envf."
                    fi
                fi
            fi
            # The real pause: a paused daemon exits 75 and must not be restarted (DESIGN_H1 blocker 0.1).
            # any Restart= other than "no" (auditor 14:49Z nit: an older Restart=on-failure unit too)
            if ! grep -q '^RestartPreventExitStatus=' "$f" && grep -q '^Restart=' "$f" && ! grep -q '^Restart=no$' "$f"; then
                $S sed -i '0,/^Restart=/{/^Restart=/a RestartPreventExitStatus=75
}' "$f" 2>/dev/null \
                    && info "Unit hardened: RestartPreventExitStatus=75 (a paused node stays stopped)."
            fi
            # No core dumps of a process that holds the node key and customer text (187, 2026-10-17).
            if ! grep -q '^LimitCORE=' "$f" && grep -q '^Restart=always' "$f"; then
                $S sed -i '/^Restart=always/a LimitCORE=0' "$f" 2>/dev/null \
                    && info "Unit hardened: LimitCORE=0 (no core dumps holding the node key)."
            fi
            $S systemctl daemon-reload 2>/dev/null || true
            node_paused || $S systemctl enable meshembed-node.service >/dev/null 2>&1 || true   # P-b: never re-enable a paused node
        }
        if [ -n "${MESHEMBED_PACKAGE_URL:-}" ]; then
            # SELF-UPDATE: the daemon launched this installer and re-execs itself on
            # the new code when we return. Restarting the unit here stopped its whole
            # cgroup -- this installer included -- so the daemon logged
            # installer_exit_-15 for an update that had landed (186, v0.3.70
            # rollout, 2026-10-04). Edit the unit (it applies on the next start),
            # never restart it.
            if [ "$EUID" -eq 0 ]; then
                _harden_unit
                install_updater_units_from_unit
                install_pause_tool          # a root self-update must bring the pause tool too (proof 1, 2026-10-23)
                refresh_owned_units_from_unit   # IOP-4
            elif sudo -n systemctl daemon-reload 2>/dev/null; then
                _harden_unit "sudo -n"
            fi
            info "Auto-update: the daemon will re-exec itself on the new code."
        else
        info "Restarting meshembed-node.service so the new code takes effect..."
        if [ "$EUID" -eq 0 ]; then
            _harden_unit
            install_updater_units_from_unit
            install_pause_tool
            refresh_owned_units_from_unit   # IOP-4: rewrite the limits / serve units already installed
            install_serve_units_from_unit   # the restart below makes the daemon read MESHEMBED_SERVE=1
            install_split_units_from_unit   # SPLIT-UPGRADE: likewise MESHEMBED_ENABLE_SPLIT=1 (opt-in; never on a self-update)
            if node_paused; then warn "the node is PAUSED: upgraded, NOT restarted"
            else systemctl restart meshembed-node.service && ok "Daemon restarted -- reports new version on next poll (~30s)." \
                && retire_prev_venv "$PREV_VENV" "$VENV_DIR"; fi   # OLDVENV-1 F2: only after the restart on the new venv
        elif sudo -n systemctl daemon-reload 2>/dev/null; then
            _harden_unit "sudo -n"
            if node_paused; then warn "the node is PAUSED: upgraded, NOT restarted"
            else sudo -n systemctl restart meshembed-node.service 2>/dev/null \
                && ok "Daemon restarted (via passwordless sudo)." \
                || echo "  (run 'sudo systemctl restart meshembed-node.service' to apply the upgrade now)"; fi
        else
            echo "  (run 'sudo systemctl restart meshembed-node.service' to apply the upgrade now)"
        fi
        fi
    fi
    if declare -F write_install_manifest >/dev/null; then
        _mdir="$(_node_home)/.meshembed"
        _mown=""; [ "$EUID" -eq 0 ] && _mown="$(stat -c %U "$_mdir" 2>/dev/null || true)"; [ "$_mown" = "root" ] && _mown=""
        write_install_manifest "$_mdir" "$_mown" "upgrade"
    fi
    echo ""
    echo "${bold}Upgrade complete.${reset}"
    exit 0
fi

# FRESH_NODE=1 discards this hardware's existing node and enrols a NEW one
# (reputation from zero). Default is to RE-ESTABLISH: keep the node's identity
# and earned history, rotating only the credentials. The operator asked to fix
# this box, not to throw away its track record.
# ── Self-register ─────────────────────────────────────────────────────────────
info "Registering node with the backend..."
REG_ERR=$(mktemp -t meshembed-register-err.XXXXXX)
trap 'rm -f "$REG_ERR"' EXIT
FRESH_FLAG=""
if [ "${FRESH_NODE:-0}" = "1" ]; then
    FRESH_FLAG="--fresh"
    info "FRESH_NODE=1 -- enrolling a NEW node; existing reputation on this hardware is discarded."
fi
if ! REGISTER_OUT=$(MESHEMBED_REGISTER_INVITE="$INVITE_TOKEN" "$VENV_PY" -m meshembed_node register \
        --backend "$BACKEND_URL" \
        $FRESH_FLAG \
        --json 2>"$REG_ERR"); then
    fail "Registration failed:\n$(cat "$REG_ERR")"
fi
[ -n "$REGISTER_OUT" ] || fail "Registration produced no output. Stderr was:\n$(cat "$REG_ERR")"

PRIVKEY=$("$VENV_PY" -c "from meshembed_node.crypto import generate_keypair; print(generate_keypair()[0])")
NODE_ID=$(printf '%s' "$REGISTER_OUT"  | "$VENV_PY" -c "import sys,json; print(json.load(sys.stdin)['node_id'])")
API_KEY=$(printf '%s' "$REGISTER_OUT"  | "$VENV_PY" -c "import sys,json; print(json.load(sys.stdin)['api_key'])")
NODE_NUM=$(printf '%s' "$REGISTER_OUT" | "$VENV_PY" -c "import sys,json; print(json.load(sys.stdin)['node_number'])")
ok "Node registered - N-$(printf '%04d' "$NODE_NUM")"

# ── PART75: de-root privileged installs ───────────────────────────────────────
# When installed as root, run the daemon as a dedicated unprivileged user under
# full filesystem confinement instead of as root. On a FRESH install we control
# the layout -- venv in /opt, config + HF cache in /var/lib -- so nothing the
# daemon needs lives under /home, and ProtectHome=true is safe with no path
# hidden (the failure mode the in-place migration had to work around). A non-root
# install already runs as the invoking unprivileged user, so it is left as-is.
# ${USER:-...}: USER is unset in non-login shells (containers, cloud-init), and under set -u
# the installer died here AFTER registering the node, leaving it with no service
# (sandbox fresh-install smoke, 2026-10-04).
SVC_USER="${USER:-$(id -un)}"
SVC_HOME="$HOME"
SVC_HARDEN_FS=0
GPU_SUPP=""
if [ "$(id -u)" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
    SVC_USER="${MESHEMBED_NODE_USER:-meshembed}"
    SVC_HOME="${MESHEMBED_NODE_HOME:-/var/lib/meshembed-node}"
    SVC_HARDEN_FS=1
    if ! getent passwd "$SVC_USER" >/dev/null; then
        useradd --system --home-dir "$SVC_HOME" --create-home --shell /usr/sbin/nologin "$SVC_USER" \
            || useradd --system --home-dir "$SVC_HOME" --create-home --shell /bin/false "$SVC_USER" \
            || fail "could not create service user $SVC_USER"
        ok "created unprivileged service user $SVC_USER"
    fi
    mkdir -p "$SVC_HOME/.cache/huggingface"
    chown -R "$SVC_USER:$SVC_USER" "$SVC_HOME"
    # The venv lives in /opt (read-only under ProtectSystem=strict, which is fine
    # for running); make sure the unprivileged user can read+exec it.
    chmod -R a+rX "$VENV_DIR" 2>/dev/null || true
    # Same for the uv-managed interpreter beside it (UV_PYTHON_INSTALL_DIR): the
    # dropped service user must be able to read+exec the relocated interpreter.
    [ -n "${UV_PYTHON_INSTALL_DIR:-}" ] && chmod -R a+rX "$UV_PYTHON_INSTALL_DIR" 2>/dev/null || true
    # GPU device access: join whatever group owns the NVIDIA/DRI nodes (nvidia
    # nodes are often 0666, so this is belt-and-braces).
    _gpu_groups=""
    for dev in /dev/nvidia0 /dev/nvidiactl /dev/nvidia-uvm /dev/dri/render* /dev/dri/card*; do
        [ -e "$dev" ] || continue
        g="$(stat -c '%G' "$dev" 2>/dev/null || true)"
        case " $_gpu_groups " in *" $g "*) : ;; *) [ -n "$g" ] && [ "$g" != "root" ] && _gpu_groups="$_gpu_groups $g" ;; esac
    done
    for g in video render $_gpu_groups; do
        getent group "$g" >/dev/null 2>&1 && usermod -aG "$g" "$SVC_USER" 2>/dev/null || true
    done
    GPU_SUPP="$(id -nG "$SVC_USER" 2>/dev/null | tr ' ' '\n' | grep -E '^(video|render|nvidia|dri)' | paste -sd' ' - || true)"
    ok "daemon will run as $SVC_USER (ProtectSystem=strict, GPU groups: ${GPU_SUPP:-none})"
fi

# ── Data directory + credentials ──────────────────────────────────────────────
CONFIG_DIR="$SVC_HOME/.meshembed"
mkdir -p "$CONFIG_DIR"; chmod 700 "$CONFIG_DIR"
ENV_FILE="$CONFIG_DIR/.env"
cat > "$ENV_FILE" << EOF
MESHEMBED_BACKEND=$BACKEND_URL
MESHEMBED_NODE_API_KEY=$API_KEY
MESHEMBED_NODE_ID=$NODE_ID
MESHEMBED_NODE_PRIVKEY=$PRIVKEY
EOF
chmod 600 "$ENV_FILE"
[ "$SVC_HARDEN_FS" -eq 1 ] && chown -R "$SVC_USER:$SVC_USER" "$CONFIG_DIR"
ok "Credentials saved to $ENV_FILE"
write_install_manifest "$CONFIG_DIR" "$([ "$SVC_HARDEN_FS" -eq 1 ] && echo "$SVC_USER")" "fresh"



# ── AR1 G9: the agent host (opt-in: MESHEMBED_AGENT_HOST=1, Linux root installs only) ──
# The office admin designates this machine as the pool's agent host (DESIGN_AR1 section 12, auditor G9 GO 13:19Z):
# a dedicated mesh-agent user, the agent unit installed DISABLED, the root-made socket directory for the daemon's
# bridge, and the flag in the daemon's .env. Nothing else: the daemon starts its side only when the office admin has
# also put the signed policy + pinned admin keys (/etc/meshembed-agent/host.json, root:<daemon group> 0640) and the
# lane key in place, and the unit is enabled by hand. macOS and Windows installers refuse it (phase 0: Linux only).
install_agent_host_units() {
    local u="$1" h="$2"
    [ "${MESHEMBED_AGENT_HOST:-0}" = "1" ] || return 0
    [ "$(id -u)" -eq 0 ] && [ "$(uname -s)" = Linux ] || { warn "agent host: Linux root installs only"; return 0; }
    printf '%s' "$u" | grep -qE '^[a-z_][a-z0-9_-]{0,31}$' || { warn "agent host skipped (service user not recognised)"; return 0; }
    [ -d /opt/meshembed-node/.venv ] || { warn "agent host skipped (needs the root venv /opt/meshembed-node/.venv)"; return 0; }
    getent group mesh-agent >/dev/null || groupadd --system mesh-agent || { warn "agent host: no mesh-agent group"; return 0; }
    getent passwd mesh-agent >/dev/null || useradd --system --gid mesh-agent --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin mesh-agent || { warn "agent host: no mesh-agent user"; return 0; }
    # W1 (auditor 14:10Z): the G2 trust root host.json lives here, written by the office admin with sudo
    # (root:<daemon group> 0640); the daemon can read it, never write it
    install -d -m 0750 -o root -g "$(id -gn "$u")" /etc/meshembed-agent
    cat > /etc/systemd/system/meshembed-agent.service << 'UNIT'
# AR1 G9 (auditor 2026-10-23 13:19Z, S1-S6): the agent loop on hostile content, maximally contained.
# Shipped DISABLED by the root installer; enabled only on a host the pool admin designated (signed policy) whose
# daemon holds the lane key. Root installs only (the venv under /opt is root-owned, so read-only here).
[Unit]
Description=MeshEmbed agent host (AR1 phase 0): the plan/act/check loop
After=meshembed-node.service
Requires=meshembed-node.service

[Service]
# ABRT-CORE (auditor 2026-11-03 13:04:26Z, A3): no core dumps from any MeshEmbed unit
LimitCORE=0
Type=simple
User=mesh-agent
Group=mesh-agent
# S1: NO network. The only channel is the daemon's socket; the daemon adds the lane key the agent never sees.
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
# S4: the sandbox
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectProc=invisible
ProcSubset=pid
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
MemoryDenyWriteExecute=yes
LockPersonality=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
KeyringMode=private
RemoveIPC=yes
UMask=0077
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
StateDirectory=mesh-agent
StateDirectoryMode=0700
ReadWritePaths=
BindReadOnlyPaths=/run/meshembed/agent.sock
MemoryMax=2G
TasksMax=64
CPUQuota=100%
# G6: the sealed host state key (systemd-creds; TPM2 where present), provisioned only on a host with the R4
# full-disk-encryption report. Without the .cred this unit FAILS TO START (systemd 252): no FDE + sealed key, no agent
# host at all (auditor 14:15Z).
LoadCredentialEncrypted=state-key:/etc/meshembed-agent/state-key.cred
# G9: no EnvironmentFile, no Environment. The G0 agent profile runs first.
ExecStartPre=/opt/meshembed-node/.venv/bin/python -I -m meshembed_node.agent_g0
ExecStart=/opt/meshembed-node/.venv/bin/python -I -m meshembed_node.agent_host
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
    chmod 0644 /etc/systemd/system/meshembed-agent.service
    printf 'd /run/meshembed 0750 %s mesh-agent -\n' "$u" > /etc/tmpfiles.d/meshembed-agent.conf
    chmod 0644 /etc/tmpfiles.d/meshembed-agent.conf
    systemd-tmpfiles --create /etc/tmpfiles.d/meshembed-agent.conf 2>/dev/null || true
    append_node_env_flag "$u" "$h" MESHEMBED_AGENT_HOST
    systemctl daemon-reload
    ok "agent host prepared (unit DISABLED). It needs the R4 FDE report and the sealed state key (/etc/meshembed-agent/state-key.cred); without them it does not run. The office admin adds host.json + the lane key, then enables it"
}

# ── The opt-in flags reach the running daemon (E3a-1 finding, 2026-10-28) ────
# install_split_units / install_agent_host_units / install_serve_units append their flag to the daemon's .env AFTER
# the daemon was started, so a fresh install reported serve_off (and no split / agent host) until its first restart.
# Restart it ONCE when the .env changed; a paused node is never started (try-restart only acts on a running unit).
apply_opt_in_flags() {
    local before="$1" envf="$2"
    [ "$(sha256sum "$envf" 2>/dev/null)" = "$before" ] && return 0
    node_paused && return 0
    if systemctl try-restart meshembed-node.service; then ok "daemon restarted to pick up the opt-in flags"
    else warn "could not restart meshembed-node.service: run sudo systemctl restart meshembed-node.service"; fi
}

# ── Systemd service (ExecStart pinned to the venv interpreter) ─────────────────
SERVICE_FILE="/etc/systemd/system/meshembed-node.service"
if command -v systemctl &>/dev/null; then
    info "Installing systemd service..."
    # Filesystem confinement + dedicated user are applied only for PRIVILEGED
    # (root) installs (SVC_HARDEN_FS=1), where the layout is ours and
    # ReadWritePaths is known-correct. Empty vars collapse to blank lines, which
    # systemd ignores, so a non-root install renders exactly the old unit.
    SUPP_LINE=""; [ -n "$GPU_SUPP" ] && SUPP_LINE="SupplementaryGroups=$GPU_SUPP"
    HARDEN_FS_BLOCK=""
    if [ "$SVC_HARDEN_FS" -eq 1 ]; then
        HARDEN_FS_BLOCK="ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$SVC_HOME"
    fi
    cat > /tmp/meshembed-node.service << EOF
[Unit]
Description=MeshEmbed Node daemon
After=network-online.target
Wants=network-online.target
# Crash-loop brake (post-Helsinki 2026-10-10, DESIGN_NODE_SELF_HEAL.md): a
# persistent fault (e.g. a 203/EXEC interpreter the hardened unit can't reach)
# enters 'failed' after 5 failures in 5 min instead of looping forever; never
# reboots the host.
StartLimitIntervalSec=300
StartLimitBurst=5
StartLimitAction=none

[Service]
Type=simple
User=$SVC_USER
$SUPP_LINE
Environment=HOME=$SVC_HOME
Environment=HF_HOME=$SVC_HOME/.cache/huggingface
# Credentials come from the 0600 file written above, read by systemd before the
# process starts -- the daemon sees exactly the same environment it always did.
# They used to be copied here as Environment= lines, and a unit in
# /etc/systemd/system is readable by every local user (systemctl show).
EnvironmentFile=-$ENV_FILE
# Fail-closed with a CLEAR reason: confirm the venv interpreter is executable by
# the service user before launch, so a relocated/lost interpreter reads as a
# message in the journal, not an opaque 203/EXEC (DESIGN_NODE_SELF_HEAL.md).
ExecStartPre=/bin/sh -c 'test -x "$VENV_PY" || { echo "venv interpreter missing or not executable: $VENV_PY"; exit 203; }'
ExecStart=$VENV_PY -m meshembed_node run
Restart=always
RestartSec=5
# The real pause (DESIGN_H1 blocker 0.1): a paused daemon exits 75; systemd must not restart it.
RestartPreventExitStatus=75
# No core dumps: a core of this process holds its environment (the node API key)
# and memory that can include customer document text (187, 2026-10-17: SIGABRT at
# stop wrote one to /var/lib/systemd/coredump).
LimitCORE=0
StandardOutput=journal
StandardError=journal

# Hardening (PART75). The privilege-escalation controls below are path-independent
# and ALWAYS applied: no new privileges (blocks setuid escalation), no kernel
# module load, no kernel-tunable / cgroup / clock tampering, no realtime. For
# PRIVILEGED (root) installs we ALSO drop to a dedicated unprivileged user with
# full filesystem confinement (ProtectSystem=strict + ProtectHome +
# ReadWritePaths=\$SVC_HOME) -- safe on a fresh install because the venv lives in
# /opt and config + HF cache in /var/lib, so nothing the daemon needs is hidden.
# A non-root install is already unprivileged and keeps the lighter profile.
# MemoryDenyWriteExecute / SystemCallFilter are omitted: torch/CUDA JIT needs W+X
# memory and a broad syscall set.
NoNewPrivileges=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectClock=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
$HARDEN_FS_BLOCK

[Install]
WantedBy=multi-user.target
EOF
    SERVICE_INSTALLED=0
    if [ "$EUID" -eq 0 ]; then
        mv /tmp/meshembed-node.service "$SERVICE_FILE"
        chmod 0644 "$SERVICE_FILE"                  # UM-1: not the caller's umask
        systemctl daemon-reload
        install_pause_tool
        if node_paused; then
            warn "the node is PAUSED ($PAUSE_MARKER): installed, NOT started (resume: sudo meshembed-node-pause resume)"
        else
            systemctl enable --now meshembed-node.service
            ok "systemd service installed and started"
        fi
        SERVICE_INSTALLED=1
        [ "$SVC_HARDEN_FS" -eq 1 ] && install_updater_units "$SVC_USER" "$SVC_HOME" "$(dirname "$(dirname "$VENV_PY")")"
        _env_before="$(sha256sum "$SVC_HOME/.meshembed/.env" 2>/dev/null || true)"
        install_split_units "$SVC_USER" "$SVC_HOME" "$(dirname "$(dirname "$VENV_PY")")" "$NODE_ID"
        install_agent_host_units "$SVC_USER" "$SVC_HOME"
        install_serve_units "$SVC_USER" "$SVC_HOME" "$(dirname "$(dirname "$VENV_PY")")" "$NODE_ID"
        install_limits_units "$SVC_USER" "$SVC_HOME" "$(dirname "$(dirname "$VENV_PY")")"
        install_needrestart_rule
        apply_opt_in_flags "$_env_before" "$SVC_HOME/.meshembed/.env"
    elif sudo -n true 2>/dev/null; then
        # Passwordless sudo. The UPGRADE path has used this for a long time; the
        # fresh-install branch never tried, so a non-root install left the unit
        # untouched -- and on a re-enrollment that means systemd keeps running the
        # OLD venv with the OLD credentials while the script reports success.
        sudo -n mv /tmp/meshembed-node.service "$SERVICE_FILE" \
            && sudo -n chmod 0644 "$SERVICE_FILE" \
            && sudo -n systemctl daemon-reload \
            && { if node_paused; then warn "the node is PAUSED ($PAUSE_MARKER): installed, NOT started"; true;
                 else sudo -n systemctl enable --now meshembed-node.service; fi; } \
            && { ok "systemd service installed (via passwordless sudo)"; SERVICE_INSTALLED=1; }
    fi

    if [ "$SERVICE_INSTALLED" -eq 0 ]; then
        echo ""
        echo "To install as a systemd service (requires sudo):"
        echo "  sudo mv /tmp/meshembed-node.service $SERVICE_FILE"
        echo "  sudo systemctl daemon-reload && sudo systemctl enable --now meshembed-node"
        echo ""
        echo "Or start manually now:"
        echo "  $VENV_PY -m meshembed_node run"
    fi

    # Clean up a PREVIOUS install left in a different venv. Only after the new
    # unit is confirmed installed, and only on a re-enrollment -- otherwise an
    # upgrade could delete the very venv it is running from.
    # RE-1: VENV_DIR IS the venv (since c85ad852); comparing with "$VENV_DIR/.venv" made a same-path re-enrolment
    # look like a different install and would have removed the LIVE venv right after installing its unit.
    if [ "$SERVICE_INSTALLED" -eq 1 ] && [ -n "${OLD_VENV:-}" ] \
            && [ "${OLD_VENV%/}" != "${VENV_DIR%/}" ] && [ -d "$OLD_VENV" ]; then
        info "Removing the previous install at $OLD_VENV"
        rm -rf "$OLD_VENV" 2>/dev/null || sudo -n rm -rf "$OLD_VENV" 2>/dev/null \
            || info "  (could not remove it; harmless, but it is now unused)"
    fi
else
    info "systemd not available - start manually:"
    echo "  $VENV_PY -m meshembed_node run"
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo "${bold}Installation complete.${reset}"
echo "  Node:    N-$(printf '%04d' "$NODE_NUM") ($NODE_ID)"
echo "  Python:  $VENV_PY"
echo "  Logs:    journalctl -u meshembed-node -f"
echo "  Stop:    sudo systemctl stop meshembed-node"
if node_paused; then echo "  Paused:  yes ($PAUSE_MARKER; resume: sudo meshembed-node-pause resume)"; fi
