#!/bin/bash
# NO-UNINSTALL-WAY, Linux (developer, 2026-12-29; auditor MAIN 10:21:28Z and 10:23:42Z). Takes MeshEmbed off this computer.
# NOTHING is removed unless --yes is given, or the question is answered with y. Without a terminal and without --yes: the list only.
# Order: timers and path units first (so nothing restarts), then the services (a running answer ends, 60 s at most), then
# what the launcher started (the chat server and the split units) must be gone: anything still running is a failure.
# The key is handed to curl on standard input, never on its command line. Accounts go only when they are as our installer makes
# them, with no process and no file owned outside our folders. Exit 1 if something that should be gone is still there.
# MESHEMBED_UNINSTALL_ROOT (tests only, with MESHEMBED_UNINSTALL_TEST=1) puts paths under a temporary root.
set -u
ROOT=""
if [ "${MESHEMBED_UNINSTALL_TEST:-}" = 1 ]; then ROOT="${MESHEMBED_UNINSTALL_ROOT:-}"; fi
YES=0; MODELS=0; LIST_ONLY=0
for a in "$@"; do case "$a" in
  --yes) YES=1 ;; --models) MODELS=1 ;; --list|--dry-run) LIST_ONLY=1 ;;
  -h|--help) echo "usage: uninstall-linux.sh [--list] [--yes] [--models]"; exit 0 ;;
  *) echo "unknown option: $a"; exit 2 ;; esac; done
if [ -z "$ROOT" ] && [ "$(id -u)" -ne 0 ]; then echo "run as root (sudo)"; exit 2; fi

# CONSTANTS: the only names this script ever removes or stops
FILES="/usr/local/sbin/meshembed-node-pause /etc/tmpfiles.d/meshembed-agent.conf /etc/needrestart/conf.d/90-meshembed.conf"
FOLDERS="/root/.meshembed /opt/meshembed-node /etc/meshembed-node /etc/meshembed-agent /var/lib/meshembed-node /var/lib/meshembed-node-updater /var/lib/meshembed-serve-launch /var/lib/meshembed-split-launch /var/lib/meshembed-path-heal /var/lib/meshembed-limits-apply /run/meshembed"
TIMERS_PATHS="meshembed-serve-launch meshembed-split-launch meshembed-path-heal meshembed-node-update meshembed-limits-apply meshembed-limits-reconcile"
SERVICES="meshembed-node meshembed-agent meshembed-serve-launch meshembed-split-launch meshembed-path-heal meshembed-node-update meshembed-limits-apply meshembed-limits-reconcile"
STARTED="meshembed-serve meshembed-serve-nodraft meshembed-di-stage meshembed-di-coordinator meshembed-di-engine meshembed-di-serve-coord meshembed-di-serve-probe"
DROPINS="meshembed-node.service.d meshembed-serve.service.d meshembed-serve-nodraft.service.d"
MODEL_FOLDER="/srv/mesh-di/models"
ACCOUNTS="meshembed mesh-serve mesh-agent"
p(){ printf '%s%s' "$ROOT" "$1"; }
present(){ [ -e "$1" ] || [ -L "$1" ]; }

folder_ok(){ # a directory, not a link, not a mount point, owned by root or by us
  local x="$1"; [ -d "$x" ] && [ ! -L "$x" ] || return 1
  if [ -z "$ROOT" ] && mountpoint -q "$x" 2>/dev/null; then return 1; fi
  local o; o=$(stat -c %U "$x" 2>/dev/null) || return 1
  if [ -n "$ROOT" ] && [ "$o" = "$(id -un)" ]; then return 0; fi
  case "$o" in root|meshembed|mesh-serve|mesh-agent) return 0 ;; *) return 1 ;; esac
}
account_ok(){ # as our installer makes it: uid < 1000, nologin, no process of it, and no file of it outside our folders
  local u="$1"; [ -z "$ROOT" ] || return 1
  id "$u" >/dev/null 2>&1 || return 1
  [ "$(id -u "$u")" -lt 1000 ] || return 1
  case "$(getent passwd "$u" | cut -d: -f7)" in */nologin|*/false) ;; *) return 1 ;; esac
  pgrep -u "$u" >/dev/null 2>&1 && return 1
  local outside; outside=$(find /etc /usr /opt /srv /var /home /root -xdev -user "$u" -print -quit 2>/dev/null)
  case "$outside" in /var/lib/meshembed*|/var/lib/mesh-serve*|/var/lib/mesh-agent*|/opt/meshembed-node*|/etc/meshembed*|"") ;; *) return 1 ;; esac
  return 0
}
leftover=0

echo "== MeshEmbed, Linux: what is on this computer"
N=0
for f in $FILES; do x=$(p "$f"); present "$x" && { echo "file    $x"; N=$((N+1)); }; done
for d in $FOLDERS; do x=$(p "$d"); present "$x" && { echo "folder  $x$(folder_ok "$x" || echo '   [kept: check failed]')"; N=$((N+1)); }; done
ALL_UNITS=$(printf "%s\n" $SERVICES $TIMERS_PATHS $STARTED | sort -u)
for u in $ALL_UNITS; do for s in service timer path; do x=$(p "/etc/systemd/system/$u.$s"); present "$x" && { echo "unit    $x"; N=$((N+1)); }; done; done
for u in $ALL_UNITS; do for w in multi-user.target.wants timers.target.wants sockets.target.wants paths.target.wants; do for s in service timer path; do x=$(p "/etc/systemd/system/$w/$u.$s"); present "$x" && { echo "link    $x"; N=$((N+1)); }; done; done; done
for d in $DROPINS; do x=$(p "/etc/systemd/system/$d"); present "$x" && { echo "dropin  $x$(folder_ok "$x" || echo '   [kept: check failed]')"; N=$((N+1)); }; done
for a in $ACCOUNTS; do id "$a" >/dev/null 2>&1 && echo "account $a   (decided at the end: removed only if it is as our installer makes it, no process of it runs, and it owns nothing outside our folders)"; done
if [ -n "$(systemctl list-units --all --no-legend 'meshembed-*' 2>/dev/null)" ] || [ -n "$ROOT" ]; then :; fi
present "$(p "$MODEL_FOLDER")" && echo "models  $MODEL_FOLDER $([ "$MODELS" -eq 1 ] && echo 'removed with --models' || echo 'kept (--models removes them)')"
echo "journal: not touched"
if [ "$N" -eq 0 ]; then echo "0 removed: nothing of MeshEmbed was found"; exit 0; fi   # (no link is left by then: the links are counted above)
if [ "$LIST_ONLY" -eq 1 ]; then echo "list only: nothing is done (use --yes to remove)."; exit 0; fi

# THE QUESTION: nothing below runs unless --yes, or the question is answered with y
DO_IT=0
if [ "$YES" -eq 1 ]; then DO_IT=1
elif [ -t 0 ]; then printf 'Remove MeshEmbed from this computer? [y/N] '; read -r ans || ans=""; case "$ans" in y|Y|yes|YES) DO_IT=1 ;; esac; fi
if [ "$DO_IT" -ne 1 ]; then echo "not removed."; exit 0; fi

if [ -z "$ROOT" ]; then
  # 1. timers and path units first, so nothing starts the services again; 2. then the services; 3. then what they started
  for u in $TIMERS_PATHS; do systemctl stop "$u.timer" "$u.path" >/dev/null 2>&1 || true; systemctl disable "$u.timer" "$u.path" >/dev/null 2>&1 || true; done
  for u in $SERVICES $STARTED; do systemctl stop "$u.service" >/dev/null 2>&1 || true; systemctl disable "$u.service" >/dev/null 2>&1 || true; done
  for i in $(seq 1 60); do busy=0; for u in $SERVICES $STARTED; do systemctl is-active --quiet "$u.service" && busy=1; done; [ "$busy" -eq 0 ] && break; sleep 1; done
  for u in $SERVICES $STARTED; do if systemctl is-active --quiet "$u.service"; then echo "STILL RUNNING: $u.service"; leftover=1; fi; done
  systemctl kill --kill-who=all --signal=SIGTERM meshembed-node.service >/dev/null 2>&1 || true
fi

# 4. the server, with the key on standard input (never on a command line)
KEY=""; URL=""
for ENVF in "$(p /var/lib/meshembed-node/.meshembed/.env)" "$(p /root/.meshembed/.env)"; do
  if [ -z "$KEY" ] && [ -r "$ENVF" ]; then KEY=$(sed -n 's/^MESHEMBED_NODE_API_KEY=//p' "$ENVF" | head -1); URL=$(sed -n 's/^MESHEMBED_BACKEND=//p' "$ENVF" | head -1); fi
done
if [ -n "$KEY" ] && [ -n "$URL" ] && command -v curl >/dev/null 2>&1; then
  BODY=$(printf 'header = "X-API-Key: %s"\n' "$KEY" | curl -fsS -m 15 -X POST --config - "$URL/nodes/me/deregister" 2>/dev/null)
  if printf "%s" "$BODY" | grep -Eq '"deregistered"[[:space:]]*:[[:space:]]*true'; then echo "server: told that this machine leaves"
  else echo "server: the server could not be told; take the machine out in the console"; fi
else echo "server: no key or backend on this machine; take the machine out in the console"; fi
unset KEY

# 5. remove our files, units and folders (constants, checked)
for f in $FILES; do x=$(p "$f"); present "$x" && { rm -f -- "$x" || leftover=1; }; done
for u in $SERVICES $TIMERS_PATHS $STARTED; do for s in service timer path; do x=$(p "/etc/systemd/system/$u.$s"); present "$x" && { rm -f -- "$x" || leftover=1; }; done; done
for u in $ALL_UNITS; do for w in multi-user.target.wants timers.target.wants sockets.target.wants paths.target.wants; do for s in service timer path; do x=$(p "/etc/systemd/system/$w/$u.$s"); present "$x" && { rm -f -- "$x" || leftover=1; }; done; done; done   # the links the enable left
for d in $DROPINS; do x=$(p "/etc/systemd/system/$d"); if present "$x"; then folder_ok "$x" && rm -rf -- "$x" || { echo "kept (check failed): $x"; leftover=1; }; fi; done
for d in $FOLDERS; do x=$(p "$d"); if present "$x"; then if folder_ok "$x"; then rm -rf --one-file-system -- "$x" || leftover=1; else echo "kept (check failed): $x"; leftover=1; fi; fi; done
if [ "$MODELS" -eq 1 ]; then x=$(p "$MODEL_FOLDER"); if present "$x"; then folder_ok "$x" && rm -rf --one-file-system -- "$x" || leftover=1; fi; fi
if [ -z "$ROOT" ]; then
  for a in $ACCOUNTS; do if id "$a" >/dev/null 2>&1; then if account_ok "$a"; then userdel "$a" && echo "account removed: $a" || leftover=1; else echo "account kept: $a"; fi; fi; done
  systemctl daemon-reload >/dev/null 2>&1 || true
  for u in $ALL_UNITS; do systemctl reset-failed "$u.service" "$u.timer" "$u.path" >/dev/null 2>&1 || true; done
fi

# 6. what should be gone and is not: a line and exit 1
for d in $FOLDERS; do x=$(p "$d"); present "$x" && { echo "STILL THERE: $x"; leftover=1; }; done
for u in $ALL_UNITS; do for s in service timer path; do for x in "$(p /etc/systemd/system/$u.$s)" "$(p /etc/systemd/system/multi-user.target.wants/$u.$s)" "$(p /etc/systemd/system/timers.target.wants/$u.$s)"; do present "$x" && { echo "STILL THERE: $x"; leftover=1; }; done; done; done
for d in $DROPINS; do present "$(p /etc/systemd/system/$d)" && { echo "STILL THERE: $(p /etc/systemd/system/$d)"; leftover=1; }; done
for f in $FILES; do x=$(p "$f"); present "$x" && { echo "STILL THERE: $x"; leftover=1; }; done
echo "kept: the journal; accounts that were not as our installer makes them; models (unless --models); the shared uv store /root/.cache/uv (not ours alone)"
if [ "$leftover" -ne 0 ]; then echo "NOT COMPLETE: see the lines above"; exit 1; fi
echo "removed: done"
exit 0
