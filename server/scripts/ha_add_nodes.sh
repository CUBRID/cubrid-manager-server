#!/bin/bash
#
#  Copyright 2016 CUBRID Corporation
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
#
# ha_add_nodes.sh - promote a single database server to an HA master and/or add slaves and replicas to an HA group.
#
#   ha_add_nodes.sh <plan|run|rollback|cleanup> --job-dir <dir> --ssh-config <file> [--node-script-sha256 <hex>] [options]
#     --master-host <name>            the HA master's node name (default: this server; on a slave or a replica, the
#                                     master of its heartbeat list); when given it has to be that node
#     --db <db>                       (single server only) a database to put into HA; repeat for more
#     --confirm-master-restart        (single server) the running databases restart
#     --confirm-other-db-restart      (single server) databases staying single but running restart too
#     --confirm-new-node-db-restart   other databases running on a new node restart (they stay single)
#     --new <slave|replica>:<host>:<port>:<user>[:<fingerprint>]       a new node; repeat
#     --existing <host>:<port>:<user>[:<fingerprint>]                  an existing node of the group; repeat
#     --repl-log-home <path>          new nodes' replication log folder (default: this server's ha_copy_log_base, or
#                                     $CUBRID_DATABASES; it has to be the same as this server's)
#     --backup-path <path>            the backup goes under <path>/ha_add_nodes_backup (default <path>: $CUBRID_DATABASES)
#     --remote-backup-path <path>     the same on the new nodes (default: their $CUBRID_DATABASES)
#     --ha-group <name> --ha-port-id <port>   (single server) HA group name (default cubrid) and port (59901)
#     --auto-rollback                 on failure or cancel, undo what the job changed (off: stop there and report)
#     --rollback-convert              (with an undo) after the promotion, go back to a single server as well
#     --no-start-ha                   prepare the new nodes but do not start HA on them
#     --transfer-limit-mb <n>         send each backup at most <n> MB (MiB) per second (default 16, as the manual's
#                                     scp -l 131072; 0: no limit) to spare the backup source's disk and network
#     --name-resolution <cubrid_hosts|os_hosts>   how CUBRID finds the nodes by name (default cubrid_hosts: the job
#                                     writes the names to every node's $CUBRID/conf/cubrid_hosts.conf and sets
#                                     use_user_hosts=yes; os_hosts: the OS (/etc/hosts, DNS) as before, nothing written).
#                                     A node already on use_user_hosts=yes makes it cubrid_hosts anyway.
#     --node-ip <host>=<ipv4>         the address of a node (the one the manager logged in to); repeat
#     --hosts-entry <name>=<ipv4>     the address of another name the nodes look up; repeat
#     --confirm-full-restart          adding to a running HA group whose nodes take new host names: every node stops
#                                     (heartbeat stop, databases, broker, gateway, cub_master; the manager keeps running) and starts again from the old master
#     --restart-later                 instead: no full restart; the nodes reload and report what needs a restart
#                                     (refused when an existing node gets new host names: restart_needed_for_names)
#     --master-active-idle-sec <n>    full restart: the old master counts as stuck when it is not active and nothing
#                                     in its heartbeat status changed for <n> seconds (default 60)
#     --repl-verify-sec <n>           each new node has to apply the master's log up to where it was when the check
#                                     started within <n> seconds (default 300, 30 or more)
#     --service-heartbeat <yes|no>    the nodes this job sets up (the promoted server, the new nodes) get heartbeat in
#                                     cubrid.conf [service] service= (yes, the default) or not (no)
#     --keep <host>:<path>            (cleanup) an old database folder a successful job kept aside; repeat
#     --confirm-old-records-removal   (run) remove what an earlier node of a name being added left on the nodes (its
#                                     log copy folders and applied positions, the plan's old_records), as the manual's
#                                     steps for removing a slave do, before the backup
#     --overwrite-changed             (rollback) put back the copies from before the job also over files that were
#                                     changed after it (changed_after_job); each is kept as <file>.changed.<tag> first
#     --dba-passwords-fd5             (run) the dba password of each database comes on descriptor 5 from the manager
#
# Every value is an argument; nothing in this file is meant to be edited. The OS passwords never reach this script:
# the manager logs in to every node first (one ssh ControlMaster per node) and gives the job's ssh settings file
# (--ssh-config); every ssh here goes through those connections with all authentication turned off. The dba
# passwords (only to remove old_records) come once through a pipe on descriptor 5, "<db>NUL<password>NUL" pairs, and
# stay in this shell's memory until the removal ends; csql gets each at its own prompt (tty_csql).
#
# Work on a node runs the installed node script: "ssh <node> <$CUBRID>/share/cms/ha_node.sh" with the call on stdin;
# this server runs its own ha_node.sh the same way. --node-script-sha256 is the manager's reference hash of it.

{
PROG=ha_add_nodes.sh
# the manager runs this file from fd 3 (the descriptor it hashed): not passed on to the servers started here
exec 3<&-

# --------------------------------------------------------------------------- common helpers (both sides)

valid_name() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$ ]]; }
valid_path() { [[ $1 =~ ^/[A-Za-z0-9._/-]*$ && $1 != *..* && ${#1} -gt 1 ]]; }
one_line() { local s=${1//$'\t'/ }; s=${s//$'\r'/}; printf '%s' "${s//$'\n'/ | }"; }
epoch() { date +%s; }

# start time of a process (field 22 of /proc/<pid>/stat)
proc_start() {
  local s
  s=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
  s=${s##*) }
  set -- $s
  printf '%s' "${20}"
}

conf_get() {
  awk -v sec="$2" -v key="$3" '
    { t=$0; gsub(/^[ \t]+|[ \t]+$/, "", t) }
    t ~ /^\[/ { cur=t; next }
    t ~ /^#/ || t == "" { next }
    cur == sec { i=index(t, "="); if (i > 0) { k=substr(t, 1, i-1); gsub(/[ \t]+$/, "", k);
                 if (k == key) { v=substr(t, i+1); gsub(/^[ \t]+/, "", v); val=v } } }
    END { printf "%s", val }' "$1" 2>/dev/null
}

# all key=value pairs of one section, "key<TAB>value" lines
conf_pairs() {
  awk -v sec="$2" '
    { t=$0; gsub(/^[ \t]+|[ \t]+$/, "", t) }
    t ~ /^\[/ { cur=t; next }
    t ~ /^#/ || t == "" { next }
    cur == sec { i=index(t, "="); if (i > 0) { k=substr(t, 1, i-1); gsub(/[ \t]+$/, "", k); v=substr(t, i+1);
                 gsub(/^[ \t]+/, "", v); if (!(k in seen)) order[++n]=k; seen[k]=v } }
    END { for (j=1; j<=n; j++) printf "%s\t%s\n", order[j], seen[order[j]] }' "$1" 2>/dev/null
}


# --------------------------------------------------------------------------- orchestration (on this server, L)

umask 077
[ -n "${CUBRID:-}" ] || { echo "$PROG: CUBRID is not set" >&2; exit 2; }
NODE_SCRIPT_L="$CUBRID/share/cms/ha_node.sh"
CANCEL=0
IN_ROLLBACK=0

usage() { echo "usage: $PROG <plan|run|rollback|cleanup> --job-dir <dir> --ssh-config <file> [--node-script-sha256 <hex>] [options] (see the head of the file)"; }

ACTION=${1:-}
shift || true
JOB_DIR="" SSH_CONFIG="" NODE_SHA="" MASTER_HOST="" HA_GROUP=cubrid HA_PORT_ID=59901 REPL_HOME="" BK_PATH="" RBK_PATH=""
CONFIRM_RESTART=0 CONFIRM_OTHERS=0 CONFIRM_NEWDB=0 ROLLBACK_CONVERT=0 START_HA=1 AUTO_ROLLBACK=0 TRANSFER_MB=16
CLEAR_STALE=0 GL_TAKEN=() STALE_LOCKS=() TAKE_LOST=0 CMS_PORT=""
ABANDON=()   # rollback: nodes gone for good (the user confirmed): their undo lines are left and listed
is_abandoned() { [[ " ${ABANDON[*]} " == *" $1 "* ]]; }
CONFIRM_FULL=0 RESTART_LATER=0 IDLE_SEC=60 SERVICE_HB=yes REPL_SEC=300 MODE=add CONFIRM_NODE=0 CHANGED_ARG=()
CONFIRM_OLDREC=0 DBA_PW_FD=0 OVERWRITE_CHANGED=0 PLAN_UUID=""
DBS_ARG=() NEW_SPEC=() EXIST_SPEC=() KEEP_ARG=() NAME_RES=cubrid_hosts NODE_IP_ARG=() HOSTS_ARG=()
while [ $# -gt 0 ]; do
  case $1 in
    --job-dir) JOB_DIR=$2; shift 2 ;;
    --ssh-config) SSH_CONFIG=$2; shift 2 ;;
    --node-script-sha256) NODE_SHA=$2; shift 2 ;;
    --master-host) MASTER_HOST=$2; shift 2 ;;
    --db) DBS_ARG+=("$2"); shift 2 ;;
    --confirm-master-restart) CONFIRM_RESTART=1; shift ;;
    --confirm-other-db-restart) CONFIRM_OTHERS=1; shift ;;
    --confirm-new-node-db-restart) CONFIRM_NEWDB=1; shift ;;
    --new) NEW_SPEC+=("$2"); shift 2 ;;
    --existing) EXIST_SPEC+=("$2"); shift 2 ;;
    --abandon-node) ABANDON+=("$2"); shift 2 ;;
    --repl-log-home) REPL_HOME=$2; shift 2 ;;
    --backup-path) BK_PATH=$2; shift 2 ;;
    --remote-backup-path) RBK_PATH=$2; shift 2 ;;
    --ha-group) HA_GROUP=$2; shift 2 ;;
    --ha-port-id) HA_PORT_ID=$2; shift 2 ;;
    --rollback-convert) ROLLBACK_CONVERT=1; shift ;;
    --auto-rollback) AUTO_ROLLBACK=1; shift ;;
    --no-start-ha) START_HA=0; shift ;;
    --transfer-limit-mb) TRANSFER_MB=$2; shift 2 ;;
    --name-resolution) NAME_RES=$2; shift 2 ;;
    --node-ip) NODE_IP_ARG+=("$2"); shift 2 ;;
    --hosts-entry) HOSTS_ARG+=("$2"); shift 2 ;;
    --confirm-full-restart) CONFIRM_FULL=1; shift ;;
    --clear-stale-locks) CLEAR_STALE=1; shift ;;
    --take-over-lost-owner) TAKE_LOST=1; shift ;;
    --cms-port) CMS_PORT=$2; shift 2 ;;
    --restart-later) RESTART_LATER=1; shift ;;
    --master-active-idle-sec) IDLE_SEC=$2; shift 2 ;;
    --repl-verify-sec) REPL_SEC=$2; shift 2 ;;
    --service-heartbeat) SERVICE_HB=$2; shift 2 ;;
    --keep) KEEP_ARG+=("$2"); shift 2 ;;
    --mode) MODE=$2; shift 2 ;;
    --changed-key) CHANGED_ARG+=("$2"); shift 2 ;;
    --confirm-node-restart) CONFIRM_NODE=1; shift ;;
    --confirm-old-records-removal) CONFIRM_OLDREC=1; shift ;;
    --overwrite-changed) OVERWRITE_CHANGED=1; shift ;;
    --plan-uuid) PLAN_UUID=$2; [[ $PLAN_UUID =~ ^[0-9a-f]{24}$ ]] || { echo "$PROG: bad --plan-uuid" >&2; exit 2; }; shift 2 ;;
    --dba-passwords-fd5) DBA_PW_FD=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "$PROG: unknown argument $1" >&2; usage >&2; exit 2 ;;
  esac
done
case $ACTION in plan|run|rollback|cleanup) ;; *) usage >&2; exit 2 ;; esac
# the dba passwords: read once into memory (never exported, never in JOB or the log), then the pipe is closed
declare -A DBA_PW=()
if [ "$DBA_PW_FD" = 1 ]; then
  while IFS= read -r -d '' _k <&5 && IFS= read -r -d '' _v <&5; do valid_name "$_k" && DBA_PW[$_k]=$_v; done
  _v=""; _k=""
  exec 5<&-
fi
[[ $TRANSFER_MB =~ ^[0-9]{1,5}$ ]] || { echo "$PROG: bad --transfer-limit-mb" >&2; exit 2; }
[[ $IDLE_SEC =~ ^[0-9]{1,5}$ ]] && [ "$IDLE_SEC" -ge 10 ] || { echo "$PROG: bad --master-active-idle-sec (10 or more)" >&2; exit 2; }
[[ $REPL_SEC =~ ^[0-9]{1,5}$ ]] && [ "$REPL_SEC" -ge 30 ] || { echo "$PROG: bad --repl-verify-sec (30 or more)" >&2; exit 2; }
case $SERVICE_HB in yes|no) ;; *) echo "$PROG: bad --service-heartbeat" >&2; exit 2 ;; esac
case $MODE in add|apply) ;; *) echo "$PROG: bad --mode (add or apply)" >&2; exit 2 ;; esac
[ -n "$JOB_DIR" ] || { echo "$PROG: --job-dir is required" >&2; exit 2; }
valid_path "$JOB_DIR" || { echo "$PROG: bad --job-dir" >&2; exit 2; }
mkdir -p "$JOB_DIR" || exit 2
UUID=$(basename "$JOB_DIR")
TAG="$UUID"
LOG="$JOB_DIR/log"
LOCK="$CUBRID/tmp/ha_add_nodes/lock"
mkdir -p "$(dirname "$LOCK")"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >> "$LOG"; }

# ------------------------------------------------ job and step state files (read by the manager)

# U15: a reserve the job gives up when a state file cannot be written (its folder's disk is full), so that state, and
# the end, can still be written; the run stops at the next step (state_write_failed) and holds the lock
RESERVE="$JOB_DIR/reserve" STATE_WRITE_FAILED=0 RESERVE_MADE=0
head -c 1048576 /dev/zero > "$RESERVE" 2>/dev/null && RESERVE_MADE=1 || rm -f "$RESERVE"
# state_failed: a state write failed, here or in a subshell (it let the reserve go)
state_failed() { [ "$STATE_WRITE_FAILED" = 1 ] || { [ "$RESERVE_MADE" = 1 ] && [ ! -e "$RESERVE" ]; }; }
# job_dir_ok: the job folder has 1 MB free (as much as the reserve; a few KB that a removed file freed are not room)
# and 4 KB can be written there now
job_dir_ok() {
  local r=0 kb
  kb=$(df -Pk "$JOB_DIR" 2>/dev/null | awk 'NR == 2 { print $4 }')
  [[ $kb =~ ^[0-9]+$ ]] && [ "$kb" -lt 1024 ] && return 1
  { printf '%4096s' x > "$JOB_DIR/wtest"; } 2>/dev/null || r=1
  rm -f "$JOB_DIR/wtest"
  return $r
}
state_full() {
  [ "$STATE_WRITE_FAILED" = 1 ] && return 0
  STATE_WRITE_FAILED=1; rm -f "$RESERVE"
  log "a state file of the job could not be written: the disk of $JOB_DIR is full or read-only (the reserve was let go)"
}
declare -A JOB=()
job_write() {   # swapped in only when the whole file was written (a full disk keeps the last good state)
  local k tmp="$JOB_DIR/job.tmp" ok try
  for try in 1 2; do
    ok=1
    : > "$tmp" 2>/dev/null || ok=0
    if [ $ok = 1 ]; then
      for k in "${!JOB[@]}"; do printf '%s=%s\n' "$k" "$(one_line "${JOB[$k]}")" >> "$tmp" 2>/dev/null || { ok=0; break; }; done
    fi
    [ $ok = 1 ] && mv -f "$tmp" "$JOB_DIR/job" 2>/dev/null && return 0
    rm -f "$tmp"
    [ "$try" = 1 ] && state_full
  done
  # a folder made read-only still lets the existing file be written over: the state goes there directly (not on a full
  # disk, where a half-written file would replace the last good state)
  if [ ! -w "$JOB_DIR" ] && [ -w "$JOB_DIR/job" ]; then
    { for k in "${!JOB[@]}"; do printf '%s=%s\n' "$k" "$(one_line "${JOB[$k]}")"; done; } > "$JOB_DIR/job" 2>/dev/null && return 0
  fi
  return 1
}
job_set() { JOB[$1]=$2; job_write; }

S_ID=() S_TITLE=() S_NODE=() S_DB=() S_STATE=() S_DETAIL=() S_STAGE=()
steps_write() {
  local i tmp="$JOB_DIR/steps.tmp" ok try
  for try in 1 2; do
    ok=1
    : > "$tmp" 2>/dev/null || ok=0
    if [ $ok = 1 ]; then
      for i in "${!S_ID[@]}"; do
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$((i + 1))" "${S_ID[$i]}" "${S_TITLE[$i]}" "${S_NODE[$i]}" "${S_DB[$i]}" \
          "${S_STATE[$i]}" "$(one_line "${S_DETAIL[$i]}")" "${S_STAGE[$i]:-}" >> "$tmp" 2>/dev/null || { ok=0; break; }
      done
    fi
    [ $ok = 1 ] && mv -f "$tmp" "$JOB_DIR/steps" 2>/dev/null && return 0
    rm -f "$tmp"
    [ "$try" = 1 ] && state_full
  done
  if [ ! -w "$JOB_DIR" ] && [ -w "$JOB_DIR/steps" ]; then
    { for i in "${!S_ID[@]}"; do
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$((i + 1))" "${S_ID[$i]}" "${S_TITLE[$i]}" "${S_NODE[$i]}" "${S_DB[$i]}" \
          "${S_STATE[$i]}" "$(one_line "${S_DETAIL[$i]}")" "${S_STAGE[$i]:-}"
      done; } > "$JOB_DIR/steps" 2>/dev/null && return 0
  fi
  return 1
}
step_add() { S_STAGE+=("$1"); S_ID+=("$2"); S_TITLE+=("$3"); S_NODE+=("$4"); S_DB+=("$5"); S_STATE+=(pending); S_DETAIL+=(""); }
# the step table is the one record of where a run or plan is (a job killed in it says so from there, as status shows it)
step_set() { S_STATE[$1]=$2; [ $# -ge 3 ] && S_DETAIL[$1]=$3; steps_write; }

# ------------------------------------------------ lock: content-based, flock only while the file is changed

lock_edit() {   # lock_edit <function>: runs the function with the lock file content in $LOCKED, under flock
  local rc
  exec {lfd}>>"$LOCK"
  flock -x "$lfd"
  LOCKED=$(cat "$LOCK" 2>/dev/null)
  "$1"
  rc=$?
  exec {lfd}>&-
  return $rc
}
lock_in_use() {   # 0 when another job holds the lock
  # running: held while its script lives, and after it died without finishing (interrupted) until that job is rolled
  # back. blocked: a job stopped with rollback_blocked, held until it is rolled back. Only that job's rollback passes.
  local w u p t st
  read -r w u p t <<< "$LOCKED"
  [ "$u" = "$UUID" ] && return 1
  case $w in
    running)
      [ "$(proc_start "$p")" = "$t" ] && return 0
      [[ $u =~ ^[0-9a-f]+$ ]] || return 1
      st=$(sed -n 's/^status=//p; s/^action=/action /p; s/^ending=/ending /p; s/^lock_held=/lock_held /p' "${JOB_DIR%/*}/$u/job" 2>/dev/null | tr '\n' ' ')
      # it died after deciding its end (ending), before letting go of this lock: held only if that end keeps it
      if [[ " $st " == *" ending "* ]] && [[ " $st " != *" ending  "* ]] && [[ " $st " == *" running "* ]]; then
        [[ " $st " == *" lock_held yes "* || " $st " == *" ending rollback_blocked "* ]]; return
      fi
      # a plan changes nothing: it does not hold the lock after it died (interrupted: marked by ha_watch.sh)
      [[ " $st " == *" running "* || " $st " == *" interrupted "* ]] && [[ " $st " != *" action plan "* ]] && [[ " $st " != *" action cleanup "* ]] ;;
    blocked) return 0 ;;
    starting) [ $(( $(epoch) - p )) -lt 60 ] ;;
    *) return 1 ;;
  esac
}
lock_take_fn() {
  if lock_in_use; then return 1; fi
  printf 'running %s %s %s\n' "$UUID" "$$" "$(proc_start $$)" > "$LOCK"
}
lock_free_fn() { case $LOCKED in "running $UUID "*) : > "$LOCK" ;; esac; }
lock_block_fn() { case $LOCKED in "running $UUID "*) printf 'blocked %s\n' "$UUID" > "$LOCK" ;; esac; }

# ------------------------------------------------ agent and remote execution

declare -A NODE_LOCAL=() NODE_INFO=() N_CUBRID=()
OUT="" RC=0 ANSWERED_N=0 LAST_NOT_SENT=0 LAST_ACTION="" LAST_ARGS="" TIMED_OUT=0 CANCEL_KILLED=0 NO_RESULT=0 MAY_HAVE_RUN=0 CONN_LOST=0 UNDO_FAILED=0
# Each command runs in the background so a cancel is noticed at once. interruptible: on cancel the client is
# stopped (the agent then drops the transfer); otherwise the command is waited for, up to its limit.
proc_alive() { local st; st=$(cat "/proc/$1/stat" 2>/dev/null) || return 1; st=${st##*) }; [ "${st%% *}" != Z ]; }
run_bg() {   # run_bg <limit seconds> <interruptible 0|1> <command...> ; sets OUT, RC
  local limit=$1 intr=$2 pid t0 tmp noted=0
  shift 2
  TIMED_OUT=0 CANCEL_KILLED=0
  # nothing changes once the undo log cannot be written (I4)
  if [ "$UNDO_FAILED" = 1 ] && [ "$IN_ROLLBACK" = 0 ]; then OUT="the undo log cannot be written"; RC=1; return 1; fi
  tmp=$(mktemp "$JOB_DIR/out.XXXXXX")
  # an asynchronous command gets /dev/null as stdin unless it is given one explicitly
  "$@" < "${RUN_IN:-/dev/null}" > "$tmp" 2>&1 &
  pid=$!
  t0=$(epoch)
  while proc_alive "$pid"; do
    if [ "$CANCEL" = 1 ] && [ "$IN_ROLLBACK" = 0 ]; then
      if [ "$intr" = 1 ]; then
        kill "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
        OUT=$(cat "$tmp"); rm -f "$tmp"; RC=130; CANCEL_KILLED=1
        return 130
      fi
      if [ $noted = 0 ]; then
        noted=1
        job_set detail "cancel pending: waiting for $(one_line "$*" | cut -c1-150)"
      fi
    fi
    if [ $(( $(epoch) - t0 )) -gt "$limit" ]; then
      # KILL: during the rollback TERM is ignored, and an ignored signal stays ignored in the commands it starts
      kill -KILL "$pid" 2>/dev/null
      wait "$pid" 2>/dev/null
      OUT=$(cat "$tmp"); rm -f "$tmp"; RC=124; TIMED_OUT=1
      return 124
    fi
    sleep 0.2
  done
  wait "$pid"
  RC=$?
  # a trapped signal (the cancel's TERM) ends wait early with 128+n while the command's own status is still to come:
  # wait again for the command itself (not killed: TERM went to this shell only)
  local r
  while [ "$RC" -gt 128 ]; do
    wait "$pid" 2>/dev/null; r=$?
    [ "$r" = 127 ] && break   # no such child any more: RC stays
    RC=$r
    [ "$RC" -gt 128 ] && ! kill -0 "$pid" 2>/dev/null && break
  done
  OUT=$(cat "$tmp")
  rm -f "$tmp"
  return $RC
}

ssh_node() { ssh -F "$SSH_CONFIG" -T "$@"; }
# ssh60 <host> <remote command>: timeout 60 ssh with the output through a file, printed after it ends. A command that
# goes through the shared connection (ControlMaster) hands it its stdout: a $(...) on ssh itself waits until the shared
# connection dies (about 3 minutes on a node that went silent), not the 60 s (AUDITOR 8-1). stdin is the caller's
ssh60() {
  local f rc
  f=$(mktemp) || { echo "cannot make a temporary file"; return 125; }
  timeout 60 ssh -F "$SSH_CONFIG" -T "$1" "$2" > "$f" 2>&1; rc=$?
  cat "$f"; rm -f "$f"
  return $rc
}
ssh_alive() { timeout 10 ssh -F "$SSH_CONFIG" -O check "$1" </dev/null >/dev/null 2>&1; }

# the node's $CUBRID, read through its login shell (bash: .bash_profile, csh/tcsh: .cshrc); the command line stays
# fixed ("sh -s"), the small reader comes on stdin
discover_cubrid() {   # discover_cubrid <host> : sets N_CUBRID[host]; OUT has the reason when it fails (DISC_RC: 124 no answer, 255 ssh)
  local out
  DISC_RC=0
  out=$(ssh60 "$1" 'sh -s' <<'READ'
s=$(getent passwd "$(id -un)" | cut -d: -f7)
case $s in
  */csh|*/tcsh) v=$("$s" -c 'echo "$CUBRID"' </dev/null 2>/dev/null) ;;
  *) v=$(bash -l -c 'echo "$CUBRID"' </dev/null 2>/dev/null) ;;
esac
echo "@@CUBRID=$v"
READ
)
  local v rc=$?
  # M28: no answer in time and a failed ssh are said as such, not as "CUBRID not found"
  if [ $rc -eq 124 ]; then DISC_RC=124 OUT="no answer from $1 in 60 s"; return 1; fi
  if [ $rc -eq 255 ]; then DISC_RC=255 OUT="ssh to $1 failed: $(printf '%s\n' "$out" | grep -v '^$' | tail -1)"; return 1; fi
  v=$(printf '%s\n' "$out" | sed -n 's/^@@CUBRID=//p' | tail -1)
  if [ -z "$v" ] || ! valid_path "$v"; then OUT=${v:-$(printf '%s\n' "$out" | grep -v '^$' | tail -1)}; return 1; fi
  N_CUBRID[$1]=$v
}

# A call of the node script: on stdin a line with the number of arguments, then each argument ended by a NUL
# ("--job" <uuid> <action> <args...>); for recv the file follows (FEED_DATA from byte FEED_FROM).
FEED_DATA="" FEED_FROM=0
# throttle <bytes per second>: stdin to stdout, at most that many bytes in each second (no extra tools: dd reads
# up to a second's worth, then the rest of the second is slept away)
throttle() {
  local per=$1 bs=65536 cnt t0 ms bytes
  cnt=$(( (per + bs - 1) / bs ))
  while :; do
    t0=$(date +%s%N)
    { bytes=$(dd bs=$bs count=$cnt iflag=fullblock 2>&1 >&3 | sed -n 's/^\([0-9]*\) bytes.*/\1/p'); } 3>&1
    # the end of the data (a short read): no wait after the last part
    [ "${bytes:-0}" -lt $(( cnt * bs )) ] && return 0
    ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    [ $ms -lt 1000 ] && sleep "0.$(printf '%03d' $(( 1000 - ms )))"
  done
}
write_call() {   # write_call <file> <action> [args...]
  local f=$1
  shift
  { printf '%s\n' "$(( $# + 2 ))"; printf '%s\0' --job "$UUID" "$@"; } > "$f"
}
kill_tree() {   # kill_tree <pid> : the process and its children (a pipeline started in the background)
  local c
  for c in $(awk -v p="$1" '{ s=$0; sub(/.*\) /, "", s); split(s, f, " "); if (f[2] == p) { n=split(FILENAME, q, "/"); print q[3] } }' /proc/[0-9]*/stat 2>/dev/null); do
    kill_tree "$c"
  done
  kill -KILL "$1" 2>/dev/null
}

# on_node <host> <limit> <interruptible> <action> [args...] : the node action's output in OUT, status in RC.
# Flags for the caller: TIMED_OUT / CANCEL_KILLED (from run_bg), NO_RESULT (no @@END line), CONN_LOST (the host's
# connection is gone), MAY_HAVE_RUN (no result although the command may have started).
on_node() {
  local host=$1 limit=$2 intr=$3 call feeder="" fifo="" not_sent="" undo_n
  undo_n=$(grep -c '^U' "$UNDO" 2>/dev/null); undo_n=${undo_n:-0}
  LAST_NOT_SENT=0
  shift 3
  LAST_ACTION="$host $1" LAST_ARGS="${*:2}"
  log "$host: $*"
  NO_RESULT=0 MAY_HAVE_RUN=0 CONN_LOST=0
  call=$(mktemp "$JOB_DIR/call.XXXXXX")
  write_call "$call" "$@"
  # the command in flight: a rollback of a job that was killed reads it (it may still run on the node)
  printf '%s\n' "$host $*" > "$JOB_DIR/inflight"
  local in=$call
  if [ -n "$FEED_DATA" ]; then
    # the call and then the data, through a FIFO so ssh (or bash) stays the direct child that run_bg stops
    fifo="$call.fifo"; mkfifo -m 600 "$fifo"
    if [ "$TRANSFER_MB" -gt 0 ]; then
      { cat "$call"; tail -c +$(( FEED_FROM + 1 )) "$FEED_DATA" | throttle $(( TRANSFER_MB * 1048576 )); } > "$fifo" 2>/dev/null &
    else
      { cat "$call"; tail -c +$(( FEED_FROM + 1 )) "$FEED_DATA"; } > "$fifo" 2>/dev/null &
    fi
    feeder=$!
    in=$fifo
  fi
  if [ "$UNDO_FAILED" = 1 ] && [ "$IN_ROLLBACK" = 0 ]; then
    RC=1; TIMED_OUT=0; CANCEL_KILLED=0; not_sent="the undo log cannot be written, so nothing more is changed (the list of changes may be incomplete)"
  elif [ "${NODE_LOCAL[$host]:-0}" = 1 ]; then
    RUN_IN=$in run_bg "$limit" "$intr" bash "$NODE_SCRIPT_L"
  elif [ -z "${N_CUBRID[$host]:-}" ] && ! discover_cubrid "$host"; then
    RC=255; TIMED_OUT=0; CANCEL_KILLED=0; not_sent="cannot find CUBRID there: $OUT"
    [ "${DISC_RC:-0}" = 124 ] && { TIMED_OUT=1; not_sent="$OUT"; }
    [ "${DISC_RC:-0}" = 255 ] && not_sent="$OUT"
  elif ! ssh_alive "$host"; then
    RC=255; TIMED_OUT=0; CANCEL_KILLED=0; not_sent="the connection to $host is gone"
  else
    RUN_IN=$in run_bg "$limit" "$intr" ssh -F "$SSH_CONFIG" -T "$host" "${N_CUBRID[$host]}/share/cms/ha_node.sh"
  fi
  if [ -n "$feeder" ]; then kill_tree "$feeder"; wait "$feeder" 2>/dev/null; fi
  rm -f "$call" "$fifo" "$JOB_DIR/inflight"
  FEED_DATA="" FEED_FROM=0
  if [ -n "$not_sent" ]; then
    # nothing was sent: the command did not start there
    NO_RESULT=1 MAY_HAVE_RUN=0 LAST_NOT_SENT=1
    [ "${NODE_LOCAL[$host]:-0}" = 1 ] || ssh_alive "$host" || CONN_LOST=1
    OUT="$not_sent (the command was not started)"
    printf '  %s\n' "$OUT" >> "$LOG"
    return 255
  fi
  local full=$OUT body
  body=$(printf '%s\n' "$full" | awk '/^@@BEGIN$/ { on=1; next } /^@@END / { on=0; next } on')
  printf '%s\n' "$full" | sed 's/^/  /' >> "$LOG"
  # M28: a call that ran out of time says so first (the output so far follows)
  if [ "$TIMED_OUT" = 1 ]; then OUT="no answer from $host in $limit s${body:+: $body}"; return $RC; fi
  if [ "$CANCEL_KILLED" = 1 ]; then OUT=$body; return $RC; fi
  if ! printf '%s\n' "$full" | grep -q '^@@END '; then
    NO_RESULT=1
    # the last meaningful line (not the markers of the node script)
    OUT=$(printf '%s\n' "$full" | grep -v '^[[:space:]]*$' | grep -v '^@@' | tail -1)
    [ -n "$OUT" ] || OUT="no result from $host"
    if [ "${NODE_LOCAL[$host]:-0}" = 1 ]; then MAY_HAVE_RUN=1
    elif ! ssh_alive "$host"; then
      # 255 and no result and the master is gone: the connection broke (the command may have started)
      CONN_LOST=1; MAY_HAVE_RUN=1; OUT="the connection to $host broke: $OUT"
    else
      # some other ssh failure (a session refused, ...): the command may still have started
      MAY_HAVE_RUN=1; OUT="ssh to $host failed: $OUT"
    fi
    [ "$RC" -eq 0 ] && RC=255
    return "$RC"
  fi
  OUT=$body
  # an answer came: every change recorded before this call is known to have been done or tried
  ANSWERED_N=$undo_n
  RC=$(printf '%s\n' "$full" | sed -n 's/^@@END \([0-9]*\).*/\1/p' | tail -1)
  return "${RC:-1}"
}

# send_file <host> <local file> <remote file> : through the node's recv (size and sha256 compared there). U11: one
# try's time limit follows the file's size (three times its time at the transfer limit, 16 MB/s without one; at least
# 6 hours). A try that broke off or ran out of time goes on from what arrived (--append) while the connection is there
# and the tries get further; three tries in a row without progress (or 10 in all) fail
send_file() {
  local h=$1 f=$2 dst=$3 size sum off=0 last=0 stuck=0 tries=0 mode=() lim rate a to
  size=$(wc -c < "$f" | tr -d ' '); sum=$(sha256sum "$f" | cut -d' ' -f1)
  rate=$(( TRANSFER_MB > 0 ? TRANSFER_MB * 1048576 : 16777216 ))
  lim=$(( size / rate * 3 )); [ "$lim" -ge 21600 ] || lim=21600
  while :; do
    FEED_DATA=$f FEED_FROM=$off
    on_node "$h" "$lim" 1 recv "$dst" "$size" "$sum" "${mode[@]}" && return 0
    [ "$CANCEL_KILLED" = 1 ] && return 130
    [ "$CONN_LOST" = 1 ] && return 1
    tries=$((tries + 1)) to=$TIMED_OUT
    # what arrived, read twice: a receiver whose input was cut ends at once; one that still writes is not added to
    sleep 1
    on_node "$h" 60 0 recv_size "$dst" || return 1
    a=$(printf '%s\n' "$OUT" | sed -n 's/^SIZE //p'); a=${a:-0}
    sleep 2
    on_node "$h" 60 0 recv_size "$dst" || return 1
    off=$(printf '%s\n' "$OUT" | sed -n 's/^SIZE //p'); off=${off:-0}
    [ "$a" = "$off" ] || { OUT="the receiver on $h still writes after its try ended"; return 1; }
    if [ "$off" -gt "$last" ] && [ "$off" -lt "$size" ]; then stuck=0 last=$off
    else stuck=$((stuck + 1))
    fi
    if [ "$off" -gt 0 ] && [ "$off" -lt "$size" ]; then mode=(--append); else off=0 last=0 mode=(); fi
    [ "$stuck" -lt 3 ] && [ "$tries" -lt 10 ] || return 1
    log "$h: transfer of $f continues from byte $off (the last try $([ "$to" = 1 ] && echo "ran out of its $lim s" || echo "broke off"))"
  done
}

kv() { printf '%s\n' "$1" | sed -n "s/^$2=//p" | head -1; }
# mode_is <mode output> <db> <state>: the line "<db> <state>" of the node's mode answer, exactly (M05: "log active" is
# not "applog active")
mode_is() { printf '%s\n' "$1" | grep -qxF "$2 $3"; }

# ------------------------------------------------ undo log

UNDO="$JOB_DIR/undo"
undo_add() {   # undo_add <step no> <host> <kind> [args...] (no tabs in values)
  local n
  n=$(( $(grep -c '^U' "$UNDO" 2>/dev/null || echo 0) + 1 ))
  local IFS=$'\t'
  if ! printf 'U\t%s\t%s\t%s\t%s\n' "$n" "$1" "$2" "${*:3}" >> "$UNDO"; then
    UNDO_FAILED=1
    return 1
  fi
}

# ------------------------------------------------ failure and cancel

FAIL_CODE="" FAIL_MSG=""
fail() { FAIL_CODE=$1; FAIL_MSG=$2; return 1; }
# call_why: why the last on_node call gave no usable answer (its output, or the time limit that ended it)
call_why() { if [ "$TIMED_OUT" = 1 ]; then printf 'no answer in time'; else one_line "$OUT" | cut -c1-200; fi; }
# A command that did not answer in time: the long ones and the ones that start or stop CUBRID processes may still
# be running on the node, so nothing is undone on top of them (rollback_blocked). The others (file and folder
# edits, reads) finish at once on the node: no answer means the connection is gone, and the job rolls back.
may_still_run() {
  case $1 in
    restore|first_copylog|backup|ha_start|ha_stop|server_start|server_ensure|server_stop|server_stop_ensure|master_down|master_start|reload|reload_ensure|repl|repl_stop_ensure|down|ha_start_bg|up_rest) return 0 ;;
  esac
  return 1
}
trap 'CANCEL=1; log "cancel requested"' TERM INT

# ------------------------------------------------ inputs

NEW_HOST=() NEW_ROLE=() NEW_PORT=() NEW_USER=()
EX_HOST=() EX_PORT=() EX_USER=() EX_ROLE=()
declare -A GIVEN_IP=()
EXTRA_NAMES=()   # --hosts-entry names: in the table even when no node looks them up
ipv4_ok() { [[ $1 =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] && [ "${BASH_REMATCH[1]}" -le 255 ] && [ "${BASH_REMATCH[2]}" -le 255 ] && [ "${BASH_REMATCH[3]}" -le 255 ] && [ "${BASH_REMATCH[4]}" -le 255 ]; }
parse_inputs() {
  local s r h p u
  for s in "${NEW_SPEC[@]}"; do
    IFS=: read -r r h p u _ <<< "$s"
    [ "$r" = slave ] || [ "$r" = replica ] || { fail usage "bad --new $s (role slave or replica)"; return 1; }
    valid_name "$h" && [[ $p =~ ^[0-9]{1,5}$ ]] && valid_name "$u" || { fail usage "bad --new $s"; return 1; }
    NEW_ROLE+=("$r"); NEW_HOST+=("$h"); NEW_PORT+=("$p"); NEW_USER+=("$u")
  done
  for s in "${EXIST_SPEC[@]}"; do
    IFS=: read -r h p u _ <<< "$s"
    valid_name "$h" && [[ $p =~ ^[0-9]{1,5}$ ]] && valid_name "$u" || { fail usage "bad --existing $s"; return 1; }
    EX_HOST+=("$h"); EX_PORT+=("$p"); EX_USER+=("$u")
  done
  for s in "${DBS_ARG[@]}"; do valid_name "$s" || { fail usage "bad --db $s"; return 1; }; done
  for s in "$REPL_HOME" "$BK_PATH" "$RBK_PATH"; do
    [ -z "$s" ] || valid_path "$s" || { fail usage "bad path $s"; return 1; }
  done
  valid_name "$HA_GROUP" && [[ $HA_PORT_ID =~ ^[0-9]{1,5}$ ]] || { fail usage "bad --ha-group or --ha-port-id"; return 1; }
  case $NAME_RES in cubrid_hosts|os_hosts) ;; *) fail usage "bad --name-resolution $NAME_RES"; return 1 ;; esac
  for s in "${NODE_IP_ARG[@]}"; do
    h=${s%%=*} p=${s#*=}
    valid_name "$h" && ipv4_ok "$p" || { fail usage "bad --node-ip $s"; return 1; }
    [[ " ${NEW_HOST[*]} ${EX_HOST[*]} " == *" $h "* ]] || { fail usage "--node-ip $h: not a node of the job"; return 1; }
    GIVEN_IP[${h,,}]=$p
  done
  for s in "${HOSTS_ARG[@]}"; do
    EXTRA_NAMES+=("${s%%=*}")
    h=${s%%=*} p=${s#*=}
    valid_name "$h" && ipv4_ok "$p" || { fail usage "bad --hosts-entry $s"; return 1; }
    GIVEN_IP[${h,,}]=$p
  done
  if [ "$MODE" = apply ]; then
    [ ${#NEW_HOST[@]} -eq 0 ] || { fail usage "--mode apply adds no node (no --new)"; return 1; }
    local f k
    for s in "${CHANGED_ARG[@]}"; do
      IFS=: read -r h f k <<< "$s"
      # key: a [common] key, "[section] key", a database name (databases.txt), none (cubrid_hosts.conf)
      valid_name "$h" && case $f in
          cubrid_ha.conf|cubrid.conf) [[ $k =~ ^(\[[@A-Za-z0-9._-]+\]\ )?[A-Za-z0-9_]+$ ]] ;;
          databases.txt) valid_name "$k" ;;
          cubrid_hosts.conf) [ -z "$k" ] ;;
          *) false ;;
        esac || { fail usage "bad --changed-key $s (host:file:key)"; return 1; }
    done
  else
    case $ACTION in plan|run) [ ${#NEW_HOST[@]} -ge 1 ] || { fail usage "no new node (--new)"; return 1; } ;; esac
  fi
  local all=" " x
  for x in "${NEW_HOST[@]}" "${EX_HOST[@]}"; do
    [[ $all == *" $x "* ]] && { fail usage "$x is listed twice"; return 1; }
    all+="$x "
  done
  return 0
}

# "group@h1:h2" helpers
list_group() { printf '%s' "${1%%@*}"; }
list_hosts() { local l=${1#*@}; printf '%s' "${l//:/ }"; }
join_by() { local IFS=$1; shift; printf '%s' "$*"; }

# ------------------------------------------------ S1 precheck

L=$(uname -n)
LOCAL_STATE="" CASE_NO=0 VERSION=""
D=() NODE_LIST="" REPLICA_LIST="" SYNC_MODE="" HA_CONF_LOCAL="" UP_BEFORE=() OTHERS_UP=() SINGLES=()
SRC_STATE=master
NEW_SLAVES=() NEW_REPLICAS=()
declare -A DB_VOL=() DB_LOG=() DB_LOB=() DB_HOSTS=() PK_STATUS=() PK_TABLES=() PK_MSG=()
WARN=()

st_precheck() {
  local want_master=$MASTER_HOST
  MASTER_HOST=$L
  NODE_LOCAL[$L]=1
  # S1: the HA group lock on every node of the job (run takes it, plan only looks)
  if [ "$ACTION" = run ]; then group_lock take || return 1; else group_lock check || return 1; fi
  on_node "$L" 60 0 info || { fail precheck_failed "cannot read this server: $OUT"; return 1; }
  NODE_INFO[$L]=$OUT
  [ -z "$(kv "$OUT" SERVERS_ERROR)" ] || { fail precheck_failed "cannot read which databases run here (cubrid server status: $(kv "$OUT" SERVERS_ERROR))"; return 1; }
  SA_L_SERVERS=$(kv "$OUT" SERVERS)
  VERSION=$(kv "$OUT" VERSION)
  [ -n "$VERSION" ] || { fail precheck_failed "cannot read the CUBRID version here"; return 1; }
  local mode db dbtxt="$CUBRID_DATABASES/databases.txt" i x
  mode=$(kv "$OUT" HA_MODE)
  read -ra UP_BEFORE <<< "$(kv "$OUT" SERVERS)"
  case $mode in
    on|yes)
      [ ${#DBS_ARG[@]} -eq 0 ] || { fail usage "--db is for a single server; here the databases are ha_db_list"; return 1; }
      NODE_LIST=$(kv "$OUT" HA_NODE_LIST); REPLICA_LIST=$(kv "$OUT" HA_REPLICA_LIST); SYNC_MODE=$(kv "$OUT" HA_SYNC)
      read -ra D <<< "$(kv "$OUT" HA_DB_LIST | tr ',:' '  ')"
      [ ${#D[@]} -ge 1 ] || { fail precheck_failed "ha_db_list is empty"; return 1; }
      on_node "$L" 120 0 mode "${D[@]}" || { fail precheck_failed "cannot read the HA mode of ${D[*]} here: $(call_why)"; return 1; }
      if printf '%s\n' "$OUT" | grep -qE '^[^ ]+ standby$'; then LOCAL_STATE=slave; else LOCAL_STATE=master; fi
      for db in "${D[@]}"; do
        if [[ $LOCAL_STATE = master ]] && ! mode_is "$OUT" "$db" active; then
          fail master_not_active "$db is not the active master here: $(printf '%s\n' "$OUT" | grep "^$db ")"; return 1
        fi
      done
      ;;
    replica)
      [ ${#DBS_ARG[@]} -eq 0 ] || { fail usage "--db is for a single server; here the databases are ha_db_list"; return 1; }
      NODE_LIST=$(kv "$OUT" HA_NODE_LIST); REPLICA_LIST=$(kv "$OUT" HA_REPLICA_LIST); SYNC_MODE=$(kv "$OUT" HA_SYNC)
      read -ra D <<< "$(kv "$OUT" HA_DB_LIST | tr ',:' '  ')"
      [ ${#D[@]} -ge 1 ] || { fail precheck_failed "ha_db_list is empty"; return 1; }
      LOCAL_STATE=replica ;;
    *) LOCAL_STATE=single ;;
  esac
  # cases 5 and 6: this slave or replica is the backup source; the master is remote (the master of the heartbeat
  # list here). restoreslave -s keeps the source's applied position of the master's log; the first log copy comes
  # from the master (as ha_make_slavedb.sh of the engine does)
  if [ "$LOCAL_STATE" = slave ] || [ "$LOCAL_STATE" = replica ]; then
    if [ "$LOCAL_STATE" = slave ]; then CASE_NO=5; else CASE_NO=6; fi
    SRC_STATE=$LOCAL_STATE
    on_node "$L" 120 0 mode "${D[@]}" || { fail precheck_failed "cannot read the HA mode of ${D[*]} here: $(call_why)"; return 1; }
    for db in "${D[@]}"; do
      mode_is "$OUT" "$db" standby || { fail precheck_failed "$db is not running as standby here (the backup source): $(printf '%s\n' "$OUT" | grep "^$db ")"; return 1; }
    done
    on_node "$L" 60 0 hb_status || { fail precheck_failed "cannot read the heartbeat status here (to find the master): $(call_why)"; return 1; }
    MASTER_HOST=$(printf '%s\n' "$OUT" | sed -n 's/^[[:space:]]*Node \([^ ]*\) (priority [0-9]*, state master).*/\1/p' | head -1)
    [ -n "$MASTER_HOST" ] || { fail precheck_failed "no master in the heartbeat list here: $(printf '%s\n' "$OUT" | grep -E '^[[:space:]]*Node ' | tr -s ' ' | tr '\n' ';')"; return 1; }
    [[ " $(list_hosts "$NODE_LIST") " == *" $MASTER_HOST "* ]] || { fail precheck_failed "the master $MASTER_HOST is not in ha_node_list ($NODE_LIST)"; return 1; }
    if [ "$LOCAL_STATE" = replica ] && [ "$MODE" = add ]; then
      WARN+=("the backup source $L is a replica: the engine removes its archive logs freely (force_remove_log_archives=yes), so a long backup there can fail; for a large database run the job on the master or a slave")
    fi
  fi
  if [ -n "$want_master" ] && [ "$want_master" != "$MASTER_HOST" ]; then
    fail precheck_failed "--master-host $want_master is not the master ($MASTER_HOST)"; return 1
  fi
  for i in "${!NEW_HOST[@]}"; do
    [ "${NEW_ROLE[$i]}" = slave ] && NEW_SLAVES+=("${NEW_HOST[$i]}") || NEW_REPLICAS+=("${NEW_HOST[$i]}")
  done
  if [ "$MODE" = apply ] && [ "$LOCAL_STATE" = single ]; then
    fail precheck_failed "this server does not run HA (ha_mode is off): there is nothing to apply"; return 1
  fi
  if [ "$LOCAL_STATE" = single ]; then
    [ ${#DBS_ARG[@]} -ge 1 ] || { fail usage "this server is not HA: give the databases to put into HA with --db"; return 1; }
    [ -z "$(kv "${NODE_INFO[$L]}" HA_NODE_LIST)" ] || { fail precheck_failed "cubrid_ha.conf already has ha_node_list; fix the HA settings by hand first"; return 1; }
    [ ${#EX_HOST[@]} -eq 0 ] || { fail usage "a single server has no existing nodes"; return 1; }
    D=("${DBS_ARG[@]}")
    for db in "${D[@]}"; do
      [ -z "$(conf_get "$CUBRID/conf/cubrid.conf" "[@$db]" ha_mode)" ] || { fail precheck_failed "cubrid.conf sets ha_mode in [@$db]; remove it first"; return 1; }
    done
    NODE_LIST="$HA_GROUP@$L"; REPLICA_LIST=""; SYNC_MODE=sync
    OTHERS_UP=() SINGLES=()
    for x in "${UP_BEFORE[@]}"; do [[ " ${D[*]} " == *" $x "* ]] || OTHERS_UP+=("$x"); done
    # row 114: a databases.txt that cannot be read is the cause here, not a later check
    [ -r "$dbtxt" ] || { fail precheck_failed "cannot read $dbtxt"; return 1; }
    while read -r x _; do
      [ -n "$x" ] && [[ $x != \#* ]] && [[ " ${D[*]} " != *" $x "* ]] && [[ " ${SINGLES[*]} " != *" $x "* ]] && SINGLES+=("$x")
    done < "$dbtxt"
    if [ ${#NEW_SLAVES[@]} -ge 1 ]; then CASE_NO=1; else CASE_NO=2; fi
  else
    if [ "$LOCAL_STATE" = master ]; then
      if [ ${#NEW_SLAVES[@]} -ge 1 ]; then CASE_NO=3; else CASE_NO=4; fi
    fi
    # the existing nodes must be exactly the other members of both lists
    local want=() h
    for h in $(list_hosts "$NODE_LIST"); do [ "$h" = "$L" ] || want+=("$h"); done
    [ -z "$REPLICA_LIST" ] || for h in $(list_hosts "$REPLICA_LIST"); do [ "$h" = "$L" ] || want+=("$h"); done
    for h in "${want[@]}"; do
      [[ " ${EX_HOST[*]} " == *" $h "* ]] || { fail precheck_failed "$h is in this server's HA lists; give it with --existing so it learns the new nodes"; return 1; }
    done
    for h in "${EX_HOST[@]}"; do
      [[ " ${want[*]} " == *" $h "* ]] || { fail precheck_failed "$h is not in this server's ha_node_list ($NODE_LIST) or ha_replica_list ($REPLICA_LIST)"; return 1; }
    done
    for h in "${NEW_HOST[@]}"; do
      [[ " $L ${want[*]} " != *" $h "* ]] || { fail precheck_failed "$h is already in the HA lists"; return 1; }
    done
    # the existing nodes in the order of the lists (slaves by priority, then replicas), whatever the input order
    local oh=() op=() ou=() orl=() j
    for h in "${want[@]}"; do
      for j in "${!EX_HOST[@]}"; do
        [ "${EX_HOST[$j]}" = "$h" ] || continue
        oh+=("$h"); op+=("${EX_PORT[$j]}"); ou+=("${EX_USER[$j]}")
        if [ "$h" = "$MASTER_HOST" ]; then orl+=(master)
        elif [[ " $(list_hosts "$NODE_LIST") " == *" $h "* ]]; then orl+=(slave); else orl+=(replica); fi
      done
    done
    EX_HOST=("${oh[@]}"); EX_PORT=("${op[@]}"); EX_USER=("${ou[@]}"); EX_ROLE=("${orl[@]}")
  fi
  for db in "${D[@]}"; do
    local line
    line=$(awk -v db="$db" '{ t=$0; sub(/^[ \t]+/, "", t); split(t, g, /[ \t]+/) } t !~ /^#/ && g[1] == db { print t; exit }' "$dbtxt")
    read -r _ DB_VOL[$db] DB_HOSTS[$db] DB_LOG[$db] DB_LOB[$db] <<< "$line"
    valid_path "${DB_VOL[$db]:-x}" && valid_path "${DB_LOG[$db]:-x}" || { fail precheck_failed "databases.txt has no usable line for $db"; return 1; }
    if grep -qs "^$db[[:space:]]" "$CUBRID/conf/autobackupdb.conf" "$CUBRID/conf/autoaddvoldb.conf"; then
      WARN+=("$db has automatic backup or volume adding set in the manager; avoid running them while this job runs")
    fi
  done
  # how HA runs here before the job (the rollback's HA check); a single server has none
  [ "$ACTION" = run ] && [ "$LOCAL_STATE" != single ] && ha_before_note "$L"
  [ "$MODE" = apply ] && { CASE_NO=0; return 0; }
  # HA replicates only tables with a primary key. The manager checks with the database logins of the screen
  # (pk_check in the job folder: "db<TAB>ok|partial|failed<TAB>tables or message"); this script gets no password.
  local st rest
  for db in "${D[@]}"; do
    IFS=$'\t' read -r _ st rest < <(awk -F'\t' -v d="$db" '$1 == d' "$JOB_DIR/pk_check" 2>/dev/null)
    case ${st:-} in
      ok) PK_STATUS[$db]=ok; PK_TABLES[$db]=$rest
          [ -n "$rest" ] && WARN+=("$db: tables without a primary key are not replicated: $rest") ;;
      partial) PK_STATUS[$db]=partial; PK_TABLES[$db]=$rest
          WARN+=("$db: not a dba account, only part of the tables checked${rest:+; without a primary key: $rest}") ;;
      failed) PK_STATUS[$db]=failed; PK_MSG[$db]=$rest; WARN+=("$db: primary keys not checked ($rest)") ;;
      *) PK_STATUS[$db]=not_logged_in; WARN+=("$db: primary keys not checked (not logged in)") ;;
    esac
  done
  BK_PATH=${BK_PATH:-$CUBRID_DATABASES}; BK_PATH=${BK_PATH%/}; [[ $BK_PATH == */ha_add_nodes_backup ]] || BK_PATH+=/ha_add_nodes_backup
  [ "$LOCAL_STATE" = single ] || check_ha_values || return 1
  # backup room here: the size of the databases' volumes
  local need=0 free sz
  for db in "${D[@]}"; do sz=$(du -sk "${DB_VOL[$db]}" 2>/dev/null | awk '{ print $1 * 1024 }'); DB_BYTES[$db]=${sz:-0}; need=$(( need + ${sz:-0} )); done
  on_node "$L" 60 0 free "$BK_PATH" || { fail precheck_failed "cannot read the free room of $BK_PATH: $(call_why)"; return 1; }
  free=$(printf '%s\n' "$OUT" | grep -E '^[0-9]+$' | tail -1)
  JOB[backup_bytes]=$need
  # a closer estimate of each backup: the used data pages (the backup source is this server)
  local w
  # row 115: an estimate that could not be read is said (the plan shows only the upper bound for that database)
  if on_node "$L" 300 0 used_bytes "${D[@]}"; then
    while read -r w db sz; do [ "$w" = USED ] && [[ $sz =~ ^[0-9]+$ ]] && DB_EST[$db]=$sz; done <<< "$OUT"
  fi
  local noest=()
  for db in "${D[@]}"; do [ -n "${DB_EST[$db]:-}" ] || noest+=("$db"); done
  [ ${#noest[@]} -eq 0 ] || WARN+=("the used size of ${noest[*]} could not be read (cubrid spacedb): the plan shows only the size of the volume folder")
  [ "${free:-0}" -gt "$need" ] || { fail no_room "not enough room in $BK_PATH (${free:-0} bytes free, about $need needed)"; return 1; }
  for i in "${!EX_HOST[@]}"; do NODE_LOCAL[${EX_HOST[$i]}]=0; done
  for i in "${!NEW_HOST[@]}"; do NODE_LOCAL[${NEW_HOST[$i]}]=0; done
  log "this server: $L ($LOCAL_STATE), CUBRID $VERSION, databases ${D[*]}, case $CASE_NO"
  return 0
}

# the HA settings copied to the new nodes have to pass the node script's value check (letters, digits, @:,._/-)
check_ha_values() {
  local k v bad=""
  while IFS=$'\t' read -r k v; do
    [ -n "$k" ] || continue
    [[ $k =~ ^[a-z_]+$ && $v =~ ^[A-Za-z0-9@:,._/-]*$ ]] || bad+="$k=$v "
  done < <(conf_pairs "$CUBRID/conf/cubrid_ha.conf" "[common]")
  [ -z "$bad" ] || { fail precheck_failed "cubrid_ha.conf has values the node script does not take: $bad"; return 1; }
}

# ------------------------------------------------ S2 node checks

declare -A N_CUBDB=() N_HOME=() N_MASTER=() N_COPYBASE=() N_OTHERS_UP=() N_OTHERS_REG=() NV=() NLG=() NLOB=()
ENV_DIFF=() HA_DIFF=()   # "host<TAB>key<TAB>its value<TAB>this server's value" (warnings, plan env_diffs / ha_param_diffs)
ENV_MISMATCH=()          # the same form: account and paths that differ from this server (refusal, plan env_mismatch)
declare -A DB_BYTES=()   # the size of each database's volume folder (an upper bound of its backup)
declare -A DB_EST=()     # its permanent data pages in use (spacedb): closer, a backup is often smaller still
ARV_CHECK=()   # "db<TAB>force<TAB>max<TAB>count<TAB>per hour<TAB>window s<TAB>status<TAB>message" (plan archive_check)

# archive_check: can the master remove an archive the new nodes still need before they copy from it? A new node
# starts copying the master's log at the backup's position only at S14. Until then nothing holds those archives:
# with force_remove_log_archives=no the server keeps what the slowest attached log copy (copylogdb) still needs,
# and keeps everything when none is attached (log_page_buffer.c logpb_remove_archive_logs_exceed_limit); with yes,
# or with attached copies that are caught up, only the newest log_max_archives remain. So the risk is: more than
# log_max_archives archives made between the backup and S14 (rate: the master's recent archives). Only warns; an
# archive that is really gone fails S14 (archive_gone).
archive_check() {
  local line db force max cnt first last per win need st msg
  on_node "$MASTER_HOST" 60 0 archive_info "${D[@]}" || { WARN+=("the master's archive logs could not be checked: $(one_line "$OUT" | cut -c1-200)"); return 0; }
  # the window: the transfer at the limit (upper bound; 100 MB/s without a limit) and 10 minutes for backup, restore
  # and the first copy
  local rate=$(( TRANSFER_MB > 0 ? TRANSFER_MB * 1048576 : 104857600 )) others
  # the nodes that copy the master's log now (a single server or a one-node HA group: none)
  others=$(( $(list_hosts "$NODE_LIST" | wc -w) + $(list_hosts "$REPLICA_LIST" | wc -w) - 1 ))
  [ "$others" -lt 0 ] && others=0
  win=$(( (${JOB[backup_bytes]:-0} * ${#NEW_HOST[@]} + rate - 1) / rate + 600 ))
  while read -r line; do
    set -- $line
    [ "${1:-}" = ARV ] || continue
    db=$2 force=$3 max=$4 cnt=$5 first=$6 last=$7 per=$8
    st=ok msg=""
    if [ "$max" = 2147483647 ]; then
      msg="log_max_archives is not set: archives are not removed"
    elif [ "$force" = no ] && [ "$others" -eq 0 ]; then
      msg="no other node copies from the master until the new nodes do: force_remove_log_archives=no keeps every archive"
    elif [ "$per" = - ]; then
      st=warn; msg="only the newest $max archives are kept (force_remove_log_archives=$force) and the rate is unknown ($cnt archives); if the master writes much during the work, raise log_max_archives there first"
    else
      need=$(( (per * win + 3599) / 3600 ))
      if [ "$need" -ge "$max" ]; then
        st=warn; msg="about $need archives may be made in about $(( win / 60 )) minutes of work ($per per hour), more than log_max_archives=$max kept: the archive a new node starts from can be removed; raise log_max_archives on the master for the work"
      else
        msg="about $need archives in about $(( win / 60 )) minutes ($per per hour), within log_max_archives=$max"
      fi
    fi
    [ "$force" = yes ] && [ "$max" != 2147483647 ] && [ "$st" = ok ] && { st=warn; msg="force_remove_log_archives=yes on the master: archives are removed beyond log_max_archives=$max whatever the slaves still need; $msg"; }
    ARV_CHECK+=("$db"$'\t'"$force"$'\t'"$max"$'\t'"$cnt"$'\t'"$per"$'\t'"$win"$'\t'"$st"$'\t'"$msg")
    [ "$st" = warn ] && WARN+=("$db on $MASTER_HOST: $msg")
  done <<< "$OUT"
}

# compare_env <host>: the login environment the manual asks to be the same on every node (PATH, LD_LIBRARY_PATH,
# CUBRID_TMP, TMPDIR). Each node's own $CUBRID is read as "$CUBRID" first: the installation folder may differ per
# node. A difference only warns.
compare_env() {
  local h=$1 key mine theirs lc hc
  lc=$(kv "${NODE_INFO[$L]}" CUBRID); hc=$(kv "${NODE_INFO[$h]}" CUBRID)
  for key in PATH LD_LIBRARY_PATH CUBRID_TMP TMPDIR; do
    mine=$(kv "${NODE_INFO[$L]}" "ENV_$key"); theirs=$(kv "${NODE_INFO[$h]}" "ENV_$key")
    [ -n "$lc" ] && mine=${mine//$lc/\$CUBRID}
    [ -n "$hc" ] && theirs=${theirs//$hc/\$CUBRID}
    [ "$mine" = "$theirs" ] && continue
    ENV_DIFF+=("$h"$'\t'"$key"$'\t'"$theirs"$'\t'"$mine")
    WARN+=("$h: $key differs from this server (there: ${theirs:-not set}; here: ${mine:-not set})")
  done
}

# env_match <host> <its ha_copy_log_base>: every node runs with the same account and paths as this server (the manual's
# HA setup; nodes with another account or home are not supported): the account, $CUBRID, $CUBRID_DATABASES, $HOME and
# the replication log folder (ha_copy_log_base as it takes effect: an unset one is $CUBRID_DATABASES; a new node's is
# what the job writes). Differences are collected (ENV_MISMATCH); the checks refuse them all at once after S2.
env_match() {
  local h=$1 k mine theirs
  local -A here=([account]="$(kv "${NODE_INFO[$L]}" ACCOUNT)" ['$CUBRID']="$(kv "${NODE_INFO[$L]}" CUBRID)"
    ['$CUBRID_DATABASES']="$(kv "${NODE_INFO[$L]}" CUBRID_DATABASES)" ['$HOME']="$(kv "${NODE_INFO[$L]}" HOME_DIR)"
    [ha_copy_log_base]="${N_COPYBASE[$L]}")
  local -A there=([account]="$(kv "${NODE_INFO[$h]}" ACCOUNT)" ['$CUBRID']="$(kv "${NODE_INFO[$h]}" CUBRID)"
    ['$CUBRID_DATABASES']="$(kv "${NODE_INFO[$h]}" CUBRID_DATABASES)" ['$HOME']="$(kv "${NODE_INFO[$h]}" HOME_DIR)"
    [ha_copy_log_base]="$2")
  for k in account '$CUBRID' '$CUBRID_DATABASES' '$HOME' ha_copy_log_base; do
    mine=${here[$k]%/} theirs=${there[$k]%/}
    # "." (no ha_copy_log_base, no $CUBRID_DATABASES): the log copies would go to whatever folder HA starts in
    [ "$k" = ha_copy_log_base ] && [ "$mine" = . ] && mine='. (not set: no ha_copy_log_base and no $CUBRID_DATABASES)'
    [ "$k" = ha_copy_log_base ] && [ "$theirs" = . ] && theirs='. (not set: no ha_copy_log_base and no $CUBRID_DATABASES)'
    [ "$mine" = "$theirs" ] && [[ $mine != .* ]] && continue
    ENV_MISMATCH+=("$h"$'\t'"$k"$'\t'"$theirs"$'\t'"$mine")
  done
}

# env_mismatch_msg [<host>]: one message for every difference, node by node (or of one node)
env_mismatch_msg() {
  local r h k v lv last="" out=""
  for r in "${ENV_MISMATCH[@]}"; do
    h=${r%%$'\t'*}; r=${r#*$'\t'}; k=${r%%$'\t'*}; r=${r#*$'\t'}; v=${r%%$'\t'*}; lv=${r#*$'\t'}
    [ -z "${1:-}" ] || [ "$h" = "$1" ] || continue
    if [ "$h" != "$last" ]; then out+="${out:+; }$h: "; last=$h; else out+=", "; fi
    out+="$k differs from this server (there: ${v:-not set}, here: ${lv:-not set})"
  done
  printf '%s; every node needs the same account and paths as this server' "$out"
}

# compare_ha_params <host>: an existing node's cubrid_ha.conf against this server's. The manual asks every HA
# parameter but ha_mode, ha_copy_sync_mode and ha_ping_hosts to be the same; the node lists are compared (strictly)
# in st_node_check and ha_copy_log_base is per node. A difference only warns.
compare_ha_params() {
  local h=$1 k v mine theirs
  declare -A a=() b=()
  while IFS= read -r v; do v=${v#HA_PARAM=}; a[${v%%=*}]=${v#*=}; done < <(printf '%s\n' "${NODE_INFO[$L]}" | grep '^HA_PARAM=')
  while IFS= read -r v; do v=${v#HA_PARAM=}; b[${v%%=*}]=${v#*=}; done < <(printf '%s\n' "${NODE_INFO[$h]}" | grep '^HA_PARAM=')
  for k in $(printf '%s\n' "${!a[@]}" "${!b[@]}" | sort -u); do
    case $k in ha_mode|ha_copy_sync_mode|ha_ping_hosts|ha_node_list|ha_replica_list|ha_copy_log_base) continue ;; esac
    mine=${a[$k]-}; theirs=${b[$k]-}
    [ "$mine" = "$theirs" ] && continue
    HA_DIFF+=("$h"$'\t'"$k"$'\t'"$theirs"$'\t'"$mine")
    WARN+=("$h: cubrid_ha.conf $k differs from this server (there: ${theirs:-not set}; here: ${mine:-not set})")
  done
}

# a path of this server rebased onto a new node: under its $CUBRID_DATABASES if it is under ours, else as it is
# ------------------------------------------------ names (cubrid_hosts.conf)

# The names the nodes' CUBRID looks up: the HA nodes, localhost, the hosts of databases.txt, the brokers'
# PREFERRED_HOSTS and ha_tcp_ping_hosts, of every node (each node's file gets the whole table). The address of a
# name: the one the request gives, else what the nodes use now (their cubrid_hosts.conf where use_user_hosts=yes,
# else the OS); the nodes that do not know a name are left out of the comparison.
NAME_USED=""
H_NAMES=() H_ENTRIES=()   # lower-case keys in order; "name=ip" for hosts_write
declare -A H_DISP=() H_USED=() H_IP=() H_BYNODE=() H_PROB=() H_MSG=() H_CONS=() F_LINE=() F_IP=()
NAME_FAIL_CODE="" NAME_FAIL_MSG=""
RP_PLAN=()   # "host<TAB>reason codes" the plan expects (a cub_master that keeps running on the old content)

is_yes() { case ${1,,} in yes|y|1|true|on) return 0 ;; esac; return 1; }
fqdn_ok() {   # the engine's host name rule for cubrid_hosts.conf
  local s=$1 l
  [ ${#s} -le 255 ] && [[ $s =~ ^[A-Za-z0-9.-]+$ ]] && ! ipv4_ok "$s" || return 1
  local IFS=.
  for l in $s; do [[ $l =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$ ]] && [ ${#l} -le 63 ] || return 1; done
  [[ $s != .* && $s != *. && $s != *..* ]]
}
name_add() {   # name_add <name> <used_by>
  local n=$1 k
  [ -n "$n" ] || return 0
  ipv4_ok "$n" && return 0
  k=${n,,}
  [ -n "${H_DISP[$k]:-}" ] || { H_DISP[$k]=$n; H_NAMES+=("$k"); }
  [[ " ${H_USED[$k]:-} " == *" $2 "* ]] || H_USED[$k]+="${H_USED[$k]:+ }$2"
}
node_lines() { printf '%s\n' "$1" | sed -n "s/^$2=//p"; }   # every line of a key (kv takes the first)

name_check() {
  local h k v x n ip info vals loop count cnt=0 all=("$L" "${EX_HOST[@]}" "${NEW_HOST[@]}") ask=()
  local -A byn=() seen_ip=()
  NAME_USED=$NAME_RES
  for h in "${all[@]}"; do
    is_yes "$(kv "${NODE_INFO[$h]}" USE_USER_HOSTS)" || continue
    if [ "$NAME_USED" != cubrid_hosts ]; then
      NAME_USED=cubrid_hosts
      WARN+=("$h already finds names with cubrid_hosts.conf (use_user_hosts=yes): the job writes the names to cubrid_hosts.conf on every node")
    fi
  done
  for h in "${all[@]}"; do name_add "$h" ha_node; done
  name_add localhost localhost
  for x in "${EXTRA_NAMES[@]}"; do name_add "$x" request; done
  for h in "${all[@]}"; do
    info=${NODE_INFO[$h]}
    while IFS= read -r v; do v=${v#*:}; for x in ${v//:/ }; do name_add "$x" databases_txt; done; done < <(node_lines "$info" DBHOST)
    for x in $(kv "$info" PREFERRED); do name_add "$x" preferred_hosts; done
    for x in $(kv "$info" TCP_PING); do name_add "$x" ha_tcp_ping_hosts; done
    while read -r ip n; do
      [ -n "$n" ] || continue
      [ -n "${F_LINE["$h ${n,,}"]:-}" ] || F_LINE["$h ${n,,}"]=$ip
      [ -n "${F_IP["$h $ip"]:-}" ] || F_IP["$h $ip"]=${n,,}
    done < <(node_lines "$info" HOSTS_LINE)
  done
  for k in "${H_NAMES[@]}"; do valid_name "${H_DISP[$k]}" && ask+=("${H_DISP[$k]}"); done
  for h in "${all[@]}"; do
    if ! on_node "$h" 60 0 getent_ips "${ask[@]}"; then WARN+=("$h: the names could not be looked up there: $(w=$(call_why); [ "$CANCEL_KILLED" = 1 ] && w="cancelled"; printf '%s' "${w:-no output, exit $RC}")"); continue; fi
    while read -r x n ip; do [ "$x" = IP ] && [ "$ip" != - ] && byn["$h ${n,,}"]=$ip; done <<< "$OUT"
  done
  for k in "${H_NAMES[@]}"; do
    vals=" " loop=0 count=0 H_BYNODE[$k]=""
    for h in "${all[@]}"; do
      if is_yes "$(kv "${NODE_INFO[$h]}" USE_USER_HOSTS)"; then v=${F_LINE["$h $k"]:-}; else v=${byn["$h $k"]:-}; fi
      H_BYNODE[$k]+="$h=$v "
      [ -n "$v" ] || continue
      if [ "$k" != localhost ] && [[ $v == 127.* ]]; then loop=1; continue; fi
      [[ $vals == *" $v "* ]] || { vals+="$v "; count=$((count + 1)); }
    done
    H_IP[$k]="" H_PROB[$k]="" H_MSG[$k]="" H_CONS[$k]=true
    [ $count -le 1 ] || H_CONS[$k]=false
    if [ -n "${GIVEN_IP[$k]:-}" ]; then
      H_IP[$k]=${GIVEN_IP[$k]}
      [ $count -eq 0 ] || [ "$vals" = " ${H_IP[$k]} " ] || H_CONS[$k]=false
    elif [ "$k" = localhost ]; then H_IP[$k]=127.0.0.1
    elif [ $count -eq 1 ]; then v=${vals# }; H_IP[$k]=${v% }
    elif [ $count -gt 1 ]; then H_PROB[$k]=inconsistent; H_MSG[$k]="the nodes have different addresses for it:${vals% }"
    elif [ $loop = 1 ]; then H_PROB[$k]=loopback; H_MSG[$k]="only a loopback address (127.x) for it; the other nodes cannot reach that"
    else H_PROB[$k]=unresolved; H_MSG[$k]="no node knows its address"
    fi
    if [ -z "${H_PROB[$k]}" ] && ! fqdn_ok "${H_DISP[$k]}"; then
      H_PROB[$k]=invalid_name; H_MSG[$k]="cubrid_hosts.conf takes letters, digits, '-' and '.' only (labels up to 63)"
    fi
    ip=${H_IP[$k]}
    if [ -z "${H_PROB[$k]}" ] && [ -n "$ip" ]; then
      if [ -n "${seen_ip[$ip]:-}" ]; then
        H_PROB[$k]=ip_shared; H_MSG[$k]="$ip is also ${H_DISP[${seen_ip[$ip]}]}; cubrid_hosts.conf keeps one name per address"
      else
        seen_ip[$ip]=$k
      fi
      for h in "${all[@]}"; do
        x=${F_LINE["$h $k"]:-}
        if [ -n "$x" ] && [ "$x" != "$ip" ]; then H_PROB[$k]=conflict; H_MSG[$k]="cubrid_hosts.conf of $h has $x for it"; break; fi
        x=${F_IP["$h $ip"]:-}
        if [ -n "$x" ] && [ "$x" != "$k" ]; then H_PROB[$k]=conflict; H_MSG[$k]="cubrid_hosts.conf of $h has $ip for $x"; break; fi
      done
    fi
    [ -n "${H_PROB[$k]}" ] || H_ENTRIES+=("${H_DISP[$k]}=$ip")
    if [ -n "${H_PROB[$k]}" ]; then
      cnt=$((cnt + 1))
      if [ "$NAME_USED" = cubrid_hosts ]; then
        [ -n "$NAME_FAIL_CODE" ] || case ${H_PROB[$k]} in
          unresolved|loopback) NAME_FAIL_CODE=hosts_unresolved ;;
          inconsistent) NAME_FAIL_CODE=hosts_inconsistent ;;
          conflict|ip_shared) NAME_FAIL_CODE=hosts_conflict ;;
          *) NAME_FAIL_CODE=hosts_invalid ;;
        esac
        NAME_FAIL_MSG+="${NAME_FAIL_MSG:+; }${H_DISP[$k]}: ${H_MSG[$k]}"
      elif [ "${H_PROB[$k]}" != unresolved ] && [ "${H_PROB[$k]}" != invalid_name ]; then
        WARN+=("${H_DISP[$k]}: ${H_MSG[$k]}")
      fi
    fi
  done
  [ "$NAME_USED" = cubrid_hosts ] || return 0
  # the nodes whose cub_master keeps running through the job (it read the files when it started)
  local codes adds master_keeps
  for h in "$L" "${EX_HOST[@]}" "${NEW_HOST[@]}"; do
    adds=0 codes=""
    for k in "${H_NAMES[@]}"; do
      [ -n "${H_PROB[$k]}" ] && continue
      [ -n "${F_LINE["$h $k"]:-}" ] || { adds=1; break; }
    done
    [ $adds = 1 ] || ! is_yes "$(kv "${NODE_INFO[$h]}" USE_USER_HOSTS)" || continue
    master_keeps=1
    [ "$(kv "${NODE_INFO[$h]}" CUB_MASTER)" = yes ] || master_keeps=0
    if [[ " ${NEW_HOST[*]} " == *" $h "* ]]; then [ "$START_HA" = 0 ] || master_keeps=0
    elif [ "$LOCAL_STATE" = single ]; then master_keeps=0
    fi
    if [ $master_keeps = 1 ]; then
      [ $adds = 1 ] && codes=hosts_added
      is_yes "$(kv "${NODE_INFO[$h]}" USE_USER_HOSTS)" || codes+="${codes:+,}use_user_hosts_changed"
    fi
    [ "$(kv "${NODE_INFO[$h]}" BROKER)" = yes ] && codes+="${codes:+,}broker_restart"
    [ -n "$codes" ] && RP_PLAN+=("$h"$'\t'"$codes")
  done
  return 0
}

# hosts_step <no> <host> <peer or -> <cub_master keeps running 0|1> <record cubrid.conf 0|1>: the job's names into
# the node's cubrid_hosts.conf, use_user_hosts=yes, and a test with a new CUBRID process (ha_node.sh hosts_write)
hosts_step() {
  local no=$1 h=$2 peer=$3 keep=$4 rec=$5 cubrid added was master codes=""
  [ "$NAME_USED" = cubrid_hosts ] || return 0
  cubrid=$(kv "${NODE_INFO[$h]}" CUBRID)
  [ "$rec" = 1 ] && undo_add "$no" "$h" undo_file "$cubrid/conf/cubrid.conf" "$TAG.$no"
  undo_add "$no" "$h" undo_file "$cubrid/conf/cubrid_hosts.conf" "$TAG.$no"
  if ! on_node "$h" 120 0 hosts_write "$TAG.$no" "$peer" "${H_ENTRIES[@]}"; then
    case $OUT in
      *CONFLICT*) fail hosts_conflict "$h: $(printf '%s\n' "$OUT" | sed -n 's/^CONFLICT //p' | head -1)" ;;
      *INVALID*) fail hosts_invalid "$h cubrid_hosts.conf: $(printf '%s\n' "$OUT" | sed -n 's/^INVALID //p' | head -1)" ;;
      *PRETEST_FAILED*) fail name_pretest_failed "$h: $(printf '%s\n' "$OUT" | sed -n 's/^PRETEST_FAILED //p' | head -1)" ;;
      *) fail config_edit_failed "$h cubrid_hosts.conf: $(one_line "$OUT" | cut -c1-300)" ;;
    esac
    return 1
  fi
  added=$(printf '%s\n' "$OUT" | sed -n 's/^ADDED //p'); was=$(printf '%s\n' "$OUT" | sed -n 's/^WAS //p')
  master=$(printf '%s\n' "$OUT" | sed -n 's/^MASTER //p'); broker=$(printf '%s\n' "$OUT" | sed -n 's/^BROKER //p')
  log "$h cubrid_hosts.conf: added ${added:-nothing}, use_user_hosts was ${was:-no}"
  # row 200: the names were loaded, but a node not yet in HA cannot try its peer: said in the plan's warnings and log
  if [[ $OUT == *"PRETEST settings_only"* ]]; then
    WARN+=("$h: cubrid_hosts.conf was loaded, but the peer name could not be tried there (HA is not on yet): it is tried when HA starts")
    log "$h: the new cubrid_hosts.conf loaded; the peer name was not tried (ha_mode is not on there yet)"
  fi
  # the full restart restarts this node's cub_master and broker: nothing left pending
  [ "$FULL_RESTART" = 1 ] && fr_existing "$h" && return 0
  [ -n "$added" ] || ! is_yes "$was" || return 0
  local detail=""
  if [ "$keep" = 1 ] && [ "$master" = yes ]; then
    [ -n "$added" ] && codes=hosts_added
    is_yes "$was" || codes+="${codes:+,}use_user_hosts_changed"
    detail="cub_master runs on the old host name settings${added:+ (new names: $added)}"
  fi
  # the job never restarts brokers: their CAS keep the old lookups until cubrid broker restart
  if [ "$broker" = yes ]; then
    codes+="${codes:+,}broker_restart"
    detail+="${detail:+; }the broker's CAS keep the old lookups until cubrid broker restart"
  fi
  [ -n "$codes" ] && printf '%s\t%s\t%s\n' "$h" "$codes" "$detail" >> "$JOB_DIR/restart_pending"
  return 0
}

node_path() {   # node_path <host> <path>
  local p=$2
  case $p in
    "$CUBRID_DATABASES") printf '%s' "${N_CUBDB[$1]}" ;;
    "$CUBRID_DATABASES"/*) printf '%s' "${N_CUBDB[$1]}${p#"$CUBRID_DATABASES"}" ;;
    *) printf '%s' "$p" ;;
  esac
}
rbk_root() { local b=${RBK_PATH:-${N_CUBDB[$1]}}; b=${b%/}; [[ $b == */ha_add_nodes_backup ]] || b+=/ha_add_nodes_backup; printf '%s' "$b"; }
all_names() { printf '%s ' "$L" "${EX_HOST[@]}" "${NEW_HOST[@]}"; }

# earlier_busy <host>: a command that an earlier job stopped without an answer (its lost_actions) still runs there
# (for example a backupdb after a time limit): refused, so two of them do not run at once
# sa_check <host> <running databases>... (M11): a utility in stand-alone mode on a database this job stops, restores or
# starts again there (the HA databases, and those that run) refuses the job (sa_utility_running, the list in JOB)
SA_L_SERVERS=""
sa_check() {
  local h=$1 dbs line list=""
  shift
  dbs=$(printf '%s\n' "${D[@]}" "$@" | grep -v '^$' | sort -u | tr '\n' ' ')
  [ -n "${dbs// /}" ] || return 0
  on_node "$h" 60 0 sa_utils $dbs || { log "$h: the stand-alone utilities could not be listed: $(call_why)"; return 0; }
  while read -r w db pid rest; do [ "$w" = SA ] && list+="${list:+; }$h: $db (pid $pid: $rest)"; done <<< "$OUT"
  [ -z "$list" ] && return 0
  JOB[sa_utilities]+="${JOB[sa_utilities]:+; }$list"; job_write
  fail sa_utility_running "a utility runs in stand-alone mode on a database this job stops or starts: $list"
  return 1
}
earlier_busy() {
  local h=$1 d st la e eh act rest av=() list=()
  for d in "${JOB_DIR%/*}"/*/; do
    d=${d%/}
    [ "$d" = "$JOB_DIR" ] && continue
    [ -f "$d/job" ] || continue
    la=$(sed -n 's/^lost_actions=//p' "$d/job"); [ -n "$la" ] || continue
    st=$(sed -n 's/^status=//p' "$d/job")
    case $st in success|rolled_back) continue ;; esac
    IFS=';' read -ra list <<< "$la"
    for e in "${list[@]}"; do
      read -r eh act rest <<< "$e"
      [ "$eh" = "$h" ] || continue
      read -ra av <<< "$rest"
      on_node "$h" 60 0 busy "$act" "${av[@]}"
      # row 128: no answer is not "it no longer runs"
      if [ "$NO_RESULT" = 1 ] || [ "$TIMED_OUT" = 1 ]; then
        fail precheck_failed "$h: cannot check whether $act from the stopped job ${d##*/} still runs there: $(call_why)"
        return 1
      fi
      if [ "$RC" -ne 0 ]; then
        fail earlier_command_running "$h: $act from the stopped job ${d##*/} still runs there: $(printf '%s\n' "$OUT" | grep '^BUSY' | head -1 | cut -c6-200)"
        return 1
      fi
    done
  done
  return 0
}

# stale_copies <host> <role>: what an earlier node of a name being added left on <host>: its log copy folder
# <copy base>/<db>_<new slave> and its applied position (the db_ha_apply_info row of that folder), which stays in the
# database without the folder. The master's applylogdb would read the new node's log from that old position, end at
# once, and fail the master's start; on a slave or replica the same happens to that node. Every node is checked (this
# server and the existing nodes); the findings go to OLDREC, one entry per node, database and name:
# "host<TAB>role<TAB>db<TAB>name<TAB>folder<TAB>folder there 0|1<TAB>row's path or empty<TAB>processes on it". The
# job removes them before the backup (old_records_*) once the run confirms it. 1 only when a node cannot be read
OLDREC=() OLDREC_PROCS=() OLDREC_DBS=()
stale_copies() {
  local h=$1 role=$2 x db p=() ln dir lg n rowp
  local -A d_there=() d_procs=() d_row=()
  for x in "${NEW_SLAVES[@]}"; do for db in "${D[@]}"; do p+=("${N_COPYBASE[$h]}/${db}_$x"); done; done
  [ ${#p[@]} -eq 0 ] && return 0
  on_node "$h" 60 0 old_copies check "${p[@]}" || { fail precheck_failed "$h: cannot check the log copy folders: $(call_why)"; return 1; }
  while IFS= read -r ln; do
    case $ln in
      "OLD "*) read -r _ x dir lg n <<< "$ln"; d_there[$x]=$dir; d_procs[$x]=$n ;;
      "PROC "*) OLDREC_PROCS+=("$h"$'\t'"${ln#PROC }") ;;
    esac
  done <<< "$OUT"
  for db in "${D[@]}"; do
    p=(); for x in "${NEW_SLAVES[@]}"; do p+=("${N_COPYBASE[$h]}/${db}_$x"); done
    on_node "$h" 300 0 apply_rows "$db" "${p[@]}" || { fail precheck_failed "$h: cannot read the applied positions of $db: $(call_why)"; return 1; }
    if [[ $OUT == *UNKNOWN* ]]; then
      fail precheck_failed "$h: cannot read the applied positions of $db: $(printf '%s\n' "$OUT" | grep -m1 '^UNKNOWN' | cut -c9-300)"; return 1
    fi
    # NOHA: HA is not on for that database there (a single server that becomes the master): no applied positions
    printf '%s\n' "$OUT" | grep -q '^NOHA ' && log "$h: $db is not in HA there: no applied positions to check"
    # "ROW <folder> <path the row keeps>": the SQL names the row's own path (the real one when a link was resolved)
    while read -r _ x rowp; do d_row[$x]=${rowp:-$x}; done < <(printf '%s\n' "$OUT" | awk '$1 == "ROW"')
    for x in "${NEW_SLAVES[@]}"; do
      ln="${N_COPYBASE[$h]}/${db}_$x"
      [ "${d_there[$ln]:-0}" = 1 ] || [ -n "${d_row[$ln]:-}" ] || [ "${d_procs[$ln]:-0}" != 0 ] || continue
      # fields joined by US (0x1f): not a whitespace of IFS, so an empty field (no row) stays a field when read
      OLDREC+=("$h"$'\x1f'"$role"$'\x1f'"$db"$'\x1f'"$x"$'\x1f'"$ln"$'\x1f'"${d_there[$ln]:-0}"$'\x1f'"${d_row[$ln]:-}"$'\x1f'"${d_procs[$ln]:-0}")
    done
  done
  return 0
}

# stale_report: after every node was checked. Nothing found: nothing to do. Found: the plan lists it (old_records)
# and the run removes it before the backup once confirmed (--confirm-old-records-removal). A copylogdb or applylogdb
# that still runs on such a folder refuses the job: the node still has the earlier node in its running HA lists, and
# whatever is removed comes back at once (applylogdb writes its row again)
stale_report() {
  local e h role db x dir there rowp procs recs="" busy=""
  OLDREC_DBS=()
  [ ${#OLDREC[@]} -eq 0 ] && return 0
  for e in "${OLDREC[@]}"; do
    IFS=$'\x1f' read -r h role db x dir there rowp procs <<< "$e"
    recs+="$h:$role:$db:$x:$dir:$there:$rowp:$procs;"
    [ -n "$rowp" ] && [[ " ${OLDREC_DBS[*]} " != *" $db "* ]] && OLDREC_DBS+=("$db")
    [ "$procs" != 0 ] && busy+="${busy:+, }$h ($role): $dir"
  done
  JOB[old_records]=$recs
  log "an earlier node of the same name left on the nodes: $recs"
  if [ -n "$busy" ]; then
    STALE_ACTION="On each node named, heartbeat still runs the replication of the earlier node: stop it as the manual's steps for removing a slave say: cubrid heartbeat repl stop <that node> on the node while the node is still in its ha_node_list (repl stop refuses a node that is no longer listed there: if it was taken out already, put it back first), then take it out of ha_node_list and run cubrid heartbeat reload. Then run again; this job removes the folders and applied positions that are left"
    fail old_records_in_use "replication of an earlier node with the same name still runs on its log copy folder: $busy ($(one_line "$(printf '%s\n' "${OLDREC_PROCS[@]}" | awk -F'\t' '{ split($2, a, " "); printf "%s: pid %s", $1, a[2]; $1 = ""; sub(/^[ \t]*[^ ]+ [^ ]+ /, "", $0); print " " $0 }')" | cut -c1-400))"
    return 1
  fi
  return 0
}

# node_login_check <host>: the shell first, then $CUBRID, then the node script (missing, other version, changed,
# loosely owned), each with its own error code
node_login_check() {
  local h=$1 out rc
  ssh_alive "$h" || { fail connection_lost "$h: no connection (the manager's login to it is gone)"; return 1; }
  out=$(ssh60 "$h" true </dev/null); rc=$?
  if [ $rc -ne 0 ]; then
    case $out in
      # the node's nologin wording may be translated: its exit status 1 for "true" says the same
      *"currently not available"*) fail account_no_shell "$h: the account's login shell does not allow a login ($(one_line "$out"))" ;;
      *) if [ $rc -eq 1 ]; then fail account_no_shell "$h: the account's login shell does not run commands (exit 1: $(one_line "$out" | tail -c 200))"
         elif [ $rc -eq 126 ] || [ $rc -eq 127 ]; then fail remote_shell_failed "$h: the account's login shell cannot run a command ($rc)"
         elif [ $rc -eq 124 ]; then fail no_answer "$h: no answer from a test login in 60 s"
         elif [ $rc -eq 255 ] && ! ssh_alive "$h"; then fail connection_lost "$h: the connection broke"
         else fail ssh_failed "$h: $(o=$(one_line "$out" | tail -c 200); printf '%s' "${o:-no output, exit $rc}")"
         fi ;;
    esac
    return 1
  fi
  if ! discover_cubrid "$h"; then
    case ${DISC_RC:-0} in
      124) fail no_answer "$h: $OUT" ;;
      255) fail ssh_failed "$h: $OUT" ;;
      *) fail cubrid_not_found "$h: CUBRID was not found for this account ($(one_line "$OUT"))" ;;
    esac
    return 1
  fi
  # the node script is checked before it runs (its own report could be made up): hash, version line and the
  # owner and mode of the file, of every folder above it (real path) and of the folder that holds a link to it
  local v f="${N_CUBRID[$h]}/share/cms/ha_node.sh"
  v=$(ssh60 "$h" 'sh -s' <<READ
f='$f'
[ -f "\$f" ] || { echo "@@MISSING"; exit 0; }
r=\$(readlink -f "\$f")
echo "SCRIPT_VERSION=\$(sed -n 's/^SCRIPT_VERSION=//p' "\$r" | head -1)"
echo "SELF_SHA256=\$(sha256sum "\$r" | cut -d' ' -f1)"
echo "CUBRID_VERSION=\$(LD_LIBRARY_PATH='${N_CUBRID[$h]}/lib' '${N_CUBRID[$h]}/bin/cubrid_rel' 2>/dev/null </dev/null | grep -m1 CUBRID | sed -n 's/.*(\([0-9][0-9.]*\)[-)].*/\1/p')"
echo "ME_UID=\$(id -u)"
o=\$(stat -c %u "\$r"); on=\$(getent passwd "\$o" | cut -d: -f1); g=\$(getent passwd "\$o" | cut -d: -f4)
[ -n "\$on" ] && [ -n "\$g" ] && getent group "\$g" >/dev/null || echo "GETENT_FAILED=1"
echo "OWNER_GID=\$g"
echo "GROUP_OTHERS=\$( { getent group "\$g" | cut -d: -f4 | tr ',' '\n' | grep -vx "\$on"; getent passwd | awk -F: -v g="\$g" -v o="\$o" '\$4 == g && \$3 != o { print \$1 }'; } | sed '/^\$/d' | sort -u | tr '\n' ' ')"
for p0 in "\$r" "\$f"; do
  p=\$p0
  while :; do echo "PERM \$(stat -c '%u %g %a' "\$p" 2>/dev/null) \$p"; [ "\$p" = / ] && break; p=\$(dirname "\$p"); done
done
READ
)
  if [[ $v == *"@@MISSING"* ]]; then
    fail node_script_missing "$h: $f is missing (the CUBRID package with the manager is needed)"; return 1
  fi
  local sv sh sv_l
  sv=$(kv "$v" SCRIPT_VERSION); sh=$(kv "$v" SELF_SHA256)
  sv_l=$(sed -n 's/^SCRIPT_VERSION=//p' "$NODE_SCRIPT_L" | head -1)
  [ -n "$sh" ] || { fail ssh_failed "$h: cannot read the node script ($(one_line "$v" | tail -c 200))"; return 1; }
  # the CUBRID build first (a different build has a different node script); then the hash alone decides
  local cv
  cv=$(kv "$v" CUBRID_VERSION)
  if [ -n "$cv" ] && [ "$cv" != "$VERSION" ]; then fail version_mismatch "$h: CUBRID $cv, this server $VERSION"; return 1; fi
  if [ "$sh" != "$NODE_SHA" ]; then
    fail node_script_tampered "$h: its node script differs from this server's (sha256 $sh, node script version $sv there, $sv_l here)"
    return 1
  fi
  # owned by the account or root; no other write; group write only when the group is the script owner's primary
  # group with nobody else in it (getent sees the local accounts and what the name service lists)
  local uid gid mode path bad="" muid og others
  muid=$(kv "$v" ME_UID); og=$(kv "$v" OWNER_GID); others=$(kv "$v" GROUP_OTHERS)
  [ "$(kv "$v" GETENT_FAILED)" = 1 ] && bad+="the owner or group of the node script cannot be looked up there (getent); "
  while read -r _ uid gid mode path; do
    [ -n "$path" ] || continue
    if [ "$uid" != "$muid" ] && [ "$uid" != 0 ]; then bad+="$path is owned by uid $uid; "; continue; fi
    (( 8#${mode: -1} & 2 )) && { bad+="$path is writable by others (chmod o-w $path); "; continue; }
    if (( 8#${mode: -2:1} & 2 )); then
      if [ "$gid" != "$og" ] || [ -n "${others// /}" ]; then bad+="$path is writable by its group (chmod g-w $path); "; fi
    fi
  done < <(printf '%s\n' "$v" | grep '^PERM ' | sort -u)
  [ -z "$bad" ] || { fail node_script_unsafe "$h: others can change the node script: $bad"; return 1; }
  return 0
}

st_node_check() {   # st_node_check <host> <existing|new> <role>
  local h=$1 kind=$2 role=$3 db
  if [ "${NODE_LOCAL[$h]:-0}" != 1 ]; then node_login_check "$h" || return 1; earlier_busy "$h" || return 1; fi
  if ! on_node "$h" 60 0 info; then
    # row 129 (M33): the cause from the call itself (no "cm_ssh:" line is made anywhere): no answer in time, the host
    # gone, an ssh failure, or the node script's own error
    local code=precheck_failed
    if [ "$TIMED_OUT" = 1 ]; then code=no_answer
    elif [ "$CONN_LOST" = 1 ]; then code=unreachable
    elif [ "$NO_RESULT" = 1 ]; then code=ssh_failed
    fi
    fail "$code" "$h: $(call_why)"
    return 1
  fi
  NODE_INFO[$h]=$OUT
  [ -z "$(kv "$OUT" SERVERS_ERROR)" ] || { fail precheck_failed "$h: cannot read which databases run there (cubrid server status: $(kv "$OUT" SERVERS_ERROR))"; return 1; }
  local ni=$OUT
  sa_check "$h" $(kv "$ni" SERVERS) || return 1
  OUT=$ni
  [ "$(kv "$OUT" HOSTNAME)" = "$h" ] || { fail precheck_failed "$h: its host name is $(kv "$OUT" HOSTNAME); the HA node name must be the same"; return 1; }
  [ -n "$(kv "$OUT" CUBRID)" ] || { fail cubrid_not_found "$h: CUBRID was not found for this account"; return 1; }
  [ "$(kv "$OUT" VERSION)" = "$VERSION" ] || { fail version_mismatch "$h: CUBRID $(kv "$OUT" VERSION), this server $VERSION"; return 1; }
  N_CUBDB[$h]=$(kv "$OUT" CUBRID_DATABASES)
  N_MASTER[$h]=$(kv "$OUT" CUB_MASTER)
  compare_env "$h"
  [ "$kind" = existing ] && compare_ha_params "$h"
  # the replication log folder as it takes effect there: an existing node's setting (unset: $CUBRID_DATABASES), the
  # one the job writes on a new node (--repl-log-home, or this server's)
  local cb
  if [ "$kind" = existing ]; then
    cb=$(kv "$OUT" HA_COPY_LOG_BASE)
    [ -z "$cb" ] && [ "$(kv "$OUT" CUBRID_DATABASES_GIVEN)" = no ] && cb=.
    cb=${cb:-${N_CUBDB[$h]}}
  else cb=${REPL_HOME:-${N_COPYBASE[$L]}}
  fi
  env_match "$h" "$cb"
  local servers
  servers=$(kv "$OUT" SERVERS)
  # with cubrid_hosts the names come from the job's table (name_check), so a name the OS does not know is no refusal
  if [ "$NAME_RES" = os_hosts ]; then
    on_node "$h" 60 0 resolve $(all_names) || { fail precheck_failed "$h: $OUT"; return 1; }
    [ -z "$(kv "$OUT" UNRESOLVED)" ] || { fail precheck_failed "$h cannot resolve: $(kv "$OUT" UNRESOLVED)"; return 1; }
  fi
  if [ "$kind" = existing ]; then
    local info=${NODE_INFO[$h]}
    [ "$(kv "$info" HA_NODE_LIST)" = "$NODE_LIST" ] || { fail precheck_failed "$h: ha_node_list is $(kv "$info" HA_NODE_LIST), this server has $NODE_LIST (they must be the same, in the same order)"; return 1; }
    [ "$(kv "$info" HA_REPLICA_LIST)" = "$REPLICA_LIST" ] || { fail precheck_failed "$h: ha_replica_list is $(kv "$info" HA_REPLICA_LIST), this server has $REPLICA_LIST"; return 1; }
    # N06.F57, A03.F54: changemode is asked database by database (up to 20 s each), so many databases can run out of time
    on_node "$h" 120 0 mode "${D[@]}" || { fail precheck_failed "$h: cannot read the HA mode of ${D[*]}: $(call_why)$([ "$TIMED_OUT" = 1 ] && echo " (changemode is asked for each of the ${#D[@]} databases, up to 20 s each)")"; return 1; }
    for db in "${D[@]}"; do
      if [ "$h" = "$MASTER_HOST" ]; then
        mode_is "$OUT" "$db" active || { fail master_not_active "$h: $db is not the active master ($(printf '%s\n' "$OUT" | grep "^$db "))"; return 1; }
      else
        mode_is "$OUT" "$db" standby || { fail precheck_failed "$h: $db is not standby ($(printf '%s\n' "$OUT" | grep "^$db "))"; return 1; }
      fi
    done
    N_COPYBASE[$h]=$(kv "$info" HA_COPY_LOG_BASE); N_COPYBASE[$h]=${N_COPYBASE[$h]:-${N_CUBDB[$h]}}
    stale_copies "$h" "${EX_ROLE[$(for k in "${!EX_HOST[@]}"; do [ "${EX_HOST[$k]}" = "$h" ] && echo "$k"; done)]}" || return 1
    [ "$ACTION" = run ] && ha_before_note "$h"
  else
    # a new node must not be in an HA setup (another group would lose this node)
    local ham hnl hrl hb ham_on ni=${NODE_INFO[$h]}
    ham=$(kv "$ni" HA_MODE); hnl=$(kv "$ni" HA_NODE_LIST); hrl=$(kv "$ni" HA_REPLICA_LIST); hb=$(kv "$ni" HEARTBEAT)
    case $ham in on|yes|replica|ON|YES|REPLICA) ham_on=1 ;; *) ham_on=0 ;; esac
    [ "$hb" = unknown ] && { fail precheck_failed "$h: cubrid heartbeat status did not answer in 30 s: whether HA runs there is unknown"; return 1; }
    if [ "$ham_on" = 1 ] || [ -n "$hnl" ] || [ -n "$hrl" ] || [ "$hb" = yes ]; then
      fail new_node_in_ha "$h: already set up for HA (ha_mode=${ham:-off}, ha_node_list=${hnl:-none}, ha_replica_list=${hrl:-none}, heartbeat running: $hb); a new node has to be a server without HA settings"
      return 1
    fi
    for db in "${D[@]}"; do
      [[ " $servers " != *" $db "* ]] || { fail slave_db_running "$h: database $db is running there; stop it first"; return 1; }
    done
    # other databases of the node stay single: [@db] ha_mode=off; the running ones restart with the HA start
    local x reg=""
    N_OTHERS_UP[$h]=""
    for x in $servers; do [[ " ${D[*]} " == *" $x "* ]] || N_OTHERS_UP[$h]+="$x "; done
    for x in $(kv "${NODE_INFO[$h]}" DBTXT); do [[ " ${D[*]} " == *" $x "* ]] || reg+="$x "; done
    N_OTHERS_REG[$h]=$reg
    N_HOME[$h]=${REPL_HOME:-${N_COPYBASE[$L]}}
    N_COPYBASE[$h]=${N_HOME[$h]}
    # restoreslave -s slave|replica keeps the source's applied position of the master's log only when its
    # copied_log_path is the new node's <real path of the log copy folder>/<db>_<master>; any other path deletes it
    # and the new node would have no position to apply from
    if [ "$SRC_STATE" != master ]; then
      local mine theirs
      mine=$(readlink -m "${N_COPYBASE[$L]}")
      on_node "$h" 30 0 realpath "${N_HOME[$h]}" || { fail precheck_failed "$h: cannot read the real path of ${N_HOME[$h]}: $(call_why)"; return 1; }
      theirs=$(printf '%s\n' "$OUT" | sed -n "s|^REAL ${N_HOME[$h]} ||p" | head -1)
      if [ "$theirs" != "$mine" ]; then
        fail copy_log_path_mismatch "$h: its replication log folder would be ${theirs:-${N_HOME[$h]}} (real path), this server $L (the backup source) has $mine; they must be the same, or the applied position in the backup is lost on the restore"
        return 1
      fi
    fi
    # paths on this node: under its own $CUBRID_DATABASES when the master's are under the master's
    for db in "${D[@]}"; do
      NV[$h/$db]=$(node_path "$h" "${DB_VOL[$db]}")
      NLG[$h/$db]=$(node_path "$h" "${DB_LOG[$db]}")
      NLOB[$h/$db]=""
      [ -n "${DB_LOB[$db]}" ] && NLOB[$h/$db]="file:$(node_path "$h" "${DB_LOB[$db]#file:}")"
    done
    # S12 moves the volume and log folders aside as a whole: each has to be a folder of this database only
    local p q e other
    for db in "${D[@]}"; do
      for p in "${NV[$h/$db]}" "${NLG[$h/$db]}"; do
        for q in "${N_CUBDB[$h]}" "${N_HOME[$h]}"; do
          if [ "$p" = "$q" ] || [[ $q/ == "$p"/* ]]; then
            fail db_path_conflict "$h: the folder of $db would be $p, which is or holds $q; it needs a folder of its own (give the database a folder of its own on $L)"
            return 1
          fi
        done
        for e in $(kv "${NODE_INFO[$h]}" DBPATHS); do
          other=${e%%:*}
          [[ " ${D[*]} " == *" $other "* ]] && continue
          for q in $(e=${e#*:}; printf '%s %s' "${e%%:*}" "${e#*:}"); do
            if [ "$p" = "$q" ] || [[ $q/ == "$p"/* ]] || [[ $p/ == "$q"/* ]]; then
              fail db_path_conflict "$h: the folder of $db would be $p, which overlaps $q of database $other there"
              return 1
            fi
          done
        done
      done
    done
  fi
  return 0
}

# ------------------------------------------------ S3 preflight: what the later steps write is tried first

# each failure also goes to the job folder as "node<TAB>path<TAB>reason<TAB>detail" (preflight_failures in the status;
# reason: not_writable, no_room, cannot_create, transfer_failed) so the screen does not have to parse the message
# node_checks: "node<TAB>code<TAB>message<TAB>action" per node (the manager writes the login results, S2 replaces
# the node's row)
action_for() {
  case $1 in
    ok) echo "" ;;
    connection_lost) echo "Check the network and the node, then run again with the passwords" ;;
    ssh_failed) echo "Check the ssh message and the node's sshd settings" ;;
    account_no_shell|remote_shell_failed) echo "Check the account's login shell on the node" ;;
    cubrid_not_found) echo "Give the account that has CUBRID installed" ;;
    node_script_missing) echo "Install the CUBRID package with the manager on the node" ;;
    node_script_version_mismatch|version_mismatch) echo "Install the same CUBRID version on every node" ;;
    node_script_tampered) echo "Put back the packaged ha_node.sh and find out who changed it" ;;
    node_script_unsafe) echo "Remove group and other write permission from the node script and its folders" ;;
    new_node_in_ha) echo "Use a server without HA settings as a new node" ;;
    db_path_conflict) echo "Give the database a folder of its own" ;;
    port_mismatch) echo "Use the same cubrid_port_id on every node" ;;
    state_write_failed) echo "Free room on the disk of \$CUBRID/tmp/ha_add_nodes on this server (or make it writable again), then roll this job back (nothing was undone; the job kept the lock)" ;;
    plan_changed) echo "Open the plan again (the settings or the nodes changed since): check what each node does now, then run with the new plan" ;;
    abandon_node_alive) echo "The node is up (another node of the job reaches it): give its account and roll back without abandoning it, so that its settings are put back too; check the network between this server and it" ;;
    sa_utility_running) echo "Wait until the listed stand-alone utilities (loaddb, compactdb, restoredb, csql -S, ...) end, or stop them, then run again: the job stops and starts those databases" ;;
    port_blocked) echo "Open the listed ports (port_blocked: from -> to, protocol, port) in the firewalls between the nodes: TCP cubrid_port_id both ways between the new node and the others, UDP ha_port_id both ways between every node; then run again" ;;
    slave_db_running) echo "Stop the database on the new node" ;;
    cancelled) echo "Cancelled: nothing was undone; see the changes so far, then roll the job back (action rollback)" ;;
    hosts_unresolved) echo "Give the address of each name marked unresolved (the node's IP, or a hosts entry), then run again" ;;
    hosts_inconsistent) echo "The nodes have different addresses for a name: give the right one with the request, then run again" ;;
    hosts_conflict) echo "A node's cubrid_hosts.conf has the name with another address, or the address under another name: fix that file (or the address given), then run again" ;;
    hosts_invalid) echo "A name cannot go into cubrid_hosts.conf (letters, digits, '-' and '.'): rename it or choose the OS name resolution" ;;
    name_pretest_failed) echo "CUBRID on that node could not use the new cubrid_hosts.conf (both files were put back): check the message and the node's name settings" ;;
    archive_gone) echo "Raise log_max_archives on the master (or set force_remove_log_archives=no there), then run again: a new backup is taken" ;;
    command_failed) echo "See the command and its message on the node" ;;
    transfer_failed) echo "Check the network and the room on the receiving node" ;;
    precheck_failed) echo "See the message" ;;
    config_change_refused) echo "Put the refused settings back. Nodes come and go with the node adding work (or by hand). ha_copy_log_base cannot change on a running node: mount the new storage at the old path (a symbolic link does not work), or set the node up again (restoreslave)" ;;
    confirm_node_restart) echo "Confirm the restart of the listed nodes (confirm_node_restart=yes), or apply later (restart_later=yes)" ;;
    node_env_mismatch) echo "Run CUBRID on every node with the same account, \$CUBRID, \$CUBRID_DATABASES, \$HOME and replication log folder (ha_copy_log_base) as this server; nodes that differ are not supported" ;;
    no_room) echo "Make room on that node or give another folder (backup_path / remote_backup_path)" ;;
    not_writable) echo "Give the account write permission there or another folder" ;;
    no_response) echo "Check on the node whether the command still runs" ;;
    no_answer) echo "Check the network and the node" ;;
    unreachable) echo "Check that the node is up and that its sshd answers this server, then run again" ;;
    master_changed) echo "The master changed during the job (failover or restart): check the HA group" ;;
    repl_not_verified) echo "The new node does not copy or apply the master's log: check its heartbeat status and the copylogdb and applylogdb error logs in \$CUBRID/log, then roll back or start replication there" ;;
    repl_not_caught_up) echo "The new node copies but did not catch up in time: check the network and the copylogdb and applylogdb error logs in \$CUBRID/log, then roll back, or check again later with a longer repl_verify_sec" ;;
    nodes_not_seen) echo "Nodes of the group do not hear each other's heartbeat (nodes_not_seen: who does not see whom): open UDP ha_port_id both ways between those nodes (a firewall, or a network cut between the nodes only; this server reaches each of them), check with cubrid heartbeat status on each, then roll this job back" ;;
    verify_failed) echo "Check the firewall (ha_port_id UDP, cubrid_port_id TCP) and the HA status of the nodes" ;;
    copy_log_path_mismatch) echo "Give the new nodes the same replication log folder as this server (repl_log_home), or run the job on the master" ;;
    master_start_stalled) echo "The old master did not become active after the full restart: the nodes started with it were stopped and the others were not started (see the message). Check its HA status and logs. Do not start another node first (it would become the master); after the fix roll this job back (it starts the old master first), or start the old master, then the others" ;;
    confirm_full_restart) echo "Confirm the full restart of the HA group, or choose to restart later" ;;
    restart_needed_for_names) echo "Run again with HA started and without restart_later, and confirm the full restart of the HA group (confirm_full_restart): every node stops, then they start from the master, which reads the new names before the new node's first log copy" ;;
    master_not_active) echo "Check the HA status: every database has to be active on the master" ;;
    old_records_in_use) echo "${STALE_ACTION:-Stop the replication of the earlier node of that name on the node (cubrid heartbeat repl stop <node> while it is still in ha_node_list, then take it out and cubrid heartbeat reload), then run again}" ;;
    confirm_old_records_removal) echo "See old_records in the plan: an earlier node of the same name left them on these nodes. Confirm their removal (it follows the manual's steps for removing a slave: the log copy folder, then the applied position with csql --sysadm, on a slave or replica with --write-on-standby too), then run again with the dba password of each database in dba_password_needed" ;;
    dba_password_needed) echo "Give the dba password of each database in the plan's dba_password_needed (an empty one when dba has none)" ;;
    dba_login_failed) echo "Check the dba password of that database (nothing was removed; the job does not try again)" ;;
    changed_after_job) echo "Files this job changed were changed again after it (changed_files: host:path): putting back the copies from before the job would lose those changes. Look at them first; then roll back again with overwrite_changed=yes (each such file is kept as <file>.changed.<tag> before the copy from before the job is put back; take the wanted changes from there afterwards), or edit them back to what the job left and roll back again" ;;
    old_records_failed) echo "See the message: on that node remove what is left by hand (the folder, then DELETE FROM the apply info table WHERE copied_log_path = the path, with csql --sysadm, on a slave or replica with --write-on-standby too), then run again" ;;
    no_pty_tool) echo "Install the script command (util-linux) on this server: csql asks for the dba password only on a terminal, and script gives it one" ;;
    earlier_command_running) echo "Wait until that command ends on the node (see the earlier job's report), then run again" ;;
    no_reference_hash) echo "Run it from the manager (it gives the reference hash)" ;;
    config_edit_failed) echo "Check the setting files and the room on the node" ;;
    rollback_incomplete) echo "See unrestored for what is left: fix the cause on its node, then roll this job back again" ;;
    busy) echo "Open the job named in lock_owner (or in the message) and wait until it ends, or roll it back if it stopped without finishing; then run again. If two jobs were started at the same time and both were refused as busy, start one of them again in a moment. If the host that ran that job is gone, the plan lists its lines in stale_locks as owner_unreachable once that host does not answer: run again with take_over_lost_owner=yes. By hand: on each node of the job, \$CUBRID/tmp/ha_add_nodes/group_lock holds one line '<host> <job uuid> <task> <time>'; empty that file only where the line has that job's uuid, and only after making sure that job no longer runs" ;;
    lock_owner_unreachable) echo "The host that ran the job holding the HA group lock does not answer (stale_locks with status owner_unreachable). If that machine is gone or its job will not go on, run again with take_over_lost_owner=yes (the host is tried again first; nothing is taken while it answers); lines of ended jobs need clear_stale_locks=yes too. By hand: empty \$CUBRID/tmp/ha_add_nodes/group_lock on each listed node where the line has that job's uuid" ;;
    stale_group_lock) echo "See stale_locks in the plan (the ended jobs whose HA group lock remains on the nodes), then run again with clear_stale_locks=yes to take it over" ;;
    undo_write_failed) echo "Make room for the job folder on this server; the list of changes may be incomplete (nothing was changed after the undo log stopped being written)" ;;
    *) echo "See the message" ;;
  esac
}
nc_set() {   # nc_set <node> <code> <message>
  local f="$JOB_DIR/node_checks" tmp="$JOB_DIR/node_checks.tmp" line
  line="$1"$'\t'"$2"$'\t'"$(one_line "$3")"$'\t'"$(action_for "$2")"
  { [ -f "$f" ] && awk -F'\t' -v n="$1" '$1 != n' "$f"; printf '%s\n' "$line"; } > "$tmp" && mv -f "$tmp" "$f"
}

pf_note() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$(one_line "$4")" >> "$JOB_DIR/preflight_failures"; }

# pf_ports <new node> (U07): the HA ports between the nodes before anything changes. TCP cubrid_port_id from the new
# node to the master (its cub_master answers) and from every existing node to the new node (a short listener there, or
# its own cub_master); UDP ha_port_id from every existing node to the new node (the listener keeps what came). UDP
# from the new node to the existing nodes cannot be tried (their cub_master holds the port): a warning, as is a check
# that could not be made. Blocked: port_blocked (JOB port_blocked "<from> -> <to> <proto> <port>; ...").
# The listener ends by itself after 90 s; one that could not be stopped is listed in listener_left
pf_ports() {
  local h=$1 tp up tag x out lst blocked="" nc="" got="" udp_to=- lt
  tp=$(kv "${NODE_INFO[$h]}" CUBRID_PORT_ID); tp=${tp:-1523}; up=$HA_PORT_ID
  tag="$TAG.$(epoch)"
  on_node "$h" 30 0 port_probe "$MASTER_HOST" "$tp" - "$tag-$h"
  case $OUT in
    *"TCP ok"*) ;;
    *"TCP fail"*) blocked+="$h -> $MASTER_HOST TCP $tp ($(printf '%s\n' "$OUT" | sed -n 's/^TCP fail //p' | head -1 | cut -c1-120)); " ;;
    *) nc+="$h -> $MASTER_HOST TCP $tp ($(call_why)); " ;;
  esac
  on_node "$h" 30 0 port_listen "$tag" "$tp" "$up" 90; lst=$OUT
  if [[ $lst == *"LISTEN "* ]]; then udp_to=$up
  else nc+="the existing nodes -> $h UDP $up ($(printf '%s\n' "$lst" | sed -n 's/^LISTEN_NONE //p' | head -1)); "
  fi
  for x in $(existing_order); do
    on_node "$x" 30 0 port_probe "$h" "$tp" "$udp_to" "$tag-$x"
    case $OUT in
      *"TCP ok"*) ;;
      *"TCP fail"*) blocked+="$x -> $h TCP $tp ($(printf '%s\n' "$OUT" | sed -n 's/^TCP fail //p' | head -1 | cut -c1-120)); " ;;
      *) nc+="$x -> $h TCP $tp ($(call_why)); " ;;
    esac
  done
  if [[ $lst == *"LISTEN "* ]]; then
    sleep 1
    if on_node "$h" 30 0 port_listen_end "$tag" && [[ $OUT == *"STOPPED yes"* ]]; then got=$OUT
    else
      got=$OUT; lt="$h:$CUBRID/tmp/ha_port_listen.$tag (pid $(printf '%s\n' "$lst" | sed -n 's/^LISTEN //p'), ends by itself after 90 s)"
      JOB[listener_left]+="${JOB[listener_left]:+; }$lt"; job_write
      WARN+=("the port test listener on $h could not be stopped: $lt")
    fi
    for x in $(existing_order); do
      [[ $got == *"GOT $tag-$x"* ]] || blocked+="$x -> $h UDP $up (nothing arrived); "
    done
  fi
  nc+="$h -> the existing nodes UDP $up (their cub_master holds the port); "
  WARN+=("$h: HA ports not checked: ${nc%; }")
  if [ -n "$blocked" ]; then
    JOB[port_blocked]+="${JOB[port_blocked]:+; }${blocked%; }"; job_write
    pf_note "$h" "ports" port_blocked "${blocked%; }"
    fail port_blocked "$h: HA ports between the nodes do not get through: ${blocked%; }"
    return 1
  fi
  return 0
}

st_preflight() {   # <host>: L tries its backup folder; a new node its receiving folder (a small transfer),
                   # the folders the restore writes to and the replication log folder
  local h=$1 db need=0 p r bad=0 path anc st
  if [ "$h" = "$L" ]; then
    earlier_busy "$L" || return 1
    sa_check "$L" $SA_L_SERVERS || return 1
    # this server too, then one refusal with the findings of every node (the existing nodes were checked in S2)
    stale_copies "$L" "$LOCAL_STATE" || return 1
    stale_report || return 1
    on_node "$L" 30 0 writable "$BK_PATH" || { fail precheck_failed "cannot check whether $BK_PATH is writable: $(call_why)"; return 1; }
    if [[ $OUT != OK* ]]; then
      read -r _ path anc <<< "$OUT"
      pf_note "$L" "$BK_PATH" not_writable "${anc:-$OUT} is not writable"
      fail not_writable "cannot write $BK_PATH ($(one_line "$OUT"))"
      return 1
    fi
    return 0
  fi
  # the new node connects to the master's cub_master with its own cubrid_port_id (copylogdb, S14)
  local mp np
  mp=$(conf_get "$CUBRID/conf/cubrid.conf" "[common]" cubrid_port_id); np=$(kv "${NODE_INFO[$h]}" CUBRID_PORT_ID)
  if [ "${np:-1523}" != "${mp:-1523}" ]; then
    pf_note "$h" "$(kv "${NODE_INFO[$h]}" CUBRID)/conf/cubrid.conf" port_mismatch "cubrid_port_id ${np:-1523}, $L has ${mp:-1523}"
    fail port_mismatch "$h: cubrid_port_id is ${np:-1523}, $L has ${mp:-1523}; they must be the same"
    return 1
  fi
  pf_ports "$h" || return 1
  r=$(rbk_root "$h")
  local paths=() x
  for x in "$r" "${N_HOME[$h]}" $(for db in "${D[@]}"; do printf '%s %s ' "${NV[$h/$db]}" "${NLG[$h/$db]}"; done); do
    [[ " ${paths[*]} " == *" $x "* ]] || paths+=("$x")
  done
  on_node "$h" 30 0 writable "${paths[@]}" || { fail precheck_failed "$h: cannot check the folders the restore writes: $(call_why)"; return 1; }
  local wout=$OUT
  while read -r st path anc; do
    [ "$st" = NO ] || continue
    pf_note "$h" "$path" not_writable "$anc is not writable"
    bad=1
  done <<< "$wout"
  if [ $bad = 1 ]; then
    fail not_writable "$h cannot write: $(printf '%s\n' "$wout" | awk '$1 == "NO" { printf "%s (%s is not writable) ", $2, $3 }')"
    return 1
  fi
  # room (U08): what lands on each filesystem of the node: the backup in r, each database restored (about its volume
  # folder's size here) in its volume and log folders, and the copy of the master's active log in the replication log
  # folder. Folders on one filesystem add up (the backup and the restored database are there together until S21)
  local -A fs_need=() fs_free=() fs_what=()
  pf_room_add() {   # <path> <bytes> <what>
    local f m
    read -r f m <<< "$(printf '%s\n' "$wout" | awk -v p="$1" '$1 == "OK" && $2 == p { print $3, $4; exit }')"
    [ -n "$m" ] || return 0
    fs_need[$m]=$(( ${fs_need[$m]:-0} + $2 )); fs_free[$m]=$f; fs_what[$m]+="${fs_what[$m]:+, }$3"
  }
  pf_room_add "$r" "${JOB[backup_bytes]:-0}" "the backup"
  local lg=0
  for db in "${D[@]}"; do
    pf_room_add "${NV[$h/$db]}" "${DB_BYTES[$db]:-0}" "$db restored"
    lg=$(stat -c %s "${DB_LOG[$db]}/${db}_lgat" 2>/dev/null || echo 0)
    pf_room_add "${N_HOME[$h]}" "$lg" "the copy of $db's active log"
  done
  local m roomb=""
  for m in "${!fs_need[@]}"; do
    [ "${fs_free[$m]:-0}" -gt "${fs_need[$m]}" ] || roomb+="$m: ${fs_free[$m]:-0} bytes free, about ${fs_need[$m]} needed (${fs_what[$m]}); "
  done
  if [ -n "$roomb" ]; then
    pf_note "$h" "$r" no_room "${roomb%; }"
    fail no_room "$h: not enough room: ${roomb%; }"
    return 1
  fi
  # a small transfer into a folder of its own, removed again
  local t="$r/$TAG.preflight" made=0
  on_node "$h" 30 0 exists "$r" || { fail precheck_failed "$h: cannot check whether $r exists: $(call_why)"; return 1; }
  [[ $OUT == *"MISSING"* ]] && made=1
  if ! on_node "$h" 30 0 mkdir "$t"; then
    pf_note "$h" "$t" cannot_create "$OUT"
    fail transfer_failed "$h: cannot create $t"
    return 1
  fi
  local tf="$JOB_DIR/transfer-test"
  head -c 65536 /dev/urandom > "$tf" 2>/dev/null || : > "$tf"
  send_file "$h" "$tf" "$t/transfer-test"
  local prc=$? pout=$OUT
  rm -f "$tf"
  local rmok=1 rmwhy=""
  on_node "$h" 30 0 remove "$t" || { rmok=0; rmwhy=$(call_why); }
  [ $made = 1 ] && on_node "$h" 30 0 rmdir_empty "$r"
  [ "$prc" = 130 ] && { fail cancelled "cancelled during the test transfer to $h"; return 1; }
  if [ "$prc" -ne 0 ]; then
    pf_note "$h" "$t" transfer_failed "$(one_line "$pout")"
    fail transfer_failed "$h: a test transfer failed: $(one_line "$pout")"
    return 1
  fi
  # the test folder is no change of the job's (no undo): it must not stay behind
  [ $rmok = 1 ] || { fail precheck_failed "$h: cannot remove the test folder $t (remove it by hand): $rmwhy"; return 1; }
  return 0
}

# ------------------------------------------------ lists after the job

final_node_list() { local l=$NODE_LIST x; for x in "${NEW_SLAVES[@]}"; do l+=":$x"; done; printf '%s' "$l"; }
final_replica_list() {
  local l=$REPLICA_LIST x
  for x in "${NEW_REPLICAS[@]}"; do
    if [ -z "$l" ]; then l="$(list_group "$NODE_LIST")@$x"; else l+=":$x"; fi
  done
  printf '%s' "$l"
}
final_sync() {   # one value per ha_node_list node: the new slaves take the last value
  local s=$SYNC_MODE last x
  [ -n "$s" ] || { printf ''; return; }
  last=${s##*:}
  for x in "${NEW_SLAVES[@]}"; do s+=":$last"; done
  printf '%s' "$s"
}

# service_after <host>: the [service] service= value the node gets (--service-heartbeat); empty: leave it as it is
# (no service= line there: CUBRID's own default applies, the job does not guess it)
service_after() {
  local cur x out=() IFS=,
  cur=$(kv "${NODE_INFO[$1]:-}" SERVICE)
  [ -n "$cur" ] || return 0
  for x in $cur; do x=${x// /}; [ -n "$x" ] && [ "$x" != heartbeat ] && out+=("$x"); done
  [ "$SERVICE_HB" = yes ] && out+=(heartbeat)
  printf '%s' "${out[*]}"
}
service_args() {   # service_args <host>: the conf_edit entry when the value changes
  local a
  a=$(service_after "$1")
  [ -n "$a" ] && [ "$a" != "$(kv "${NODE_INFO[$1]:-}" SERVICE | tr -d ' ')" ] && printf '%s\n%s\n%s\n' "[service]" service "$a"
}

# ------------------------------------------------ B: promotion to HA master (single server only)

st_convert_stop() {
  local no=$1
  JOB[down_at]=$(epoch); job_write
  undo_add "$no" "$L" server_start "${UP_BEFORE[@]}"
  [ ${#UP_BEFORE[@]} -eq 0 ] && return 0
  log "promotion to HA master: service interruption starts, ${UP_BEFORE[*]} stop"
  on_node "$L" 600 0 server_stop "${UP_BEFORE[@]}" || { fail command_failed "cubrid server stop failed: $(one_line "$OUT")"; return 1; }
}

st_convert_config() {
  local no=$1 s args=()
  undo_add "$no" "$L" undo_file "$CUBRID/conf/cubrid.conf" "$TAG.$no"
  args=("[common]" ha_mode on "[common]" force_remove_log_archives no)
  for s in "${SINGLES[@]}"; do args+=("[@$s]" ha_mode off); done
  mapfile -t -O ${#args[@]} args < <(service_args "$L")
  on_node "$L" 60 0 conf_edit "$CUBRID/conf/cubrid.conf" "$TAG.$no" "${args[@]}" || { fail config_edit_failed "cubrid.conf: $OUT"; return 1; }
  undo_add "$no" "$L" undo_file "$CUBRID/conf/cubrid_ha.conf" "$TAG.$no"
  on_node "$L" 60 0 conf_edit "$CUBRID/conf/cubrid_ha.conf" "$TAG.$no" "[common]" ha_port_id "$HA_PORT_ID" \
    "[common]" ha_node_list "$NODE_LIST" "[common]" ha_db_list "$(join_by , "${D[@]}")" "[common]" ha_copy_sync_mode sync \
    || { fail config_edit_failed "cubrid_ha.conf: $OUT"; return 1; }
  undo_add "$no" "$L" undo_file "$CUBRID_DATABASES/databases.txt" "$TAG.$no"
  local db
  for db in "${D[@]}"; do
    on_node "$L" 60 0 dbtxt_put "$TAG.$no" "$db" "${DB_VOL[$db]}" "$L" "${DB_LOG[$db]}" "${DB_LOB[$db]}" || { fail config_edit_failed "databases.txt: $OUT"; return 1; }
    DB_HOSTS[$db]=$L
  done
  [ "$(conf_get "$CUBRID/conf/cubrid.conf" "[common]" ha_mode)" = on ] || { fail config_edit_failed "cubrid.conf did not read back with ha_mode=on"; return 1; }
  # the names last (cub_master restarts in S6 and reads them)
  hosts_step "$no" "$L" - 0 0 || return 1
}

st_convert_restart() {
  local no=$1
  undo_add "$no" "$L" ha_stop
  on_node "$L" 120 0 master_down || { fail command_failed "cub_master did not stop"; return 1; }
  on_node "$L" 600 0 ha_start || { fail command_failed "cubrid heartbeat start failed: $(one_line "$OUT")"; return 1; }
}

st_convert_verify() {
  local db waiting=("${D[@]}") still end=$(( $(epoch) + 180 )) cnote=""
  while [ "$(epoch)" -lt "$end" ]; do
    # a call without an answer is no "not active yet": the job stops on it (its own code after the step)
    if ! on_node "$L" 120 0 mode "${waiting[@]}"; then
      cnote="cannot read the HA mode of ${waiting[*]} here: $(call_why)"
      [ "$CANCEL" = 1 ] && { fail cancelled cancelled; return 1; }
      sleep 2; continue
    fi
    cnote=""
    still=()
    for db in "${waiting[@]}"; do mode_is "$OUT" "$db" active || still+=("$db"); done
    waiting=("${still[@]}")
    if [ ${#waiting[@]} -eq 0 ]; then
      JOB[downtime_sec]=$(( $(epoch) - ${JOB[down_at]} )); job_write
      log "service interruption ends: ${D[*]} active after ${JOB[downtime_sec]} s"
      return 0
    fi
    [ "$CANCEL" = 1 ] && { fail cancelled cancelled; return 1; }
    sleep 2
  done
  fail verify_failed "not the active master: ${waiting[*]}${cnote:+ (last read: $cnote)}"
}

st_convert_start_others() {
  local no=$1
  [ ${#OTHERS_UP[@]} -eq 0 ] && { log "no other databases"; return 0; }
  undo_add "$no" "$L" server_stop "${OTHERS_UP[@]}"
  on_node "$L" 600 0 server_start "${OTHERS_UP[@]}" || { fail command_failed "cubrid server start (without HA) failed: $(one_line "$OUT")"; return 1; }
  log "running again without HA: ${OTHERS_UP[*]}"
}

# ------------------------------------------------ C: new nodes

st_new_config() {   # <no> <host> <role>
  local no=$1 h=$2 role=$3 cubrid cubdb k v args=() db hosts x
  cubrid=$(kv "${NODE_INFO[$h]}" CUBRID); cubdb=${N_CUBDB[$h]}
  # what HA start takes down comes back once the settings are back: first cub_master (if it ran without HA),
  # then the other databases that ran (the undo log runs backwards, so they are recorded the other way round)
  if [ "$START_HA" = 1 ]; then
    [ -n "${N_OTHERS_UP[$h]// /}" ] && undo_add "$no" "$h" server_start ${N_OTHERS_UP[$h]}
    [ "${N_MASTER[$h]}" = yes ] && undo_add "$no" "$h" master_start
  fi
  undo_add "$no" "$h" undo_file "$cubrid/conf/cubrid.conf" "$TAG.$no"
  if [ "$role" = slave ]; then
    args=("[common]" ha_mode on "[common]" force_remove_log_archives no)
  else
    args=("[common]" ha_mode replica)
  fi
  for x in ${N_OTHERS_REG[$h]}; do args+=("[@$x]" ha_mode off); done
  mapfile -t -O ${#args[@]} args < <(service_args "$h")
  on_node "$h" 60 0 conf_edit "$cubrid/conf/cubrid.conf" "$TAG.$no" "${args[@]}" || { fail config_edit_failed "$h cubrid.conf: $OUT"; return 1; }
  # the HA settings of this server (ha_port_id, ha_apply_max_mem_size, ...) with the final lists, in the same order
  args=()
  while IFS=$'\t' read -r k v; do
    case $k in ha_node_list|ha_replica_list|ha_db_list|ha_copy_sync_mode|ha_copy_log_base|"") continue ;; esac
    args+=("[common]" "$k" "$v")
  done < <(conf_pairs "$CUBRID/conf/cubrid_ha.conf" "[common]")
  args+=("[common]" ha_node_list "$(final_node_list)" "[common]" ha_db_list "$(join_by , "${D[@]}")")
  [ -n "$(final_replica_list)" ] && args+=("[common]" ha_replica_list "$(final_replica_list)")
  [ -n "$(final_sync)" ] && args+=("[common]" ha_copy_sync_mode "$(final_sync)")
  [ "${N_HOME[$h]}" != "$cubdb" ] && args+=("[common]" ha_copy_log_base "${N_HOME[$h]}")
  undo_add "$no" "$h" undo_file "$cubrid/conf/cubrid_ha.conf" "$TAG.$no"
  on_node "$h" 60 0 conf_edit "$cubrid/conf/cubrid_ha.conf" "$TAG.$no" "${args[@]}" || { fail config_edit_failed "$h cubrid_ha.conf: $OUT"; return 1; }
  # restoreslave computes the copied log path from this folder (realpath): it has to exist before the restore
  on_node "$h" 30 0 exists "${N_HOME[$h]}" || { fail command_failed "$h: cannot check whether ${N_HOME[$h]} exists: $(call_why)"; return 1; }
  if [[ $OUT == *MISSING* ]]; then
    undo_add "$no" "$h" rmdir_empty "${N_HOME[$h]}"
    on_node "$h" 30 0 mkdir "${N_HOME[$h]}" || { fail command_failed "$h: cannot create ${N_HOME[$h]}"; return 1; }
  fi
  undo_add "$no" "$h" undo_file "$cubdb/databases.txt" "$TAG.$no"
  for db in "${D[@]}"; do
    hosts=$(list_hosts "$(final_node_list)"); hosts=${hosts// /:}
    for x in ${DB_HOSTS[$db]//:/ }; do [[ :$hosts: == *":$x:"* || $x = localhost ]] || hosts+=":$x"; done
    on_node "$h" 60 0 dbtxt_put "$TAG.$no" "$db" "${NV[$h/$db]}" "$hosts" "${NLG[$h/$db]}" "${NLOB[$h/$db]}" || { fail config_edit_failed "$h databases.txt: $OUT"; return 1; }
  done
  # the names before the restore and the first log copy (S13, S14: new processes read them); the new node's
  # cub_master restarts with the HA start (S15), unless HA is not started
  hosts_step "$no" "$h" "$MASTER_HOST" "$([ "$START_HA" = 0 ] && echo 1 || echo 0)" 0 || return 1
  log "$h ($role): ha_node_list=$(final_node_list) ha_replica_list=$(final_replica_list)"
}

declare -A PARENT_RECORDED=()
st_backup() {   # <no> <db>
  local no=$1 db=$2 dir="$BK_PATH/$TAG/$2"
  if [ -z "${PARENT_RECORDED[$L]:-}" ]; then
    undo_add "$no" "$L" rmdir_empty "$BK_PATH"
    undo_add "$no" "$L" remove "$BK_PATH/$TAG"
    PARENT_RECORDED[$L]=1
  fi
  undo_add "$no" "$L" remove "$dir"
  mkdir -p "$BK_PATH/$TAG" && chmod 700 "$BK_PATH/$TAG" || { fail command_failed "cannot create $BK_PATH/$TAG"; return 1; }
  on_node "$L" 21600 0 backup "$db" "$dir" || { fail command_failed "cubrid backupdb $db failed ($RC): $(one_line "$OUT" | tail -c 300)"; return 1; }
}

st_send_backup() {   # <no> <host> <db>
  local no=$1 h=$2 db=$3 src="$BK_PATH/$TAG/$3" dst f
  dst="$(rbk_root "$h")/$TAG/$db"
  if [ -z "${PARENT_RECORDED[$h]:-}" ]; then
    undo_add "$no" "$h" rmdir_empty "${dst%/*/*}"
    undo_add "$no" "$h" remove "${dst%/*}"
    PARENT_RECORDED[$h]=1
  fi
  undo_add "$no" "$h" remove "$dst"
  on_node "$h" 60 0 mkdir "$dst" || { fail transfer_failed "$h: cannot create $dst"; return 1; }
  # row 218: the restore needs the backup information file and a backup volume; one that is not there fails here, not
  # hours later at the restore
  [ -f "${DB_LOG[$db]}/${db}_bkvinf" ] || { fail transfer_failed "$db: the backup information file ${DB_LOG[$db]}/${db}_bkvinf is not there (cubrid backupdb writes it): nothing can be restored from this backup"; return 1; }
  local vols=0
  for f in "$src"/*; do [ -f "$f" ] && [ "$(basename "$f")" != backup.out ] && vols=$((vols + 1)); done
  [ "$vols" -gt 0 ] || { fail transfer_failed "$db: no backup volume in $src"; return 1; }
  for f in "$src"/* "${DB_LOG[$db]}/${db}_bkvinf"; do
    [ -f "$f" ] || continue
    [ "$(basename "$f")" = backup.out ] && continue
    send_file "$h" "$f" "$dst/$(basename "$f")"
    case $? in
      0) ;;
      130) fail cancelled cancelled; return 1 ;;
      *) fail transfer_failed "$h: sending $(basename "$f") failed: $(one_line "$OUT")"; return 1 ;;
    esac
  done
}

declare -A CLEAR_AT_RESTORE=()
st_keep_old() {   # <no> <host> <db>
  local no=$1 h=$2 db=$3 l kind p
  local peers=() x
  for x in $(list_hosts "$(final_node_list)"); do [ "$x" = "$h" ] || peers+=("$x"); done
  # what keep_old may move aside is recorded first (moving back is a no-op when nothing was moved)
  local cands=("${NV[$h/$db]}") c
  [ "${NLG[$h/$db]}" = "${NV[$h/$db]}" ] || cands+=("${NLG[$h/$db]}")
  for x in "${peers[@]}"; do cands+=("${N_HOME[$h]}/${db}_$x"); done
  for c in "${cands[@]}"; do undo_add "$no" "$h" move_back "$c" "$c.ha_add_nodes_$TAG"; done
  on_node "$h" 600 0 keep_old "$db" "${peers[@]}"
  local rc=$RC
  while read -r kind p; do
    case $kind in
      MOVED) JOB[kept]+=" $h:$p.ha_add_nodes_$TAG" ;;
      # empty until the restore; the restore's own undo clears what it wrote first (it comes later in the log)
      PARENT) undo_add "$no" "$h" rmdir_empty "$p" ;;
      CREATED) undo_add "$no" "$h" rmdir_empty "$p"; CLEAR_AT_RESTORE[$h/$db]+="created $p"$'\n' ;;
      EMPTY) CLEAR_AT_RESTORE[$h/$db]+="empty $p"$'\n' ;;
    esac
  done <<< "$OUT"
  job_write
  [ "$rc" -eq 0 ] || { fail command_failed "$h: moving the old $db aside failed: $(one_line "$OUT")"; return 1; }
}

st_restore() {   # <no> <host> <db>
  local no=$1 h=$2 db=$3 dst
  dst="$(rbk_root "$h")/$TAG/$db"
  # what restoreslave writes goes into folders keep_old created or found empty: the undo clears just those
  local how p
  while read -r how p; do [ -n "$p" ] && undo_add "$no" "$h" clear "$how" "$p"; done <<< "${CLEAR_AT_RESTORE[$h/$db]:-}"
  on_node "$h" 21600 0 restore "$db" "$dst" "$MASTER_HOST" "$SRC_STATE" \
    || { fail command_failed "$h: cubrid restoreslave $db failed ($RC): $(one_line "$OUT" | tail -c 300)"; return 1; }
  # the backup of the master's database is not kept on the new node once it is restored
  on_node "$h" 600 0 remove "$dst" || log "$h: the received backup $dst could not be removed now ($(one_line "$OUT" | cut -c1-200)); the cleanup step removes it"
  return 0
}

st_first_copylog() {   # <no> <host> <db>
  local no=$1 h=$2 db=$3 dir="${N_HOME[$2]}/$3_$MASTER_HOST"
  undo_add "$no" "$h" remove "$dir"
  if ! on_node "$h" 3600 0 first_copylog "$db" "$MASTER_HOST"; then
    # error -97 (ER_LOG_NOTIN_ARCHIVE): the master no longer has the archive the backup's position is in
    if [[ $OUT == *"unable to find log page"* ]]; then
      fail archive_gone "$h: the master $MASTER_HOST no longer has the archive log $db needs from the backup on: $(one_line "$OUT" | tail -c 200)"
    else
      fail command_failed "$h: copylogdb $db failed ($RC): $(one_line "$OUT" | tail -c 300)"
    fi
    return 1
  fi
}

# ------------------------------------------------ D: HA start on the new nodes

st_new_ha_start() {   # <no> <host> [bg]: bg (full restart) starts heartbeat in the background; the other
  local no=$1 h=$2 others=${N_OTHERS_UP[$2]} bg=${3:-}   # databases run again in full_start_rest
  # the node's other running databases stop (cub_master restarts in HA mode) and run again without HA
  if [ -n "${others// /}" ]; then
    on_node "$h" 600 0 server_stop $others || { fail command_failed "$h: cubrid server stop $others failed: $(one_line "$OUT")"; return 1; }
  fi
  if [ "${N_MASTER[$h]}" = yes ]; then
    on_node "$h" 120 0 master_down || { fail command_failed "$h: cub_master did not stop"; return 1; }
  fi
  # heartbeat start makes a log copy folder for every other ha_node_list node; keep_old moved any old ones aside,
  # so the missing ones are this job's (removed after heartbeat stop: recorded before it)
  local x db dirs=()
  for x in $(list_hosts "$(final_node_list)"); do
    [ "$x" = "$h" ] && continue
    for db in "${D[@]}"; do dirs+=("${N_HOME[$h]}/${db}_$x"); done
  done
  on_node "$h" 60 0 exists "${dirs[@]}" || { fail command_failed "$h: cannot check ${N_HOME[$h]}"; return 1; }
  for x in "${dirs[@]}"; do [[ $OUT == *"MISSING $x"* ]] && undo_add "$no" "$h" remove "$x"; done
  undo_add "$no" "$h" ha_stop
  if [ "$bg" = bg ]; then
    on_node "$h" 60 0 ha_start_bg "$TAG.$no" || { fail command_failed "$h: cubrid heartbeat start could not be started: $(one_line "$OUT" | tail -c 300)"; return 1; }
    return 0
  fi
  on_node "$h" 600 0 ha_start || { fail command_failed "$h: cubrid heartbeat start failed: $(one_line "$OUT" | tail -c 300)"; return 1; }
  if [ -n "${others// /}" ]; then
    undo_add "$no" "$h" server_stop $others
    on_node "$h" 600 0 server_start $others || { fail command_failed "$h: cubrid server start $others (without HA) failed: $(one_line "$OUT")"; return 1; }
  fi
}

st_peer_repl_start() {   # <no> <host>: copies from the other new slaves that heartbeat start did not start
  local no=$1 h=$2 x db missing
  # without its answer every copy would look missing: repl start is not tried on a guess
  on_node "$h" 60 0 hb_status || { fail command_failed "$h: cannot read the heartbeat status: $(call_why)"; return 1; }
  for x in "${NEW_SLAVES[@]}"; do
    [ "$x" = "$h" ] && continue
    missing=0
    for db in "${D[@]}"; do [[ $OUT == *"Copylogdb $db@$x:"* ]] || missing=1; done
    [ $missing = 0 ] && continue
    undo_add "$no" "$h" repl stop "$x"
    on_node "$h" 300 0 repl start "$x" || { fail command_failed "$h: cubrid heartbeat repl start $x failed: $(one_line "$OUT")"; return 1; }
  done
}

# ------------------------------------------------ E: existing nodes learn the new ones

# existing_config <no> <host>: the existing node's files learn the new nodes (names, cubrid_ha.conf, databases.txt).
# Before the new nodes' first log copy: a server of CBRD-28136 or later lets a log replicator in only from a host of
# the ha_node_list / ha_replica_list in its cubrid_ha.conf (read from the file at each connection), so the master has
# to list a new node before that node copies from it. Only the files: the running processes take them later (the
# reload of existing_reload, or the full restart)
st_existing_config() {   # <no> <host>
  local no=$1 h=$2 cubrid cubdb args=() news
  cubrid=$(kv "${NODE_INFO[$h]}" CUBRID); cubdb=${N_CUBDB[$h]:-$CUBRID_DATABASES}
  args=("[common]" ha_node_list "$(final_node_list)")
  [ -n "$(final_replica_list)" ] && args+=("[common]" ha_replica_list "$(final_replica_list)")
  [ -n "$(final_sync)" ] && args+=("[common]" ha_copy_sync_mode "$(final_sync)")
  # full restart: the undo starts the stopped nodes again, after the files below are back (the undo log runs
  # backwards), in the order of the old master first
  [ "$FULL_RESTART" = 1 ] && [ "$h" = "$MASTER_HOST" ] && undo_add "$no" "$MASTER_HOST" group_start "$IDLE_SEC" "$(join_by , "${D[@]}")" $(fr_specs)
  # in the full restart the undo restarts every node (group_start): no reload into a running heartbeat. Without it,
  # the reload of existing_reload is undone by a reload after the files are back (written here, before the file
  # undos: the undo log runs backwards); a reload when existing_reload did not run yet changes nothing
  [ "$FULL_RESTART" = 1 ] || undo_add "$no" "$h" reload
  # the names first: the reload starts log copies from the new nodes (new processes read cubrid_hosts.conf);
  # cub_master itself keeps running on what it read when it started (restart_pending). The new nodes do not run HA
  # yet at this point (this step comes before their first log copy): the test asks the master (or nothing, on the
  # master itself)
  local peer=-
  [ "$h" != "$MASTER_HOST" ] && peer=$MASTER_HOST
  hosts_step "$no" "$h" "$peer" 1 1 || return 1
  undo_add "$no" "$h" undo_file "$cubrid/conf/cubrid_ha.conf" "$TAG.$no"
  on_node "$h" 60 0 conf_edit "$cubrid/conf/cubrid_ha.conf" "$TAG.$no" "${args[@]}" || { fail config_edit_failed "$h cubrid_ha.conf: $OUT"; return 1; }
  if [ ${#NEW_SLAVES[@]} -ge 1 ]; then
    news=$(join_by , "${NEW_SLAVES[@]}")
    undo_add "$no" "$h" undo_file "$cubdb/databases.txt" "$TAG.$no"
    on_node "$h" 60 0 dbtxt_add_hosts "$TAG.$no" "$news" "${D[@]}" || { fail config_edit_failed "$h databases.txt: $OUT"; return 1; }
  fi
  return 0
}

# existing_reload <no> <host>: without the full restart, the existing node's heartbeat takes the files written by
# existing_config (the place of that step until CBRD-28136: after the new nodes' HA start)
st_existing_reload() {   # <no> <host>
  local no=$1 h=$2
  on_node "$h" 300 0 reload || { fail command_failed "$h: cubrid heartbeat reload failed: $(one_line "$OUT")"; return 1; }
  # the reload result is read from heartbeat status, not from the exit code alone
  # N24.24-F33: a status without an answer is not "the node does not show"
  on_node "$h" 60 0 hb_status
  if [ "$NO_RESULT" = 1 ] || [ "$TIMED_OUT" = 1 ] || [[ $OUT == *"HB_STATUS_TIMEOUT"* ]]; then
    fail command_failed "$h: cannot read the heartbeat status after the reload: $(w=$(call_why); [[ $OUT == *HB_STATUS_TIMEOUT* ]] && w="heartbeat status gave no answer in 30 s there"; printf '%s' "${w:-no output, exit $RC}")"; return 1
  fi
  local x
  for x in "${NEW_HOST[@]}"; do
    [[ $OUT == *"Node $x "* ]] || { fail command_failed "$h: $x does not show in heartbeat status after the reload"; return 1; }
  done
}

st_existing_repl_start() {   # <no> <host>
  local no=$1 h=$2 x db base=${N_COPYBASE[$2]}
  for x in "${NEW_SLAVES[@]}"; do
    local dirs=()
    for db in "${D[@]}"; do dirs+=("$base/${db}_$x"); done
    # which copy folders repl start makes (the undo removes those): not known without the answer
    on_node "$h" 60 0 exists "${dirs[@]}" || { fail command_failed "$h: cannot check the log copy folders: $(call_why)"; return 1; }
    for db in "${D[@]}"; do
      [[ $OUT == *"MISSING $base/${db}_$x"* ]] && undo_add "$no" "$h" remove "$base/${db}_$x"
    done
    undo_add "$no" "$h" repl stop "$x"
    on_node "$h" 300 0 repl start "$x" || { fail command_failed "$h: cubrid heartbeat repl start $x failed: $(one_line "$OUT")"; return 1; }
  done
}

# ------------------------------------------------ E2: full restart (adding to a running HA group, cubrid_hosts)

# Every existing node takes the new host names only when its cub_master starts again. With --confirm-full-restart
# the job stops every node (replicas, slaves, the master last: heartbeat stop, the databases running without HA, the
# broker and the gateway, then cub_master; the manager keeps running on every node) and starts
# them from the old master: the old master in the background (its heartbeat start ends after its process check, but
# alone the node stays to-be-active until a node it has no log copy of starts), the new nodes right after it without
# waiting, then the old master has to become active, then the other existing nodes. The old
# master is never replaced: when it does not become active the job stops there and starts nothing more (another
# node started first would become the master, and its applylogdb lock file would keep the old master's log).
FULL_RESTART=0 FR_NEED=0 FR_REFUSE=""
FR_REASONS=()
declare -A FR_OTHERS=() FR_BROKER=() FR_MANAGER=() FR_GATEWAY=()
fr_existing() { [[ " $(existing_order) " == *" $1 "* ]]; }
# The names are read once by each process (cub_master, and the server too: cubrid_hosts.conf is loaded once per
# process), and a server of CBRD-28136 or later lets a log replicator in only from a host it finds in its HA lists by
# those names. So new names on an existing node always mean the full restart, confirmed in the plan, before the first
# log copy: never "restart later" and never without starting HA (FR_REFUSE: the plan refuses those). A single server
# becoming the master restarts with the names anyway (convert_config writes them before convert_restart)
fr_decide() {   # after name_check: FR_NEED when an existing node's cub_master would keep the old names
  local e h
  FR_NEED=0 FR_REASONS=() FR_REFUSE=""
  [ "$LOCAL_STATE" != single ] || return 0
  for e in "${RP_PLAN[@]}"; do
    h=${e%%$'\t'*}
    fr_existing "$h" || continue
    [[ ${e#*$'\t'} == *hosts_added* || ${e#*$'\t'} == *use_user_hosts_changed* ]] || continue
    FR_NEED=1; FR_REASONS+=("$e")
  done
  if [ "$FR_NEED" = 1 ]; then
    local hs="" x
    for x in "${FR_REASONS[@]}"; do hs+="${hs:+, }${x%%$'\t'*}"; done
    if [ "$START_HA" != 1 ]; then
      FR_REFUSE="the existing nodes $hs get new host names: they read them only when they start again, and the new node's first log copy needs the master to know its name; this is done with the full restart of the HA group, which needs HA started"
    elif [ "$RESTART_LATER" = 1 ]; then
      FR_REFUSE="the existing nodes $hs get new host names: they read them only when they start again, and the new node's first log copy needs the master to know its name; restarting later is not possible here"
    else
      FULL_RESTART=1
    fi
  fi
  fr_collect
}
fr_collect() {   # what runs besides HA on each existing node (started again after the HA start)
  local h
  for h in $(existing_order); do fr_collect_one "$h"; done
  return 0
}
fr_collect_one() {   # <host>: from NODE_INFO[host]
  local x hadb h=$1
  hadb=" $(kv "${NODE_INFO[$h]:-}" HA_DB_LIST | tr , ' ') ${D[*]} "
  FR_OTHERS[$h]=""
  for x in $(kv "${NODE_INFO[$h]:-}" SERVERS); do [[ $hadb == *" $x "* ]] || FR_OTHERS[$h]+="$x "; done
  FR_BROKER[$h]=0; [ "$(kv "${NODE_INFO[$h]:-}" BROKER)" = yes ] && FR_BROKER[$h]=1
  FR_MANAGER[$h]=0; [ "$(kv "${NODE_INFO[$h]:-}" MANAGER)" = yes ] && FR_MANAGER[$h]=1
  FR_GATEWAY[$h]=0; [ "$(kv "${NODE_INFO[$h]:-}" GATEWAY)" = yes ] && FR_GATEWAY[$h]=1
}
# fr_refresh <host> (M03): right before its stop, what runs besides HA there is read again, so a broker, gateway or
# other database started since the plan is stopped and started again too (FR_* follow; a read that fails keeps the
# plan's list, logged)
fr_refresh() {
  local h=$1 was
  was=$(fr_spec "$h")
  if on_node "$h" 60 0 info && [ -n "$(kv "$OUT" HOSTNAME)" ] && [ -z "$(kv "$OUT" SERVERS_ERROR)" ]; then
    NODE_INFO[$h]=$OUT; fr_collect_one "$h"
    [ "$(fr_spec "$h")" = "$was" ] || { log "$h: what runs besides HA changed since the plan: $was -> $(fr_spec "$h")"; JOB[fr_changed]+="${JOB[fr_changed]:+ }$h"; job_write; }
  else
    log "$h: what runs besides HA could not be read again before its stop (the plan's list is used): $(call_why)"
  fi
}
fr_stop_order() { local a=($(existing_order)) i; for (( i=${#a[@]}-1; i>=0; i-- )); do printf '%s ' "${a[$i]}"; done; }
fr_spec() { local o=${FR_OTHERS[$1]% }; printf '%s/%s/%s/%s/%s' "$1" "${FR_BROKER[$1]}" "${FR_MANAGER[$1]}" "${FR_GATEWAY[$1]}" "${o// /,}"; }
fr_specs() { local h; for h in $(existing_order); do fr_spec "$h"; printf ' '; done; }

# wait_active <host> <idle seconds> <db>... : 0 when every database is active there; 1 when it is not and nothing in
# the node's heartbeat status (node states, process states) or the modes changed for <idle seconds>; 2 when a node of
# WA_WATCH (started with the old master) became master or to-be-master (WA_TAKEOVER "<host> <state> <time>"; the
# caller stops it). The watched nodes are looked at every 2 s at most; a status that does not come back (time limit,
# lost connection) is unknown, never "stopped", and is looked at again.
WA_WATCH=() WA_TAKEOVER=""
wa_check_watch() {
  local c st
  for c in "${WA_WATCH[@]}"; do
    on_node "$c" 20 0 hb_status
    [ "$RC" = 0 ] || continue
    st=$(printf '%s\n' "$OUT" | sed -n 's/.*HA-Node Info (current [^,]*, state \([a-z_-]*\)).*/\1/p' | head -1)
    case $st in master|to-be-master) WA_TAKEOVER="$c $st $(date '+%Y-%m-%d %H:%M:%S')"; return 1 ;; esac
  done
  return 0
}
wait_active() {
  local h=$1 idle=$2 snap last="" since db waiting=() m hs hrc pid f began cap
  shift 2
  since=$(epoch) WA_TAKEOVER="" began=$(epoch)
  # M09: the whole wait has a limit too (10 times the idle time): states that keep changing do not wait forever
  cap=$(( idle * 10 ))
  f=$(mktemp "$JOB_DIR/wa.XXXXXX")
  while :; do
    if [ ${#WA_WATCH[@]} -gt 0 ]; then
      # the old master's status may hang: it is read in the background while the watched nodes are looked at
      ( on_node "$h" 120 0 mode "$@"; printf '%s' "$OUT" > "$f.m"
        on_node "$h" 60 0 hb_status; printf '%s' "$OUT" > "$f.h"; printf '%s' "$RC" > "$f.rc" ) &
      pid=$!
      while proc_alive "$pid"; do
        wa_check_watch || { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; rm -f "$f" "$f".*; return 2; }
        proc_alive "$pid" && sleep 1
      done
      wait "$pid" 2>/dev/null
      m=$(cat "$f.m" 2>/dev/null); hs=$(cat "$f.h" 2>/dev/null); hrc=$(cat "$f.rc" 2>/dev/null); rm -f "$f".*
    else
      on_node "$h" 120 0 mode "$@"; m=$OUT
      waiting=(); for db in "$@"; do mode_is "$m" "$db" active || waiting+=("$db"); done
      [ ${#waiting[@]} -eq 0 ] && { rm -f "$f"; return 0; }
      on_node "$h" 60 0 hb_status; hs=$OUT hrc=$RC
    fi
    waiting=()
    for db in "$@"; do mode_is "$m" "$db" active || waiting+=("$db"); done
    [ ${#waiting[@]} -eq 0 ] && { rm -f "$f"; return 0; }
    if [ "$hrc" = 0 ]; then
      snap=$(printf '%s\n%s\n' "$m" "$hs" | grep -E 'HA-Node Info|Node |Server |Copylogdb |Applylogdb | (active|standby|to-be-active|maintenance|unknown|idle)' | sed 's/pid [0-9]*, //')
      if [ "$snap" != "$last" ]; then last=$snap; since=$(epoch); fi
    fi
    # a cancel first (M01): a wait that also ran out ends as cancelled, not as a stall
    [ "$CANCEL" = 1 ] && [ "$IN_ROLLBACK" = 0 ] && { OUT="cancelled"; rm -f "$f"; return 130; }
    if [ $(( $(epoch) - since )) -ge "$idle" ]; then
      OUT="not active: ${waiting[*]}; nothing changed for $idle s ($(one_line "$m" | cut -c1-200))"
      [ "${hrc:-0}" = 0 ] || OUT+="; its last heartbeat status gave no usable answer (exit $hrc)"
      rm -f "$f"; return 1
    fi
    if [ $(( $(epoch) - began )) -ge "$cap" ]; then
      OUT="not active: ${waiting[*]}; still not active after $cap s in all, while its state kept changing ($(one_line "$m" | cut -c1-200))"
      rm -f "$f"; return 1
    fi
    if [ ${#WA_WATCH[@]} -gt 0 ]; then wa_check_watch || { rm -f "$f"; return 2; }; sleep 1; else sleep 3; fi
  done
}

# fr_wait_master <idle> <old master> <db,db> [<node started with it>...]: the one wait of every full start (the full
# restart of node adding and of the settings apply, and its undo group_start). The old master starts first; nodes
# started with it (the new nodes: the old master waits in to-be-active for the log copies of nodes it has none of)
# are watched while it is not active. 0: active. 1: it did not become active, or a node started with it became master
# or to-be-master: every node started with it is stopped (heartbeat and cub_master), so none of them takes the
# master over unwatched later (a restored node may lag); the old master is left as it is for the diagnosis. OUT says
# what happened; FR_STALL (job file: stalled_*) records it. 130: cancelled.
# FR_ALSO_WATCH: the other nodes of the group, stopped now (U12): watched as well while the old master is not active;
# one that became master or to-be-master on its own (a reboot: cubrid service start) is stopped with the others
FR_ALSO_WATCH=() FR_MASTER_BGTAG=""   # FR_MASTER_BGTAG: the tag of the old master's background heartbeat start
fr_wait_master() {
  local idle=$1 mh=$2 dbs=() rc c stopped="" note
  IFS=, read -ra dbs <<< "$3"
  shift 3
  WA_WATCH=("$@" "${FR_ALSO_WATCH[@]}") WA_WATCH_ALL=("$@")
  FR_ALSO_WATCH=()
  wait_active "$mh" "$idle" "${dbs[@]}"; rc=$?
  # active: the nodes started with it are looked at once more (it can be demoted right after; until the other
  # existing nodes start, the nodes started with it are the only other candidates). This narrows the gap, it does
  # not close it: a demotion after this look is an ordinary failover
  local when="while $mh (the old master) was not active"
  if [ $rc = 0 ] && [ ${#WA_WATCH[@]} -gt 0 ]; then wa_check_watch || { rc=2; when="right after $mh (the old master) was seen active"; }; fi
  WA_WATCH=()
  [ $rc = 0 ] && { FR_MASTER_BGTAG=""; return 0; }
  if [ $rc = 130 ]; then
    # cancelled while waiting (M01): the nodes started with it are stopped as well, so none of them runs unwatched
    for c in "$@"; do
      on_node "$c" 600 0 ha_stop && stopped+="${stopped:+ }$c" || log "cancelled wait: $c: the stop of its HA failed ($(one_line "$OUT" | cut -c1-200))"
    done
    JOB[stalled_stopped_nodes]=$stopped; job_write
    OUT="cancelled while $mh (the old master) was not active; the nodes started with it were stopped (${stopped:-none})"
    return 130
  fi
  if [ $rc = 2 ]; then
    set -- $WA_TAKEOVER; note="$1 became $2 at $3 $4 $when"; c=$1; set -- "${WA_WATCH_ALL[@]}"
    [[ " $* " == *" $c "* ]] || set -- "$@" "$c"
  else note="$mh (the old master) did not become active: $OUT"
  fi
  local unstopped=""
  for c in "$@"; do
    if on_node "$c" 600 0 ha_stop; then stopped+="${stopped:+ }$c"
    else note+="; $c: the stop of its HA failed ($(one_line "$OUT" | cut -c1-200))"; unstopped+="${unstopped:+ }$c"
    fi
  done
  # M06: why the old master did not get there, from its own heartbeat start (its output and exit status)
  if [ -n "${FR_MASTER_BGTAG:-}" ]; then
    on_node "$mh" 30 0 ha_start_result "$FR_MASTER_BGTAG"
    case $OUT in
      RUNNING*) note+="; cubrid heartbeat start on $mh still runs" ;;
      *"RC "*) note+="; cubrid heartbeat start on $mh ended with $(printf '%s\n' "$OUT" | sed -n 's/^RC //p' | tail -1): $(printf '%s\n' "$OUT" | grep -v '^RC ' | grep -v '^[[:space:]]*$' | tail -2 | tr '\n' ' ' | cut -c1-300)" ;;
      *) note+="; the end of cubrid heartbeat start on $mh could not be read ($(call_why))" ;;
    esac
  fi
  FR_MASTER_BGTAG=""
  # the nodes that may still run HA (their stop failed): a field of their own (row 254)
  JOB[stalled_takeover]=$WA_TAKEOVER JOB[stalled_stopped_nodes]=$stopped JOB[stalled_unstopped]=$unstopped; job_write
  [ -n "$WA_TAKEOVER" ] && log "full start: $note: its HA was stopped"
  OUT="$note. The nodes started with it were stopped (${stopped:-none})${unstopped:+, not $unstopped (their HA may still run)}, the others were not started, and $mh is left as it is"
  return 1
}

# bg_result <host> <tag>: the end of a background heartbeat start (waits for it up to 300 s)
bg_result() {
  local h=$1 tag=$2 end=$(( $(epoch) + 300 ))
  while :; do
    on_node "$h" 60 0 ha_start_result "$tag"; local rc=$RC
    [ "$OUT" = RUNNING ] || return $rc
    # M08: still running after 300 s: it may go on, like a command that did not answer (no_response: nothing is undone
    # on top of it, the rollback checks it first)
    [ "$(epoch)" -lt "$end" ] || { OUT="cubrid heartbeat start still runs after 300 s"; TIMED_OUT=1 LAST_ACTION="$h ha_start_bg" LAST_ARGS=$tag; return 1; }
    sleep 2
  done
}

st_full_stop() {   # <no> <host>
  local no=$1 h=$2
  if [ -z "${JOB[full_down_at]:-}" ]; then
    # apply mode edits no file: the undo of its full restart starts the group again from the old master
    [ "$MODE" = apply ] && undo_add "$no" "$MASTER_HOST" group_start "$IDLE_SEC" "$(join_by , "${D[@]}")" $(fr_specs)
    JOB[full_down_at]=$(epoch); job_write
    log "full restart: service interruption starts (stop order: $(fr_stop_order | sed "s/ $//"))"
  fi
  fr_refresh "$h"
  on_node "$h" 900 0 down ${FR_OTHERS[$h]} || { fail command_failed "$h: the stop (heartbeat, databases, broker, gateway, cub_master) left something running: $(one_line "$OUT" | tail -c 300)"; return 1; }
}

# fr_recheck_down <old master> <spec>...: right before the old master starts, every other node of the group has to be
# still stopped (U12: a node rebooted in the stopped window starts HA by itself with heartbeat in service=). One that
# runs HA is stopped again (as its full stop did: <spec> host/broker/manager/gateway/other dbs) and recorded in
# self_started. A status that cannot be read is logged; the wait looks at that node again (FR_ALSO_WATCH)
fr_recheck_down() {
  local mh=$1 s h o st
  shift
  for s in "$@"; do
    IFS=/ read -r h _ _ _ o <<< "$s"
    [ "$h" = "$mh" ] && continue
    is_abandoned "$h" && continue
    on_node "$h" 60 0 hb_status
    [[ $OUT == *"HB_NO_MASTER"* ]] && continue
    if [[ $OUT != *"HA-Node Info"* ]]; then log "$h: its HA state could not be read before $mh starts (watched while waiting): $(call_why)"; continue; fi
    st=$(printf '%s\n' "$OUT" | sed -n 's/.*HA-Node Info (current [^,]*, state \([a-z_-]*\)).*/\1/p' | head -1)
    log "$h runs HA (${st:-unknown}) although the full restart stopped it: stopped again before $mh starts"
    on_node "$h" 900 0 down ${o//,/ } || { fail command_failed "$h started HA by itself while the group was stopped (${st:-unknown}) and could not be stopped again: $(one_line "$OUT" | tail -c 300)"; return 1; }
    JOB[self_started]+="${JOB[self_started]:+ }$h:${st:-unknown}"; job_write
  done
  return 0
}

st_full_start_master() {   # <no>
  local h specs=()
  for h in $(existing_order) "${NEW_HOST[@]}"; do
    [ "$h" = "$MASTER_HOST" ] && continue
    if fr_existing "$h"; then specs+=("$(fr_spec "$h")"); else specs+=("$h////"); fi
  done
  fr_recheck_down "$MASTER_HOST" "${specs[@]}" || return 1
  on_node "$MASTER_HOST" 60 0 ha_start_bg "$TAG.$1" || { fail command_failed "$MASTER_HOST: cubrid heartbeat start could not be started: $(one_line "$OUT")"; return 1; }
}

# full_master_server <no>: the old master's servers run again (to-be-active is enough: they take connections), so
# the new nodes' first log copy finds a server that has read the new names
st_full_master_server() {   # <no>
  local db end=$(( $(epoch) + 300 )) missing
  while :; do
    missing=""
    if on_node "$MASTER_HOST" 60 0 server_pids "${D[@]}"; then
      for db in "${D[@]}"; do
        printf '%s\n' "$OUT" | awk -v d="$db" '$1 == d && $2 ~ /^[0-9]+$/ { f = 1 } END { exit !f }' || missing+=" $db"
      done
      [ -z "$missing" ] && { log "full restart: the servers of ${D[*]} run on $MASTER_HOST"; return 0; }
    else
      missing=" (no answer: $(call_why))"
    fi
    [ "$CANCEL" = 1 ] && { fail cancelled cancelled; return 1; }
    [ "$(epoch)" -lt "$end" ] || { fail command_failed "$MASTER_HOST: the servers did not start in 300 s after heartbeat start:$missing"; return 1; }
    sleep 3
  done
}

st_full_wait_master() {
  local rc i with=()
  # the nodes started with the old master (full_start_new steps)
  for i in "${!S_ID[@]}"; do [ "${S_ID[$i]}" = full_start_new ] && with+=("${S_NODE[$i]}"); done
  for i in "${!S_ID[@]}"; do [ "${S_ID[$i]}" = full_start_master ] && FR_MASTER_BGTAG="$TAG.$((i + 1))"; done
  # the existing nodes, still stopped, are watched too (U12)
  FR_ALSO_WATCH=(); for i in $(existing_order); do [ "$i" = "$MASTER_HOST" ] || FR_ALSO_WATCH+=("$i"); done
  fr_wait_master "$IDLE_SEC" "$MASTER_HOST" "$(join_by , "${D[@]}")" "${with[@]}"; rc=$?
  [ $rc = 130 ] && { fail cancelled "$OUT"; return 1; }
  if [ $rc != 0 ]; then
    fail master_start_stalled "$OUT"
    return 1
  fi
  JOB[full_downtime_sec]=$(( $(epoch) - ${JOB[full_down_at]:-$(epoch)} )); job_write
  log "full restart: $MASTER_HOST active after ${JOB[full_downtime_sec]} s"
}

st_full_start_existing() {   # <no> <host>: the old master is active
  on_node "$2" 600 0 ha_start || { fail command_failed "$2: cubrid heartbeat start failed: $(one_line "$OUT" | tail -c 300)"; return 1; }
}

st_full_rest() {   # <no> <host>: the end of a background start, then what ran besides HA
  local no=$1 h=$2 i others
  for i in "${!S_ID[@]}"; do
    case ${S_ID[$i]} in full_start_master|full_start_new) ;; *) continue ;; esac
    [ "${S_NODE[$i]}" = "$h" ] || continue
    bg_result "$h" "$TAG.$((i + 1))" || { fail command_failed "$h: cubrid heartbeat start failed: $(one_line "$OUT" | tail -c 300)"; return 1; }
  done
  if fr_existing "$h"; then
    on_node "$h" 600 0 up_rest "${FR_BROKER[$h]}" "${FR_MANAGER[$h]}" "${FR_GATEWAY[$h]}" ${FR_OTHERS[$h]} \
      || { fail command_failed "$h: starting what ran before (broker, gateway, other databases; the manager when gone) failed: $(one_line "$OUT" | tail -c 300)"; return 1; }
  else
    others=${N_OTHERS_UP[$h]}
    [ -n "${others// /}" ] || return 0
    undo_add "$no" "$h" server_stop $others
    on_node "$h" 600 0 up_rest 0 0 0 $others || { fail command_failed "$h: cubrid server start $others (without HA) failed: $(one_line "$OUT")"; return 1; }
  fi
}

# hb_no_answer: the last hb_status gave no answer: the call did not come back (time limit, connection, ssh) or the
# node's heartbeat status timed out. Any other answer (with or without HA-Node Info) is an answer
hb_no_answer() { [ "$NO_RESULT" = 1 ] || [ "$TIMED_OUT" = 1 ] || [[ $OUT == *HB_STATUS_TIMEOUT* ]] || { [ "$RC" != 0 ] && [[ $OUT != *"HA-Node Info"* && $OUT != *HB_NO_MASTER* && $OUT != *"not configured for HA"* ]]; }; }

# ha_live <host>: HA really runs there. Its node state is known (a cub_master left after heartbeat stop still prints
# "HA-Node Info (current <host>, state unknown)" without processes), every database of the job has its server
# registered under heartbeat, with a copylogdb from each other node of the node list (replicas are no source).
# HA_LIVE_NOTE says what is missing.
ha_live() {
  local h=$1 st db x missing=""
  HA_LIVE_NOTE="" HA_LIVE_UNKNOWN=0
  on_node "$h" 60 0 hb_status
  # no answer (time limit, lost connection, ssh failure, the status itself timed out): unknown, not "stopped"
  if hb_no_answer; then HA_LIVE_UNKNOWN=1; HA_LIVE_NOTE="status unknown: no answer from heartbeat status"; return 1; fi
  # no cub_master there (a node the job or the rollback stopped): HA surely does not run
  if [[ $OUT == *HB_NO_MASTER* ]]; then HA_LIVE_NOTE="cub_master does not run"; return 1; fi
  st=$(printf '%s\n' "$OUT" | sed -n 's/.*HA-Node Info (current [^,]*, state \([a-z_-]*\)).*/\1/p' | head -1)
  if [ -z "$st" ] || [ "$st" = unknown ]; then HA_LIVE_NOTE="node state ${st:-none}"; return 1; fi
  for db in "${D[@]}"; do
    printf '%s\n' "$OUT" | grep -qE "^[[:space:]]*Server $db \(pid [0-9]+, state registered" || missing+=" server $db"
    for x in $(printf '%s\n' "$OUT" | sed -n 's/^[[:space:]]*Node \([^ ]*\) (priority [0-9]*, state \([a-z_-]*\)).*/\1 \2/p' | awk -v me="$h" '$1 != me && $2 != "replica" { print $1 }'); do
      [[ $OUT == *"Copylogdb $db@$x:"* ]] || missing+=" copylogdb $db@$x"
      # and its applier (registered under heartbeat: a stopped or failed one leaves no line)
      printf '%s\n' "$OUT" | grep -qE "^[[:space:]]*Applylogdb $db@localhost:.*/${db}_$x \(pid [0-9]+, state registered" || missing+=" applylogdb $db from $x"
    done
  done
  [ -z "$missing" ] || { HA_LIVE_NOTE="state $st, missing:$missing"; return 1; }
  return 0
}

# ha_state <host>: 0 HA runs, 1 it does not, 2 unknown after three tries (OUT says so)
ha_state() {
  local i
  for i in 1 2 3; do
    ha_live "$1" && return 0
    [ "$HA_LIVE_UNKNOWN" = 1 ] || return 1
    sleep 2
  done
  OUT="$1: $HA_LIVE_NOTE (three tries)"
  return 2
}

# ha_before_note <host>: how HA ran on an existing node when the job checked it (ha_before in the job folder:
# "host<TAB>ok|partial|unknown<TAB>note"). The rollback asks only the nodes where it fully ran to run it again
ha_before_note() {
  local st=ok
  ha_live "$1" || { st=partial; [ "$HA_LIVE_UNKNOWN" = 1 ] && st=unknown; }
  printf '%s\t%s\t%s\n' "$1" "$st" "$(one_line "$HA_LIVE_NOTE")" >> "$JOB_DIR/ha_before"
  [ "$st" = ok ] || log "$1: HA does not fully run before the job ($HA_LIVE_NOTE)"
}
ha_before_of() { awk -F'\t' -v h="$1" '$1 == h { s = $2; n = $3 } END { if (s != "") print s "\t" n }' "$JOB_DIR/ha_before" 2>/dev/null; }
# rb_touched <host>: the job stopped or restarted HA processes of that node (an undo line that starts them again:
# ha_stop, node_up, master_start there, or the group start after a full restart stopped the group). repl stop of a
# new node's copy, reload and file undos stop no HA process of the node
rb_touched() {
  [ -n "${JOB[full_down_at]:-}" ] && return 0
  awk -F'\t' -v h="$1" '$1 == "U" && $4 == h && ($5 == "ha_stop" || $5 == "node_up" || $5 == "master_start") { f = 1 } END { exit !f }' "$UNDO"
}

# rb_check_ha: after a rollback, the nodes that ran HA before run it again (up to 60 s each to register); RB_NOTE.
# A node where HA did not fully run when the job checked it is not asked (RB_HA_WARN says so), unless the job stopped
# or restarted HA there: then it is asked, and HA not running there is a warning (RB_HA_WARN_TOUCHED). A node where it ran,
# that the job never stopped or restarted, and where it does not run now: RB_HA_WARN, not a failure (every undo is
# done, nothing of the job is left there; holding the HA lock would not bring it back, and a new job refuses a
# node that is not active or standby anyway). A node the job stopped or restarted: rollback_incomplete as before
RB_HA_WARN=""
rb_check_ha() {
  local h i bad="" bf live partial
  RB_HA_WARN="" RB_HA_WARN_NODES="" RB_HA_WARN_TOUCHED=""
  [ ${#D[@]} -gt 0 ] || read -ra D <<< "${JOB[db_names]:-}"
  for h in "${EX_HOST[@]}" $( [ "${JOB[case]:-0}" = 1 ] || [ "${JOB[case]:-0}" = 2 ] || echo "$L"); do
    is_abandoned "$h" && continue
    bf=$(ha_before_of "$h") partial=0
    if [ -n "$bf" ] && [ "${bf%%$'\t'*}" != ok ]; then
      if ! rb_touched "$h"; then
        RB_HA_WARN+="${RB_HA_WARN:+; }$h: not checked, HA did not fully run there when the job started (${bf#*$'\t'})"
        continue
      fi
      partial=1
    fi
    # M19: no record of the node's HA when the job started, and the job did not stop or restart it: a warning only
    if [ -z "$bf" ] && ! rb_touched "$h"; then
      ha_live "$h" || { RB_HA_WARN+="${RB_HA_WARN:+; }$h: HA does not run now ($HA_LIVE_NOTE); its HA state when the job started was not recorded, and the job did not stop or restart it there"; RB_HA_WARN_NODES+="${RB_HA_WARN_NODES:+ }$h"; }
      continue
    fi
    live=1
    for i in $(seq 1 13); do ha_live "$h" && { live=0; break; }; [ "$i" = 13 ] || sleep 5; done
    [ $live = 0 ] && continue
    if [ $partial = 1 ]; then
      RB_HA_WARN+="${RB_HA_WARN:+; }$h: HA does not run now ($HA_LIVE_NOTE); it did not fully run there when the job started (${bf#*$'\t'}), and the job stopped or restarted it there"
      RB_HA_WARN_TOUCHED+="${RB_HA_WARN_TOUCHED:+ }$h"
    elif [ -n "$bf" ] && ! rb_touched "$h"; then
      RB_HA_WARN+="${RB_HA_WARN:+; }$h: HA does not run now ($HA_LIVE_NOTE); it ran when the job started and the job did not stop or restart it there"
      RB_HA_WARN_NODES+="${RB_HA_WARN_NODES:+ }$h"
    else
      bad+="${bad:+; }$h: HA does not run after the rollback ($HA_LIVE_NOTE)"
      RB_HA_NODES+="${RB_HA_NODES:+ }$h"
      [ -n "$RB_FAIL_NODE" ] || { RB_FAIL_NODE=$h RB_FAIL_CMD="cubrid heartbeat status" RB_FAIL_OUT=$HA_LIVE_NOTE; }
    fi
  done
  [ -z "$bad" ] && return 0
  RB_NOTE="${RB_NOTE:+$RB_NOTE; }$bad"
  return 1
}

# undo: group_start <idle> <db,db> <spec>... (spec host/broker/manager/gateway/db,db; the old master first). Runs after
# every file is back (the undo log runs backwards). Every node that still runs HA stops first (replicas, slaves, the
# old master last; the same stop as the full restart, the manager keeps running): a running cub_master keeps the names and the log
# copies it started with, and a reload does not drop them. Then the old master starts first (with the next node
# right after it, as it may wait for one); when it does not become active nothing more is started.
# M02: the node and command a group_start (rollback) failed on; the undo line itself is the old master's
GS_FAIL_NODE="" GS_FAIL_CMD=""
gs_failed() { GS_FAIL_NODE=${1:-${LAST_ACTION%% *}} GS_FAIL_CMD="${LAST_ACTION#* } ${LAST_ARGS}"; }
group_start() {
  local idle=$1 dbs=() specs=() s h mh bgtag="$TAG.0" i bgs=() b m g o
  IFS=, read -ra dbs <<< "$2"
  shift 2
  specs=()
  for s in "$@"; do is_abandoned "${s%%/*}" || specs+=("$s"); done
  if is_abandoned "${1%%/*}"; then OUT="the old master ${1%%/*} was abandoned: the HA group is not started by the rollback (remove this job's lock with force_unlock first, then start it by hand from the node that has the newest data)"; GS_FAIL_NODE=${1%%/*} GS_FAIL_CMD="group_start"; return 1; fi
  # skipped only when the status surely shows no HA there; no answer stops it anyway (down is idempotent)
  ha_surely_off() { on_node "$1" 60 0 hb_status; [ "$RC" = 0 ] && [[ $OUT != *"HA-Node Info"* ]]; }
  mh=${specs[0]%%/*}
  # the job failed before the first node stopped: the running group never read the edited files, nothing to restart
  if [ -z "${JOB[full_down_at]:-}" ]; then log "rollback: the full restart had not stopped any node: the HA group is left as it is"; return 0; fi
  JOB[detail]="the HA group restarts with the settings from before (stop: replicas, slaves, $mh last; start: $mh first): the service stops until $mh is active"
  job_write
  log "rollback: ${JOB[detail]}"
  for (( i=${#specs[@]}-1; i>=0; i-- )); do
    IFS=/ read -r h b m g o <<< "${specs[$i]}"
    ha_surely_off "$h" && continue
    on_node "$h" 900 0 down ${o//,/ } || { gs_failed; return 1; }
  done
  on_node "$mh" 60 0 ha_start_bg "$bgtag" || { gs_failed; return 1; }
  bgs+=("$mh")
  for (( i=1; i<${#specs[@]}; i++ )); do
    h=${specs[$i]%%/*}
    sleep 2
    on_node "$h" 60 0 ha_start_bg "$bgtag" || { gs_failed; return 1; }
    bgs+=("$h")
    break
  done
  FR_MASTER_BGTAG=$bgtag
  FR_ALSO_WATCH=(); for s in "${specs[@]:1}"; do h=${s%%/*}; [[ " ${bgs[*]} " == *" $h "* ]] || FR_ALSO_WATCH+=("$h"); done
  fr_wait_master "$idle" "$mh" "$(join_by , "${dbs[@]}")" "${bgs[@]:1}" || { GS_FAIL_NODE=$mh GS_FAIL_CMD="wait for active"; return 1; }
  JOB[full_downtime_sec]=$(( $(epoch) - ${JOB[full_down_at]:-$(epoch)} )); job_write
  for s in "${specs[@]}"; do
    h=${s%%/*}
    if [[ " ${bgs[*]} " == *" $h "* ]]; then bg_result "$h" "$bgtag" || { gs_failed; return 1; }
    else
      ha_state "$h"; case $? in 1) on_node "$h" 600 0 ha_start || { gs_failed; return 1; } ;; 2) gs_failed "$h"; return 1 ;; esac
    fi
    IFS=/ read -r _ b m g o <<< "$s"
    on_node "$h" 600 0 up_rest "$b" "$m" "$g" ${o//,/ } || { gs_failed; return 1; }
  done
  return 0
}

# ------------------------------------------------ G: apply changed HA settings to a running group (--mode apply)

# The files were changed (the manager's editor, or by hand); this mode finds what changed on each node and applies
# it in two ways only (12-13): a changed slave or replica restarts alone (node restart: heartbeat, its databases and
# broker, and cub_master, so every key of the node's files is read again), one node at a time, each checked for its
# replication before the next; a changed master, or a key every node has to share, is the full restart (stop every
# node, start from the old master). The judgement per key: HA_설정적용_판정근거.md (who reads what when).
# Levels: 0 nothing to do, 2 node restart, 4 full restart, 9 refused.
AP_CHANGES=()   # "host<TAB>file<TAB>key<TAB>running value<TAB>file value<TAB>detected_by<TAB>level<TAB>reason"
declare -A AP_LEVEL=() AP_KEYS=() AP_FILEV=()
AP_OVERALL=0 AP_REFUSE_MSG=""
AP_NAMES=(none none node_restart node_restart full_restart)

ap_judge() {   # ap_judge <file> <key> : "<level> <reason>"
  local sec="" key=$2 db
  if [[ $key == \[*\]\ * ]]; then sec=${key%%]*}; sec=${sec#[}; key=${key#*] }; fi
  case $1 in
    cubrid_hosts.conf) echo "2 each process reads cubrid_hosts.conf once, when it first looks up a name: the node restarts with cub_master"; return ;;
    databases.txt) echo "0 read whenever a database is looked up: applies at the next connection"; return ;;
  esac
  if [ -n "$sec" ] && [ "$sec" != common ]; then
    case $1:$sec in
      cubrid.conf:service) echo "0 used by cubrid service start and stop only" ;;
      cubrid.conf:standalone) echo "0 read by the utilities in standalone mode only" ;;
      cubrid.conf:@*)
        db=${sec#@}
        if [ "$key" = ha_mode ]; then echo "9 turning HA on or off for a database is not applied by this task"
        elif [[ " ${D[*]} " == *" $db "* ]]; then echo "2 the database server reads it when it starts"
        else echo "0 $db is not an HA database: not applied by this task"
        fi ;;
      *) echo "2 a setting of section [$sec]: applied by restarting the node with cub_master" ;;
    esac
    return
  fi
  set -- "$1" "$(lc "$key")"
  case $1 in
    cubrid.conf)
      case $2 in
        use_user_hosts) echo "2 use_user_hosts is read when each process starts: the node restarts with cub_master" ;;
        ha_mode) echo "9 turning HA on or off is not applied by this task" ;;
        '*') echo "2 cubrid.conf changed after cub_master started and the changed keys are unknown: the node restarts with cub_master" ;;
        *) echo "0 not an HA setting: not applied by this task" ;;
      esac
      return ;;
  esac
  # the names are the engine's PRM_NAME_* (system_parameter.c); a key not listed is judged as read by cub_master
  case $2 in
    ha_ping_hosts|ha_tcp_ping_hosts|ha_ping_timeout|ha_check_disk_failure_interval) echo "2 cub_master reads it when it starts: the node restarts" ;;
    ha_node_list|ha_replica_list) echo "4 the order of the same nodes: every node has to use the same order" ;;
    ha_copy_sync_mode|ha_apply_max_mem_size) echo "2 heartbeat start passes it to copylogdb and applylogdb" ;;
    ha_copy_log_timeout|ha_delay_limit|ha_delay_limit_delta) echo "2 the database server reads it when it starts" ;;
    ha_applylogdb_retry_error_list|ha_applylogdb_ignore_error_list|ha_applylogdb_log_wait_time_in_secs|\
    ha_applylogdb_max_commit_interval_in_msecs|ha_applylogdb_max_commit_interval|ha_enable_sql_logging|\
    ha_sql_log_max_size_in_mbytes|ha_sql_log_path|ha_sql_log_max_count|ha_replica_delay|ha_replica_time_bound|\
    ha_repl_filter_type|ha_repl_filter_file|ha_copy_log_max_archives) echo "2 copylogdb or applylogdb reads it when it starts" ;;
    ha_port_id) echo "4 cub_master binds the port when it starts and every node has to use the same one" ;;
    ha_copy_log_base) echo "9 the applied positions are kept per log copy path: the copies would start again from nothing" ;;
    ha_db_list) echo "9 putting a database into HA or taking it out is not applied by this task" ;;
    '*') echo "2 cubrid_ha.conf changed after cub_master started and the changed keys are unknown: the node restarts with cub_master" ;;
    *) echo "2 cub_master reads it when it starts: the node restarts with cub_master" ;;
  esac
}

ap_add() {   # ap_add <host> <file> <key> <running> <file value> <detected_by> [<level> <reason>]
  local lv why r a b c d e f g w
  if [ $# -ge 8 ]; then lv=$7 why=$8; else r=$(ap_judge "$2" "$3"); lv=${r%% *} why=${r#* }; fi
  # one line per host, file and key: the editor's comes first, a later look only fills the running value
  local i
  for i in "${!AP_CHANGES[@]}"; do
    if [[ ${AP_CHANGES[$i]} == "$1"$'\t'"$2"$'\t'"$3"$'\t'* ]]; then
      tsplit "${AP_CHANGES[$i]}"
      [ -z "${TF[3]}" ] && [ -n "$4" ] && AP_CHANGES[$i]="${TF[0]}"$'\t'"${TF[1]}"$'\t'"${TF[2]}"$'\t'"$4"$'\t'"${TF[4]}"$'\t'"${TF[5]}"$'\t'"${TF[6]}"$'\t'"${TF[7]}"
      return 0
    fi
  done
  AP_CHANGES+=("$1"$'\t'"$2"$'\t'"$3"$'\t'"$4"$'\t'"$5"$'\t'"$6"$'\t'"$lv"$'\t'"$why")
}

lc() { printf '%s' "$1" | tr 'A-Z' 'a-z'; }
# words: the words of stdin on one line, single spaces (not xargs: findutils is not always installed)
words() { awk '{ for (i = 1; i <= NF; i++) printf "%s%s", (n++ ? " " : ""), $i }'; }
# sorted_words: the same, sorted
sorted_words() { tr -s ' \t' '\n\n' | grep -v '^$' | sort | words; }
# tsplit <line>: its tab fields in TF (by hand: a tab IFS would merge empty fields)
tsplit() { local l=$1; TF=(); while :; do TF+=("${l%%$'\t'*}"); [[ $l == *$'\t'* ]] || break; l=${l#*$'\t'}; done; }
yesno() { case $(lc "$1") in y|yes|on|true|1) echo yes ;; n|no|off|false|0) echo no ;; *) lc "$1" ;; esac; }
# num <value>: an integer as written in a file or printed by paramdump (spaces, a sign and leading zeros dropped)
num() { local v=${1//[[:space:]]/}; v=${v#+}; [[ $v =~ ^[0-9]+$ ]] && echo $(( 10#$v )) || lc "$v"; }
# the engine's defaults of the keys compared with the running values (system_parameter.c prm_Def, heartbeat.h):
# a key missing from the file runs with these
AP_DEFAULT_COPY_LOG_TIMEOUT=5 AP_DEFAULT_APPLY_MAX_MEM=500 AP_DEFAULT_USE_USER_HOSTS=no

# ap_detect: every node's files against what its processes run on (A), plus the editor's keys (B)
ap_detect() {
  local h out f k v line host mode path mem db base want run fset rset i x pr st mt mk mstart
  for s in "${CHANGED_ARG[@]}"; do
    IFS=: read -r h f k <<< "$s"
    [[ " $L ${EX_HOST[*]} " == *" $h "* ]] || { fail usage "--changed-key $s: $h is not a node of this HA group"; return 1; }
  done
  for h in $L "${EX_HOST[@]}"; do
    on_node "$h" 180 0 apply_probe "${D[@]}" || { fail command_failed "$h: cannot read its settings and processes: $(one_line "$OUT" | cut -c1-200)"; return 1; }
    # cub_master runs there but did not tell its running lists: a comparison with nothing would find false changes
    if [[ $OUT == *PROBE_FAILED* ]]; then
      fail command_failed "$h: cannot read what its cub_master runs with: $(one_line "$(printf '%s\n' "$OUT" | sed -n 's/^PROBE_FAILED //p')" | cut -c1-200)"; return 1
    fi
    out=$OUT
    declare -A fv=()
    while IFS= read -r line; do
      case $line in "FILE_HA "*) x=${line#FILE_HA }; fv[${x%%=*}]=${x#*=} ;; esac
    done <<< "$out"
    AP_FILEV[$h]=$(for k in "${!fv[@]}"; do printf '%s=%s\n' "$k" "${fv[$k]}"; done)
    # B: the editor's keys
    for s in "${CHANGED_ARG[@]}"; do
      IFS=: read -r x f k <<< "$s"
      [ "$x" = "$h" ] || continue
      v=""
      case $f in cubrid_ha.conf) v=${fv[$(lc "$k")]:-} ;; cubrid.conf) [ "$k" = use_user_hosts ] && v=$(kv "$out" FILE_UUH); [ "$k" = ha_mode ] && v=$(kv "$out" FILE_HAMODE) ;; esac
      ap_add "$h" "$f" "${k:-*}" "" "$v" editor
    done
    # A: the node lists of the running cub_master (members and order)
    fset=" "; for x in $(list_hosts "${fv[ha_node_list]:-}") $(list_hosts "${fv[ha_replica_list]:-}"); do fset+="$x "; done
    rset=" "; run=""
    while read -r _ x pr st; do [ -n "$x" ] && { rset+="$x "; run+="$pr $x"$'\n'; }; done < <(printf '%s\n' "$out" | grep '^RUN_NODE ')
    if [ "$rset" != " " ]; then
      local miss="" extra=""
      for x in $fset; do [[ $rset == *" $x "* ]] || miss+="$x "; done
      for x in $rset; do [[ $fset == *" $x "* ]] || extra+="$x "; done
      if [ -n "$miss$extra" ]; then
        ap_add "$h" cubrid_ha.conf ha_node_list "$(printf '%s' "$rset" | words | tr ' ' ':')" "${fv[ha_node_list]:-}" process 9 \
          "nodes added (${miss:-none}) or removed (${extra:-none}): use the node adding work, or remove the node by hand"
      else
        want=$(list_hosts "${fv[ha_node_list]:-}" | words)
        x=$(printf '%s' "$run" | sort -n | awk '{ print $2 }' | words)
        # the slaves' order of priority (the replicas come after them in the running list)
        [ "${x:0:${#want}}" = "$want" ] || ap_add "$h" cubrid_ha.conf ha_node_list "$x" "${fv[ha_node_list]:-}" process
      fi
    fi
    # the ICMP ping hosts (the running TCP list is not read: ha_tcp_ping_hosts comes from the editor or the file time)
    rset=$(printf '%s\n' "$out" | sed -n 's/^RUN_PING //p' | sorted_words)
    fset=$(printf '%s' "${fv[ha_ping_hosts]:-}" | tr ':,' '  ' | sorted_words)
    if [ "$(kv "$out" MASTER_START)" != 0 ] && [ "$rset" != "$fset" ] && ! { [ -z "$fset" ] && [[ $out == *RUN_TCP_PING_LISTED* ]]; }; then
      ap_add "$h" cubrid_ha.conf ha_ping_hosts "$rset" "${fv[ha_ping_hosts]:-}" process
    fi
    # the replication processes' command lines: the log copy folder, the copy mode, the applier's memory
    base=${fv[ha_copy_log_base]:-${N_CUBDB[$h]:-$CUBRID_DATABASES}}; base=${base%/}
    local nl=($(list_hosts "${fv[ha_node_list]:-}")) sm=() replica=0
    [[ " $(list_hosts "${fv[ha_replica_list]:-}") " == *" $h "* ]] && replica=1
    IFS=': ,' read -ra sm <<< "${fv[ha_copy_sync_mode]:-}"
    while read -r _ db host mode path; do
      [ -n "$db" ] || continue
      [ "${path%/*}" = "$base" ] || ap_add "$h" cubrid_ha.conf ha_copy_log_base "${path%/*}" "${fv[ha_copy_log_base]:-}" process
      want=sync
      if [ "$replica" = 1 ]; then want=async
      elif [ ${#sm[@]} -gt 0 ]; then
        for i in "${!nl[@]}"; do [ "${nl[$i]}" = "$host" ] && want=$(lc "${sm[$i]:-}"); done
      fi
      [ -z "$want" ] || [ "$(lc "$mode")" = "$want" ] || ap_add "$h" cubrid_ha.conf ha_copy_sync_mode "$host:$mode" "${fv[ha_copy_sync_mode]:-}" process
    done < <(printf '%s\n' "$out" | grep '^RUN_COPY ')
    # a key missing from the file runs with the engine's default: compared as that, values normalized
    while read -r _ db path mem; do
      [ -n "$mem" ] || continue
      [ "$(num "$mem")" = "$(num "${fv[ha_apply_max_mem_size]:-$AP_DEFAULT_APPLY_MAX_MEM}")" ] \
        || ap_add "$h" cubrid_ha.conf ha_apply_max_mem_size "$mem" "${fv[ha_apply_max_mem_size]:-}" process
    done < <(printf '%s\n' "$out" | grep '^RUN_APPLY ')
    # the running servers' values
    while read -r _ db x; do
      k=${x%%=*} v=${x#*=}
      if [ "$k" = ha_copy_log_timeout ] && [ "$(num "$v")" != "$(num "${fv[ha_copy_log_timeout]:-$AP_DEFAULT_COPY_LOG_TIMEOUT}")" ]; then
        ap_add "$h" cubrid_ha.conf ha_copy_log_timeout "$v" "${fv[ha_copy_log_timeout]:-}" process
      fi
      x=$(kv "$out" FILE_UUH)
      if [ "$k" = use_user_hosts ] && [ "$(yesno "$v")" != "$(yesno "${x:-$AP_DEFAULT_USE_USER_HOSTS}")" ]; then
        ap_add "$h" cubrid.conf use_user_hosts "$v" "$x" process
      fi
    done < <(printf '%s\n' "$out" | grep '^RUN_SRV ')
    # the keys that differ from the copy kept by the last apply or node adding job (apply_mark on the node)
    while IFS= read -r line; do
      tsplit "$line"
      k=${TF[3]}; [ "${TF[2]}" = common ] || k="[${TF[2]}] $k"
      ap_add "$h" "${TF[1]}" "$k" "${TF[4]}" "${TF[5]}" saved_copy
    done < <(printf '%s\n' "$out" | grep $'^SAVED_KEY\t')
    # no copy yet (no apply or node adding job since): a file changed after cub_master started (and after the last
    # mark), with no key found above or given
    mstart=$(kv "$out" MASTER_START)
    for f in cubrid_ha.conf cubrid.conf cubrid_hosts.conf; do
      grep -qx "SAVED_NONE $f" <<< "$out" || continue
      mt=$(printf '%s\n' "$out" | awk -v f="$f" '$1 == "MTIME" && $2 == f { print $3 }')
      mk=$(printf '%s\n' "$out" | awk -v f="$f" '$1 == "MARK" && $2 == f { print $3 }')
      [ "${mstart:-0}" != 0 ] && [ "${mt:-0}" -gt "$mstart" ] && [ "$mt" != "$mk" ] || continue
      x=0
      for i in "${!AP_CHANGES[@]}"; do [[ ${AP_CHANGES[$i]} == "$h"$'\t'"$f"$'\t'* ]] && x=1; done
      [ $x = 1 ] && continue
      ap_add "$h" "$f" '*' "" "" start_time
    done
    unset fv
  done
  # the level of each node, then of the group
  local e lv
  for h in $L "${EX_HOST[@]}"; do AP_LEVEL[$h]=0; AP_KEYS[$h]=""; done
  # disabled: apply always does a full restart (12-14). The judgment per key (ap_judge) still gives each change its
  # reason and the refusals; a change that one node's restart would apply (level 2) is applied by the full restart
  # (level 4) like the others. To bring the node restart back, drop this rewrite and uncomment the marked blocks
  local ai
  for ai in "${!AP_CHANGES[@]}"; do
    tsplit "${AP_CHANGES[$ai]}"
    if [ "${TF[6]}" = 2 ] || [ "${TF[6]}" = 3 ]; then
      TF[6]=4; AP_CHANGES[$ai]=$(IFS=$'\t'; printf '%s' "${TF[*]}")
    fi
  done
  for e in "${AP_CHANGES[@]}"; do
    tsplit "$e"; h=${TF[0]} f=${TF[1]} k=${TF[2]} lv=${TF[6]}
    [ "$lv" -gt "${AP_LEVEL[$h]}" ] && AP_LEVEL[$h]=$lv
    [ "$lv" -gt 0 ] && AP_KEYS[$h]+="${AP_KEYS[$h]:+ }$k"
    [ "$lv" = 9 ] && AP_REFUSE_MSG+="${AP_REFUSE_MSG:+; }$h $f $k: ${TF[7]}"
    # kept in seconds, but a number without a unit is read as milliseconds (util_time_string_to_msec, rounded up
    # to a second): ha_check_disk_failure_interval=300 runs as 1 s, then as ha_copy_log_timeout + 10 s at least
    case $(lc "${k##* }") in ha_check_disk_failure_interval|ha_replica_delay|ha_delay_limit|ha_delay_limit_delta)
      if [[ ${TF[4]// /} =~ ^[0-9]+$ ]]; then
        x="$h: ${k##* }=${TF[4]// /} has no unit, so CUBRID reads it as milliseconds (${TF[4]// /} ms, rounded up to a second); write ${TF[4]// /}s for seconds"
        [ "$(lc "${k##* }")" = ha_check_disk_failure_interval ] && x+=" (a value below ha_copy_log_timeout + 10 s runs as ha_copy_log_timeout + 10 s)"
        [[ " ${WARN[*]} " == *"$x"* ]] || WARN+=("$x")
      fi ;;
    esac
  done
  AP_OVERALL=0
  for h in $L "${EX_HOST[@]}"; do
    # disabled: apply always does a full restart (the master's own restart was the full restart already)
    # [ "$h" = "$MASTER_HOST" ] && [ "${AP_LEVEL[$h]}" = 2 ] && AP_LEVEL[$h]=4
    [ "${AP_LEVEL[$h]}" -gt "$AP_OVERALL" ] && AP_OVERALL=${AP_LEVEL[$h]}
  done
  # a change anywhere restarts the whole group: every node gets the full restart's level (the plan lists them all)
  if [ "$AP_OVERALL" = 4 ]; then for h in $L "${EX_HOST[@]}"; do [ "${AP_LEVEL[$h]}" = 9 ] || AP_LEVEL[$h]=4; done; fi
  [ "$AP_OVERALL" = 4 ] && [ "$RESTART_LATER" = 0 ] && FULL_RESTART=1
  fr_collect
  return 0
}

ap_build_steps() {
  local h
  [ "$AP_OVERALL" = 9 ] && return 0
  if [ "$FULL_RESTART" = 1 ]; then
    for h in $(fr_stop_order); do step_add S18 full_stop "Full restart: stop HA, the databases, broker and cub_master" "$h" ""; done
    step_add S18 full_start_master "Full restart: start HA on the old master" "$MASTER_HOST" ""
    step_add S18 full_wait_master "Full restart: wait until the old master is active" "$MASTER_HOST" ""
    for h in $(existing_order); do [ "$h" = "$MASTER_HOST" ] || step_add S18 full_start_existing "Full restart: start HA on the node" "$h" ""; done
    for h in $(existing_order); do step_add S18 full_rest "Full restart: start the broker and other databases that ran before" "$h" ""; done
  elif [ "$AP_OVERALL" -ge 2 ]; then
    # (a full restart without restart_later is the branch above)
    # disabled: apply always does a full restart (the node restart, one node at a time, below)
    # if [ "$RESTART_LATER" = 0 ]; then
    #   # one node at a time: the next one restarts only after this one copies and applies the master's log again
    #   for h in $(existing_order); do
    #     [ "${AP_LEVEL[$h]}" = 2 ] || continue
    #     step_add A2 apply_node_restart "Restart the node (HA, its databases and broker, cub_master)" "$h" ""
    #     step_add S19 verify "Check the node's replication from the master" "$h" ""
    #   done
    # else
    step_add A4 apply_pending "Record the nodes that still need a restart" "" ""
    # fi
  fi
  if [ "$RESTART_LATER" = 0 ] || [ "$AP_OVERALL" = 0 ]; then
    if [ "$FULL_RESTART" = 1 ]; then
      step_add S19 nodes_seen "Check that the nodes see each other (heartbeat)" "" ""
      for h in $(existing_order); do [ "$h" = "$MASTER_HOST" ] || step_add S19 verify "Check the node's replication from the master" "$h" ""; done
    fi
    # the copies of the files follow them (also when nothing needed a restart)
    [ ${#AP_CHANGES[@]} -gt 0 ] && for h in $(existing_order); do step_add A5 apply_mark "Remember the applied settings" "$h" ""; done
  fi
}

# node_up <host> <spec>: undo of a node restart: HA (when it does not run), then what ran before besides HA
node_up() {
  local h=$1 b m g o
  IFS=/ read -r _ b m g o <<< "$2"
  ha_state "$h"; case $? in 1) on_node "$h" 600 0 ha_start || return 1 ;; 2) return 1 ;; esac
  on_node "$h" 600 0 up_rest "$b" "$m" "$g" ${o//,/ }
}

# disabled: apply always does a full restart (the node restart of a settings apply, kept for later)
# st_apply_node_restart() {   # <no> <host>: a slave or replica with its cub_master (the same stop as the full restart)
#   local no=$1 h=$2
#   fr_refresh "$h"
#   undo_add "$no" "$h" node_up "$(fr_spec "$h")"
#   on_node "$h" 900 0 down ${FR_OTHERS[$h]} || { fail command_failed "$h: the stop (heartbeat, databases, broker, gateway, cub_master) left something running: $(one_line "$OUT" | tail -c 300)"; return 1; }
#   on_node "$h" 600 0 ha_start || { fail command_failed "$h: cubrid heartbeat start failed: $(one_line "$OUT" | tail -c 300)"; return 1; }
#   on_node "$h" 600 0 up_rest "${FR_BROKER[$h]}" "${FR_MANAGER[$h]}" "${FR_GATEWAY[$h]}" ${FR_OTHERS[$h]} \
#     || { fail command_failed "$h: starting what ran before (broker, gateway, other databases) failed: $(one_line "$OUT" | tail -c 300)"; return 1; }
# }

st_apply_pending() {   # restart_later: what still needs a restart, per node
  # row 303: written whole into a temporary file, then renamed; a write that fails is the step's failure
  local h codes tmp="$JOB_DIR/restart_pending.tmp"
  : > "$tmp" 2>/dev/null || { fail state_write_failed "cannot write $tmp (the list of the nodes that still need a restart)"; return 1; }
  [ -f "$JOB_DIR/restart_pending" ] && { cat "$JOB_DIR/restart_pending" >> "$tmp" 2>/dev/null || { rm -f "$tmp"; fail state_write_failed "cannot write $tmp"; return 1; }; }
  for h in $(existing_order); do
    [ "${AP_LEVEL[$h]}" -ge 2 ] || continue
    codes=apply_node_restart; [ "${AP_LEVEL[$h]}" = 4 ] && codes=apply_full_restart
    printf '%s\t%s\t%s\n' "$h" "$codes" "changed: ${AP_KEYS[$h]}; applied when the node (or the group) restarts" >> "$tmp" 2>/dev/null \
      || { rm -f "$tmp"; fail state_write_failed "cannot write the list of the nodes that still need a restart ($h)"; return 1; }
  done
  mv -f "$tmp" "$JOB_DIR/restart_pending" 2>/dev/null || { rm -f "$tmp"; fail state_write_failed "cannot write $JOB_DIR/restart_pending"; return 1; }
}

st_apply_mark() {
  on_node "$2" 60 0 apply_mark && return 0
  # everything is done by then (node adding, and a settings apply too: M14): a copy that cannot be kept is only
  # reported (apply_mark_failed: the next settings apply compares that node with older copies and may list changes it
  # did not make); nothing is undone for it
  log "$2: cannot keep the copies of the setting files: $(call_why)"
  [[ " ${JOB[apply_mark_failed]:-} " == *" $2 "* ]] || JOB[apply_mark_failed]+="${JOB[apply_mark_failed]:+ }$2"
  job_write
  return 0
}

write_plan_apply() {
  local tmp="$JOB_DIR/plan.tmp" first=1 e h f k rv fv by lv why i
  set -f   # the key "*" (a file changed, keys unknown) stays a word (not "local -": bash 4.2 has no such thing)
  local over=${AP_NAMES[$AP_OVERALL]:-refused}; [ "$AP_OVERALL" = 9 ] && over=refused
  {
    printf '{"mode":"apply","local":{"host":%s,"state":%s},"master_host":%s,"db_names":%s,"changes":[' \
      "$(json_str "$L")" "$(json_str "$LOCAL_STATE")" "$(json_str "$MASTER_HOST")" "$(json_arr "${D[@]}")"
    for e in "${AP_CHANGES[@]}"; do
      tsplit "$e"; h=${TF[0]} f=${TF[1]} k=${TF[2]} rv=${TF[3]} fv=${TF[4]} by=${TF[5]} lv=${TF[6]} why=${TF[7]}
      [ $first = 1 ] || printf ','; first=0
      # a change on the master needs what its node needs: it restarts only with the whole group
      if [ "$h" = "$MASTER_HOST" ] && [ "$lv" = 2 ]; then lv=4 why+="; on the master this is the full restart"; fi
      local nd=${AP_NAMES[$lv]:-refuse}; [ "$lv" = 9 ] && nd=refuse
      printf '{"host":%s,"file":%s,"key":%s,"running_value":%s,"file_value":%s,"detected_by":%s,"needed":%s,"reason":%s}' \
        "$(json_str "$h")" "$(json_str "$f")" "$(json_str "$k")" "$(json_str "$rv")" "$(json_str "$fv")" "$(json_str "$by")" "$(json_str "$nd")" "$(json_str "$why")"
    done
    printf '],"nodes":['
    first=1
    for h in $(existing_order); do
      local role=slave; [ "$h" = "$MASTER_HOST" ] && role=master
      [[ " $(list_hosts "$REPLICA_LIST") " == *" $h "* ]] && role=replica
      lv=${AP_LEVEL[$h]:-0}; local nd=${AP_NAMES[$lv]:-refuse}; [ "$lv" = 9 ] && nd=refuse
      [ $first = 1 ] || printf ','; first=0
      printf '{"host":%s,"role":%s,"needed":%s,"why":%s}' "$(json_str "$h")" "$(json_str "$role")" "$(json_str "$nd")" "$(json_arr ${AP_KEYS[$h]:-})"
    done
    printf '],"overall":%s,"restart_later":%s,"order":[' "$(json_str "$over")" "$([ "$RESTART_LATER" = 1 ] && echo true || echo false)"
    first=1
    local act fr_done=0
    for i in "${!S_ID[@]}"; do
      case ${S_ID[$i]} in apply_node_restart) act=node_restart ;; full_stop) act=full_restart ;; *) continue ;; esac
      if [ "$act" = full_restart ]; then [ $fr_done = 1 ] && continue; fr_done=1; fi
      [ $first = 1 ] || printf ','; first=0
      if [ "$act" = full_restart ]; then printf '{"host":"","action":"full_restart"}'; else printf '{"host":%s,"action":%s}' "$(json_str "${S_NODE[$i]}")" "$(json_str "$act")"; fi
    done
    local so=() sa=() x
    if [ "$AP_OVERALL" = 4 ]; then
      read -ra so <<< "$(fr_stop_order)"
      sa=("$MASTER_HOST"); for x in $(existing_order); do [ "$x" = "$MASTER_HOST" ] || sa+=("$x"); done
    fi
    printf '],"full_restart":{"needed":%s,"chosen":%s,"stop_order":%s,"start_order":%s,"master_active_idle_sec":%s,"nodes":[' \
      "$([ "$AP_OVERALL" = 4 ] && echo true || echo false)" "$([ "$FULL_RESTART" = 1 ] && echo true || echo false)" \
      "$(json_arr "${so[@]}")" "$(json_arr "${sa[@]}")" "$IDLE_SEC"
    first=1
    if [ "$AP_OVERALL" = 4 ]; then
      for x in $(existing_order); do
        [ $first = 1 ] || printf ','; first=0
        printf '{"host":%s,"broker":%s,"manager":%s,"gateway":%s,"other_databases":%s}' "$(json_str "$x")" \
          "$([ "${FR_BROKER[$x]}" = 1 ] && echo true || echo false)" "$([ "${FR_MANAGER[$x]}" = 1 ] && echo true || echo false)" \
          "$([ "${FR_GATEWAY[$x]}" = 1 ] && echo true || echo false)" "$(json_arr ${FR_OTHERS[$x]})"
      done
    fi
    local cr=()
    if [ "$RESTART_LATER" = 0 ]; then
      [ "$AP_OVERALL" = 4 ] && cr+=(confirm_full_restart)
      # disabled: apply always does a full restart
      # [ "$AP_OVERALL" = 2 ] && cr+=(confirm_node_restart)
    fi
    read -ra sc <<< "$(stale_confirms)"; cr+=("${sc[@]}")
    printf ']},"confirm_required":%s,"env_mismatch":%s,"env_diffs":%s,"ha_param_diffs":%s,"warnings":%s,"auto_rollback":%s,"stale_locks":%s}\n' "$(json_arr "${cr[@]}")" \
      "$(diff_json "${ENV_MISMATCH[@]}")" "$(diff_json "${ENV_DIFF[@]}")" "$(diff_json "${HA_DIFF[@]}")" "$(json_arr "${WARN[@]}")" "$(auto_rollback_json)" "$(stale_locks_json)"
  } > "$tmp"
  set +f
  mv -f "$tmp" "$JOB_DIR/plan"
}

# ------------------------------------------------ F: verify, cleanup

st_verify() {   # <no> <host>: standby, and a log copy from every other ha_node_list node
  local no=$1 h=$2 db x want=() missing last="" end=$(( $(epoch) + 120 ))
  for x in $(list_hosts "$(final_node_list)"); do [ "$x" = "$h" ] || want+=("$x"); done
  while [ "$(epoch)" -lt "$end" ]; do
    # a call without an answer is no "not yet": the step stops on it with the reason
    missing=()
    if ! on_node "$h" 120 0 mode "${D[@]}"; then missing+=("cannot read the HA mode of ${D[*]}: $(call_why)")
    else
      for db in "${D[@]}"; do mode_is "$OUT" "$db" standby || missing+=("$db not standby"); done
    fi
    if [ ${#missing[@]} -eq 0 ]; then
      if ! on_node "$h" 60 0 hb_status; then missing+=("cannot read the heartbeat status: $(call_why)")
      else
        for db in "${D[@]}"; do
          for x in "${want[@]}"; do [[ $OUT == *"Copylogdb $db@$x:"* ]] || missing+=("no copy of $db from $x"); done
        done
      fi
    fi
    if [ ${#missing[@]} -eq 0 ]; then
      for db in "${D[@]}"; do repl_verify "$h" "$db" || return 1; done
      return 0
    fi
    last=$(join_by , "${missing[@]}")
    [ "$CANCEL" = 1 ] && { fail cancelled cancelled; return 1; }
    sleep 3
  done
  fail verify_failed "$h: $last"
}

# lsa_ge <pageid|offset> <pageid|offset>
lsa_ge() {
  local a=$1 b=$2
  [[ $a =~ ^-?[0-9]+\|-?[0-9]+$ && $b =~ ^-?[0-9]+\|-?[0-9]+$ ]] || return 1
  [ "${a%|*}" -gt "${b%|*}" ] || { [ "${a%|*}" -eq "${b%|*}" ] && [ "${a#*|}" -ge "${b#*|}" ]; }
}

# repl_verify <host> <db>: the node replicates from the master, without writing to the database.
# - Its copylogdb and applylogdb for the master run and keep their pids while it is checked (heartbeat status): a
#   restart starts the check again; a second one fails (a process that dies and is started again applies nothing).
# - Within REPL_SEC its applier reaches the master's log end as it was at the first look (applyinfo: the Final LSA
#   the applier saves). The applier saves it only when it applied rows (log_applier.c la_check_time_commit), so a
#   master that writes nothing leaves it behind. Then the copied log itself is read (applyinfo -p): when no
#   replication record (LOG_REPLICATION_DATA 39, LOG_REPLICATION_STATEMENT 40) lies between the lower of the saved
#   Required and Final LSA and that log end, and the copy has reached it, there is nothing to apply.
# - It passes only after the pids stayed the same for REPL_STABLE_SEC.
# The values go to repl_checks (status replication_checks; basis applied_lsa or no_replication_records).
REPL_LINES=() REPL_STABLE_SEC=10 REPL_SCAN_MAX=20 RB_BLOCK_NODE="" RB_BLOCK_CMD="" RB_BLOCK_REASON="" REPL_INFO=""
RB_FAILS="" RB_FAIL_NODE="" RB_FAIL_CMD="" RB_FAIL_OUT="" RB_HA_NODES=""
# repl_put <host> <db> <verified yes|no> <message> [<basis>], from REPL_INFO (the last repl_info output: the scan of the
# copied log and the pid check run other commands in between)
repl_put() {
  local i=$REPL_INFO
  REPL_LINES+=("$1"$'\t'"$2"$'\t'"$3"$'\t'"$(kv "$i" MASTER_EOF)"$'\t'"$(kv "$i" COPIED_APPEND)"$'\t'"$(kv "$i" APPLIED_FINAL)"$'\t'"$(kv "$i" COPY_DELAY)"$'\t'"$(kv "$i" APPLY_DELAY)"$'\t'"$(one_line "$4")"$'\t'"$TARGET_LSA"$'\t'"${5:-}")
  printf '%s\n' "${REPL_LINES[@]}" > "$JOB_DIR/repl_checks.tmp" && mv -f "$JOB_DIR/repl_checks.tmp" "$JOB_DIR/repl_checks"
}
lsa_lt() { ! lsa_ge "$1" "$2"; }
# repl_pids <host> <db>: "<copylogdb pid> <applylogdb pid>" of the replication from the master ("none" when missing)
repl_pids() {   # prints "fail" when the status gave no answer (it runs in a subshell: the caller looks at that)
  local c a
  on_node "$1" 60 0 hb_status || { printf 'fail'; return 1; }
  c=$(printf '%s\n' "$OUT" | sed -n "s|^[[:space:]]*Copylogdb $2@$MASTER_HOST:.* (pid \([0-9]*\),.*|\1|p" | head -1)
  a=$(printf '%s\n' "$OUT" | sed -n "s|^[[:space:]]*Applylogdb $2@localhost:.*/$2_$MASTER_HOST (pid \([0-9]*\),.*|\1|p" | head -1)
  printf '%s %s' "${c:-none}" "${a:-none}"
}
# repl_nothing_to_apply <host> <db> <dir> <from lsa> <to lsa>: no replication record in [from, to) of the copied log
repl_nothing_to_apply() {
  local h=$1 db=$2 dir=$3 from=$4 to=$5 fp tp pg off ty
  fp=${from%|*} tp=${to%|*}
  [ $(( tp - fp )) -le "$REPL_SCAN_MAX" ] || { SCAN_NOTE="more than $REPL_SCAN_MAX pages to read"; return 1; }
  on_node "$h" 600 0 repl_scan "$db" "$dir" "$fp" "$tp" || { SCAN_NOTE="the copied log could not be read"; return 1; }
  if [[ $OUT == *SCAN_FAILED* ]]; then SCAN_NOTE="a page of the copied log could not be read ($(printf '%s\n' "$OUT" | grep -m1 SCAN_FAILED))"; return 1; fi
  while read -r _ pg off ty; do
    [ -n "$ty" ] || continue
    lsa_ge "$pg|$off" "$from" && lsa_lt "$pg|$off" "$to" || continue
    if [ "$ty" = 39 ] || [ "$ty" = 40 ]; then SCAN_NOTE="replication record (type $ty) at $pg|$off not applied yet"; return 1; fi
  done < <(printf '%s\n' "$OUT" | grep '^REC ')
  return 0
}
repl_verify() {
  local h=$1 db=$2 dir end me ce cd ad af ar why pids pids0 restarts=0 stable_since from info
  dir="${N_HOME[$h]:-${N_COPYBASE[$h]}}/${db}_$MASTER_HOST"
  TARGET_LSA="" SCAN_NOTE="" REPL_INFO=""
  # M13: the replication processes may appear a moment after HA started: asked again for 30 s before the verdict
  local t30=$(( $(epoch) + 30 ))
  while :; do
    pids0=$(repl_pids "$h" "$db")
    [ "$pids0" != fail ] && [[ $pids0 != *none* ]] && break
    [ "$(epoch)" -lt "$t30" ] || break
    [ "$CANCEL" = 1 ] && { fail cancelled cancelled; return 1; }
    sleep 3
  done
  if [ "$pids0" = fail ]; then
    why="the heartbeat status of $h gave no answer"
    repl_put "$h" "$db" no "$why"; fail repl_not_verified "$h: $why"; return 1
  fi
  if [[ $pids0 == *none* ]]; then
    why=""; [[ ${pids0% *} == none ]] && why="no copylogdb of $db from $MASTER_HOST"
    [[ ${pids0#* } == none ]] && why="${why:+$why, }no applylogdb of $db from $MASTER_HOST"
    # the positions as they are (the copied log may be there from before): the report shows them anyway
    on_node "$h" 60 0 repl_info "$db" "$MASTER_HOST" "$dir" && REPL_INFO=$OUT
    repl_put "$h" "$db" no "$why"
    fail repl_not_verified "$h: $why"
    return 1
  fi
  stable_since=$(epoch)
  end=$(( $(epoch) + REPL_SEC ))
  while :; do
    # a read without an answer is asked again within the time; when the time is up it is the reason
    local rnote=""
    if ! on_node "$h" 60 0 repl_info "$db" "$MASTER_HOST" "$dir"; then rnote="the replication positions of $db could not be read: $(call_why)"
    else
      info=$OUT REPL_INFO=$OUT
      pids=$(repl_pids "$h" "$db")
      [ "$pids" = fail ] && rnote="the heartbeat status of $h gave no answer"
    fi
    if [ -n "$rnote" ]; then
      if [ "$(epoch)" -ge "$end" ]; then repl_put "$h" "$db" no "$rnote"; fail repl_not_verified "$h: $rnote"; return 1; fi
      log "$h: $rnote (asked again)"
      [ "$CANCEL" = 1 ] && { fail cancelled cancelled; return 1; }
      sleep 5; continue
    fi
    OUT=$info
    if [ "$pids" != "$pids0" ]; then
      restarts=$(( restarts + 1 ))
      if [ "$restarts" -ge 2 ] || [[ $pids == *none* ]]; then
        why="the replication processes of $db from $MASTER_HOST restarted while they were checked (copylogdb, applylogdb pids: $pids0 then $pids)"
        repl_put "$h" "$db" no "$why"
        fail repl_not_verified "$h: $why"
        return 1
      fi
      log "$h: $db replication processes restarted ($pids0 -> $pids): the check starts again"
      pids0=$pids TARGET_LSA="" stable_since=$(epoch)
    fi
    me=$(kv "$OUT" MASTER_EOF); ce=$(kv "$OUT" COPIED_APPEND); cd=$(kv "$OUT" COPY_DELAY); ad=$(kv "$OUT" APPLY_DELAY)
    af=$(kv "$OUT" APPLIED_FINAL); ar=$(kv "$OUT" APPLIED_REQUIRED)
    [ -z "$TARGET_LSA" ] && [[ $me == *"|"* ]] && TARGET_LSA=$me
    if [ -n "$TARGET_LSA" ] && [ $(( $(epoch) - stable_since )) -ge "$REPL_STABLE_SEC" ]; then
      if lsa_ge "$af" "$TARGET_LSA"; then
        repl_put "$h" "$db" yes "applied up to the master's log end at the start of the check" applied_lsa; return 0
      fi
      if [ "$cd" = 0 ] && lsa_ge "$ce" "$TARGET_LSA" && [[ $af == *"|"* ]]; then
        from=$af; [[ $ar == *"|"* ]] && lsa_lt "$ar" "$af" && from=$ar
        SCAN_NOTE=""
        if repl_nothing_to_apply "$h" "$db" "$dir" "$from" "$TARGET_LSA"; then
          repl_put "$h" "$db" yes "the copy reached the master's log end and the copied log has no replication record between $from and $TARGET_LSA (the applier saves its position only when it applies rows)" no_replication_records
          return 0
        fi
      fi
    fi
    if [ "$(epoch)" -ge "$end" ]; then
      why="did not catch up with $MASTER_HOST in $REPL_SEC s (master log end ${me:-unknown}, copied ${ce:-unknown}, applied ${af:-unknown}, delay: copy ${cd:-?} pages, apply ${ad:-?} pages)"
      [ -n "$SCAN_NOTE" ] && why+="; $SCAN_NOTE"
      [ -n "$(kv "$info" NOTE)" ] && why+="; applyinfo: $(kv "$info" NOTE)"
      repl_put "$h" "$db" no "$why"
      fail repl_not_caught_up "$h $db: $why"
      return 1
    fi
    [ "$CANCEL" = 1 ] && { fail cancelled cancelled; return 1; }
    sleep 5
  done
}

# st_nodes_seen (U16): after HA started, every node of the group lists every other one in its heartbeat status with a
# state other than unknown: they hear each other (UDP ha_port_id). The checks before only went from this server to
# each node. Asked again within NODES_SEEN_SEC (heartbeats come every few seconds)
NODES_SEEN_SEC=90
st_nodes_seen() {
  local hosts=() end=$(( $(epoch) + NODES_SEEN_SEC )) h x miss st
  for h in $(existing_order) "${NEW_HOST[@]}"; do is_abandoned "$h" || hosts+=("$h"); done
  while :; do
    miss=""
    for h in "${hosts[@]}"; do
      on_node "$h" 40 0 hb_status
      if [[ $OUT != *"HA-Node Info"* ]]; then miss+="$h: no heartbeat status ($(call_why)); "; continue; fi
      for x in "${hosts[@]}"; do
        [ "$x" = "$h" ] && continue
        st=$(printf '%s\n' "$OUT" | awk -v n="$x" '$1 == "Node" && $2 == n { s = $0; sub(/.*state /, "", s); sub(/\).*/, "", s); print s; exit }')
        case $st in ""|unknown) miss+="$h does not see $x (${st:-not listed}); " ;; esac
      done
    done
    [ -z "$miss" ] && return 0
    [ "$(epoch)" -lt "$end" ] || { JOB[nodes_not_seen]=${miss%; }; fail nodes_not_seen "after $NODES_SEEN_SEC s: ${miss%; }"; return 1; }
    [ "$CANCEL" = 1 ] && { fail cancelled cancelled; return 1; }
    sleep 3
  done
}

st_verify_existing() {   # every existing node copies the new slaves' logs, and its databases are in their mode
  # M13: asked again for 30 s (a copylogdb starts a moment after the node's HA does); the last reason stays
  local h db x why want end=$(( $(epoch) + 30 ))
  while :; do
    why=""
    for h in "$L" "${EX_HOST[@]}"; do
      if [ ${#NEW_SLAVES[@]} -gt 0 ]; then
        if ! on_node "$h" 60 0 hb_status; then why="$h: cannot read the heartbeat status: $(call_why)"; break; fi
        for db in "${D[@]}"; do
          for x in "${NEW_SLAVES[@]}"; do
            [[ $OUT == *"Copylogdb $db@$x:"* ]] || { why="$h: no copy of $db from $x"; break 3; }
          done
        done
      fi
      want=standby; [ "$h" = "$MASTER_HOST" ] && want=active
      if ! on_node "$h" 120 0 mode "${D[@]}"; then why="$h: cannot read the HA mode: $(call_why)"; break; fi
      for db in "${D[@]}"; do mode_is "$OUT" "$db" "$want" || { why="$h: $db is not $want ($(printf '%s\n' "$OUT" | grep "^$db " | head -1))"; break 2; }; done
    done
    [ -z "$why" ] && return 0
    [ "$(epoch)" -lt "$end" ] || { fail verify_failed "$why"; return 1; }
    [ "$CANCEL" = 1 ] && { fail cancelled cancelled; return 1; }
    sleep 3
  done
}

st_cleanup() {   # the backup files are not needed any more; what could not be removed is reported (backup_left),
                 # the job itself has succeeded
  local h left=""
  rm -rf "${BK_PATH:?}/$TAG" || left+="$L:$BK_PATH/$TAG;"
  [ -e "$BK_PATH/$TAG" ] && [[ $left != *"$L:"* ]] && left+="$L:$BK_PATH/$TAG;"
  rmdir "$BK_PATH" 2>/dev/null
  for h in "${NEW_HOST[@]}"; do
    on_node "$h" 600 0 remove "$(rbk_root "$h")/$TAG" || left+="$h:$(rbk_root "$h")/$TAG;"
    on_node "$h" 60 0 rmdir_empty "$(rbk_root "$h")"
  done
  if [ -n "$left" ]; then
    JOB[backup_left]=$left; job_write
    log "the backup files could not all be removed (remove them by hand): $left"
  fi
  return 0
}

# ------------------------------------------------ step list

# the existing nodes in the order they learn the new nodes (S17, S18): the master first, then the slaves, then the
# replicas; a slave that runs the job comes right after the master (case 5), a replica after the slaves (case 6)
existing_order() {
  local i out=("$MASTER_HOST")
  [ "$L" != "$MASTER_HOST" ] && [ "$LOCAL_STATE" = slave ] && out+=("$L")
  for i in "${!EX_HOST[@]}"; do [ "${EX_ROLE[$i]}" = slave ] && out+=("${EX_HOST[$i]}"); done
  [ "$L" != "$MASTER_HOST" ] && [ "$LOCAL_STATE" = replica ] && out+=("$L")
  for i in "${!EX_HOST[@]}"; do [ "${EX_ROLE[$i]}" = replica ] && out+=("${EX_HOST[$i]}"); done
  printf '%s ' "${out[@]}"
}

# One cycle for every case; the promotion (S4-S8) is there only for a single server. Stage numbers (S1..S21)
# never go backwards: a stage done per database and per node is done for all of them before the next stage.
build_steps() {
  local h db
  S_ID=() S_TITLE=() S_NODE=() S_DB=() S_STATE=() S_DETAIL=() S_STAGE=()
  step_add S1 precheck "Check this server" "" ""
  for h in "${EX_HOST[@]}"; do step_add S2 node_check "Check an existing node" "$h" ""; done
  if [ "$MODE" = apply ]; then ap_build_steps; return 0; fi
  for h in "${NEW_HOST[@]}"; do step_add S2 node_check "Check a new node" "$h" ""; done
  step_add S3 preflight "Try the backup folder" "$L" ""
  for h in "${NEW_HOST[@]}"; do step_add S3 preflight "Try a transfer and the folders the restore writes" "$h" ""; done
  # what an earlier node of the same name left (found by the checks above): before anything changes, and before the
  # backup so that the master's row does not go to the new node with it
  if [ ${#OLDREC[@]} -gt 0 ]; then
    step_add R3 old_records_check "Earlier node of the same name: check the dba logins and that its replication does not run" "" ""
    for h in $(oldrec_nodes); do step_add R3 old_records_remove "Earlier node of the same name: remove its log copy folder, then its applied position" "$h" ""; done
  fi
  if [ "$LOCAL_STATE" = single ]; then
    step_add S4 convert_stop "Promote to HA master: stop the running databases (service stops)" "$L" ""
    step_add S5 convert_config "Promote to HA master: write the HA settings" "$L" ""
    step_add S6 convert_restart "Promote to HA master: start the HA databases under heartbeat" "$L" ""
    step_add S7 convert_verify "Promote to HA master: check that they are the active master (service resumes)" "$L" ""
    step_add S8 convert_start_others "Promote to HA master: start the other databases again without HA" "$L" ""
  fi
  for db in "${D[@]}"; do step_add S9 backup "Back up the database online" "$L" "$db"; done
  for db in "${D[@]}"; do for h in "${NEW_HOST[@]}"; do step_add S10 send_backup "Send the backup" "$h" "$db"; done; done
  for h in "${NEW_HOST[@]}"; do step_add S11 new_config "Write the new node's HA settings" "$h" ""; done
  for db in "${D[@]}"; do for h in "${NEW_HOST[@]}"; do step_add S12 keep_old_db "Keep the old database aside" "$h" "$db"; done; done
  for db in "${D[@]}"; do for h in "${NEW_HOST[@]}"; do step_add S13 restore "Restore" "$h" "$db"; done; done
  # before the first log copy: the master has to list the new nodes (CBRD-28136), see st_existing_config
  for h in $(existing_order); do step_add S17 existing_config "Add the new nodes to the HA settings (files)" "$h" ""; done
  # with the full restart the first log copy comes from the restarted master (it has read the new names), see S18
  if [ "$FULL_RESTART" = 0 ]; then
    for db in "${D[@]}"; do for h in "${NEW_HOST[@]}"; do step_add S14 first_copylog "First copy of the replication log" "$h" "$db"; done; done
  fi
  if [ "$START_HA" = 1 ] && [ "$FULL_RESTART" = 0 ]; then
    for h in "${NEW_SLAVES[@]}"; do step_add S15 new_ha_start "Start HA on the new slave" "$h" ""; done
    for h in "${NEW_REPLICAS[@]}"; do step_add S15 new_ha_start "Start HA on the new replica" "$h" ""; done
    if [ ${#NEW_SLAVES[@]} -ge 2 ]; then
      for h in "${NEW_SLAVES[@]}"; do step_add S16 peer_repl_start "Start replication between the new slaves" "$h" ""; done
    fi
  fi
  if [ "$FULL_RESTART" = 0 ]; then
    for h in $(existing_order); do step_add S17 existing_reload "Reload HA on the existing node (it learns the new nodes)" "$h" ""; done
  fi
  if [ "$FULL_RESTART" = 1 ]; then
    for h in $(fr_stop_order); do step_add S18 full_stop "Full restart: stop HA, then the CUBRID service" "$h" ""; done
    step_add S18 full_start_master "Full restart: start HA on the old master" "$MASTER_HOST" ""
    step_add S18 full_master_server "Full restart: wait until the old master's databases run (with the new names)" "$MASTER_HOST" ""
    for db in "${D[@]}"; do for h in "${NEW_HOST[@]}"; do step_add S18 first_copylog "First copy of the replication log (from the restarted master)" "$h" "$db"; done; done
    for h in "${NEW_HOST[@]}"; do step_add S18 full_start_new "Full restart: start HA on the new node (without waiting for the master)" "$h" ""; done
    step_add S18 full_wait_master "Full restart: wait until the old master is active" "$MASTER_HOST" ""
    for h in $(existing_order); do
      [ "$h" = "$MASTER_HOST" ] || step_add S18 full_start_existing "Full restart: start HA on the existing node" "$h" ""
    done
    for h in $(existing_order) "${NEW_HOST[@]}"; do
      step_add S18 full_rest "Full restart: start the broker, manager and other databases that ran before" "$h" ""
    done
  elif [ ${#NEW_SLAVES[@]} -ge 1 ]; then
    for h in $(existing_order); do step_add S18 existing_repl_start "Start replication of the new slaves" "$h" ""; done
  fi
  if [ "$START_HA" = 1 ]; then
    step_add S19 nodes_seen "Check that the nodes see each other (heartbeat)" "" ""
    for h in "${NEW_HOST[@]}"; do step_add S19 verify "Check the new node" "$h" ""; done
    step_add S20 verify_existing "Check that the existing nodes copy the new slaves' logs" "" ""
  fi
  step_add S21 cleanup "Remove the backup files" "" ""
  # the copies of the setting files as applied, for the next settings apply (ha_apply_config compares with them):
  # only on the nodes this job (re)started, whose processes run on every line of their files. A node that only
  # reloaded keeps no new copy: a value edited by hand before the job and not applied stays visible to the next plan
  local marks=()
  if [ "$FULL_RESTART" = 1 ]; then marks=($(existing_order) "${NEW_HOST[@]}")
  else
    [ "$LOCAL_STATE" = single ] && marks+=("$L")
    [ "$START_HA" = 1 ] && marks+=("${NEW_HOST[@]}")
  fi
  for h in "${marks[@]}"; do step_add S21 apply_mark "Remember the applied settings" "$h" ""; done
}

# ------------------------------------------------ R3 what an earlier node of the same name left

oldrec_nodes() {   # the nodes with OLDREC entries in the order they were checked (this server last), each once
  local e h seen=" "
  for e in "${OLDREC[@]}"; do h=${e%%$'\x1f'*}; [[ $seen == *" $h "* ]] || { seen+="$h "; echo "$h"; }; done
}
oldrec_role() { local e; for e in "${OLDREC[@]}"; do [ "${e%%$'\x1f'*}" = "$1" ] && { e=${e#*$'\x1f'}; echo "${e%%$'\x1f'*}"; return; }; done; }
oldrec_in_list() {   # oldrec_in_list <host> <db>: "'path','path'" of the rows OLDREC has there
  local e h role db x dir there rowp procs l=""
  for e in "${OLDREC[@]}"; do
    IFS=$'\x1f' read -r h role db x dir there rowp procs <<< "$e"
    [ "$h" = "$1" ] && [ "$db" = "$2" ] && [ -n "$rowp" ] && l+="${l:+,}'$rowp'"
  done
  printf '%s' "$l"
}
dba_pw_wipe() { local k; for k in "${!DBA_PW[@]}"; do DBA_PW[$k]=""; done; DBA_PW=(); }

# tty_csql <host> <db> <role> <sql>: csql on this server as dba against <db>@<host>: --sysadm, and --write-on-standby
# on a slave or replica (the manual's way to delete an applied position there). csql asks for the password only on a
# terminal (csql.c: interactive when stdin is a tty), so it runs under a pseudo terminal that script(1) opens. The
# password is typed once the prompt is there (getpass flushes what came before it), with echo off; it is never an
# argument, an environment variable or a file, and the prompt is not kept in the output. dba without a password
# gets no prompt. OUT: csql's output; RC 0 when csql ended, 1 not run or killed at a second prompt, 2 time out
TTY_CSQL_DIR=""
tty_csql() {
  local h=$1 db=$2 role=$3 sql=$4 fl="--sysadm" cmd c out="" asked=0 end rfd wfd pid
  case $role in master|single) ;; *) fl="--sysadm --write-on-standby" ;; esac
  # csql writes ./csql.err: a folder of the job's own
  TTY_CSQL_DIR="$JOB_DIR/csql"; mkdir -p "$TTY_CSQL_DIR" && chmod 700 "$TTY_CSQL_DIR"
  cmd="cd $(printf '%q' "$TTY_CSQL_DIR") && stty -echo 2>/dev/null; exec env CUBRID_MSG_LANG=en_US $(printf '%q' "$CUBRID/bin/csql") $fl -u dba -t -c $(printf '%q' "$sql") $(printf '%q' "$db@$h")"
  coproc TTYC { SHELL=/bin/sh exec script -qec "$cmd" /dev/null 2>&1; }
  pid=$TTYC_PID
  # copies of the pipe ends: bash closes the coprocess's own when it reaps it, before the last output was read
  exec {rfd}<&"${TTYC[0]}" {wfd}>&"${TTYC[1]}"
  end=$((SECONDS + 120)); RC=0
  while :; do
    if IFS= read -r -N 1 -t 2 c <&"$rfd"; then out+=$c
    elif [ $? -le 128 ]; then break   # the end of its output
    fi
    if [ $asked = 0 ] && [[ $out == *"Enter Password"* ]]; then
      if [ -z "${DBA_PW[$db]+x}" ]; then out="csql asked for the dba password of $db, and none was given"; RC=1; break; fi
      printf '%s\n' "${DBA_PW[$db]}" >&"$wfd"
      asked=1 out=""
    elif [ $asked = 1 ] && [[ $out == *"Enter Password"* ]]; then
      out="csql asked for the password again"; RC=1; break
    fi
    [ $SECONDS -ge $end ] && { RC=2; out="no end in 120 s: ${out: -300}"; break; }
  done
  kill "$pid" 2>/dev/null
  exec {rfd}<&- {wfd}>&-
  wait "$pid" 2>/dev/null
  OUT=${out//$'\r'/}
  [ $RC = 0 ]
}
# csql_error <output>: its ERROR lines (the reason of a refused login or a failed statement), one line
csql_error() { one_line "$(printf '%s\n' "$1" | grep -E '^ERROR|rror|assword' | grep -v '^Time:' | head -3)" | cut -c1-300; }

# old_records_check: every database with an applied position to delete is logged in to first on each node (a wrong
# password stops here, before anything is removed), and the rows are kept in the job folder (old_records_removed)
# as they are. The table: _db_ha_apply_info where it exists (the engine's own name from 11.5), else db_ha_apply_info
# (asked, not taken from the version). No copylogdb or applylogdb may run on a folder to remove (checked again)
declare -A OR_TBL=()
st_old_records_check() {
  local h db l role ln rows n=0
  [ ${#OLDREC_DBS[@]} -eq 0 ] || command -v script >/dev/null 2>&1 || { fail no_pty_tool "this server has no script command (util-linux): csql cannot be given the dba password"; return 1; }
  : > "$JOB_DIR/old_records_removed" && chmod 600 "$JOB_DIR/old_records_removed"
  for h in $(oldrec_nodes); do
    role=$(oldrec_role "$h")
    local p=() e x dir there rowp procs hh rr dd
    for e in "${OLDREC[@]}"; do IFS=$'\x1f' read -r hh rr dd x dir there rowp procs <<< "$e"; [ "$hh" = "$h" ] && p+=("$dir"); done
    on_node "$h" 60 0 old_copies check "${p[@]}" || { fail old_records_failed "$h: cannot check the log copy folders: $(call_why)"; return 1; }
    if printf '%s\n' "$OUT" | grep -q '^PROC '; then
      fail old_records_in_use "$h: replication of the earlier node still runs on its log copy folder: $(one_line "$(printf '%s\n' "$OUT" | grep '^PROC ' | cut -c6-)" | cut -c1-300)"; return 1
    fi
    for db in "${D[@]}"; do
      l=$(oldrec_in_list "$h" "$db"); [ -n "$l" ] || continue
      # the table is told by the catalog, not by the error text of a missing class (the server writes that in its own
      # language): 11.5 has _db_ha_apply_info (db_ha_apply_info is its view), 11.4 db_ha_apply_info
      tty_csql "$h" "$db" "$role" "select 'LOGIN' from db_root; select 'ROW', t.* from db_ha_apply_info t where t.copied_log_path in ($l); select 'TBL', class_name from db_class where class_name in ('_db_ha_apply_info', 'db_ha_apply_info') and class_type = 'CLASS'"
      if [ "$RC" = 2 ]; then fail old_records_failed "$h: csql on $db did not end: $(one_line "$OUT" | cut -c1-200)"; return 1; fi
      if ! printf '%s\n' "$OUT" | grep -q '^LOGIN$'; then
        fail dba_login_failed "$h: the dba login to $db failed: $(csql_error "$OUT")"; return 1
      fi
      if printf '%s\n' "$OUT" | grep -qE $'^TBL\t\'?_db_ha_apply_info'; then OR_TBL[$h/$db]=_db_ha_apply_info
      elif printf '%s\n' "$OUT" | grep -qE $'^TBL\t\'?db_ha_apply_info'; then OR_TBL[$h/$db]=db_ha_apply_info
      else fail old_records_failed "$h: cannot tell the apply info table of $db: $(w=$(csql_error "$OUT"); printf '%s' "${w:-neither _db_ha_apply_info nor db_ha_apply_info is a table there}")"; return 1
      fi
      rows=$(printf '%s\n' "$OUT" | grep -c $'^ROW\t')
      n=$((n + rows))
      { printf '%s\n' "$OUT" | grep -m1 $'^.ROW.\t' | sed "s|^|HEAD\t$h\t$db\t|"
        printf '%s\n' "$OUT" | grep $'^ROW\t' | sed "s|^ROW|ROW\t$h\t$db|"; } >> "$JOB_DIR/old_records_removed"
      log "$h: dba login to $db ok (${OR_TBL[$h/$db]}), $rows applied position(s) of the earlier node to delete"
    done
  done
  JOB[old_records_tables]=$(for k in "${!OR_TBL[@]}"; do printf '%s=%s;' "$k" "${OR_TBL[$k]}"; done)
  job_write
  return 0
}

# old_records_remove <host>: the manual's order for that node: replication of the earlier node is not running (the
# node action refuses otherwise), its log copy folders are removed, then its applied positions are deleted and
# counted again (none may be left). Nothing of it is put back by a rollback: the rows and folders only stop
# replication of a node of that name (the rows as they were are in old_records_removed)
st_old_records_remove() {
  local h=$1 role db l t ln e hh rr dd x dir there rowp procs p=() before left res=""
  role=$(oldrec_role "$h")
  for e in "${OLDREC[@]}"; do IFS=$'\x1f' read -r hh rr dd x dir there rowp procs <<< "$e"; [ "$hh" = "$h" ] && p+=("$dir"); done
  on_node "$h" 120 0 old_copies remove "${p[@]}"
  local rm_rc=$RC
  while IFS= read -r ln; do
    case $ln in
      "REMOVED "*) printf 'FOLDER\t%s\t%s\n' "$h" "${ln#REMOVED }" >> "$JOB_DIR/old_records_removed"; log "$h: removed the folder ${ln#REMOVED }" ;;
      "NONE "*) log "$h: no folder ${ln#NONE }" ;;
    esac
  done <<< "$OUT"
  # N09.F20: no answer in time (a large folder): the removal may still go on there
  if [ "$rm_rc" -ne 0 ] && [ "$TIMED_OUT" = 1 ]; then fail old_records_failed "$h: no answer in 120 s while the log copy folders were removed: the removal may still run there; check ${p[*]} on $h before running again"; return 1; fi
  if [ "$rm_rc" -ne 0 ]; then fail old_records_failed "$h: the log copy folders were not all removed: $(w=$(one_line "$(printf '%s\n' "$OUT" | grep -E '^(RUNNING|FAILED) ')" | cut -c1-300); printf '%s' "${w:-$(call_why)}")"; return 1; fi
  res="$h:folder::$(printf '%s\n' "$OUT" | grep -c '^REMOVED ');"
  for db in "${D[@]}"; do
    l=$(oldrec_in_list "$h" "$db"); [ -n "$l" ] || continue
    t=${OR_TBL[$h/$db]:-}
    [ -n "$t" ] || { fail old_records_failed "$h: the apply info table of $db was not checked"; return 1; }
    tty_csql "$h" "$db" "$role" "select 'BEFORE', count(*) from $t where copied_log_path in ($l); delete from $t where copied_log_path in ($l); select 'LEFT', count(*) from $t where copied_log_path in ($l)"
    before=$(printf '%s\n' "$OUT" | awk -F'\t' '$1 == "BEFORE" { print $2 }')
    left=$(printf '%s\n' "$OUT" | awk -F'\t' '$1 == "LEFT" { print $2 }')
    if [ "$RC" != 0 ] || [ -z "$before" ] || [ "$left" != 0 ]; then
      fail old_records_failed "$h: the applied positions of $db were not deleted (before ${before:-?}, left ${left:-?}): $(csql_error "$OUT")"; return 1
    fi
    res+="$h:row:$db:$before;"
    log "$h: deleted $before applied position(s) of the earlier node from $t in $db"
  done
  JOB[old_records_result]+=$res
  job_write
  # the last node: the passwords are not needed any more
  [ "$h" = "$(oldrec_nodes | tail -1)" ] && dba_pw_wipe
  return 0
}

run_step() {   # run_step <index>
  local i=$1 id=${S_ID[$1]} h=${S_NODE[$1]} db=${S_DB[$1]} no=$(( $1 + 1 )) role=""
  local k
  for k in "${!NEW_HOST[@]}"; do [ "${NEW_HOST[$k]}" = "$h" ] && role=${NEW_ROLE[$k]}; done
  case $id in
    precheck) st_precheck ;;
    preflight) st_preflight "$h" ;;
    node_check)
      if [[ " ${EX_HOST[*]} " == *" $h "* ]]; then st_node_check "$h" existing ""; else st_node_check "$h" new "$role"; fi ;;
    convert_stop) st_convert_stop "$no" ;;
    convert_config) st_convert_config "$no" ;;
    convert_restart) st_convert_restart "$no" ;;
    convert_verify) st_convert_verify ;;
    convert_start_others) st_convert_start_others "$no" ;;
    new_config) st_new_config "$no" "$h" "$role" ;;
    backup) st_backup "$no" "$db" ;;
    send_backup) st_send_backup "$no" "$h" "$db" ;;
    keep_old_db) st_keep_old "$no" "$h" "$db" ;;
    restore) st_restore "$no" "$h" "$db" ;;
    first_copylog) st_first_copylog "$no" "$h" "$db" ;;
    new_ha_start) st_new_ha_start "$no" "$h" ;;
    peer_repl_start) st_peer_repl_start "$no" "$h" ;;
    existing_config) st_existing_config "$no" "$h" ;;
    existing_reload) st_existing_reload "$no" "$h" ;;
    full_master_server) st_full_master_server "$no" ;;
    existing_repl_start) st_existing_repl_start "$no" "$h" ;;
    full_stop) st_full_stop "$no" "$h" ;;
    full_start_master) st_full_start_master "$no" ;;
    full_start_new) st_new_ha_start "$no" "$h" bg ;;
    full_wait_master) st_full_wait_master ;;
    full_start_existing) st_full_start_existing "$no" "$h" ;;
    full_rest) st_full_rest "$no" "$h" ;;
    verify) st_verify "$no" "$h" ;;
    # disabled: apply always does a full restart
    # apply_node_restart) st_apply_node_restart "$no" "$h" ;;
    apply_pending) st_apply_pending ;;
    apply_mark) st_apply_mark "$no" "$h" ;;
    verify_existing) st_verify_existing ;;
    nodes_seen) st_nodes_seen ;;
    cleanup) st_cleanup ;;
    old_records_check) st_old_records_check ;;
    old_records_remove) st_old_records_remove "$h" ;;
    *) fail internal "unknown step $id" ;;
  esac
}

# ------------------------------------------------ the master stays the same server

# Taken before the backup (S9), compared after the first log copies (before S15) and before the existing nodes are
# changed (S17): a failover or a restart of the master in between would leave the new nodes copying from a server
# that is no longer the one the backup came from.
MSNAP=""
master_state() {   # sets MSTATE: "<db> <mode> <pid> <pid start>" lines of the master
  local m p
  on_node "$MASTER_HOST" 120 0 mode "${D[@]}" || return 1
  m=$OUT
  on_node "$MASTER_HOST" 60 0 server_pids "${D[@]}" || return 1
  p=$OUT
  MSTATE=$(local db; for db in "${D[@]}"; do
    printf '%s %s %s\n' "$db" "$(printf '%s\n' "$m" | awk -v d="$db" '$1 == d { print $2 }')" \
      "$(printf '%s\n' "$p" | awk -v d="$db" '$1 == d { print $2, $3 }')"
  done)
}
master_guard() {   # master_guard <index>: before S9 record, before the first S15 and the first S17 compare
  local id=${S_ID[$1]} prev=""
  [ "$1" -gt 0 ] && prev=${S_ID[$(($1 - 1))]}
  case $id in
    backup) [ -n "$MSNAP" ] && return 0 ;;
    new_ha_start|existing_config) [ "$prev" = "$id" ] && return 0; [ -n "$MSNAP" ] || return 0 ;;
    *) return 0 ;;
  esac
  # a busy server can answer changemode with "unknown" once: read up to 5 times, 3 s apart, before deciding
  local try
  for try in 1 2 3 4 5; do
    # M26: a state that could not be read is not a change of the master: the cause of the read is told
    if ! master_state; then
      local mcode=precheck_failed
      if [ "$TIMED_OUT" = 1 ]; then mcode=no_answer
      elif [ "$CONN_LOST" = 1 ]; then mcode=connection_lost
      elif [ "$NO_RESULT" = 1 ]; then mcode=ssh_failed
      fi
      fail "$mcode" "$MASTER_HOST: cannot read the state of the master: $(call_why)"; return 1
    fi
    if [ "$id" = backup ]; then
      printf '%s\n' "$MSTATE" | awk '$2 != "active" || $3 == "none" { bad = 1 } END { exit !bad }' || break
    else
      [ "$MSTATE" != "$MSNAP" ] || break
    fi
    [ $try -lt 5 ] && sleep 3
  done
  if [ "$id" = backup ]; then
    if printf '%s\n' "$MSTATE" | awk '$2 != "active" || $3 == "none" { bad = 1 } END { exit !bad }'; then
      fail master_changed "$MASTER_HOST is not the active master of every database: $(one_line "$MSTATE")"; return 1
    fi
    MSNAP=$MSTATE; JOB[master_state]=$(one_line "$MSTATE"); job_write
    log "master state: $(one_line "$MSTATE")"
    return 0
  fi
  if [ "$MSTATE" != "$MSNAP" ]; then
    fail master_changed "the master changed since the backup (failover or restart): before $(one_line "$MSNAP"), now $(one_line "$MSTATE")"
    return 1
  fi
}

# ------------------------------------------------ stop report (failure or cancel without an undo)

# changes: what the job changed so far, read from the undo log, one line per change in order:
# "node<TAB>stage<TAB>step<TAB>kind<TAB>path<TAB>detail" (kind: file, folder, process)
write_changes() {   # write_changes <failed step no>
  local out="$JOB_DIR/changes" tmp="$JOB_DIR/changes.tmp" line n step h kind args a kk pp dd
  : > "$tmp" || return 1
  [ -s "$UNDO" ] || { mv -f "$tmp" "$out"; return 0; }
  while IFS= read -r line; do
    IFS=$'\t' read -r _ n step h kind args <<< "$line"
    IFS=$'\t' read -ra a <<< "$args"
    case $kind in
      undo_file) kk=file pp=${a[0]} dd="changed or created (the content before, if any: ${a[0]}.bak.${a[1]})" ;;
      remove) kk=folder pp=${a[0]} dd="created by this job (backup, received files or a log copy)" ;;
      rmdir_empty) kk=folder pp=${a[0]} dd="created by this job if it was missing" ;;
      move_back) kk=folder pp=${a[0]} dd="the content before, if there was any, was moved to ${a[1]}" ;;
      clear) kk=folder pp=${a[1]} dd="database files restored here" ;;
      server_start) kk=process pp="${a[*]}" dd="database server stopped (it ran before)" ;;
      server_stop) kk=process pp="${a[*]}" dd="database server started" ;;
      ha_stop) kk=process pp=heartbeat dd="HA started on this node" ;;
      master_start) kk=process pp=cub_master dd="stopped (it ran before)" ;;
      reload) kk=process pp=heartbeat dd="settings reloaded into the running heartbeat" ;;
      group_start) kk=process pp="HA group" dd="full restart: the nodes were stopped and started from the old master (undo: every node that runs HA stops, replicas first and the old master last, then all start from the old master; a second service interruption when the group runs)" ;;
      repl) kk=process pp="replication from ${a[1]}" dd="started" ;;
      # row 290: a settings apply's node restart (undo: HA, its databases, broker and gateway start again as before)
      node_up) kk=process pp="${a[0]%%/*}" dd="node restart: HA, its databases, broker and cub_master were stopped and started again with the changed settings" ;;
      *) kk=other pp="${a[*]}" dd=$kind ;;
    esac
    # S11 records how to bring back cub_master and the other databases ahead of time (they stop at S15)
    local eff=$step
    if [ "${S_ID[$((step - 1))]:-}" = new_config ] && { [ "$kind" = master_start ] || [ "$kind" = server_start ]; }; then
      local j started=0
      for j in "${!S_ID[@]}"; do
        if [ "${S_ID[$j]}" = new_ha_start ] && [ "${S_NODE[$j]}" = "$h" ] && [ "${S_STATE[$j]}" != pending ]; then started=1; eff=$((j + 1)); fi
      done
      [ $started = 1 ] || continue
    fi
    if [ "$eff" = "$1" ]; then
      if [ "$n" -gt "$ANSWERED_N" ] && [ "$LAST_NOT_SENT" = 1 ]; then dd+=" (not started: the command was not sent)"
      elif [ "$n" -gt "$ANSWERED_N" ]; then dd+=" (may not have happened: no answer came back)"
      else dd+=" (may be incomplete: the job stopped in this step)"
      fi
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$h" "${S_STAGE[$((step - 1))]:-}" "${S_ID[$((step - 1))]:-}" "$kk" "$pp" "$(one_line "$dd")" >> "$tmp"
  done < <(grep '^U' "$UNDO")
  mv -f "$tmp" "$out"
}

# report_stop <index of the step where the job stopped>: what failed, where, and what to do; nothing is undone
fill_fail() {   # fill_fail <index>: the step, node, command and last output line of a stop (or a refusal)
  local i=$1 last
  JOB[fail_no]=$((i + 1)); JOB[fail_stage]=${S_STAGE[$i]:-}; JOB[fail_step]=${S_ID[$i]:-}; JOB[fail_node]=${S_NODE[$i]:-}
  JOB[fail_command]="" JOB[fail_stderr]=""
  if [ "${S_STATE[$i]}" = failed ] && [ -n "$LAST_ACTION" ]; then
    JOB[fail_command]="${LAST_ACTION#* } ${LAST_ARGS}"
    [ -n "${JOB[fail_node]}" ] || JOB[fail_node]=${LAST_ACTION%% *}
    last=$(printf '%s\n' "$OUT" | grep -v '^[[:space:]]*$' | grep -v '^@@' | tail -1 | cut -c1-300)
    JOB[fail_stderr]=$last
  fi
  [ -n "${JOB[fail_node]}" ] || JOB[fail_node]=$L
  JOB[error_action]=$(action_for "$FAIL_CODE")
}
report_stop() {
  local i=$1
  fill_fail "$i"
  JOB[undone]=no
  : > "$JOB_DIR/maybe_running"
  if [ "${STOP_BLOCKED:-0}" = 1 ] || { [ "$TIMED_OUT" = 1 ] && may_still_run "${LAST_ACTION#* }"; }; then
    printf '%s\t%s\t%s\n' "${LAST_ACTION%% *}" "${LAST_ACTION#* }" \
      "$(one_line "no result came back; check on the node whether it still runs: ${LAST_ACTION#* } ${LAST_ARGS}")" > "$JOB_DIR/maybe_running"
    # the next plan or run on that node checks it first (earlier_busy)
    [[ ${JOB[lost_actions]:-} == *"${LAST_ACTION} ${LAST_ARGS};"* ]] || JOB[lost_actions]+="${LAST_ACTION} ${LAST_ARGS};"
  fi
  write_changes "$((i + 1))"
  job_write
  log "stopped at step $((i + 1)) ${S_ID[$i]:-} [${S_NODE[$i]:-}]: $FAIL_CODE: $FAIL_MSG (nothing undone; changes so far in $JOB_DIR/changes)"
}

# ------------------------------------------------ rollback

# out_cause <output>: the last line that says why ("execv: Permission denied"), then the CUBRID command that failed
# ("++ cubrid heartbeat start: fail"); the echoed commands ("@ ...") are skipped
out_cause() {
  local l c
  l=$(printf '%s\n' "$1" | grep -v '^[[:space:]]*$' | grep -v '^@' | grep -v '^++ .*: \(fail\|success\)$' | tail -1)
  c=$(printf '%s\n' "$1" | grep '^++ .*: fail$' | tail -1)
  if [ -n "$l" ] && [ -n "$c" ]; then printf '%s (%s)' "$l" "$c"; else printf '%s' "${l:-$c}"; fi
}

# U25: the files a job changed are compared at the start of a rollback with what the job left there (rec_hashes), so a
# change made after the job is not lost without being seen (changed_after_job)
declare -A KEEP_CHANGED=()   # rollback --overwrite-changed: "host:path" kept as <path>.changed.<KEEP_TAG> first
KEEP_TAG="" RB_CHANGED=()

# rec_hashes <step no>: after a step finished, the sha256 of each file it changed (its undo_file lines) as H lines of
# the undo log. A failed call only loses the comparison for those files
rec_hashes() {
  local s=$1 w n st h kind p rest
  local -A by=()
  while IFS=$'\t' read -r w n st h kind p rest; do
    [ "$w" = U ] && [ "$st" = "$s" ] && [ "$kind" = undo_file ] && by[$h]+="$p"$'\n'
  done < "$UNDO"
  for h in "${!by[@]}"; do
    local ps=()
    mapfile -t ps < <(printf '%s' "${by[$h]}" | sort -u)
    on_node "$h" 60 0 sha_files "${ps[@]}" || { log "$h: the files of step $s could not be hashed (a rollback does not compare them): $(call_why)"; continue; }
    while read -r w n p; do [ "$w" = SHA ] && printf 'H\t%s\t%s\t%s\t%s\n' "$s" "$h" "$n" "$p" >> "$UNDO"; done <<< "$OUT"
  done
  return 0
}

# rb_changed: the files to be put back that differ now from what the job left: "host:path" in RB_CHANGED. Compared
# only where the step that last changed the file (its last undo_file line not yet undone) finished and left its sha256
rb_changed() {
  RB_CHANGED=()
  local w n st h kind p tag k sum b
  local -A last=() ltag=() want=() by=()
  while IFS=$'\t' read -r w n st h kind p tag; do
    [ "$w" = U ] && [ "$kind" = undo_file ] || continue
    grep -qx "D"$'\t'"$n" "$UNDO" && continue
    is_abandoned "$h" && continue
    last["$h"$'\t'"$p"]=$st ltag["$h"$'\t'"$p"]=$tag
  done < "$UNDO"
  for k in "${!last[@]}"; do
    h=${k%%$'\t'*} p=${k#*$'\t'}
    sum=$(awk -F'\t' -v s="${last[$k]}" -v h="$h" -v p="$p" '$1 == "H" && $2 == s && $3 == h && $5 == p { v = $4 } END { print v }' "$UNDO")
    [ -n "$sum" ] || continue
    want[$k]=$sum; by[$h]+="$p"$'\t'"${ltag[$k]}"$'\n'
  done
  for h in "${!by[@]}"; do
    local ps=()
    while IFS=$'\t' read -r p tag; do [ -n "$p" ] && ps+=("$p" "$tag"); done <<< "${by[$h]}"
    on_node "$h" 60 0 undo_sha "${ps[@]}" || { log "$h: the files could not be compared with what the job left: $(call_why)"; continue; }
    while read -r w sum b p; do
      # a file with no copy to put back (a finished job dropped them) is not touched by the rollback
      [ "$w" = SHA ] && [ "$b" = yes ] || continue
      [ "$sum" = "${want[$h$'\t'$p]:-}" ] || RB_CHANGED+=("$h:$p")
    done <<< "$OUT"
  done
  [ ${#RB_CHANGED[@]} -eq 0 ] || log "changed after the job: ${RB_CHANGED[*]}"
  return 0
}

undo_one() {   # undo_one <host> <kind> [args...] ; 0 when it is back
  local h=$1 kind=$2
  shift 2
  case $kind in
    undo_file)
      if [ -n "${KEEP_CHANGED[$h:$1]:-}" ]; then
        # the first undo of that file (the newest line): what is there now is kept first
        on_node "$h" 120 0 undo_file "$1" "$2" "$KEEP_TAG" || return 1
        unset "KEEP_CHANGED[$h:$1]"
        [[ $OUT == *"KEPT "* ]] && JOB[changed_kept]+="${JOB[changed_kept]:+ }$h:$1.changed.$KEEP_TAG"
        return 0
      fi
      on_node "$h" 120 0 undo_file "$@" ;;
    remove) on_node "$h" 600 0 remove "$@" ;;
    rmdir_empty) on_node "$h" 60 0 rmdir_empty "$@" ;;
    move_back) on_node "$h" 600 0 move_back "$@" ;;
    clear) on_node "$h" 600 0 clear "$@" ;;
    server_start) [ $# -eq 0 ] && return 0; on_node "$h" 600 0 server_ensure "$@" ;;
    server_stop) on_node "$h" 600 0 server_stop_ensure "$@" ;;
    ha_stop) on_node "$h" 600 0 ha_stop ;;
    master_start) on_node "$h" 120 0 master_start ;;
    reload) on_node "$h" 300 0 reload_ensure ;;
    group_start) group_start "$@" ;;
    node_up) node_up "$h" "$@" ;;
    repl) if [ "$1" = stop ]; then on_node "$h" 300 0 repl_stop_ensure "$2"; else on_node "$h" 300 0 repl "$@"; fi ;;
    *) OUT="unknown undo $kind"; return 1 ;;
  esac
}

# node_quiet <host>: none of the commands that ran on that node when its connection broke still runs (sets BUSY_NOTE,
# BUSY_REASON and BUSY_CMD). Why it could not tell (BUSY_REASON): connection_gone (the job's shared connection to the
# node is gone and the check was not sent: the job cannot log in again, the passwords are not kept), no_answer (sent,
# no answer in time), still_running (the node answered: the command still runs there)
node_quiet() {
  local h=$1 e eh act rest list=() av=()
  BUSY_NOTE="" BUSY_REASON="" BUSY_CMD=""
  IFS=';' read -ra list <<< "${JOB[lost_actions]:-}"
  for e in "${list[@]}"; do
    read -r eh act rest <<< "$e"
    [ "$eh" = "$h" ] || continue
    read -ra av <<< "$rest"
    on_node "$h" 60 0 busy "$act" "${av[@]}"
    if [ "$RC" -ne 0 ]; then
      BUSY_CMD="$act ${av[*]}"
      if [ "$LAST_NOT_SENT" = 1 ] && [ "$CONN_LOST" = 1 ]; then BUSY_NOTE="the connection to $h is gone" BUSY_REASON=connection_gone
      elif [ "$NO_RESULT" = 1 ] || [ "$TIMED_OUT" = 1 ]; then BUSY_NOTE="no answer" BUSY_REASON=no_answer
      else BUSY_NOTE="$act still runs there: $(printf '%s\n' "$OUT" | grep '^BUSY' | head -1 | cut -c6-200)" BUSY_REASON=still_running
        BUSY_CMD=${BUSY_NOTE#* still runs there: }
      fi
      return 1
    fi
  done
  return 0
}

# the promotion steps (convert_*) are undone only with --rollback-convert, unless the promotion itself failed
CONVERT_LAST=0
rollback_all() {
  IN_ROLLBACK=1
  trap '' TERM INT
  job_set phase rollback
  log "rolling back"
  [ -s "$UNDO" ] || { log "nothing to undo"; return 0; }
  local lines=() line n step h kind args unrestored="" blocked=0
  # when a node does not answer an undo (time limit, lost connection, helper error), its later lines are not tried
  # in this run: they are left for a later rollback. A timeout, or a lost connection under a command that may still
  # run, also blocks (I6). Other failures are marked and the node's later lines still run (the undo forms of repl
  # stop, reload and server stop succeed when there is nothing left to do, so a second rollback can finish).
  local -A dead=() checked=()
  # nodes whose connection broke under a command (this run or the job being undone): checked before their first undo
  local lost_before=${JOB[lost_nodes]:-}
  [ "$CONVERT_LAST" -gt 0 ] || CONVERT_LAST=$(awk -F'\t' '$1 == "C" { v = $2 } END { print v + 0 }' "$UNDO")
  # M15: the C line could not be written: the job file says where the promotion ended too
  [ "$CONVERT_LAST" -gt 0 ] || { [[ ${JOB[convert_last]:-} =~ ^[0-9]+$ ]] && CONVERT_LAST=${JOB[convert_last]}; }
  mapfile -t lines < <(grep '^U' "$UNDO")
  local i
  for (( i=${#lines[@]}-1; i>=0; i-- )); do
    IFS=$'\t' read -r _ n step h kind args <<< "${lines[$i]}"
    grep -qx "D"$'\t'"$n" "$UNDO" && continue
    if [ "$CONVERT_LAST" -gt 0 ] && [ "$step" -le "$CONVERT_LAST" ] && [ "$ROLLBACK_CONVERT" = 0 ]; then
      continue
    fi
    local IFS_SAVE=$IFS
    IFS=$'\t'; read -ra a <<< "$args"; IFS=$IFS_SAVE
    if is_abandoned "$h"; then
      JOB[abandoned_actions]+="$h $kind ${args//$'\t'/ };"
      if [ ${#S_ID[@]} -ge "$step" ]; then step_set $((step - 1)) abandoned "$h: not undone (the node was abandoned)"; fi
      continue
    fi
    if [ -n "${dead[$h]:-}" ]; then
      unrestored+="$h $kind ${args//$'\t'/ };"
      # not tried (on hold): the next rollback tries it; rollback_failed is kept for an undo that was tried and failed
      if [ ${#S_ID[@]} -ge "$step" ]; then step_set $((step - 1)) rollback_not_tried "$h: not tried (${dead[$h]})"; fi
      continue
    fi
    # the undo in hand, for a rollback that is killed (the job file says what it was undoing)
    JOB[step_no]=$step JOB[step_name]="undo of $kind on $h"; job_write
    if [ -z "${checked[$h]:-}" ] && [[ " ${lost_before} " == *" $h "* ]]; then
      checked[$h]=1
      if node_quiet "$h"; then
        # checked: nothing from before the broken connection runs there any more
        local ln="" x en="" e2
        for x in ${JOB[lost_nodes]:-}; do [ "$x" = "$h" ] || ln+="${ln:+ }$x"; done
        IFS=';' read -ra e2 <<< "${JOB[lost_actions]:-}"
        for x in "${e2[@]}"; do [ -n "$x" ] && [ "${x%% *}" != "$h" ] && en+="$x;"; done
        JOB[lost_nodes]=$ln; JOB[lost_actions]=$en; job_write
      else
        blocked=1; dead[$h]="$BUSY_NOTE"
        RB_NOTE="undoing stopped on $h: $BUSY_NOTE"
        RB_BLOCK_NODE=$h RB_BLOCK_CMD=$BUSY_CMD RB_BLOCK_REASON=$BUSY_REASON
        unrestored+="$h $kind ${args//$'\t'/ };"
        if [ ${#S_ID[@]} -ge "$step" ]; then step_set $((step - 1)) rollback_not_tried "$h: not tried ($BUSY_NOTE)"; fi
        continue
      fi
    fi
    # an undo that calls fail() (group_start, node_up) does not replace the job's own failure
    local fc=$FAIL_CODE fm=$FAIL_MSG ud
    FAIL_MSG=""
    if undo_one "$h" "$kind" "${a[@]}"; then
      FAIL_CODE=$fc FAIL_MSG=$fm
      printf 'D\t%s\n' "$n" >> "$UNDO"
      if [ ${#S_ID[@]} -ge "$step" ] && [ "${S_STATE[$((step - 1))]}" != rollback_failed ] && [ "${S_STATE[$((step - 1))]}" != rollback_not_tried ]; then step_set $((step - 1)) rolled_back; fi
    else
      ud=$FAIL_MSG; FAIL_CODE=$fc FAIL_MSG=$fm
      [ -n "$ud" ] || ud=$(out_cause "$OUT")
      ud=$(one_line "$ud" | cut -c1-300)
      # M02: group_start acts on every node; the node it failed on is the one to look at (not the old master's line)
      local fh=$h fcmd="$kind ${args//$'\t'/ }"
      if [ "$kind" = group_start ] && [ -n "$GS_FAIL_NODE" ]; then fh=$GS_FAIL_NODE fcmd="group_start: $GS_FAIL_CMD"; fi
      # what failed, for the report (rollback_incomplete): the first failure is the one shown with its node
      RB_FAILS+="${RB_FAILS:+; }$fh: $fcmd (${ud:-no output})"
      [ -n "$RB_FAIL_NODE" ] || { RB_FAIL_NODE=$fh RB_FAIL_CMD=$fcmd RB_FAIL_OUT=$ud; }
      unrestored+="$h $kind ${args//$'\t'/ };"
      if [ "$TIMED_OUT" = 1 ] || [ "$NO_RESULT" = 1 ]; then
        [[ " ${JOB[lost_nodes]:-} " == *" $fh "* ]] || JOB[lost_nodes]+="${JOB[lost_nodes]:+ }$fh"
        JOB[lost_actions]+="${LAST_ACTION} ${LAST_ARGS};"
      fi
      if [ "$TIMED_OUT" = 1 ] || { [ "$NO_RESULT" = 1 ] && [ "$MAY_HAVE_RUN" = 1 ] && may_still_run "${LAST_ACTION#* }"; }; then
        blocked=1; dead[$h]="no answer to an earlier undo"; dead[$fh]=${dead[$h]}
        RB_NOTE="undoing stopped on $fh: $fcmd did not finish in time or the connection broke"
        RB_BLOCK_NODE=$fh RB_BLOCK_CMD="${LAST_ACTION#* } ${LAST_ARGS}" RB_BLOCK_REASON=no_answer
      elif [ "$NO_RESULT" = 1 ]; then dead[$h]="no answer to an earlier undo"; dead[$fh]=${dead[$h]}
      else
        # the undo forms are idempotent: a stop that fails means something still runs there, and the node's later
        # lines (remove, clear, move_back) would act under it
        case $kind in ha_stop|server_stop|repl|master_down) dead[$h]="$kind failed: something may still run" ;; esac
      fi
      # any other failure is only marked: the node's later lines (the setting files above all) still run
      if [ ${#S_ID[@]} -ge "$step" ]; then step_set $((step - 1)) rollback_failed "$(one_line "$OUT")"; fi
      log "could not undo on $fh: $fcmd ($OUT)"
      GS_FAIL_NODE="" GS_FAIL_CMD=""
    fi
  done
  JOB[unrestored]=$unrestored
  [ -z "$unrestored" ] && JOB[kept]=""
  job_write
  [ "$blocked" = 1 ] && return 2
  [ -z "$unrestored" ]
}

# ------------------------------------------------ plan output (JSON)

json_str() {
  local s=$1
  s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\t'/\\t}; s=${s//$'\r'/}
  printf '"%s"' "$s"
}
# the failures that the automatic rollback leaves alone (status auto_rollback_note, plan auto_rollback.not_undone)
AR_STALLED_WHY="master_start_stalled: the old master did not become active after the full restart; undoing would start the other nodes first and one of them would become the master, so the job stops there"
AR_STATE_WHY="state_write_failed: the job's folder on this server cannot be written (its disk is full or read-only), and the undo log is kept there too; nothing is undone until there is room again"
AR_CHANGED_WHY="changed_after_job: a file the job changed was changed again after it; putting back the copy from before the job would lose that change, so the user decides (rollback with overwrite_changed=yes)"
AR_BLOCKED_WHY="no_response or a lost connection under a command that may still run on a node: nothing is undone on top of it (rollback_blocked) until the command has ended there"
AR_GONE_WHY="connection_gone: the connection to a node broke during the job, and the automatic rollback cannot log in to that node again (the passwords are used once for the logins and not kept): if that node has changes to undo, the other nodes are undone and that node waits for a rollback with the passwords (rollback_blocked, the lock stays)"
# auto_rollback_json: the plan's view of the automatic rollback (run with auto_rollback=yes)
auto_rollback_json() {
  local grp=false why
  [ "$FULL_RESTART" = 1 ] && grp=true
  if [ "$grp" = true ]; then why="undoing a full restart stops every node of the HA group and starts it again (the same stop as the full restart)"
  elif [ "$MODE" = apply ]; then why="undoing starts HA again only on a node where it does not run; the settings files are not changed by this task"
  else why="undoing stops the new nodes and puts the existing nodes' settings back with a reload; the running nodes keep running"
  fi
  printf '{"supported":true,"requested":%s,"rollback_restarts_group":%s,"rollback_effect":%s,"not_undone":[{"code":"master_start_stalled","why":%s},{"code":"rollback_blocked","why":%s},{"code":"connection_gone","why":%s},{"code":"state_write_failed","why":%s},{"code":"changed_after_job","why":%s}]}' \
    "$([ "$AUTO_ROLLBACK" = 1 ] && echo true || echo false)" "$grp" "$(json_str "$why")" "$(json_str "$AR_STALLED_WHY")" "$(json_str "$AR_BLOCKED_WHY")" "$(json_str "$AR_GONE_WHY")" "$(json_str "$AR_STATE_WHY")" "$(json_str "$AR_CHANGED_WHY")"
}
# old_records_json: [{node, role, db, host, folder, folder_exists, copied_log_path, row}] of the plan: what an earlier
# node of a name being added left on each node (host: that name; row: an applied position to delete, its path)
old_records_json() {
  local e h role db x dir there rowp procs first=1
  printf '['
  for e in "${OLDREC[@]}"; do
    IFS=$'\x1f' read -r h role db x dir there rowp procs <<< "$e"
    [ $first = 1 ] || printf ','; first=0
    printf '{"node":%s,"role":%s,"db":%s,"host":%s,"folder":%s,"folder_exists":%s,"copied_log_path":%s,"row":%s,"replication_running":%s}' \
      "$(json_str "$h")" "$(json_str "$role")" "$(json_str "$db")" "$(json_str "$x")" "$(json_str "$dir")" \
      "$([ "$there" = 1 ] && echo true || echo false)" "$(json_str "$rowp")" "$([ -n "$rowp" ] && echo true || echo false)" \
      "$([ "$procs" != 0 ] && echo true || echo false)"
  done
  printf ']'
}
# stale_locks_json: [{node, holder_host, uuid, task, status}] of the plan
stale_locks_json() {
  local x f=() first=1
  printf '['
  for x in "${STALE_LOCKS[@]}"; do
    tsplit "$x"
    [ $first = 1 ] || printf ','; first=0
    printf '{"node":%s,"holder_host":%s,"uuid":%s,"task":%s,"status":%s}' "$(json_str "${TF[0]}")" "$(json_str "${TF[1]}")" "$(json_str "${TF[2]}")" "$(json_str "${TF[3]}")" "$(json_str "${TF[4]}")"
  done
  printf ']'
}
json_arr() { local first=1 x; printf '['; for x in "$@"; do [ $first = 1 ] || printf ','; first=0; json_str "$x"; done; printf ']'; }

diff_json() {   # diff_json "host<TAB>key<TAB>value<TAB>local value"... : [{"host","key","value","local_value"}]
  local r first=1 h k v lv
  printf '['
  for r in "$@"; do
    # split by hand: a tab IFS would merge the empty fields (a value that is not set)
    h=${r%%$'\t'*}; r=${r#*$'\t'}; k=${r%%$'\t'*}; r=${r#*$'\t'}; v=${r%%$'\t'*}; lv=${r#*$'\t'}
    [ $first = 1 ] || printf ','; first=0
    printf '{"host":%s,"key":%s,"value":%s,"local_value":%s}' "$(json_str "$h")" "$(json_str "$k")" "$(json_str "$v")" "$(json_str "$lv")"
  done
  printf ']'
}

write_plan() {
  local i h db first=1 tmp="$JOB_DIR/plan.tmp" final_n final_r k=${#D[@]}
  final_n=$(final_node_list); final_r=$(final_replica_list)
  {
    local lrole=$LOCAL_STATE
    [ "$lrole" = single ] && lrole=master
    printf '{"local":{"host":%s,"state":%s},"case":%s,"master_host":%s,"db_names":%s,' \
      "$(json_str "$L")" "$(json_str "$LOCAL_STATE")" "$CASE_NO" "$(json_str "$MASTER_HOST")" "$(json_arr "${D[@]}")"
    printf '"backup_source":{"host":%s,"state":%s},' "$(json_str "$L")" "$(json_str "$SRC_STATE")"
    printf '"nodes":['
    printf '{"host":%s,"role":%s,"new":false,"version":%s,"local":true}' "$(json_str "$L")" "$(json_str "$lrole")" "$(json_str "$VERSION")"
    for i in "${!EX_HOST[@]}"; do
      printf ',{"host":%s,"role":%s,"new":false,"version":%s,"local":false}' "$(json_str "${EX_HOST[$i]}")" \
        "$(json_str "${EX_ROLE[$i]}")" "$(json_str "$(kv "${NODE_INFO[${EX_HOST[$i]}]:-}" VERSION)")"
    done
    for i in "${!NEW_HOST[@]}"; do
      printf ',{"host":%s,"role":%s,"new":true,"version":%s,"local":false}' "$(json_str "${NEW_HOST[$i]}")" \
        "$(json_str "${NEW_ROLE[$i]}")" "$(json_str "$(kv "${NODE_INFO[${NEW_HOST[$i]}]:-}" VERSION)")"
    done
    printf '],'
    if [ "$LOCAL_STATE" = single ]; then
      printf '"convert":{"ha_databases":%s,"restart_databases":%s,"other_running_databases":%s,"single_databases":%s},' \
        "$(json_arr "${D[@]}")" "$(json_arr "${UP_BEFORE[@]}")" "$(json_arr "${OTHERS_UP[@]}")" "$(json_arr "${SINGLES[@]}")"
    else
      printf '"convert":null,'
    fi
    local conf=()
    if [ "$LOCAL_STATE" = single ]; then
      conf+=("confirm_master_restart")
      [ ${#OTHERS_UP[@]} -ge 1 ] && conf+=("confirm_other_db_restart")
    fi
    for h in "${NEW_HOST[@]}"; do [ -n "${N_OTHERS_UP[$h]// /}" ] && [ "$START_HA" = 1 ] && { conf+=("confirm_new_node_db_restart"); break; }; done
    [ "$FULL_RESTART" = 1 ] && conf+=("confirm_full_restart")
    [ ${#OLDREC[@]} -gt 0 ] && conf+=("confirm_old_records_removal")
    read -ra sc <<< "$(stale_confirms)"; conf+=("${sc[@]}")
    printf '"confirm_required":%s,"stale_locks":%s,' "$(json_arr "${conf[@]}")" "$(stale_locks_json)"
    printf '"old_records":%s,"dba_password_needed":%s,' "$(old_records_json)" "$(json_arr "${OLDREC_DBS[@]}")"
    printf '"new_node_databases":['
    first=1
    for h in "${NEW_HOST[@]}"; do
      [ $first = 1 ] || printf ','; first=0
      printf '{"host":%s,"running":%s,"staying_single":%s}' "$(json_str "$h")" "$(json_arr ${N_OTHERS_UP[$h]})" "$(json_arr ${N_OTHERS_REG[$h]})"
    done
    printf '],"node_paths":['
    first=1
    for h in "${NEW_HOST[@]}"; do
      for db in "${D[@]}"; do
        [ $first = 1 ] || printf ','; first=0
        printf '{"host":%s,"db":%s,"vol":%s,"log":%s,"lob":%s,"repl_log_home":%s,"receive":%s}' "$(json_str "$h")" "$(json_str "$db")" \
          "$(json_str "${NV[$h/$db]}")" "$(json_str "${NLG[$h/$db]}")" "$(json_str "${NLOB[$h/$db]}")" "$(json_str "${N_HOME[$h]}")" "$(json_str "$(rbk_root "$h")")"
      done
    done
    printf '],'

    printf '"changes":['
    first=1
    for h in "$L" "${EX_HOST[@]}"; do
      [ $first = 1 ] || printf ','; first=0
      printf '{"host":%s,"file":"cubrid_ha.conf","key":"ha_node_list","before":%s,"after":%s}' "$(json_str "$h")" "$(json_str "$NODE_LIST")" "$(json_str "$final_n")"
      printf ',{"host":%s,"file":"cubrid_ha.conf","key":"ha_replica_list","before":%s,"after":%s}' "$(json_str "$h")" "$(json_str "$REPLICA_LIST")" "$(json_str "$final_r")"
    done
    for h in "${NEW_HOST[@]}"; do
      printf ',{"host":%s,"file":"cubrid_ha.conf","key":"ha_node_list","before":"","after":%s}' "$(json_str "$h")" "$(json_str "$final_n")"
    done
    printf '],"primary_key_check":['
    first=1
    for db in "${D[@]}"; do
      [ $first = 1 ] || printf ','; first=0
      printf '{"db":%s,"status":%s,"tables":%s,"message":%s}' "$(json_str "$db")" "$(json_str "${PK_STATUS[$db]:-not_logged_in}")" \
        "$(json_arr ${PK_TABLES[$db]:-})" "$(json_str "${PK_MSG[$db]:-}")"
    done
    printf '],"backup_bytes":%s,"transfer_bytes":%s,' "${JOB[backup_bytes]:-0}" "$(( ${JOB[backup_bytes]:-0} * ${#NEW_HOST[@]} ))"
    # upper bounds: the volume folder size (a backup holds only the used pages, often far less) and its transfer to
    # all new nodes (one after the other) at the limit; null without a limit
    local rate=$(( TRANSFER_MB * 1048576 )) secs
    printf '"transfer_limit_mb_per_sec":%s,"databases":[' "$TRANSFER_MB"
    first=1
    for db in "${D[@]}"; do
      [ $first = 1 ] || printf ','; first=0
      secs=null; [ $rate -gt 0 ] && secs=$(( (${DB_BYTES[$db]:-0} * ${#NEW_HOST[@]} + rate - 1) / rate ))
      local est=null estsecs=null
      if [ -n "${DB_EST[$db]:-}" ]; then
        est=${DB_EST[$db]}; [ $rate -gt 0 ] && estsecs=$(( (est * ${#NEW_HOST[@]} + rate - 1) / rate ))
      fi
      printf '{"db":%s,"backup_bytes_max":%s,"transfer_seconds_max":%s,"backup_bytes_est":%s,"transfer_seconds_est":%s}' \
        "$(json_str "$db")" "${DB_BYTES[$db]:-0}" "$secs" "$est" "$estsecs"
    done
    secs=null; [ $rate -gt 0 ] && secs=$(( (${JOB[backup_bytes]:-0} * ${#NEW_HOST[@]} + rate - 1) / rate ))
    printf '],"transfer_seconds_max":%s,' "$secs"
    local nn
    nn=$(list_hosts "$final_n" | wc -w)
    printf '"process_increase":['
    first=1
    for h in "$L" "${EX_HOST[@]}"; do
      [ $first = 1 ] || printf ','; first=0
      printf '{"host":%s,"copylogdb":%s,"applylogdb":%s}' "$(json_str "$h")" "$(( ${#NEW_SLAVES[@]} * k ))" "$(( ${#NEW_SLAVES[@]} * k ))"
    done
    for i in "${!NEW_HOST[@]}"; do
      local c=$(( (nn - 1) * k ))
      [ "${NEW_ROLE[$i]}" = replica ] && c=$(( nn * k ))
      printf ',{"host":%s,"copylogdb":%s,"applylogdb":%s}' "$(json_str "${NEW_HOST[$i]}")" "$c" "$c"
    done
    printf '],"env_diffs":%s,"ha_param_diffs":%s,"env_mismatch":%s' "$(diff_json "${ENV_DIFF[@]}")" "$(diff_json "${HA_DIFF[@]}")" \
      "$(diff_json "${ENV_MISMATCH[@]}")"
    printf ',"archive_check":{"master":%s,"databases":[' "$(json_str "$MASTER_HOST")"
    local r f8 first2=1
    for r in "${ARV_CHECK[@]}"; do
      f8=(); while :; do f8+=("${r%%$'\t'*}"); [[ $r == *$'\t'* ]] || break; r=${r#*$'\t'}; done
      [ $first2 = 1 ] || printf ','; first2=0
      printf '{"db":%s,"force_remove_log_archives":%s,"log_max_archives":%s,"archives":%s,"archives_per_hour":%s,"window_seconds":%s,"status":%s,"message":%s}' \
        "$(json_str "${f8[0]}")" "$(json_str "${f8[1]}")" "${f8[2]}" "${f8[3]}" "$([ "${f8[4]}" = - ] && echo null || echo "${f8[4]}")" "${f8[5]}" "$(json_str "${f8[6]}")" "$(json_str "${f8[7]}")"
    done
    printf ']}'
    printf ',"name_resolution":%s,"name_resolution_used":%s,"name_nodes":[' "$(json_str "$NAME_RES")" "$(json_str "$NAME_USED")"
    local first3=1 nh ni
    for nh in "$L" "${EX_HOST[@]}" "${NEW_HOST[@]}"; do
      ni=${NODE_INFO[$nh]:-}
      [ $first3 = 1 ] || printf ','; first3=0
      printf '{"host":%s,"use_user_hosts":%s,"hosts_file":%s,"cub_master":%s,"ip":%s}' "$(json_str "$nh")" \
        "$(is_yes "$(kv "$ni" USE_USER_HOSTS)" && echo true || echo false)" "$([ "$(kv "$ni" HOSTS_FILE)" = yes ] && echo true || echo false)" \
        "$([ "$(kv "$ni" CUB_MASTER)" = yes ] && echo true || echo false)" "$([ -n "${GIVEN_IP[${nh,,}]:-}" ] && json_str "${GIVEN_IP[${nh,,}]}" || echo null)"
    done
    printf '],"hosts_table":['
    first3=1
    local hk bn hn hv
    for hk in "${H_NAMES[@]}"; do
      [ $first3 = 1 ] || printf ','; first3=0
      printf '{"name":%s,"ip":%s,"used_by":%s,"ip_by_node":{' "$(json_str "${H_DISP[$hk]}")" \
        "$([ -n "${H_IP[$hk]}" ] && json_str "${H_IP[$hk]}" || echo null)" "$(json_arr ${H_USED[$hk]})"
      bn=1
      for hv in ${H_BYNODE[$hk]}; do
        hn=${hv%%=*}
        [ $bn = 1 ] || printf ','; bn=0
        printf '%s:%s' "$(json_str "$hn")" "$(json_str "${hv#*=}")"
      done
      printf '},"consistent":%s,"problem":%s,"message":%s}' "${H_CONS[$hk]}" \
        "$([ -n "${H_PROB[$hk]}" ] && json_str "${H_PROB[$hk]}" || echo null)" "$(json_str "${H_MSG[$hk]}")"
    done
    printf '],"restart_pending":['
    first3=1
    for hv in "${RP_PLAN[@]}"; do
      # the full restart restarts the existing nodes (cub_master and broker)
      [ "$FULL_RESTART" = 1 ] && fr_existing "${hv%%$'\t'*}" && continue
      [ $first3 = 1 ] || printf ','; first3=0
      hn=${hv#*$'\t'}
      printf '{"host":%s,"reasons":%s}' "$(json_str "${hv%%$'\t'*}")" "$(json_arr ${hn//,/ })"
    done
    printf ']'
    # full restart: needed when an existing node's cub_master would keep the old names (no --restart-later then)
    printf ',"full_restart":{"needed":%s,"chosen":%s,"reasons":[' "$([ "$FR_NEED" = 1 ] && echo true || echo false)" \
      "$([ "$FULL_RESTART" = 1 ] && echo true || echo false)"
    first3=1
    for hv in "${FR_REASONS[@]}"; do
      [ $first3 = 1 ] || printf ','; first3=0
      hn=${hv#*$'\t'}
      printf '{"host":%s,"reasons":%s}' "$(json_str "${hv%%$'\t'*}")" "$(json_arr ${hn//,/ })"
    done
    local so=() sa=() x
    if [ "$FR_NEED" = 1 ]; then
      read -ra so <<< "$(fr_stop_order)"
      sa=("$MASTER_HOST" "${NEW_HOST[@]}")
      for x in $(existing_order); do [ "$x" = "$MASTER_HOST" ] || sa+=("$x"); done
    fi
    # the rollback of a full restart stops the group again (in stop_order) and starts it from the old master
    printf '],"stop_order":%s,"start_order":%s,"rollback_restarts_group":%s,"master_active_idle_sec":%s,"nodes":[' "$(json_arr "${so[@]}")" "$(json_arr "${sa[@]}")" \
      "$([ "$FR_NEED" = 1 ] && echo true || echo false)" "$IDLE_SEC"
    first3=1
    if [ "$FR_NEED" = 1 ]; then
      for x in $(existing_order); do
        [ $first3 = 1 ] || printf ','; first3=0
        printf '{"host":%s,"broker":%s,"manager":%s,"gateway":%s,"other_databases":%s}' "$(json_str "$x")" \
          "$([ "${FR_BROKER[$x]}" = 1 ] && echo true || echo false)" "$([ "${FR_MANAGER[$x]}" = 1 ] && echo true || echo false)" \
          "$([ "${FR_GATEWAY[$x]}" = 1 ] && echo true || echo false)" \
          "$(json_arr ${FR_OTHERS[$x]})"
      done
    fi
    printf ']}'
    # cubrid.conf [service] service= of every node; "after" for the nodes the job sets up (--service-heartbeat)
    printf ',"service_heartbeat":{"setting":%s,"nodes":[' "$(json_str "$SERVICE_HB")"
    first3=1
    for x in "$L" "${EX_HOST[@]}" "${NEW_HOST[@]}"; do
      [ $first3 = 1 ] || printf ','; first3=0
      local cur after
      cur=$(kv "${NODE_INFO[$x]:-}" SERVICE); after=$cur
      if [[ " ${NEW_HOST[*]} " == *" $x "* ]] || { [ "$x" = "$L" ] && [ "$LOCAL_STATE" = single ]; }; then
        after=$(service_after "$x"); after=${after:-$cur}
      fi
      printf '{"host":%s,"service":%s,"after":%s}' "$(json_str "$x")" "$(json_str "$cur")" "$(json_str "$after")"
    done
    printf ']}'
    printf ',"warnings":%s,"auto_rollback":%s,"steps":[' "$(json_arr "${WARN[@]}")" "$(auto_rollback_json)"
    for i in "${!S_ID[@]}"; do
      [ "$i" = 0 ] || printf ','
      printf '{"no":%s,"stage":%s,"id":%s,"title":%s,"node":%s,"db":%s,"actor":"script"}' "$((i + 1))" "$(json_str "${S_STAGE[$i]}")" \
        "$(json_str "${S_ID[$i]}")" "$(json_str "${S_TITLE[$i]}")" "$(json_str "${S_NODE[$i]}")" "$(json_str "${S_DB[$i]}")"
    done
    printf ']}\n'
  } > "$tmp"
  mv -f "$tmp" "$JOB_DIR/plan"
}

# ------------------------------------------------ main

close_masters() {   # the job's ssh connections, one per node (the watcher closes them too; this covers a lost watcher)
  [ -f "$SSH_CONFIG" ] || return 0
  local h
  for h in $(awk '$1 == "Host" { for (i = 2; i <= NF; i++) if ($i !~ /[*?!]/) print $i }' "$SSH_CONFIG"); do
    timeout 10 ssh -F "$SSH_CONFIG" -O exit "$h" </dev/null >/dev/null 2>&1
  done
}

# ------------------------------------------------ the HA group lock (every node of the job, any manager of the group)
# stale_confirms: the confirmations the plan's stale_locks need (clear_stale_locks: ended jobs; take_over_lost_owner:
# lines whose holder's host does not answer)
stale_confirms() {
  local x c=0 o=0
  for x in "${STALE_LOCKS[@]}"; do [ "${x##*$'\t'}" = owner_unreachable ] && o=1 || c=1; done
  echo "$([ $c = 1 ] && echo clear_stale_locks) $([ $o = 1 ] && echo take_over_lost_owner)"
}
# owner_reach <host>: does the machine of a lock holder that cannot be asked answer on the network from here? Its ssh
# port (the job's, else 22) and this manager's port (the nodes are taken to use the same one), 3 s each, as for an
# abandoned node; a refused connection also answers. REACH_NOTE says what answered, or why nothing did
owner_reach() {
  local h=$1 a=$1 p ports=() i out rc
  REACH_NOTE=""
  [ -n "${GIVEN_IP[${h,,}]:-}" ] && a=${GIVEN_IP[${h,,}]}
  for i in "${!EX_HOST[@]}"; do [ "${EX_HOST[$i]}" = "$h" ] && ports+=("${EX_PORT[$i]}"); done
  for i in "${!NEW_HOST[@]}"; do [ "${NEW_HOST[$i]}" = "$h" ] && ports+=("${NEW_PORT[$i]}"); done
  [ ${#ports[@]} -gt 0 ] || ports=(22)
  [[ $CMS_PORT =~ ^[0-9]{1,5}$ ]] && ports+=("$CMS_PORT")
  for p in "${ports[@]}"; do
    out=$(LC_ALL=C LANG=C timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$a" "$p" 2>&1 </dev/null); rc=$?
    if [ $rc = 0 ]; then REACH_NOTE+="${REACH_NOTE:+, }port $p accepts connections"
    elif [[ $out == *refused* ]]; then REACH_NOTE+="${REACH_NOTE:+, }port $p refuses connections"
    fi
  done
  [ -n "$REACH_NOTE" ] && { REACH_NOTE="$a: $REACH_NOTE"; return 0; }
  if [[ $out == *"not known"* ]] || [[ $out == *"resolve"* ]]; then REACH_NOTE="$h does not resolve here"
  else REACH_NOTE="$a: no answer on port ${ports[*]}"; fi
  return 1
}
# group_lock <take|check>: the lock line on every node of the job (this host too; abandoned nodes left out). A line of
# another job is judged by that job's state on its host (job_state): held (running, interrupted, rollback_blocked,
# or stopped with its changes not undone) refuses this job (busy, lock_owner); ended is "stale": the plan lists it
# (stale_locks, confirm clear_stale_locks), run takes it over only with --clear-stale-locks. A holder that cannot be
# asked (not a node of this job, no answer) counts as held while its machine answers on the network (owner_reach); when
# it does not, the line is listed as stale with status owner_unreachable and taken over only with
# --take-over-lost-owner (the machine is tried again right before). On a refusal the locks taken here are let go.
group_lock() {
  local op=$1 h line oh ou ot st x task=ha_add_nodes
  [ "$MODE" = apply ] && task=ha_apply_config
  STALE_LOCKS=()
  for h in "$L" "${EX_HOST[@]}" "${NEW_HOST[@]}"; do
    is_abandoned "$h" && continue
    REACH_NOTE=""
    # M10: the node's own answer is the reason (the release of the lines taken so far must not replace it)
    on_node "$h" 60 0 glock "$op" "$L" "$UUID" "$task" || { local gw; gw=$(one_line "$OUT" | cut -c1-200); gl_refused_free; fail precheck_failed "$h: cannot use the HA group lock: $gw"; return 1; }
    if [[ $OUT == *GLOCK_OK* ]]; then [ "$op" = take ] && GL_TAKEN+=("$h"); continue; fi
    line=$(printf '%s\n' "$OUT" | sed -n 's/^GLOCK_HELD //p' | head -1)
    read -r oh ou ot _ <<< "$line"
    st=unknown
    if [[ " $L ${EX_HOST[*]} ${NEW_HOST[*]} " == *" $oh "* ]] && ! is_abandoned "$oh" && on_node "$oh" 60 0 job_state "$ou"; then st=$OUT; fi
    # the holder cannot be asked: its machine is tried on the network (the job that ran there is lost with it)
    if [ "$st" = unknown ] && ! owner_reach "$oh"; then
      if [ "$op" = take ] && [ "$TAKE_LOST" = 1 ]; then
        on_node "$h" 60 0 glock force "$L" "$UUID" "$task" "$ou"
        [[ $OUT == *GLOCK_OK* ]] && { GL_TAKEN+=("$h"); log "$h: the HA group lock of job $ou was taken over: its host $oh does not answer ($REACH_NOTE; confirmed take_over_lost_owner)"; continue; }
        line=$(printf '%s\n' "$OUT" | sed -n 's/^GLOCK_HELD //p' | head -1); read -r oh ou ot _ <<< "$line"; REACH_NOTE="the line changed"
      else
        log "$h: the HA group lock of job $ou: its host $oh does not answer ($REACH_NOTE)"
        STALE_LOCKS+=("$h"$'\t'"$oh"$'\t'"$ou"$'\t'"$ot"$'\t'owner_unreachable)
        continue
      fi
    fi
    if [[ $st == *"HELD=no"* ]]; then
      if [ "$op" = take ] && [ "$CLEAR_STALE" = 1 ]; then
        on_node "$h" 60 0 glock force "$L" "$UUID" "$task" "$ou"
        [[ $OUT == *GLOCK_OK* ]] && { GL_TAKEN+=("$h"); log "$h: the stale HA group lock of job $ou ($oh) was taken over (confirmed)"; continue; }
        line=$(printf '%s\n' "$OUT" | sed -n 's/^GLOCK_HELD //p' | head -1); read -r oh ou ot _ <<< "$line"; st=unknown
      else
        STALE_LOCKS+=("$h"$'\t'"$oh"$'\t'"$ou"$'\t'"$ot"$'\t'"$(kv "$st" STATUS)")
        continue
      fi
    fi
    gl_refused_free
    JOB[lock_owner_host]=$oh JOB[lock_owner_uuid]=$ou JOB[lock_owner_task]=$ot JOB[lock_owner_status]=$(kv "$st" STATUS)
    [ "$st" = unknown ] && JOB[lock_owner_status]=unknown
    fail busy "$h: another job holds the HA group lock: $ot $ou from $oh (${JOB[lock_owner_status]}${REACH_NOTE:+; $REACH_NOTE})"
    return 1
  done
  if [ ${#STALE_LOCKS[@]} -gt 0 ] && [ "$op" = take ]; then
    gl_refused_free
    local lost="" ended=""
    for x in "${STALE_LOCKS[@]}"; do
      tsplit "$x"
      if [ "${TF[4]}" = owner_unreachable ]; then lost+="${TF[0]} (job ${TF[2]} of ${TF[1]}) "; else ended+="${TF[0]} "; fi
    done
    if [ -n "$lost" ]; then
      fail lock_owner_unreachable "the HA group lock of a job whose host does not answer remains on: ${lost}(confirm take_over_lost_owner to take it over)${ended:+; of ended jobs on: ${ended}(confirm clear_stale_locks)}"
    else
      fail stale_group_lock "the HA group lock of ended jobs remains on: ${ended}(confirm clear_stale_locks to take it over)"
    fi
    return 1
  fi
  return 0
}
# gl_refused_free: on a refusal, the lines taken here are let go; not on a rollback of a job that holds the lock (its
# lines are the run's, and stay with that job until it is rolled back)
gl_refused_free() {
  if [ "$ACTION" = rollback ] && rb_orig_held; then GL_TAKEN=(); return 0; fi
  group_lock_free
}
# group_lock_free: lets go of this job's lock line on its nodes (not on abandoned ones; only a line of this job)
group_lock_free() {
  local h task=ha_add_nodes
  [ "$MODE" = apply ] && task=ha_apply_config
  for h in "$L" "${EX_HOST[@]}" "${NEW_HOST[@]}"; do
    is_abandoned "$h" && continue
    if ! on_node "$h" 60 0 glock free "$L" "$UUID" "$task"; then
      log "$h: the HA group lock could not be let go ($(one_line "$OUT" | cut -c1-200)); the next job lists it as stale"
      # shown with the job's end: the next job on that node lists it in stale_locks (clear_stale_locks takes it)
      [[ " ${JOB[lock_release_failed]:-} " == *" $h "* ]] || JOB[lock_release_failed]+="${JOB[lock_release_failed]:+ }$h"
    fi
  done
  GL_TAKEN=()
}

# undo_pending: the undo log has a change not undone yet
undo_pending() { [ -s "$UNDO" ] && awk -F'\t' '$1 == "U" { u[$2] = 1; n++ } $1 == "D" && ($2 in u) { delete u[$2]; n-- } END { exit !(n > 0) }' "$UNDO"; }
# group_down: a full restart stopped the group and the old master was not seen active since
group_down() { [ -n "${JOB[full_down_at]:-}" ] && [ -z "${JOB[full_downtime_sec]:-}" ]; }
# hold_lock <why>: the job keeps the HA lock (other jobs are refused) until it is rolled back. A job never lets the
# lock go while the HA group is stopped, nor with changes not undone (another job would work on top of them)
hold_lock() {
  JOB[lock_held]=yes
  local a
  if group_down; then
    JOB[group_down]=yes
    a="The HA group is stopped (since $(date -d "@${JOB[full_down_at]}" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "${JOB[full_down_at]}"))"
    # the undo that starts the group (group_start) belongs to the old master: left out with it
    local gs
    gs=$(awk -F'\t' '$1 == "U" && $5 == "group_start" { print $4; exit }' "$UNDO" 2>/dev/null); gs=${gs:-$MASTER_HOST}
    if [ -n "$gs" ] && is_abandoned "$gs"; then
      a+=" and the old master $gs was left out of the rollback, so the rollback does not start the group: remove this job's lock first (force_unlock, below), then start HA by hand, first on the node with the newest data (cubrid heartbeat start), then on the others"
    else
      a+=": roll this job back (action rollback) to start it again from the old master"
    fi
  else
    a="This job keeps the HA lock until it is rolled back (action rollback): $1"
  fi
  # the way out when the rollback cannot finish: the lock goes first (while it is held the manager refuses HA start,
  # stop and the setting saves), then HA is started by hand
  local u="If the rollback cannot finish: check HA on every node, then remove the lock first with action force_unlock and confirm yes (nothing is undone by it; while the lock is held the manager refuses HA start, stop and saving the HA settings); without the manager, on $L set status=force_unlocked and lock_held=no in \$CUBRID/tmp/ha_add_nodes/$UUID/job and empty \$CUBRID/tmp/ha_add_nodes/lock, then remove the line of job $UUID from \$CUBRID/tmp/ha_add_nodes/group_lock on every node of the job; then start HA by hand where it should run"
  JOB[error_action]="$a${JOB[error_action]:+. }${JOB[error_action]:-}. $u"
}

# ap_copies_note: for an apply rollback that failed, where each node of the job keeps the copies of its last applied
# setting files ($CUBRID/var/ha_apply_config/, written only when an apply or node adding job finished there), or
# that it has none (then the values from before the change are only in the editor's history or a backup)
ap_copies_note() {
  local h c f have none="" unk="" out=""
  for h in "$L" "${EX_HOST[@]}"; do
    is_abandoned "$h" && continue
    c=$CUBRID; [ "${NODE_LOCAL[$h]:-0}" = 1 ] || c=${N_CUBRID[$h]:-}
    [ -n "$c" ] || { discover_cubrid "$h" && c=${N_CUBRID[$h]:-}; }
    if [ -z "$c" ] || ! on_node "$h" 30 0 exists "$c/var/ha_apply_config/cubrid_ha.conf" "$c/var/ha_apply_config/cubrid.conf" "$c/var/ha_apply_config/cubrid_hosts.conf"; then
      unk+="${unk:+, }$h"; continue
    fi
    have=$(printf '%s\n' "$OUT" | sed -n 's|^EXISTS .*/||p' | tr '\n' ' ')
    if [ -n "$have" ]; then out+="${out:+; }$h: $c/var/ha_apply_config/ (${have% })"; else none+="${none:+, }$h"; fi
  done
  local parts=()
  [ -n "$out" ] && parts+=("Compare the setting files with the copies of the last applied settings ($out) and put the values back")
  [ -n "$none" ] && parts+=("No copy of earlier applied settings on $none (no settings apply or node adding job has finished there): the values from before the change are only in the editor's history or a backup of the files")
  [ -n "$unk" ] && parts+=("Whether $unk keeps copies (\$CUBRID/var/ha_apply_config/) could not be checked; without one, the values from before the change are only in the editor's history or a backup")
  join_by '|' "${parts[@]}" | sed 's/|/. /g'
  return 0
}

# rb_incomplete: rollback_incomplete with the node, the undo that failed (or the HA check) and what to do
rb_incomplete() {
  JOB[error]=rollback_incomplete
  JOB[rollback_failed_node]=$RB_FAIL_NODE JOB[rollback_failed_command]=$(one_line "$RB_FAIL_CMD" | cut -c1-200)
  JOB[rollback_failed_output]=$RB_FAIL_OUT
  if [ -n "$RB_FAILS" ] && [ "$MODE" = apply ]; then
    JOB[error_action]="Undoing ${JOB[rollback_failed_command]} failed on $RB_FAIL_NODE (${RB_FAIL_OUT:-no output}). The rollback starts HA again with the setting files as they are now (this task does not change them back): the cause may be the changed settings. $(ap_copies_note). Then roll this job back again"
  elif [ -n "$RB_FAILS" ]; then
    JOB[error_action]="Undoing ${JOB[rollback_failed_command]} failed on $RB_FAIL_NODE (${RB_FAIL_OUT:-no output}): fix the cause on that node (cubrid heartbeat status, the logs in \$CUBRID/log), then roll this job back again; what was undone is skipped and the rest (unrestored) is tried again"
  elif [ -n "$RB_HA_NODES" ]; then
    JOB[error_action]="Every change was undone, but HA does not run on $RB_HA_NODES: check there why (cubrid heartbeat status, the logs in \$CUBRID/log) and start it with cubrid heartbeat start in a shell there (the manager's HA start is refused while this job holds the lock), then roll this job back again (it only checks HA again and lets the lock go)"
  else
    JOB[error_action]=$(action_for rollback_incomplete)
  fi
}

# rb_result: after every undo was done and the HA check passed: rolled_back, or rolled_back_with_warnings with
# rollback_warnings (HA not checked or not running on a node the job did not stop); RB_ACTION what to do
rb_result() {
  local a=""
  JOB[rollback_result]=rolled_back JOB[rollback_warnings]=""
  if [ -n "$RB_HA_WARN" ]; then
    JOB[rollback_result]=rolled_back_with_warnings JOB[rollback_warnings]=$RB_HA_WARN
    log "rolled back with warnings: $RB_HA_WARN"
    [ -n "$RB_HA_WARN_NODES" ] && a="Every change was undone. HA does not run on $RB_HA_WARN_NODES, which this job did not stop or restart: check there why (cubrid heartbeat status, the logs in \$CUBRID/log) and start it with cubrid heartbeat start"
    [ -n "$RB_HA_WARN_TOUCHED" ] && a="${a:-Every change was undone.}${a:+.} HA does not run on $RB_HA_WARN_TOUCHED, where it did not fully run when the job started and the job stopped or restarted it: check there whether it should run (cubrid heartbeat status, the logs in \$CUBRID/log) and start it with cubrid heartbeat start if so"
  fi
  # what an earlier node of the same name left and this job removed: not put back (it only stopped replication of a
  # node of that name); the rows as they were are in the job folder
  if [ -n "${JOB[old_records_result]:-}" ]; then
    JOB[old_records_restored]=no
    a="${a:-Every change was undone.}${a:+.} The earlier node's log copy folders and applied positions that this job removed are not put back (they would only stop replication of a node of that name; the rows as they were are in old_records_removed in the job folder)"
  fi
  RB_ACTION=$a
  return 0
}

# rb_orig_held: the job being rolled back held the HA lock (as job_state judges it), from its file before this rollback
rb_orig_held() {
  local f="$JOB_DIR/job.before_rollback" st act lh
  [ -s "$f" ] || return 1
  st=$(sed -n 's/^status=//p' "$f" | head -1); act=$(sed -n 's/^action=//p' "$f" | head -1); lh=$(sed -n 's/^lock_held=//p' "$f" | head -1)
  # its script is gone (the manager let this rollback start): its decided end, else interrupted
  [ "$st" = running ] && { st=$(sed -n 's/^ending=//p' "$f" | head -1); st=${st:-interrupted}; }
  [ "$lh" = yes ] || [ "$st" = rollback_blocked ] || { [ "$st" = interrupted ] && [ "$act" != plan ] && [ "$act" != cleanup ]; }
}
# rb_not_started <status>: a rollback that failed before it undid anything (the group lock refused, a check failed)
# leaves the job as it was: its file comes back with the reason added, its lock stays held (blocked) if it held it,
# its group lock lines stay
rb_not_started() {
  local code=${JOB[error]:-$1} msg=${JOB[message]:-} act ok=0 kvl k
  # the job that held the group lock and refused this rollback (busy): kept apart from the job's own lock_owner_*
  local -A owner=([host]=${JOB[lock_owner_host]:-} [uuid]=${JOB[lock_owner_uuid]:-} [task]=${JOB[lock_owner_task]:-} [status]=${JOB[lock_owner_status]:-})
  act=$(action_for "$code")
  [ -n "${JOB[error_action]:-}" ] && act=${JOB[error_action]}
  if rb_orig_held; then lock_edit lock_block_fn; ok=1; else lock_edit lock_free_fn; fi
  # GL_TAKEN: lines this rollback added on nodes; a held job keeps them with its own, otherwise they go
  [ $ok = 0 ] && [ ${#GL_TAKEN[@]} -gt 0 ] && group_lock_free
  local cf=${JOB[changed_files]:-}
  JOB=()
  while IFS= read -r kvl; do [ -n "$kvl" ] && JOB[${kvl%%=*}]=${kvl#*=}; done < "$JOB_DIR/job.before_rollback"
  JOB[changed_files]=$cf JOB[changed_kept]=""
  unset 'JOB[rollback_requested_at]'   # row 325: this rollback did write
  # the job's own message and action, kept once: a second rollback that does not start replaces the first one's reason
  [ -n "${JOB[rollback_not_started]:-}" ] || { JOB[message_before_rollback]=${JOB[message]:-}; JOB[action_before_rollback]=${JOB[error_action]:-}; }
  JOB[rollback_not_started]=$code JOB[rollback_not_started_message]=$msg
  for k in host uuid task status; do JOB[rollback_lock_owner_$k]=${owner[$k]}; done
  JOB[message]="${JOB[message_before_rollback]:+${JOB[message_before_rollback]}; }the rollback did not start ($code: $msg)"
  JOB[error_action]="The rollback did not start: $act${JOB[action_before_rollback]:+. Then, as before: ${JOB[action_before_rollback]}}"
  job_write
  rm -f "$JOB_DIR/job.before_rollback"
  [ -s "$JOB_DIR/inflight.before_rollback" ] && mv -f "$JOB_DIR/inflight.before_rollback" "$JOB_DIR/inflight"
  close_masters
  log "the rollback did not start ($code: $msg): the job is left as it was"
  rm -f "$RESERVE"
  exit 0
}

finish() {   # finish <status>
  rm -f "$RESERVE"   # its room is for the end's state
  # a rollback that undid nothing leaves the job as it was
  [ "$ACTION" = rollback ] && [ "${RB_BEGUN:-0}" = 0 ] && [ -s "$JOB_DIR/job.before_rollback" ] && rb_not_started "$1"
  # a job that stopped without undoing what it changed (or with the group stopped) keeps the lock
  case $1 in fail|cancelled)
    if [ "$ACTION" = run ] && [ "${JOB[lock_held]:-}" != yes ] && { group_down || { [ "${JOB[undone]:-}" != yes ] && undo_pending; }; }; then
      hold_lock "changes were made and not undone"
    fi ;;
  rollback_failed)
    { [ -n "${JOB[unrestored]:-}" ] || group_down || [ "${JOB[error]:-}" = rollback_incomplete ]; } && [ "${JOB[lock_held]:-}" != yes ] && hold_lock "the rollback did not finish" ;;
  esac
  if [ "$1" = rollback_blocked ]; then
    # what blocks: the command that may still run, and where (an undo that did not answer, or the job's own last one)
    local bn=${RB_BLOCK_NODE:-${LAST_ACTION%% *}} bc=${RB_BLOCK_CMD:-${LAST_ACTION#* } ${LAST_ARGS}}
    JOB[blocked_node]=$bn JOB[blocked_command]=$(one_line "$bc" | cut -c1-200) JOB[blocked_reason]=${RB_BLOCK_REASON:-no_answer}
    case ${JOB[blocked_reason]} in
      connection_gone) JOB[error_action]="The connection to $bn is gone (the job cannot log in again): check the network and the node, then roll this job back with the passwords; other HA jobs stay locked until then" ;;
      still_running) JOB[error_action]="A command still runs on $bn (${JOB[blocked_command]}): wait until it ends there (ps -ef on that node), then roll this job back again; other HA jobs stay locked until then" ;;
      *) JOB[error_action]="No answer from $bn: a command may still run there (${JOB[blocked_command]}): wait until it ends there (ps -ef on that node), then roll this job back again; other HA jobs stay locked until then" ;;
    esac
  fi
  # a rollback without abandoned nodes: what was left there, and what to do before such a machine starts again
  if [ ${#ABANDON[@]} -gt 0 ]; then
    JOB[error_action]="${JOB[error_action]:+${JOB[error_action]}. }What this job changed on ${ABANDON[*]} was not undone (listed in abandoned). If such a machine comes back, cubrid service start there starts HA with the job's settings (heartbeat in service= of [service] in cubrid.conf): before it starts again, remove heartbeat from service= there (or run cubrid heartbeat stop there at once), then put back the listed files by hand"
  fi
  # the locks first, the final state last: a status call that sees the job ended ends its ssh connections, and the
  # group lock lines on the other nodes would stay. The end is decided before (ending): killed in between, the job
  # is seen with that end (ha_watch.sh, the manager, job_state), not as interrupted
  JOB[ending]=$1; job_write
  if [ "$1" = rollback_blocked ] || [ "${JOB[lock_held]:-}" = yes ]; then lock_edit lock_block_fn
  else
    # the group lock: a plan held none; a job let go everywhere (a rollback: also the lines the run left)
    { [ ${#GL_TAKEN[@]} -gt 0 ] || [ "$ACTION" = rollback ]; } && [ "${GL_SKIP_FREE:-0}" = 0 ] && group_lock_free
    lock_edit lock_free_fn
  fi
  JOB[status]=$1; JOB[phase]=done; JOB[ended_at]=$(epoch); JOB[detail]=""
  job_write
  close_masters
  log "job ends: $1"
  exit 0
}

# rollback and cleanup work on an earlier job's folder: keep what describes that job
if [ "$ACTION" = rollback ] || [ "$ACTION" = cleanup ]; then
  while IFS= read -r kvl; do
    case ${kvl%%=*} in case|db_names|kept|downtime_sec|lost_nodes|lost_actions|full_down_at|full_downtime_sec|auto_rollback|auto_rollback_result|auto_rollback_note|old_records|old_records_tables|old_records_result) JOB[${kvl%%=*}]=${kvl#*=} ;;
      status) PREV_STATUS=${kvl#*=} ;; esac
  done < <(cat "$JOB_DIR/job" 2>/dev/null)
  # the job as it was: put back if the rollback fails before it undoes anything (rb_not_started)
  # (and the command a killed job had in flight: every call on a node rewrites that file)
  if [ "$ACTION" = rollback ]; then
    cp -f "$JOB_DIR/job" "$JOB_DIR/job.before_rollback" 2>/dev/null || rm -f "$JOB_DIR/job.before_rollback"
    rm -f "$JOB_DIR/inflight.before_rollback"; [ -s "$JOB_DIR/inflight" ] && cp -f "$JOB_DIR/inflight" "$JOB_DIR/inflight.before_rollback"
  fi
fi
RB_BEGUN=0
JOB[uuid]=$UUID; JOB[action]=$ACTION; JOB[status]=running; JOB[phase]=$([ "$ACTION" = rollback ] && echo rollback || echo run); JOB[started_at]=$(epoch); JOB[pid]=$$
JOB[pid_start]=$(proc_start $$)
JOB[task]=$([ "$MODE" = apply ] && echo ha_apply_config || echo ha_add_nodes)
if [ "$ACTION" = plan ] || [ "$ACTION" = run ]; then JOB[auto_rollback]=$([ "$AUTO_ROLLBACK" = 1 ] && echo yes || echo no); fi
# the step table first, so the first state the manager sees already has a running step
if [ "$ACTION" = plan ] || [ "$ACTION" = run ]; then
  S_ID=(precheck) S_TITLE=("Check this server") S_NODE=("") S_DB=("") S_STATE=(running) S_DETAIL=("") S_STAGE=(S1)
  steps_write
fi
job_write
log "$PROG $ACTION (job $UUID)"
if ! lock_edit lock_take_fn; then
  JOB[error]=busy; JOB[message]="another job holds the lock (roll back a stopped job first): $LOCKED"; JOB[error_action]=$(action_for busy)
  [ "$ACTION" = rollback ] && finish fail
  job_write
  JOB[status]=fail; JOB[phase]=done; job_write
  rm -f "$RESERVE"
  exit 1
fi
if [ -z "$SSH_CONFIG" ] || [ ! -f "$SSH_CONFIG" ]; then JOB[error]=no_ssh_config; JOB[message]="no --ssh-config (the manager logs in to the nodes first)"; finish fail; fi
[ -f "$NODE_SCRIPT_L" ] || { JOB[error]=node_script_missing; JOB[message]="$NODE_SCRIPT_L is missing"; finish fail; }
if [ -z "$NODE_SHA" ] && { [ "$ACTION" = plan ] || [ "$ACTION" = run ]; }; then
  JOB[error]=no_reference_hash; JOB[message]="no --node-script-sha256: the nodes' scripts cannot be checked"; finish fail
fi

if ! parse_inputs; then JOB[error]=$FAIL_CODE; JOB[message]=$FAIL_MSG; finish fail; fi

if [ "$ACTION" = rollback ]; then
  # the step list is not needed: the undo log has everything, done lines are skipped
  # the promotion is undone only with the job's --rollback-convert (the undo log marks where it ended)
  # the step table of the job being undone, so the screen sees rolled_back / rollback_failed per step
  if [ -s "$JOB_DIR/steps" ]; then
    S_ID=() S_TITLE=() S_NODE=() S_DB=() S_STATE=() S_DETAIL=() S_STAGE=()
    line="" f=()
    while IFS= read -r line; do
      # split by hand: read with a tab IFS would merge empty fields
      f=(); while :; do f+=("${line%%$'\t'*}"); [[ $line == *$'\t'* ]] || break; line=${line#*$'\t'}; done
      S_ID+=("${f[1]}"); S_TITLE+=("${f[2]}"); S_NODE+=("${f[3]}"); S_DB+=("${f[4]}"); S_STATE+=("${f[5]}"); S_DETAIL+=("${f[6]}"); S_STAGE+=("${f[7]:-}")
      # the step the job was in when it stopped
      [ "${f[5]}" = running ] && { S_STATE[${#S_STATE[@]}-1]=failed; S_DETAIL[${#S_DETAIL[@]}-1]="interrupted"; }
      # an earlier rollback's marks are set again by this one
      [ "${f[5]}" = rollback_failed ] || [ "${f[5]}" = rollback_not_tried ] && { S_STATE[${#S_STATE[@]}-1]=done; S_DETAIL[${#S_DETAIL[@]}-1]=""; }
    done < "$JOB_DIR/steps"
  fi
  for h in "${EX_HOST[@]}" "${NEW_HOST[@]}"; do NODE_LOCAL[$h]=0; done
  NODE_LOCAL[$L]=1
  # the job's databases (the undo forms and the HA check after the rollback look at them)
  [ ${#D[@]} -gt 0 ] || read -ra D <<< "${JOB[db_names]:-}"
  # a job that was killed (interrupted): the command it had in flight may still run there. Like a lost connection,
  # that node is checked (busy) before its first undo, and the rollback is blocked while the command runs
  if [ "${PREV_STATUS:-}" = interrupted ] || [ "${PREV_STATUS:-}" = running ]; then
    if [ -s "$JOB_DIR/inflight" ]; then
      read -r ih ia irest < "$JOB_DIR/inflight"
      if [ -n "${ih:-}" ] && ! is_abandoned "$ih" && may_still_run "$ia"; then
        [[ " ${JOB[lost_nodes]:-} " == *" $ih "* ]] || JOB[lost_nodes]+="${JOB[lost_nodes]:+ }$ih"
        JOB[lost_actions]+="$ih $ia${irest:+ $irest};"
        log "the job was interrupted while $ih ran $ia: checked there before its undo"
      fi
      rm -f "$JOB_DIR/inflight"
    fi
  fi
  # the group lock: this job's own lines pass; another job's on a node of this one refuses the rollback (a line of a
  # job that ended is taken over: the rollback is what lets a stopped job's work go)
  CLEAR_STALE=1
  if ! group_lock take; then GL_SKIP_FREE=1; JOB[error]=$FAIL_CODE; JOB[message]=$FAIL_MSG; JOB[error_action]=$(action_for "$FAIL_CODE"); finish fail; fi
  if [ ${#ABANDON[@]} -gt 0 ]; then
    # M48: an abandoned node that another node of the job still reaches (its ssh or manager port answers or refuses)
    # is not gone: only this server lost it. Refused before anything is undone
    reached=""
    for x in "${ABANDON[@]}"; do
      ap=22
      for i in "${!NEW_HOST[@]}"; do [ "${NEW_HOST[$i]}" = "$x" ] && ap=${NEW_PORT[$i]}; done
      for i in "${!EX_HOST[@]}"; do [ "${EX_HOST[$i]}" = "$x" ] && ap=${EX_PORT[$i]}; done
      for y in "${EX_HOST[@]}" "${NEW_HOST[@]}"; do
        is_abandoned "$y" && continue
        for port in $ap ${CMS_PORT:-}; do
          on_node "$y" 30 0 port_probe "$x" "$port" - "$TAG-abandon" || continue
          if [[ $OUT == *"TCP ok"* || $OUT == *"refused"* ]]; then reached="$y reaches $x (port $port)"; break 3; fi
        done
      done
    done
    if [ -n "$reached" ]; then
      JOB[error]=abandon_node_alive JOB[message]="$reached, so it is not gone (only this server does not reach it)"
      JOB[error_action]=$(action_for abandon_node_alive); finish fail
    fi
    JOB[abandoned_nodes]="${ABANDON[*]}"
    # lost-node checks of an abandoned node are dropped (nothing can be asked there)
    ln="" en=""
    for x in ${JOB[lost_nodes]:-}; do is_abandoned "$x" || ln+="${ln:+ }$x"; done
    IFS=';' read -ra e2 <<< "${JOB[lost_actions]:-}"
    for x in "${e2[@]}"; do [ -n "$x" ] && ! is_abandoned "${x%% *}" && en+="$x;"; done
    JOB[lost_nodes]=$ln JOB[lost_actions]=$en
    log "rollback without ${ABANDON[*]} (abandoned by the user): their undo lines are left"
  fi
  # files changed after the job: refused before anything is undone, unless the user confirmed (U25)
  JOB[changed_files]="" JOB[changed_kept]=""
  rb_changed
  if [ ${#RB_CHANGED[@]} -gt 0 ]; then
    if [ "$OVERWRITE_CHANGED" = 1 ]; then
      KEEP_TAG=$TAG.$(epoch)
      for x in "${RB_CHANGED[@]}"; do KEEP_CHANGED[$x]=1; done
      JOB[changed_files]="${RB_CHANGED[*]}"
    else
      JOB[changed_files]="${RB_CHANGED[*]}"
      JOB[error]=changed_after_job JOB[message]="changed after the job, so not put back: ${RB_CHANGED[*]}"
      JOB[error_action]=$(action_for changed_after_job)
      finish fail
    fi
  fi
  RB_NOTE=""
  RB_BEGUN=1; rm -f "$JOB_DIR/job.before_rollback" "$JOB_DIR/inflight.before_rollback"
  # step_no/step_name: the undo in hand, written by the rollback only (none from an earlier rollback)
  unset 'JOB[step_no]' 'JOB[step_name]'
  rollback_all; rb=$?
  [ -n "${JOB[abandoned_actions]:-}" ] && JOB[message]="rolled back without ${ABANDON[*]}: what was left there is listed in abandoned"
  # the name files are back as the running cub_masters read them
  if [ $rb = 0 ]; then
    rb_check_ha && { rm -f "$JOB_DIR/restart_pending"; rb_result; [ -n "$RB_ACTION" ] && JOB[error_action]=$RB_ACTION; finish rolled_back; }
    rb_incomplete; JOB[message]="the changes were undone, but $RB_NOTE"; finish rollback_failed
  fi
  JOB[error]=rollback_incomplete; JOB[message]="some changes could not be undone${RB_FAILS:+: $RB_FAILS}${RB_NOTE:+; $RB_NOTE}"
  [ $rb = 2 ] && finish rollback_blocked
  rb_incomplete
  finish rollback_failed
fi
if [ "$ACTION" = cleanup ]; then
  # the old databases kept aside by a successful job: "kept" of its job file, given again by the manager
  removed=""
  for k in "${KEEP_ARG[@]}"; do
    h=${k%%:*}; p=${k#*:}
    [[ $p == *".ha_add_nodes_"* ]] && valid_path "$p" || continue
    on_node "$h" 600 0 remove "$p" && removed+=" $k"
  done
  JOB[removed]=$removed
  finish success
fi

# plan and run share the checks
S_ID=(precheck) S_TITLE=("Check this server") S_NODE=("") S_DB=("") S_STATE=(running) S_DETAIL=("") S_STAGE=(S1)
steps_write
if ! st_precheck; then
  JOB[error]=$FAIL_CODE; JOB[message]=$FAIL_MSG; JOB[case]=$CASE_NO
  step_set 0 failed "$FAIL_MSG"
  fill_fail 0
  finish fail
fi
# where this server keeps its log copies (S18 checks there which copy folders the job makes)
N_COPYBASE[$L]=$(conf_get "$CUBRID/conf/cubrid_ha.conf" "[common]" ha_copy_log_base)
[ -z "${N_COPYBASE[$L]}" ] && [ "$(kv "${NODE_INFO[$L]}" CUBRID_DATABASES_GIVEN)" = no ] && N_COPYBASE[$L]=.
N_COPYBASE[$L]=${N_COPYBASE[$L]:-$CUBRID_DATABASES}
build_steps
S_STATE[0]=done
steps_write
JOB[case]=$CASE_NO; JOB[db_names]="${D[*]}"; job_write
# the node checks (plan: only these, nothing changes)
ENV_FAIL_MSG=""
for i in "${!S_ID[@]}"; do
  case ${S_ID[$i]} in node_check|preflight) ;; *) continue ;; esac
  # row 381: a cancel between the checks (a plan too) ends the job here; nothing was changed
  if [ "$CANCEL" = 1 ]; then
    JOB[error]=cancelled JOB[message]="cancelled before ${S_ID[$i]}${S_NODE[$i]:+ ${S_NODE[$i]}}: nothing was changed on the nodes"
    JOB[error_action]="Nothing was changed: run the plan again when needed"; finish cancelled
  fi
  # account or paths differ (S2): the preflights are not tried; the plan lists every difference, then the refusal
  if [ "${S_ID[$i]}" = preflight ] && [ ${#ENV_MISMATCH[@]} -gt 0 ]; then break; fi
  step_set "$i" running
  if run_step "$i"; then
    step_set "$i" done
    [ "${S_ID[$i]}" = node_check ] && nc_set "${S_NODE[$i]}" ok ""
  else
    [ -n "${S_NODE[$i]}" ] && nc_set "${S_NODE[$i]}" "$FAIL_CODE" "$FAIL_MSG"
    step_set "$i" failed "$FAIL_MSG"
    fill_fail "$i"
    JOB[error]=$FAIL_CODE; JOB[message]=$FAIL_MSG; JOB[error_action]=$(action_for "$FAIL_CODE")
    [ "$FAIL_CODE" = cancelled ] && { JOB[error_action]="Cancelled during the checks: nothing on the nodes was changed"; finish cancelled; }
    finish fail
  fi
done
if [ ${#ENV_MISMATCH[@]} -gt 0 ]; then
  ENV_FAIL_MSG=$(env_mismatch_msg)
  for r in "${ENV_MISMATCH[@]}"; do
    h=${r%%$'\t'*}
    nc_set "$h" node_env_mismatch "$(env_mismatch_msg "$h")"
  done
fi
if [ "$MODE" = apply ]; then
  # apply: what changed on each node and how to apply it, then the same run loop
  if [ -z "$ENV_FAIL_MSG" ]; then
    ap_detect || { JOB[error]=$FAIL_CODE; JOB[message]=$FAIL_MSG; JOB[error_action]=$(action_for "$FAIL_CODE"); finish fail; }
  fi
  if [ "$CANCEL" = 1 ]; then
    JOB[error]=cancelled JOB[message]="cancelled while the changed settings were read: nothing was changed on the nodes"
    JOB[error_action]="Nothing was changed: run the plan again when needed"; finish cancelled
  fi
  # M11: this server too (a settings apply has no preflight step)
  sa_check "$L" $SA_L_SERVERS || { JOB[error]=$FAIL_CODE; JOB[message]=$FAIL_MSG; JOB[error_action]=$(action_for "$FAIL_CODE"); finish fail; }
  ks=("${S_STATE[@]}") kd=("${S_DETAIL[@]}") ki=("${S_ID[@]}")
  build_steps
  for i in "${!ki[@]}"; do
    case ${ki[$i]} in precheck|node_check) S_STATE[$i]=${ks[$i]}; S_DETAIL[$i]=${kd[$i]} ;; esac
  done
  steps_write
  write_plan_apply
  if [ -n "$ENV_FAIL_MSG" ]; then
    JOB[error]=node_env_mismatch; JOB[message]=$ENV_FAIL_MSG; JOB[error_action]=$(action_for node_env_mismatch); finish fail
  fi
  if [ "$AP_OVERALL" = 9 ]; then
    JOB[error]=config_change_refused; JOB[message]=$AP_REFUSE_MSG; JOB[error_action]=$(action_for config_change_refused); finish fail
  fi
  # row 282: the changed files and keys that need the restart ("<host> <file> <key>"), so a run can be held to the plan
  # the user saw (--plan-uuid); the apply is always the full restart, so the list is what decides
  for e in "${AP_CHANGES[@]}"; do tsplit "$e"; [ "${TF[6]}" -ge 2 ] && printf '%s %s %s\n' "${TF[0]}" "${TF[1]}" "${TF[2]}"; done | sort -u > "$JOB_DIR/ap_judgment" 2>/dev/null || state_full
  [ "$ACTION" = plan ] && finish success
  if [ -n "$PLAN_UUID" ]; then
    pj="${JOB_DIR%/*}/$PLAN_UUID/ap_judgment"
    if [ ! -f "$pj" ]; then
      JOB[error]=plan_changed JOB[message]="the plan $PLAN_UUID has no judgment to compare with (it is not a settings apply plan of this host, or it is gone)"
      JOB[error_action]=$(action_for plan_changed); finish fail
    fi
    if ! cmp -s "$pj" "$JOB_DIR/ap_judgment"; then
      JOB[plan_changed]="plan: $(tr '\n' ',' < "$pj" | sed 's/,$//'); now: $(tr '\n' ',' < "$JOB_DIR/ap_judgment" | sed 's/,$//')"
      JOB[error]=plan_changed JOB[message]="the settings changed since the plan $PLAN_UUID: the changed files and keys differ (${JOB[plan_changed]}; each is <host> <file> <key>)"
      JOB[error_action]=$(action_for plan_changed); finish fail
    fi
  fi
  # row 272: nothing needs a restart: the run only keeps the copies of the applied settings (apply_none)
  [ "$AP_OVERALL" = 0 ] && { JOB[apply_none]=yes; job_write; }
  if [ "$RESTART_LATER" = 0 ] && [ "$AP_OVERALL" = 4 ] && [ "$CONFIRM_FULL" != 1 ]; then
    JOB[error]=confirm_full_restart
    JOB[message]="every node of the HA group restarts (stop: $(fr_stop_order | sed "s/ $//"); start: $MASTER_HOST, then the others)"
    JOB[error_action]=$(action_for confirm_full_restart); finish fail
  fi
  # disabled: apply always does a full restart (no node restart to confirm)
  # if [ "$RESTART_LATER" = 0 ] && [ "$AP_OVERALL" = 2 ] && [ "$CONFIRM_NODE" != 1 ]; then
  #   local_r=""; for h in $(existing_order); do [ "${AP_LEVEL[$h]}" -ge 2 ] && local_r+="${local_r:+, }$h"; done
  #   JOB[error]=confirm_node_restart; JOB[message]="these nodes restart one by one (the master keeps running): $local_r"
  #   JOB[error_action]=$(action_for confirm_node_restart); finish fail
  # fi
else
name_check
archive_check
fr_decide
if [ "$FULL_RESTART" = 1 ] || [ ${#OLDREC[@]} -gt 0 ]; then
  # the step list with the full restart and the removal of an earlier node's records; the checks done so far keep
  # their states (the same first steps)
  ks=("${S_STATE[@]}") kd=("${S_DETAIL[@]}") ki=("${S_ID[@]}")
  build_steps
  for i in "${!ki[@]}"; do
    case ${ki[$i]} in precheck|node_check|preflight) S_STATE[$i]=${ks[$i]}; S_DETAIL[$i]=${kd[$i]} ;; esac
  done
  steps_write
fi
write_plan
if [ -n "$ENV_FAIL_MSG" ]; then
  JOB[error]=node_env_mismatch; JOB[message]=$ENV_FAIL_MSG; JOB[error_action]=$(action_for node_env_mismatch); finish fail
fi
if [ -n "$NAME_FAIL_CODE" ]; then
  # the plan holds the name table, so the screen shows what is missing
  JOB[error]=$NAME_FAIL_CODE; JOB[message]=$NAME_FAIL_MSG; JOB[error_action]=$(action_for "$NAME_FAIL_CODE"); finish fail
fi
if [ -n "$FR_REFUSE" ]; then
  JOB[error]=restart_needed_for_names; JOB[message]=$FR_REFUSE; JOB[error_action]=$(action_for restart_needed_for_names); finish fail
fi
if [ "$ACTION" = plan ]; then finish success; fi

if [ "$LOCAL_STATE" = single ]; then
  [ "$CONFIRM_RESTART" = 1 ] || { JOB[error]=confirm_master_restart; JOB[message]="the running databases restart: ${UP_BEFORE[*]:-none}"; finish fail; }
  if [ ${#OTHERS_UP[@]} -ge 1 ] && [ "$CONFIRM_OTHERS" != 1 ]; then
    JOB[error]=confirm_other_db_restart; JOB[message]="also restart (staying single): ${OTHERS_UP[*]}"; finish fail
  fi
fi

if [ "$START_HA" = 1 ] && [ "$CONFIRM_NEWDB" != 1 ]; then
  for h in "${NEW_HOST[@]}"; do
    if [ -n "${N_OTHERS_UP[$h]// /}" ]; then
      JOB[error]=confirm_new_node_db_restart; JOB[message]="$h: also restart (staying single): ${N_OTHERS_UP[$h]}"; finish fail
    fi
  done
fi

if [ "$FULL_RESTART" = 1 ] && [ "$CONFIRM_FULL" != 1 ]; then
  JOB[error]=confirm_full_restart
  JOB[message]="every node of the HA group restarts (stop: $(fr_stop_order | sed "s/ $//"); start: $MASTER_HOST, the new nodes, then the others)"
  JOB[error_action]=$(action_for confirm_full_restart)
  finish fail
fi

# an earlier node of the same name left records: removed only when confirmed, with the dba password of each database
# that has an applied position to delete (asked before anything changes)
if [ ${#OLDREC[@]} -gt 0 ]; then
  if [ "$CONFIRM_OLDREC" != 1 ]; then
    JOB[error]=confirm_old_records_removal
    what=""
    for e in "${OLDREC[@]}"; do
      IFS=$'\x1f' read -r h role db x dir there rowp procs <<< "$e"
      w=""; [ "$there" = 1 ] && w="folder $dir"; [ -n "$rowp" ] && w+="${w:+, }applied position of $rowp in $db"
      what+="${what:+; }$h ($role): $w"
    done
    JOB[message]="an earlier node of the same name left these; they are removed before the backup: $what"
    JOB[error_action]=$(action_for confirm_old_records_removal); finish fail
  fi
  miss=""; for db in "${OLDREC_DBS[@]}"; do [ -n "${DBA_PW[$db]+x}" ] || miss+="${miss:+, }$db"; done
  if [ -n "$miss" ]; then
    JOB[error]=dba_password_needed; JOB[message]="the dba password of these databases is needed to delete the earlier node's applied positions: $miss"
    JOB[error_action]=$(action_for dba_password_needed); finish fail
  fi
  [ ${#OLDREC_DBS[@]} -eq 0 ] || command -v script >/dev/null 2>&1 || { JOB[error]=no_pty_tool; JOB[message]="this server has no script command (util-linux): csql cannot be given the dba password"; JOB[error_action]=$(action_for no_pty_tool); finish fail; }
else
  dba_pw_wipe
fi

fi   # add mode

# late_steps_only <index>: from that step on only tidying is left (cleanup, the copies of the applied settings)
late_steps_only() { local k; for (( k=$1; k<${#S_ID[@]}; k++ )); do case ${S_ID[$k]} in cleanup|apply_mark) ;; *) return 1 ;; esac; done; return 0; }
failed_at=-1
for i in "${!S_ID[@]}"; do
  case ${S_ID[$i]} in precheck|node_check|preflight) continue ;; esac
  if state_failed; then FAIL_CODE=state_write_failed; FAIL_MSG="the job's state could not be written (the disk of $JOB_DIR is full or read-only): stopped before ${S_ID[$i]}${S_NODE[$i]:+ ${S_NODE[$i]}} (step $((i + 1)))"; failed_at=$i; break; fi
  # M07: a cancel that comes when only the tidying steps are left (the changes are all done) is not taken
  if [ "$CANCEL" = 1 ] && [ "${CANCEL_IGNORED:-0}" = 0 ] && late_steps_only "$i"; then
    CANCEL_IGNORED=1 JOB[cancel_ignored]=yes; job_write
    log "cancel requested after the changes were done (at ${S_ID[$i]}): not taken, the job finishes"
  fi
  if [ "$CANCEL" = 1 ] && [ "${CANCEL_IGNORED:-0}" = 0 ]; then FAIL_CODE=cancelled; FAIL_MSG="cancelled before ${S_ID[$i]}${S_NODE[$i]:+ ${S_NODE[$i]}}${S_DB[$i]:+ ${S_DB[$i]}} (step $((i + 1)))"; failed_at=$i; break; fi
  step_set "$i" running
  log "step $((i + 1))/${#S_ID[@]} ${S_ID[$i]}${S_NODE[$i]:+ [${S_NODE[$i]}]}${S_DB[$i]:+ [${S_DB[$i]}]}"
  FAIL_CODE="" FAIL_MSG=""
  if master_guard "$i" && run_step "$i"; then
    step_set "$i" done
    rec_hashes "$((i + 1))"
    if [ "${S_ID[$i]}" = convert_start_others ]; then
      JOB[convert_done]=1 JOB[convert_last]=$((i + 1)); CONVERT_LAST=$((i + 1)); job_write
      printf 'C\t%s\n' "$CONVERT_LAST" >> "$UNDO" || UNDO_FAILED=1
    fi
    continue
  fi
  if state_failed || ! job_dir_ok; then
    # U15: the job folder cannot be written (a call's answer had nowhere to go): that is the cause; a command that may
    # still run there is checked by the rollback first, as for a lost connection
    state_full
    if [ "$NO_RESULT" = 1 ] && may_still_run "${LAST_ACTION#* }"; then
      JOB[lost_nodes]="${LAST_ACTION%% *}"; JOB[lost_actions]="${LAST_ACTION} ${LAST_ARGS};"
    fi
    FAIL_MSG="the job's folder cannot be written (the disk of $JOB_DIR is full or read-only), so ${S_ID[$i]}${S_NODE[$i]:+ ${S_NODE[$i]}} could not be followed: $FAIL_MSG"
    FAIL_CODE=state_write_failed
  elif [ "$FAIL_CODE" = master_changed ]; then :
  elif [ "$FAIL_CODE" = master_start_stalled ]; then
    # the step's own finding: the old master did not become active (a status call without an answer counts as no
    # change). The code stays, so nothing is undone automatically (that would start the other nodes first); a last
    # call that got no answer is told in the message
    if [ "$TIMED_OUT" = 1 ] || [ "$NO_RESULT" = 1 ]; then
      why="got no answer"; [ "$TIMED_OUT" = 1 ] && why="got no answer in time"; [ "$CONN_LOST" = 1 ] && why="got no answer (the connection broke)"
      FAIL_MSG+="; the last call to ${LAST_ACTION%% *} (${LAST_ACTION#* }) $why"
    fi
  elif [ "$TIMED_OUT" = 1 ]; then
    if may_still_run "${LAST_ACTION#* }"; then FAIL_CODE=no_response; FAIL_MSG="no answer in time: $FAIL_MSG"
      # as for a broken connection: a later rollback checks first that the command no longer runs there
      JOB[lost_nodes]="${LAST_ACTION%% *}"; JOB[lost_actions]="${LAST_ACTION} ${LAST_ARGS};"
    else FAIL_CODE=no_answer; FAIL_MSG="no answer in time from ${LAST_ACTION%% *} (${LAST_ACTION#* }), taken as a lost connection: $FAIL_MSG"
    fi
  elif [ "$NO_RESULT" = 1 ] && [ "$MAY_HAVE_RUN" = 1 ] && may_still_run "${LAST_ACTION#* }"; then
    # a lost connection, or another ssh failure, under a command that may still run there (V6): blocked
    FAIL_CODE=connection_lost; [ "$CONN_LOST" = 1 ] || FAIL_CODE=ssh_failed
    STOP_BLOCKED=1
    JOB[lost_nodes]="${LAST_ACTION%% *}"; JOB[lost_actions]="${LAST_ACTION} ${LAST_ARGS};"
    FAIL_MSG="no result from ${LAST_ACTION%% *} while ${LAST_ACTION#* } ran; it may still be running there: $FAIL_MSG"
  elif [ "$NO_RESULT" = 1 ]; then
    # a quick command: rolled back; a node whose connection is gone keeps its lines for a later rollback
    if [ "$CONN_LOST" = 1 ]; then FAIL_CODE=connection_lost; JOB[lost_nodes]="${LAST_ACTION%% *}"; JOB[lost_actions]="${LAST_ACTION} ${LAST_ARGS};"
    else FAIL_CODE=ssh_failed
    fi
  fi
  [ "$UNDO_FAILED" = 1 ] && { FAIL_CODE=undo_write_failed; FAIL_MSG="cannot write the undo log $UNDO (the list of changes may be incomplete): $FAIL_MSG"; }
  case $FAIL_CODE in no_response|connection_lost|ssh_failed|undo_write_failed|master_changed|master_start_stalled|state_write_failed) ;; *)
    [ "$CANCEL" = 1 ] && { FAIL_CODE=cancelled; FAIL_MSG="cancelled during ${S_ID[$i]}${FAIL_MSG:+ ($FAIL_MSG)}"; } ;;
  esac
  step_set "$i" failed "$FAIL_MSG"
  failed_at=$i
  break
done

if [ "$failed_at" -lt 0 ]; then
  # the copies of the edited files (<file>.bak.<job>.<step>) stay for reference
  log "completed"
  finish success
fi

JOB[error]=$FAIL_CODE; JOB[message]=$FAIL_MSG; job_write
# the old master did not become active: nothing is undone on top of it (the undo would start the other nodes)
# a full job folder (state_write_failed): nothing is undone on top of it either (the undo log is written there too)
if [ "$AUTO_ROLLBACK" = 0 ] || [ "$FAIL_CODE" = master_start_stalled ] || [ "$FAIL_CODE" = state_write_failed ]; then
  # stop where it failed: report the step, the cause and everything changed so far; undo only on request
  if [ "$AUTO_ROLLBACK" = 1 ]; then
    JOB[auto_rollback_result]=not_run; JOB[auto_rollback_note]=$AR_STALLED_WHY
    [ "$FAIL_CODE" = state_write_failed ] && JOB[auto_rollback_note]=$AR_STATE_WHY
  fi
  report_stop "$failed_at"
  [ "$FAIL_CODE" = cancelled ] && finish cancelled
  finish fail
fi
if [ "$FAIL_CODE" = no_response ] || [ "${STOP_BLOCKED:-0}" = 1 ]; then
  # a command did not come back and may still run: nothing is undone on top of it; the user checks the node
  # and calls rollback (the lock stays until then)
  JOB[undone]=no JOB[auto_rollback_result]=rollback_blocked JOB[auto_rollback_note]=$AR_BLOCKED_WHY
  RB_BLOCK_REASON=${RB_BLOCK_REASON:-no_answer}
  finish rollback_blocked
fi
fill_fail "$failed_at"
write_changes "$((failed_at + 1))"
# a file the job changed was changed again since (U25): nothing is undone automatically, the user decides
rb_changed
if [ ${#RB_CHANGED[@]} -gt 0 ]; then
  JOB[changed_files]="${RB_CHANGED[*]}" JOB[undone]=no JOB[auto_rollback_result]=not_run
  JOB[auto_rollback_note]="$AR_CHANGED_WHY (${RB_CHANGED[*]})"
  JOB[error_action]="Nothing was undone automatically. $(action_for changed_after_job)"
  hold_lock "files this job changed were changed again after it: ${RB_CHANGED[*]}"
  finish fail
fi
JOB[undone]=yes
RB_NOTE=""
rollback_all; rb=$?
if [ $rb = 0 ]; then
  if ! rb_check_ha; then
    JOB[message]="$FAIL_MSG; undone, but $RB_NOTE"; JOB[undone]=partly JOB[auto_rollback_result]=rollback_failed
    JOB[rollback_failed_node]=$RB_FAIL_NODE JOB[rollback_failed_command]=$RB_FAIL_CMD JOB[rollback_failed_output]=$RB_FAIL_OUT
    # as a rollback by hand in the same case (rollback_incomplete): the lock stays until HA runs again there and
    # the job is rolled back once more (the error stays the run's own cause)
    JOB[error_action]="Every change was undone automatically, but HA does not run on ${RB_HA_NODES:-$RB_FAIL_NODE}: check there why (cubrid heartbeat status, the logs in \$CUBRID/log) and start it with cubrid heartbeat start in a shell there (the manager's HA start is refused while this job holds the lock), then roll this job back (it only checks HA again and lets the lock go)"
    [ "${JOB[lock_held]:-}" = yes ] || hold_lock "HA has to run again on ${RB_HA_NODES:-$RB_FAIL_NODE} first"
    finish rollback_failed
  fi
  rm -f "$JOB_DIR/restart_pending"
  JOB[auto_rollback_result]=rolled_back
  rb_result
  JOB[error_action]="Everything this job changed was undone automatically. $(action_for "$FAIL_CODE")${RB_ACTION:+. $RB_ACTION}"
  [ "$FAIL_CODE" = cancelled ] && JOB[error_action]="Cancelled: everything this job changed was undone automatically${RB_ACTION:+. $RB_ACTION}"
  [ "$FAIL_CODE" = cancelled ] && finish cancelled
  finish fail
fi
JOB[undone]=partly
[ -n "$RB_FAILS$RB_NOTE" ] && JOB[message]="$FAIL_MSG; could not undo${RB_FAILS:+: $RB_FAILS}${RB_NOTE:+; $RB_NOTE}"
if [ $rb = 2 ]; then
  JOB[auto_rollback_result]=rollback_blocked
  if [ "$RB_BLOCK_REASON" = connection_gone ]; then JOB[auto_rollback_note]=$AR_GONE_WHY; else JOB[auto_rollback_note]=$AR_BLOCKED_WHY; fi
  finish rollback_blocked
fi
JOB[auto_rollback_result]=rollback_failed
[ "$MODE" = apply ] && [ -n "$RB_FAILS" ] && JOB[error_action]="Undoing failed on $RB_FAIL_NODE (${RB_FAIL_OUT:-no output}). The rollback starts HA again with the setting files as they are now: the cause may be the changed settings. $(ap_copies_note). Then roll this job back again"
JOB[rollback_failed_node]=$RB_FAIL_NODE JOB[rollback_failed_command]=$RB_FAIL_CMD JOB[rollback_failed_output]=$RB_FAIL_OUT
finish rollback_failed
}
