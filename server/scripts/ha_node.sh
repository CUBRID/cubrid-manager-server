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
# ha_node.sh - the node side of ha_add_nodes.sh: one action per call on an HA node (or on this server), started by
# "ssh <node> <$CUBRID>/share/cms/ha_node.sh" with the call on stdin (see node_main). Installed with the manager.
# Each call prints its result between "@@BEGIN" and "@@END <status>", so text from login files does not mix in.

{
# build identifier: bump the last part whenever this file changes
SCRIPT_VERSION=5.0.0-20261215.3
# the commands whose output is read here run with English messages: the engine takes its message language from
# CUBRID_MSG_LANG only (en_US is its default); a login file that sets ko_KR would turn changemode's and applyinfo's
# lines into Korean. Only for those reading calls: the processes started here keep the account's own settings
EN=(env CUBRID_MSG_LANG=en_US LANG=C LC_ALL=C)
HERE_FILE=$(readlink -f "$0")
HERE_CUBRID=$(readlink -f "${HERE_FILE%/*}/../..")
JOB=""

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

# --------------------------------------------------------------------------- node actions

# CUBRID environment for a login shell that is not bash (csh/tcsh keep it in .cshrc)
# The CUBRID environment of the account's login shell (ssh runs a command without the login files: bash keeps the
# environment in .bash_profile, csh/tcsh in .cshrc). $CUBRID must be the installation this file belongs to.
node_env_bootstrap() {
  local sh_ line q='echo "CUBRID=$CUBRID"; echo "CUBRID_DATABASES=$CUBRID_DATABASES"; echo "PATH=$PATH"; echo "LD_LIBRARY_PATH=$LD_LIBRARY_PATH"'
  if [ -z "${CUBRID:-}" ] || [ -z "${CUBRID_DATABASES:-}" ]; then
    sh_=$(getent passwd "$(id -un)" | cut -d: -f7)
    while IFS= read -r line; do
      case $line in
        CUBRID=?*|CUBRID_DATABASES=?*|PATH=?*|LD_LIBRARY_PATH=*) export "${line?}" ;;
      esac
    done < <(case $sh_ in */csh|*/tcsh) "$sh_" -c "$q" ;; *) bash -l -c "$q" ;; esac </dev/null 2>/dev/null)
  fi
  [ -n "${CUBRID:-}" ] || { echo "CUBRID is not set for this account"; return 1; }
  [ "$(readlink -f "$CUBRID")" = "$HERE_CUBRID" ] || { echo "CUBRID=$CUBRID is not the installation of this script ($HERE_CUBRID)"; return 1; }
  # not set for the account: the engine's HA then takes "." (the folder heartbeat start runs in) as the log copy base
  # when ha_copy_log_base is not set either (util_common.c); this script keeps $CUBRID/databases for its own paths
  CUBRID_DATABASES_GIVEN=yes; [ -n "${CUBRID_DATABASES:-}" ] || CUBRID_DATABASES_GIVEN=no
  CUBRID_DATABASES=${CUBRID_DATABASES:-$CUBRID/databases}
  export CUBRID CUBRID_DATABASES
}

own_server_running() {   # own_server_running <db>: this account's cub_server of that database runs
  local f c
  for f in /proc/[0-9]*; do
    [ -O "$f" ] || continue
    c=$(tr '\0' ' ' < "$f/cmdline" 2>/dev/null) || continue
    case " $c" in *"cub_server $1 "*|*"cub_server $1") return 0 ;; esac
  done
  return 1
}
own_proc_running() {   # own_proc_running <program>: a process of this account runs it
  local f c
  for f in /proc/[0-9]*; do
    [ -O "$f" ] || continue
    c=$(tr '\0' ' ' < "$f/cmdline" 2>/dev/null) || continue
    case " $c" in
      " $1 "*|*"/$1 "*) return 0 ;;
    esac
    # copylogdb and applylogdb run as "cub_admin copylogdb ..." (argv0 is cub_admin; under an emulator a path
    # comes first): matched by that pair, not by the bare word (a shell whose command line names it is no process of it)
    case $1 in copylogdb|applylogdb)
      local a=()
      read -ra a <<< "$c"
      # argv0 cub_admin then the name, or the same after one leading program (an emulator such as rosetta)
      { [ "${a[0]##*/}" = cub_admin ] && [ "${a[1]:-}" = "$1" ]; } && return 0
      { [ "${a[1]:-}" != "" ] && [ "${a[1]##*/}" = cub_admin ] && { [ "${a[2]:-}" = "$1" ] || { [ "${a[2]:-}" = cub_admin ] && [ "${a[3]:-}" = "$1" ]; }; }; } && return 0 ;;
    esac
  done
  return 1
}
cub_master_running() { own_proc_running cub_master; }

# key=value of one [section] (last value wins)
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

# keep path.bak.<tag> (or an empty path.new.<tag> marker when there was no file), then write the new content.
# The undo looks at which of the two exists.
backup_once() {
  local path=$1 tag=$2
  if [ -e "$path.bak.$tag" ] || [ -e "$path.new.$tag" ]; then return 0; fi
  if [ -e "$path" ]; then cp -p "$path" "$path.bak.$tag" || return 1
  else : > "$path.new.$tag" || return 1
  fi
}

replace_file() {   # replace_file <path> <tmp> : atomic, keeps the mode of the old file
  [ -e "$1" ] && chmod --reference="$1" "$2" 2>/dev/null
  mv -f "$2" "$1"
}

# node conf_edit <file> <tag> <section> <key> <value> [<section> <key> <value> ...]
node_conf_edit() {
  local file=$1 tag=$2 edits="" tmp
  shift 2
  while [ $# -ge 3 ]; do edits+="$1"$'\t'"$2"$'\t'"$3"$'\n'; shift 3; done
  backup_once "$file" "$tag" || { echo "cannot keep a copy of $file"; return 1; }
  tmp="$file.tmp.$tag"
  [ -e "$file" ] || : > "$file"
  EDITS=$edits awk '
    BEGIN { n=split(ENVIRON["EDITS"], E, "\n"); m=0
            for (i=1; i<=n; i++) { if (E[i] == "") continue; split(E[i], f, "\t"); m++; sec[m]=f[1]; key[m]=f[2]; val[m]=f[3] } }
    function flush(s,   i) { for (i=1; i<=m; i++) if (sec[i] == s && !done[i]) { print key[i] "=" val[i]; done[i]=1 } }
    { line=$0; t=line; gsub(/^[ \t]+|[ \t]+$/, "", t) }
    t ~ /^\[/ { if (cur != "") flush(cur); cur=t; seen[t]=1; print line; next }
    t !~ /^#/ && index(t, "=") > 0 {
      k=substr(t, 1, index(t, "=")-1); gsub(/[ \t]+$/, "", k); hit=0
      for (i=1; i<=m; i++) if (sec[i] == cur && key[i] == k) { if (!done[i]) { print k "=" val[i]; done[i]=1 }; hit=1 }
      if (hit) next
    }
    { print line }
    END { if (cur != "") flush(cur)
          for (i=1; i<=m; i++) if (!done[i]) { if (!(sec[i] in seen)) { print ""; print sec[i]; seen[sec[i]]=1 } flush(sec[i]) } }
  ' "$file" > "$tmp" && replace_file "$file" "$tmp"
}

# node dbtxt_put <tag> <db> <vol> <hosts> <log> [<lob>] : the databases.txt line of <db>
node_dbtxt_put() {
  local tag=$1 db=$2 line file="$CUBRID_DATABASES/databases.txt" tmp
  line="$2 $3 $4 $5${6:+ $6}"
  backup_once "$file" "$tag" || return 1
  tmp="$file.tmp.$tag"
  [ -e "$file" ] || : > "$file"
  awk -v db="$db" -v line="$line" '
    { split($0, f, /[ \t]+/); t=$0; sub(/^[ \t]+/, "", t); split(t, g, /[ \t]+/) }
    g[1] == db && t !~ /^#/ { if (!done) print line; done=1; next }
    { print }
    END { if (!done) print line }' "$file" > "$tmp" && replace_file "$file" "$tmp"
}

# node dbtxt_add_hosts <tag> <host,host> <db> [<db> ...] : add hosts to the db-host field (end of the list)
node_dbtxt_add_hosts() {
  local tag=$1 hosts=$2 file="$CUBRID_DATABASES/databases.txt" tmp dbs
  shift 2
  dbs=" $* "
  backup_once "$file" "$tag" || return 1
  tmp="$file.tmp.$tag"
  awk -v dbs="$dbs" -v add="$hosts" '
    { t=$0; sub(/^[ \t]+/, "", t); n=split(t, g, /[ \t]+/) }
    t !~ /^#/ && n >= 4 && index(dbs, " " g[1] " ") > 0 {
      split(g[3], h, ":"); for (k in h) have[h[k]]=1; out=g[3]
      na=split(add, a, ","); for (k=1; k<=na; k++) if (!(a[k] in have)) out=out ":" a[k]
      delete have; g[3]=out; s=g[1]; for (k=2; k<=n; k++) s=s " " g[k]; print s; next }
    { print }' "$file" > "$tmp" && replace_file "$file" "$tmp"
}

# node undo_file <path> <tag> [<keep tag>] : the copy back, or the file removed when there was none. With a keep tag
# the file as it is now is kept first as <path>.changed.<keep tag> ("KEPT <that path>"): it was changed after the job
node_undo_file() {
  local path=$1 tag=$2 keep=${3:-}
  if [ -n "$keep" ] && [ -e "$path" ] && { [ -e "$path.bak.$tag" ] || [ -e "$path.new.$tag" ]; }; then
    cp -p "$path" "$path.changed.$keep" || { echo "cannot keep $path as $path.changed.$keep"; return 1; }
    echo "KEPT $path.changed.$keep"
  fi
  if [ -e "$path.bak.$tag" ]; then mv -f "$path.bak.$tag" "$path" && echo "restored $path"
  elif [ -e "$path.new.$tag" ]; then rm -f "$path" "$path.new.$tag" && echo "removed $path (it did not exist)"
  else echo "nothing to undo for $path"
  fi
}

# ---- U07: the HA ports between the nodes, tried before the job changes anything
# a python found on the node (the listener); empty when none
py_tool() { local c; for c in python3 /usr/libexec/platform-python python python2; do command -v "$c" >/dev/null 2>&1 && { command -v "$c"; return 0; }; done; return 1; }
port_files() { printf '%s/tmp/ha_port_listen.%s' "$CUBRID" "$1"; }
# node port_listen <tag> <tcp port|-> <udp port> <seconds>: a listener in the background for at most <seconds>: accepts
# TCP connections on the port (unless something listens there already: "TCP_BUSY", then that one answers) and keeps
# each UDP datagram's text. "LISTEN <pid>", or "LISTEN_NONE <why>" (no python, or the UDP port is taken)
node_port_listen() {
  local tag=$1 tp=$2 up=$3 secs=$4 py f st
  f=$(port_files "$tag")
  py=$(py_tool) || { echo "LISTEN_NONE no python on this node"; return 0; }
  rm -f "$f.out" "$f.pid"
  setsid "$py" -c '
import socket, select, sys, time
tp, up, secs, out = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
f = open(out, "a")
def w(s):
    f.write(s + "\n"); f.flush()
ss = []
if tp != "-":
    try:
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        t.bind(("", int(tp))); t.listen(16); ss.append(t)
    except Exception as e:
        w("TCP_BUSY %s" % e)
try:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("", up)); ss.append(u)
except Exception as e:
    w("UDP_BUSY %s" % e)
w("READY")
end = time.time() + secs
while ss and time.time() < end:
    for s in select.select(ss, [], [], 0.5)[0]:
        if s.type == socket.SOCK_STREAM:
            c, a = s.accept(); c.close()
        else:
            d, a = s.recvfrom(256); w("GOT %s" % d.decode("ascii", "replace").strip())
w("END")
' "$tp" "$up" "$secs" "$f.out" </dev/null >/dev/null 2>&1 &
  echo $! > "$f.pid"
  for st in 1 2 3 4 5 6 7 8 9 10; do grep -q '^READY' "$f.out" 2>/dev/null && break; sleep 0.3; done
  grep '_BUSY' "$f.out" 2>/dev/null
  if grep -q '^UDP_BUSY' "$f.out" 2>/dev/null || ! grep -q '^READY' "$f.out" 2>/dev/null; then
    echo "LISTEN_NONE the UDP port $up cannot be listened on"; node_port_listen_end "$tag" >/dev/null; return 0
  fi
  echo "LISTEN $(cat "$f.pid")"
}
# node port_listen_end <tag>: stops the listener: the datagrams it got ("GOT <text>"), then "STOPPED yes|no"
node_port_listen_end() {
  local f pid
  f=$(port_files "$1")
  pid=$(cat "$f.pid" 2>/dev/null)
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then kill "$pid" 2>/dev/null; sleep 0.3; kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null; sleep 0.2; fi
  grep '^GOT ' "$f.out" 2>/dev/null
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then echo "STOPPED no (pid $pid)"; return 1; fi
  rm -f "$f.out" "$f.pid"
  echo "STOPPED yes"
}
# node port_probe <host> <tcp port|-> <udp port|-> <text>: "TCP ok" or "TCP fail <why>" (a connection in 5 s); the
# UDP datagram <text> sent 3 times ("UDP sent": no answer comes back, the listener there says whether it came)
node_port_probe() {
  local h=$1 tp=$2 up=$3 txt=$4 out i
  if [ "$tp" != - ]; then
    # the shell's error text ("Connection refused") in English (LC_ALL=C)
    if out=$(LC_ALL=C LANG=C timeout 5 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$h" "$tp" 2>&1); then echo "TCP ok"
    else echo "TCP fail ${out:-no connection in 5 s}" | tr '\n' ' '; echo; fi
  fi
  if [ "$up" != - ]; then
    for i in 1 2 3; do timeout 3 bash -c 'printf "%s\n" "$2" > "/dev/udp/$0/$1"' "$h" "$up" "$txt" 2>/dev/null; sleep 0.2; done
    echo "UDP sent"
  fi
}

# node sa_utils <db>... (M11): this account's utilities in stand-alone mode (-S, --SA-mode, restoredb) on one of those
# databases: "SA <db> <pid> <command line>"
node_sa_utils() {
  local f c db tok sa want=" $* "
  for f in /proc/[0-9]*; do
    [ -O "$f" ] || continue
    case ${f#/proc/} in "$$"|"$PPID"|"$BASHPID") continue ;; esac
    c=$(tr '\0' ' ' < "$f/cmdline" 2>/dev/null) || continue
    case " $c" in *" cub_admin "*|*"/cub_admin "*|" cubrid "*|*"/cubrid "*|" csql "*|*"/csql "*|*"/cub_admin"|*" cub_admin") ;; *) continue ;; esac
    sa=0
    case " $c " in *" -S "*|*" --SA-mode "*|*" restoredb "*) sa=1 ;; esac
    [ $sa = 1 ] || continue
    for tok in $c; do
      db=${tok%%@*}
      [[ $want == *" $db "* ]] && { echo "SA $db ${f#/proc/} $(printf '%s' "$c" | cut -c1-200)"; break; }
    done
  done
  return 0
}

# node sha_files <path>... : "SHA <sha256> <path>", or "SHA - <path>" when it is not there
node_sha_files() {
  local p
  for p in "$@"; do
    if [ -f "$p" ]; then echo "SHA $(sha256sum "$p" | cut -d' ' -f1) $p"; else echo "SHA - $p"; fi
  done
}

# node undo_sha <path> <tag> [<path> <tag>]... : "SHA <sha256 or -> <yes|no: a copy to put back> <path>"
node_undo_sha() {
  local sum b
  while [ $# -ge 2 ]; do
    if [ -f "$1" ]; then sum=$(sha256sum "$1" | cut -d' ' -f1); else sum=-; fi
    if [ -e "$1.bak.$2" ] || [ -e "$1.new.$2" ]; then b=yes; else b=no; fi
    echo "SHA $sum $b $1"
    shift 2
  done
}

node_drop_backups() {   # node drop_backups <tag> <path>... : after success, remove the kept copies
  local tag=$1 p
  shift
  for p in "$@"; do rm -f "$p.bak.$tag" "$p.new.$tag"; done
  rm -f "$(journal_file)"
}

node_info() {
  local sh_ rel
  sh_=$(getent passwd "$(id -un)" | cut -d: -f7)
  echo "HOSTNAME=$(uname -n)"
  echo "LOGIN_SHELL=$sh_"
  echo "CUBRID=${CUBRID:-}"
  echo "CUBRID_DATABASES=${CUBRID_DATABASES:-}"
  echo "CUBRID_DATABASES_GIVEN=${CUBRID_DATABASES_GIVEN:-yes}"
  echo "ACCOUNT=$(id -un)"
  echo "HOME_DIR=${HOME:-}"
  rel=$("$CUBRID/bin/cubrid_rel" 2>/dev/null </dev/null | grep -m1 CUBRID)
  echo "REL=$rel"
  echo "VERSION=$(printf '%s' "$rel" | sed -n 's/.*(\([0-9][0-9.]*\)[-)].*/\1/p')"
  echo "HA_MODE=$(conf_get "$CUBRID/conf/cubrid.conf" "[common]" ha_mode)"
  local f="$CUBRID/conf/cubrid_ha.conf"
  echo "HA_NODE_LIST=$(conf_get "$f" "[common]" ha_node_list)"
  echo "HA_REPLICA_LIST=$(conf_get "$f" "[common]" ha_replica_list)"
  echo "HA_DB_LIST=$(conf_get "$f" "[common]" ha_db_list)"
  echo "HA_SYNC=$(conf_get "$f" "[common]" ha_copy_sync_mode)"
  echo "HA_COPY_LOG_BASE=$(conf_get "$f" "[common]" ha_copy_log_base)"
  if cub_master_running; then echo "CUB_MASTER=yes"; else echo "CUB_MASTER=no"; fi
  if own_proc_running cub_broker; then echo "BROKER=yes"; else echo "BROKER=no"; fi
  if own_proc_running cub_manager; then echo "MANAGER=yes"; else echo "MANAGER=no"; fi
  if own_proc_running cub_gateway; then echo "GATEWAY=yes"; else echo "GATEWAY=no"; fi
  echo "SERVICE=$(conf_get "$CUBRID/conf/cubrid.conf" "[service]" service)"
  # M12: a status that fails is not "no server runs" (cub_master down is: it says so)
  local ss ssrc
  ss=$("${EN[@]}" cubrid server status 2>&1 </dev/null); ssrc=$?
  echo "SERVERS=$(printf '%s\n' "$ss" | awk '$1 == "Server" || $1 == "HA-Server" { print $2 }' | tr '\n' ' ')"
  if [ $ssrc -ne 0 ] && [[ $ss != *"is not running"* ]]; then echo "SERVERS_ERROR=exit $ssrc: $(printf '%s\n' "$ss" | grep -v '^@' | tail -1 | cut -c1-200)"; fi
  echo "DBTXT=$(awk '$1 !~ /^#/ && NF >= 4 { print $1 }' "$CUBRID_DATABASES/databases.txt" 2>/dev/null | tr '\n' ' ')"
  # name:volume:log of every registered database (S2 refuses paths that overlap another database's)
  echo "DBPATHS=$(awk '$1 !~ /^#/ && NF >= 4 { print $1 ":" $2 ":" $4 }' "$CUBRID_DATABASES/databases.txt" 2>/dev/null | tr '\n' ' ')"
  hb_on; case $? in 0) echo "HEARTBEAT=yes" ;; 2) echo "HEARTBEAT=unknown" ;; *) echo "HEARTBEAT=no" ;; esac
  echo "CUBRID_PORT_ID=$(conf_get "$CUBRID/conf/cubrid.conf" "[common]" cubrid_port_id)"
  # the login shell's environment: the CUBRID processes started from that shell run with it (compared between
  # nodes, the manual asks them to be the same); env, not echo, so an unset variable is no error in csh
  local e
  while IFS= read -r e; do
    case $e in PATH=*|LD_LIBRARY_PATH=*|CUBRID_TMP=*|TMPDIR=*) echo "ENV_$e" ;; esac
  done < <(case $sh_ in */csh|*/tcsh) "$sh_" -c env ;; *) bash -l -c env ;; esac </dev/null 2>/dev/null)
  # every [common] value of cubrid_ha.conf (compared between the existing nodes)
  local k v
  while IFS=$'\t' read -r k v; do [ -n "$k" ] && echo "HA_PARAM=$k=$v"; done < <(conf_pairs "$f" "[common]")
  # name resolution: use_user_hosts of cubrid.conf [common], the lines of cubrid_hosts.conf, and the names this
  # node's CUBRID looks up besides the HA nodes (databases.txt hosts, brokers' PREFERRED_HOSTS, ha_tcp_ping_hosts)
  echo "USE_USER_HOSTS=$(conf_get "$CUBRID/conf/cubrid.conf" "[common]" use_user_hosts)"
  if [ -f "$CUBRID/conf/cubrid_hosts.conf" ]; then
    echo "HOSTS_FILE=yes"
    sed 's/#.*//' "$CUBRID/conf/cubrid_hosts.conf" | awk 'NF >= 2 { print "HOSTS_LINE=" $1 " " $2 }'
  else
    echo "HOSTS_FILE=no"
  fi
  awk '$1 !~ /^#/ && NF >= 4 { print "DBHOST=" $1 ":" $3 }' "$CUBRID_DATABASES/databases.txt" 2>/dev/null
  echo "PREFERRED=$(sed 's/#.*//' "$CUBRID/conf/cubrid_broker.conf" 2>/dev/null | awk -F= 'toupper($1) ~ /^[ \t]*PREFERRED_HOSTS[ \t]*$/ { v = $2; gsub(/[ \t]/, "", v); gsub(/[:,]/, " ", v); print v }' | tr '\n' ' ')"
  echo "TCP_PING=$(conf_get "$f" "[common]" ha_tcp_ping_hosts | tr ':,' '  ')"
}

# getent_ips <name>... : "IP <name> <first IPv4 the OS gives, or ->" (cubrid_hosts.conf takes IPv4 only)
node_getent_ips() {
  local n ip
  for n in "$@"; do
    ip=$(getent ahostsv4 "$n" 2>/dev/null | awk '{ print $1; exit }')
    echo "IP $n ${ip:--}"
  done
}

# hosts_check <file>: the rules the engine checks a cubrid_hosts.conf by when use_user_hosts=yes (host_lookup.c
# handle_uhost_conf): after '#' nothing counts; each other line is an IPv4 address and one host name (letters,
# digits, '-' and '.', labels up to 63, up to 255, not an address); a line over 511 characters is cut by the
# reader; at least one line; up to 256 entries are kept; a name or an address already given is ignored (the first
# wins), so two names on one address or two addresses for one name are refused here. localhost and, given as the
# second argument, this server's own host name have to be there (`cubrid broker start` fails without its own name;
# the cubrid commands reach cub_master through localhost). Prints what is wrong.
hosts_check() {
  awk -v self="${2:-}" '
    function ipv4(s,   p, n, i) { n = split(s, p, "."); if (n != 4) return 0
      for (i = 1; i <= 4; i++) if (p[i] !~ /^[0-9]+$/ || p[i] + 0 > 255 || length(p[i]) > 3) return 0; return 1 }
    function fqdn(s,   l, n, i) { if (s == "" || length(s) > 255 || ipv4(s)) return 0
      n = split(s, l, "."); for (i = 1; i <= n; i++) if (l[i] !~ /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/ || length(l[i]) > 63) return 0
      return 1 }
    { if (length($0) > 511) { print "line " NR " is longer than 511 characters"; bad = 1; next }
      t = $0; sub(/#.*/, "", t); gsub(/^[ \t]+|[ \t]+$/, "", t); if (t == "") next
      n = split(t, f, /[ \t]+/); cnt++
      if (n != 2) { print "line " NR ": one address and one name"; bad = 1; next }
      if (!ipv4(f[1])) { print "line " NR ": " f[1] " is not an IPv4 address"; bad = 1; next }
      if (!fqdn(f[2])) { print "line " NR ": " f[2] " is not a host name"; bad = 1; next }
      u = toupper(f[2])
      if (u in name) { print "line " NR ": " f[2] " is given twice"; bad = 1; next }
      if (f[1] in addr) { print "line " NR ": " f[1] " is already " addr[f[1]]; bad = 1; next }
      name[u] = f[1]; addr[f[1]] = f[2] }
    END { if (cnt == 0) { print "no entry"; bad = 1 } if (cnt > 256) { print cnt " entries, more than 256"; bad = 1 }
          if (!("LOCALHOST" in name)) { print "no localhost entry"; bad = 1 }
          if (self != "" && !(toupper(self) in name)) { print "no entry for this server'"'"'s own name " self; bad = 1 }
          exit bad }' "$1"
}

# hosts_write <tag> <peer or -> <name=ip>... : add the entries to cubrid_hosts.conf (the lines there stay; a name
# already there with another address, or an address of another name, is refused), check it by the engine's rules,
# then set use_user_hosts=yes in cubrid.conf [common] last. Both files are kept (.bak.<tag>) first. Then a new
# CUBRID process must read them: `cubrid heartbeat status` (the settings and localhost) and, with a peer,
# `cubrid heartbeat status -h <peer>` (the peer's name; the peer's cub_master has to run). If that fails, both files
# go back to what they were before this call (other changes of the same step stay; the step's undo takes them).
# "ADDED <names>", "WAS <use_user_hosts before>", "MASTER <yes|no>" (a cub_master runs on the old content),
# "BROKER <yes|no>" (a broker runs: its CAS keep the old lookups). The test: `heartbeat status` catches a bad file and
# a missing localhost; only `status -h <peer>` catches a missing peer name.
node_hosts_write() {
  local tag=$1 peer=$2 f="$CUBRID/conf/cubrid_hosts.conf" c="$CUBRID/conf/cubrid.conf" e n ip tmp cur added="" out was had=0
  shift 2
  was=$(conf_get "$c" "[common]" use_user_hosts)
  backup_once "$f" "$tag" && backup_once "$c" "$tag" || { echo "cannot keep copies of $f and $c"; return 1; }
  if [ -f "$f" ]; then cp -p "$f" "$f.pre.$tag" || return 1; had=1; fi
  cp -p "$c" "$c.pre.$tag" || return 1
  tmp="$f.tmp.$tag"
  if [ -f "$f" ]; then cat "$f" > "$tmp" || return 1; else : > "$tmp" || return 1; fi
  for e in "$@"; do
    n=${e%%=*} ip=${e#*=}
    cur=$(sed 's/#.*//' "$tmp" | awk -v n="$n" 'NF >= 2 && toupper($2) == toupper(n) { print $1; exit }')
    if [ -n "$cur" ]; then
      [ "$cur" = "$ip" ] && continue
      echo "CONFLICT $n is $cur in $f, the job has $ip"; rm -f "$tmp" "$f.pre.$tag" "$c.pre.$tag"; return 5
    fi
    cur=$(sed 's/#.*//' "$tmp" | awk -v a="$ip" 'NF >= 2 && $1 == a { print $2; exit }')
    [ -z "$cur" ] || { echo "CONFLICT $ip is $cur in $f, the job gives it to $n too"; rm -f "$tmp" "$f.pre.$tag" "$c.pre.$tag"; return 5; }
    printf '%s\t%s\n' "$ip" "$n" >> "$tmp" || { rm -f "$tmp"; return 1; }
    added+="$n,"
  done
  out=$(hosts_check "$tmp" "$(uname -n)") || { echo "INVALID $(one_line "$out")"; rm -f "$tmp" "$f.pre.$tag" "$c.pre.$tag"; return 6; }
  replace_file "$f" "$tmp" || return 1
  node_conf_edit "$c" "$tag" "[common]" use_user_hosts yes >/dev/null || { echo "cannot set use_user_hosts in $c"; return 1; }
  echo "ADDED ${added%,}"
  echo "WAS ${was:-no}"
  if cub_master_running; then echo "MASTER yes"; else echo "MASTER no"; fi
  # a broker keeps its CAS's lookups until `cubrid broker restart` (reset is not enough; a new CAS reads the new file)
  if own_proc_running cub_broker; then echo "BROKER yes"; else echo "BROKER no"; fi
  # a new process reads both now: it has to start, find localhost and (with a peer) the peer
  local hrc prc why=""
  out=$(timeout 30 "${EN[@]}" cubrid heartbeat status 2>&1 </dev/null); hrc=$?
  if [[ $out == *"Could not load"* || $out == *"Invalid IP or Hostname"* ]]; then why="settings: $(one_line "$out" | cut -c1-200)"
  elif cub_master_running && [[ $out == *"master is not running"* ]]; then why="localhost does not reach this server's cub_master"
  # the exit status too: a failure worded otherwise (another version, a timeout) is a failure (cub_master down here is
  # no failure of the files: nothing answers then)
  elif [ $hrc -ne 0 ] && cub_master_running && [[ $out != *"not configured for HA"* ]]; then why="heartbeat status ended with $hrc: $(one_line "$out" | cut -c1-200)"
  elif [[ $out == *"not configured for HA"* ]]; then
    # the settings loaded, but heartbeat answers nothing more without ha_mode: the peer is not tried
    rm -f "$f.pre.$tag" "$c.pre.$tag"
    echo "PRETEST settings_only (ha_mode is not on here)"
    return 0
  elif [ "$peer" != - ]; then
    out=$(timeout 30 "${EN[@]}" cubrid heartbeat status -h "$peer" 2>&1 </dev/null); prc=$?
    [[ $out == *"Could not connect"* || $out == *"Could not load"* ]] && why="$peer: $(one_line "$out" | cut -c1-200)"
    [ -z "$why" ] && [ $prc -ne 0 ] && why="$peer: heartbeat status -h ended with $prc: $(one_line "$out" | cut -c1-200)"
  fi
  if [ -n "$why" ]; then
    if [ $had = 1 ]; then mv -f "$f.pre.$tag" "$f"; else rm -f "$f"; fi
    mv -f "$c.pre.$tag" "$c"
    echo "PRETEST_FAILED $why (both files put back)"
    return 7
  fi
  rm -f "$f.pre.$tag" "$c.pre.$tag"
  echo "PRETEST ok"
}

# archive_info <db>... : per database (on the master) the archive removal settings the server runs with ([@db]
# over [common]; defaults: log_max_archives INT_MAX = none removed, force_remove_log_archives yes) and its archive
# files <db>_lgar<n> in the log folder: "ARV <db> <force> <max> <count> <first n> <last n> <per hour>" (per hour:
# archives made per hour over the newest ten, empty with fewer than two)
node_archive_info() {
  local db c force max logd n first last files=() t0 t1 per
  c="$CUBRID/conf/cubrid.conf"
  for db in "$@"; do
    force=$(conf_get "$c" "[@$db]" force_remove_log_archives); [ -n "$force" ] || force=$(conf_get "$c" "[common]" force_remove_log_archives)
    max=$(conf_get "$c" "[@$db]" log_max_archives); [ -n "$max" ] || max=$(conf_get "$c" "[common]" log_max_archives)
    case ${force:-yes} in no|NO|n|N|false|FALSE|0|off|OFF) force=no ;; *) force=yes ;; esac
    [[ ${max:-} =~ ^[0-9]+$ ]] || max=2147483647
    logd=$(db_field "$db" 4)
    files=()
    if [ -n "$logd" ]; then
      for n in "$logd/${db}_lgar"[0-9]*; do [ -f "$n" ] && files+=("$n"); done
    fi
    first="" last="" per=""
    if [ ${#files[@]} -gt 0 ]; then
      first=$(printf '%s\n' "${files[@]}" | sed "s|.*_lgar||" | sort -n | head -1)
      last=$(printf '%s\n' "${files[@]}" | sed "s|.*_lgar||" | sort -n | tail -1)
      if [ ${#files[@]} -ge 2 ]; then
        read -r t0 t1 n <<< "$(stat -c %Y "${files[@]}" | sort -n | tail -10 | awk 'NR == 1 { a = $1 } { b = $1; k++ } END { print a, b, k }')"
        [ "$t1" -gt "$t0" ] && per=$(( (n - 1) * 3600 / (t1 - t0) ))
      fi
    fi
    echo "ARV $db $force $max ${#files[@]} ${first:--} ${last:--} ${per:--}"
  done
}

# used_bytes <db>... : "USED <db> <bytes>" of the permanent data pages in use (cubrid spacedb, client mode; "-" when
# it cannot be read, e.g. the database does not run). A backup holds these pages at most; often fewer.
node_used_bytes() {
  local db out ps pages
  for db in "$@"; do
    out=$(timeout 60 "${EN[@]}" cubrid spacedb -s --size-unit=PAGE "$db@localhost" 2>/dev/null </dev/null)
    ps=$(printf '%s\n' "$out" | sed -n 's/.*with pagesize \([0-9.]*\)K.*/\1/p' | head -1)
    pages=$(printf '%s\n' "$out" | awk '$1 == "PERMANENT" && $2 == "PERMANENT" && $3 == "DATA" { print $5; exit }')
    if [[ $ps =~ ^[0-9]+(\.[0-9]+)?$ && $pages =~ ^[0-9]+$ ]]; then
      echo "USED $db $(awk -v p="$pages" -v s="$ps" 'BEGIN { printf "%.0f", p * s * 1024 }')"
    else
      echo "USED $db -"
    fi
  done
}

# the nearest folder of a path that exists (the path itself when it exists)
existing_ancestor() { local p=$1; while [ ! -e "$p" ] && [ "$p" != / ]; do p=$(dirname "$p"); done; printf '%s' "$p"; }

node_writable() {   # node writable <path>... : "OK <path> <free bytes> <its filesystem's mount point>" or "NO <path> <folder that is not writable>"
  local p a
  for p in "$@"; do
    a=$(existing_ancestor "$p")
    if [ -d "$a" ] && [ -w "$a" ]; then echo "OK $p $(df -Pk "$a" 2>/dev/null | awk 'NR == 2 { print $4 * 1024, $6 }')"
    else echo "NO $p $a"
    fi
  done
}

node_resolve() {   # node resolve <name>... : prints the names that do not resolve
  local n bad=""
  for n in "$@"; do getent hosts "$n" >/dev/null 2>&1 || bad+=" $n"; done
  echo "UNRESOLVED=${bad# }"
}

node_free_bytes() { df -Pk "$(existing_ancestor "$1")" 2>/dev/null | awk 'NR == 2 { print $4 * 1024 }'; }

node_mode() {   # node mode <db>... : "<db> <active|standby|...>"
  local db out t0
  for db in "$@"; do
    t0=$SECONDS
    # a server that is busy can keep changemode waiting; the caller asks again
    out=$(timeout 20 "${EN[@]}" cubrid changemode "$db@localhost" 2>&1 </dev/null)
    [ $(( SECONDS - t0 )) -ge 5 ] && echo "# changemode $db took $(( SECONDS - t0 )) s"
    case $out in
      *"is active"*) echo "$db active" ;;
      *"is standby"*) echo "$db standby" ;;
      *"to-be-active"*) echo "$db to-be-active" ;;
      *"to-be-standby"*) echo "$db to-be-standby" ;;
      *"not configured for HA"*) echo "$db not_ha" ;;
      *) echo "$db unknown $(one_line "$out")" ;;
    esac
  done
}

# long-lived processes are started detached from everything this script holds open
# close_fds: closes every descriptor above 2 of the calling shell. sshd on some hosts gives the session a copy of its
# stderr as descriptor 6 (Rocky Linux 8 hosts here; not the test containers): a daemon that keeps it holds the ssh
# session open, and the call never returns although its command ended (N24: heartbeat start on an existing node,
# no answer after 600 s)
close_fds() {
  local f n
  for f in /proc/$BASHPID/fd/*; do
    n=${f##*/}
    [[ $n =~ ^[0-9]+$ ]] && [ "$n" -gt 2 ] && eval "exec $n>&-" 2>/dev/null
  done
  return 0
}

node_detached() {   # node detached <command...>
  local out rc
  out=$(mktemp) || return 1
  # its own session, no descriptor of this call left to the daemons it starts (see close_fds)
  ( close_fds; exec setsid "$@" ) </dev/null >"$out" 2>&1
  rc=$?
  cat "$out"
  rm -f "$out"
  return $rc
}


node_server_start() { local db rc=0; for db in "$@"; do node_detached cubrid server start "$db" || rc=1; done; return $rc; }
# running_servers: the databases whose server runs here (cubrid server status, in English); a status that fails is not
# "nothing runs" (cub_master down is, and says so): then the reason and 1
running_servers() {
  local ss ssrc
  ss=$(timeout 30 "${EN[@]}" cubrid server status 2>&1 </dev/null); ssrc=$?
  if [ $ssrc -ne 0 ] && [[ $ss != *"is not running"* ]]; then
    echo "cubrid server status ended with $ssrc: $(printf '%s\n' "$ss" | grep -v '^@' | tail -1 | cut -c1-200)"; return 1
  fi
  printf '%s\n' "$ss" | awk '$1 == "Server" || $1 == "HA-Server" { print $2 }' | tr '\n' ' '
}
node_server_ensure() {   # node server_ensure <db>... : start only the ones that do not run (an undo may find them running)
  local db rc=0 up
  up=" $(running_servers) " || { echo "${up# }"; return 1; }
  for db in "$@"; do
    if [[ $up == *" $db "* ]]; then echo "already running: $db"; else node_detached cubrid server start "$db" || rc=1; fi
  done
  return $rc
}
node_server_stop() { local db rc=0 out; for db in "$@"; do out=$(cubrid server stop "$db" 2>&1 </dev/null) || rc=1; echo "$out"; [[ $out == *": fail"* ]] && rc=1; done; return $rc; }

node_master_down() {   # cub_master down (`cubrid master stop` is cub_commdb -A); the manager keeps running
  local i
  cub_master_running || { echo "no cub_master"; return 0; }
  cub_commdb -A </dev/null 2>&1
  for i in $(seq 1 30); do cub_master_running || { echo "cub_master stopped"; return 0; }; sleep 1; done
  echo "cub_master did not stop"
  return 1
}

node_ha_start() {   # heartbeat start for the whole node (every database of ha_db_list)
  local out rc
  out=$(node_detached cubrid heartbeat start)
  rc=$?
  echo "$out"
  [ $rc -eq 0 ] && [[ $out != *": fail"* ]]
}

node_ha_stop() {   # M16: the HA servers and log copies of this node must be gone after it, not only cub_master
  local out db left=""
  out=$(node_detached cubrid heartbeat stop)
  echo "$out"
  node_master_down || return 1
  for db in $(ha_dbs); do own_server_running "$db" && left+=" cub_server $db"; done
  own_proc_running copylogdb && left+=" copylogdb"
  own_proc_running applylogdb && left+=" applylogdb"
  [ -z "$left" ] || { echo "still running after the HA stop:$left"; return 1; }
}

node_master_start() { node_detached cub_master; sleep 2; cub_master_running; }

# ---- the full restart of an HA group (ha_add_nodes.sh): every node stops, then they start from the old master

# down [<db>...] : heartbeat stop (when HA runs), the given databases (running without HA) stop, the broker and the
# gateway stop (when they run), then cub_master (cub_commdb -A). Not cubrid service stop: the manager keeps running
# on every node (the screen keeps its answers during the restart; it is no part of HA).
# hb_on: 0 heartbeat runs, 1 it does not, 2 unknown (heartbeat status did not answer in 30 s: not "stopped")
hb_on() {
  local out rc
  cub_master_running || return 1
  out=$(timeout 30 "${EN[@]}" cubrid heartbeat status </dev/null 2>/dev/null); rc=$?
  [ $rc -eq 124 ] && return 2
  [[ $out == *"HA-Node Info"* ]]
}
node_down() {
  local on
  hb_on; on=$?
  [ $on = 2 ] && echo "heartbeat status did not answer in 30 s: heartbeat stop is tried anyway"
  # unknown: the stop is tried (it only fails when nothing runs); what is left is checked at the end
  [ $on != 1 ] && node_detached cubrid heartbeat stop
  [ $# -gt 0 ] && node_server_stop_ensure "$@"
  own_proc_running cub_broker && node_detached cubrid broker stop
  own_proc_running cub_gateway && node_detached cubrid gateway stop
  cub_master_running && node_master_down
  local p left=""
  for p in cub_master cub_broker cub_gateway cub_server copylogdb applylogdb; do own_proc_running "$p" && left+=" $p"; done
  [ -z "$left" ] && { echo "DOWN"; return 0; }
  echo "STILL_RUNNING$left"
  return 1
}

# ha_start_bg <tag> : cubrid heartbeat start in the background (the caller goes on at once: the old master alone
# stays to-be-active until a node it has no log copy of starts, although its heartbeat start itself ends after its
# process check, about 14 s on 11.4.5); ha_start_result <tag> reads its end: "RUNNING", or the output and "RC <status>"
hb_start_file() { printf '%s' "$CUBRID/tmp/ha_add_nodes_hbstart.$1"; }
node_ha_start_bg() {
  local f
  f=$(hb_start_file "$1")
  mkdir -p "$CUBRID/tmp" || return 1
  rm -f "$f.out" "$f.rc"
  # M08: its end is read from these files: they must be writable before anything starts
  { : > "$f.out" && : > "$f.rc" && rm -f "$f.rc"; } 2>/dev/null || { echo "cannot write $f.out and $f.rc"; rm -f "$f.out" "$f.rc"; return 1; }
  ( close_fds; exec setsid bash -c 'cubrid heartbeat start > "$1.out" 2>&1 < /dev/null; echo $? > "$1.rc"' _ "$f" ) </dev/null >/dev/null 2>&1 &
  echo "STARTED $!"
}
node_ha_start_result() {
  local f rc out
  f=$(hb_start_file "$1")
  if [ ! -e "$f.rc" ]; then
    if [ -e "$f.out" ]; then echo "RUNNING"; return 0; fi
    echo "NOT_STARTED"; return 1
  fi
  rc=$(cat "$f.rc"); out=$(cat "$f.out" 2>/dev/null)
  echo "$out"
  echo "RC $rc"
  rm -f "$f.out" "$f.rc"
  [ "$rc" = 0 ] && [[ $out != *": fail"* ]]
}

# manager_start: cubrid manager start from the account's home folder. The manager keeps the folder it starts in,
# and the caller's may be / or a job folder (the job runs in the folder of the manager that started it); started
# in /, dbmtuserlogin fails (a csql notice goes to stderr and the manager takes it as an error)
node_manager_start() (
  local d=${HOME:-}
  [ -n "$d" ] && [ -d "$d" ] || d=$(getent passwd "$(id -un)" | cut -d: -f6)
  [ -n "$d" ] && cd "$d" || { echo "cannot go to the home folder of $(id -un) (${d:-none})"; exit 1; }
  node_detached cubrid manager start
)

# up_rest <broker 0|1> <manager 0|1> <gateway 0|1> [<db>...] : after the HA start, what ran before the stop besides
# HA. The manager is not stopped by down; it is started (from the home folder) only when it ran and is gone.
node_up_rest() {
  local b=$1 m=$2 g=$3 rc=0
  shift 3
  if [ $# -gt 0 ]; then node_server_ensure "$@" || rc=1; fi
  if [ "$b" = 1 ] && ! own_proc_running cub_broker; then node_detached cubrid broker start || rc=1; fi
  if [ "$g" = 1 ] && ! own_proc_running cub_gateway; then node_detached cubrid gateway start || rc=1; fi
  if [ "$m" = 1 ] && ! own_proc_running cub_manager; then node_manager_start || rc=1; fi
  return $rc
}

# repl_info <db> <master> <copy folder> : where this node's copy and apply of the master's log stand (cubrid applyinfo
# -L -r -a -v, as DBA without a password: util_cs.c). One line each: MASTER_EOF, MASTER_STATE (the master's log header,
# read from the master), COPIED_EOF, COPIED_APPEND (the copied log here), APPLIED_FINAL (the applier's saved final LSA,
# db_ha_apply_info), COPY_DELAY, APPLY_DELAY (pages: master EOF - copied append, copied EOF - applied final). A part
# applyinfo could not read is missing (it exits 0 anyway); a broken copied log can keep it from ending: 40 s limit.
node_repl_info() {
  local out
  out=$(timeout 40 "${EN[@]}" cubrid applyinfo -L "$3" -r "$2" -a -v "$1" 2>&1 </dev/null)
  printf '%s\n' "$out" | awk -F' *: *' '
    /\*\*\* Applied Info/ { sec="applied"; next }
    /\*\*\* Copied Active Info/ { sec="copied"; next }
    /\*\*\* +Active Info/ { sec="master"; next }
    /\*\*\* Delay in Copying/ { sec="copydelay"; next }
    /\*\*\* Delay in Applying/ { sec="applydelay"; next }
    { k=$1; sub(/^ +/, "", k); v=$2; gsub(/ /, "", v) }
    sec == "applied" && k == "Final LSA" { print "APPLIED_FINAL=" v }
    sec == "applied" && k == "Required LSA" { print "APPLIED_REQUIRED=" v }
    sec == "copied" && k == "EOF LSA" { print "COPIED_EOF=" v }
    sec == "copied" && k == "Append LSA" { print "COPIED_APPEND=" v }
    sec == "master" && k == "EOF LSA" { print "MASTER_EOF=" v }
    sec == "master" && k == "HA server state" { print "MASTER_STATE=" v }
    sec == "copydelay" && k == "Delayed log page count" { print "COPY_DELAY=" v }
    sec == "applydelay" && k == "Delayed log page count" { print "APPLY_DELAY=" v }'
  # the first error line, when a part failed
  # an error line, not a value line such as "Fail count                     : 0" ("<label> : <value>")
  printf '%s\n' "$out" | awk 'index($0, " : ") == 0 && tolower($0) ~ /error|fail|cannot|unable/ { print "NOTE=" substr($0, 1, 300); exit }'
  return 0
}

# ---- applying changed HA settings to a running group (ha_add_nodes.sh --mode apply)

# apply_probe [<db>...] : the settings in the files and what the running processes use, to find what changed
#   FILE_HA <key>=<value>     cubrid_ha.conf [common]           FILE_UUH= / FILE_HAMODE=   cubrid.conf [common]
#   MTIME <file> <epoch>      the three files                  MARK <file> <epoch>         their mtime at the last apply
#   MASTER_START=<epoch>      when cub_master started (0: not running)
#   RUN_NODE <host> <priority> <state>   the running cub_master's node list (hb status)
#   RUN_PING <host>           its ping hosts (cub_commdb -p, as heartbeat status -v)
#   RUN_COPY <db> <host> <mode> <path> / RUN_APPLY <db> <path> <mem>   the replication processes' command lines
#   RUN_SRV <db> <key>=<value>  the running server's value (paramdump) of ha_copy_log_timeout and use_user_hosts
apply_mark_file() { printf '%s' "$CUBRID/var/ha_apply_config.applied"; }
# the copies of the setting files as last applied (apply_mark: after an apply and after a node adding job)
APPLY_SAVED_FILES="cubrid_ha.conf cubrid.conf cubrid_hosts.conf"
apply_saved_dir() { printf '%s' "$CUBRID/var/ha_apply_config"; }
# conf_flat <file>: "<section><TAB><key><TAB><value>" per key as the engine reads it (sections and keys lower case,
# the last line of a key wins, comments and empty lines skipped; keys before any section count as [common])
conf_flat() {
  awk '{ t=$0; gsub(/^[ \t]+|[ \t]+$/, "", t) }
    t ~ /^\[.*\]$/ { cur=tolower(substr(t, 2, length(t) - 2)); next }
    t ~ /^[#;]/ || t == "" { next }
    { i=index(t, "="); if (i == 0) next; k=substr(t, 1, i-1); gsub(/[ \t]+$/, "", k); v=substr(t, i+1); gsub(/^[ \t]+/, "", v)
      s=(cur == "" ? "common" : cur); id=s "\t" tolower(k); if (!(id in val)) ord[n++]=id; val[id]=v }
    END { for (j=0; j<n; j++) print ord[j] "\t" val[ord[j]] }' "$1" 2>/dev/null
}
# hosts_flat <file>: the lines of cubrid_hosts.conf without comments, spaces made single
hosts_flat() { sed -e 's/#.*//' -e 's/[[:space:]]\{1,\}/ /g' -e 's/^ //' -e 's/ $//' "$1" 2>/dev/null | grep -v '^$'; }
# apply_saved_diff: per file, "SAVED_NONE <file>" (no copy yet), or a "SAVED_KEY<TAB><file><TAB><section><TAB><key>
# <TAB><copy value><TAB><file value>" line per key that differs from the copy (cubrid_hosts.conf: key "*")
apply_saved_diff() {
  local f d
  d=$(apply_saved_dir)
  for f in $APPLY_SAVED_FILES; do
    if [ ! -f "$d/$f" ]; then echo "SAVED_NONE $f"; continue; fi
    if [ "$f" = cubrid_hosts.conf ]; then
      [ "$(hosts_flat "$d/$f")" = "$(hosts_flat "$CUBRID/conf/$f")" ] || printf 'SAVED_KEY\t%s\tcommon\t*\t\t\n' "$f"
      continue
    fi
    awk -F'\t' -v f="$f" 'FNR == NR { old[$1 FS $2]=$3; seen[$1 FS $2]=1; next }
      { id=$1 FS $2; if (!(id in seen) || old[id] != $3) print "SAVED_KEY" FS f FS $1 FS $2 FS old[id] FS $3; delete seen[id] }
      END { for (id in seen) print "SAVED_KEY" FS f FS id FS old[id] FS "" }' \
      <(conf_flat "$d/$f") <(conf_flat "$CUBRID/conf/$f")
  done
}

node_apply_probe() {
  local f p c db k v
  awk '{ t=$0; gsub(/^[ \t]+|[ \t]+$/, "", t) } t ~ /^\[/ { cur=t; next } t ~ /^#/ || t == "" { next }
    cur == "[common]" { i=index(t, "="); if (i > 0) { k=substr(t, 1, i-1); gsub(/[ \t]+$/, "", k); v=substr(t, i+1); gsub(/^[ \t]+/, "", v); print "FILE_HA " tolower(k) "=" v } }' \
    "$CUBRID/conf/cubrid_ha.conf" 2>/dev/null
  echo "FILE_UUH=$(conf_get "$CUBRID/conf/cubrid.conf" "[common]" use_user_hosts)"
  echo "FILE_HAMODE=$(conf_get "$CUBRID/conf/cubrid.conf" "[common]" ha_mode)"
  for f in cubrid_ha.conf cubrid.conf cubrid_hosts.conf; do
    echo "MTIME $f $(stat -c %Y "$CUBRID/conf/$f" 2>/dev/null || echo 0)"
  done
  [ -f "$(apply_mark_file)" ] && sed 's/^/MARK /' "$(apply_mark_file)"
  apply_saved_diff
  p=""
  for f in /proc/[0-9]*; do
    [ -O "$f" ] || continue
    c=$(tr '\0' ' ' < "$f/cmdline" 2>/dev/null) || continue
    case " $c" in " cub_master "*|*"/cub_master "*) p=${f#/proc/}; break ;; esac
  done
  if [ -n "$p" ]; then echo "MASTER_START=$(stat -c %Y "/proc/$p" 2>/dev/null || echo 0)"; else echo "MASTER_START=0"; fi
  # the running lists come from cub_master: when it runs and does not answer, the job must not compare with nothing
  local hs hrc
  hs=$(timeout 30 "${EN[@]}" cubrid heartbeat status </dev/null 2>/dev/null); hrc=$?
  [ -n "$p" ] && [ $hrc = 124 ] && echo "PROBE_FAILED cubrid heartbeat status did not answer in 30 s"
  printf '%s\n' "$hs" | sed -n 's/^[[:space:]]*Node \([^ ]*\) (priority \([0-9]*\), state \([a-z_-]*\)).*/RUN_NODE \1 \2 \3/p'
  # 11.4: " HA-Ping Host Info (PING check enabled)" then "   <host>  <result>"; develop: a table with a "hostname" head
  # and rules of = and -; TCP ping hosts: "<host> <port> <result>"
  # RUN_PING: ICMP ping hosts only. The TCP list ("HA TCP Ping Host Info", 11.4 "HA-Ping Host/Port Info (TCP PING
  # check ...)") is not read: its line form differs
  # between versions, so ha_tcp_ping_hosts is found only from the editor's keys or the file's time
  hs=$(timeout 30 cub_commdb -p </dev/null 2>/dev/null); hrc=$?
  [ -n "$p" ] && [ $hrc != 0 ] && echo "PROBE_FAILED cub_commdb -p (the ping hosts of cub_master) ended with $hrc"
  printf '%s\n' "$hs" | awk '/Ping Host/ && /TCP/ { on=0; tcp=1; next } /Ping Host/ { on=1; next }
    on && NF >= 2 && $1 != "hostname" && $1 !~ /^[-=*]/ { print "RUN_PING " $1 } END { if (tcp) print "RUN_TCP_PING_LISTED" }'
  for f in /proc/[0-9]*; do
    [ -O "$f" ] || continue
    c=$(tr '\0' ' ' < "$f/cmdline" 2>/dev/null) || continue
    case " $c" in
      *" copylogdb "*) printf '%s\n' "$c" | awk '{ for (i=1; i<=NF; i++) { if ($i == "-L") p=$(i+1); else if ($i == "-m") m=$(i+1); else if ($i ~ /@/) d=$i } split(d, a, "@"); print "RUN_COPY " a[1] " " a[2] " " m " " p }' ;;
      *" applylogdb "*) printf '%s\n' "$c" | awk '{ for (i=1; i<=NF; i++) { if ($i == "-L") p=$(i+1); else if ($i ~ /^--max-mem-size=/) { m=$i; sub(/^--max-mem-size=/, "", m) } else if ($i ~ /@/) d=$i } split(d, a, "@"); print "RUN_APPLY " a[1] " " p " " m }' ;;
    esac
  done
  # the servers that run (paramdump of one that does not run fails, and there is nothing to compare then)
  local up pd prc
  up=" $(running_servers) " || echo "PROBE_FAILED${up% }"
  for db in "$@"; do
    pd=$(timeout 30 "${EN[@]}" cubrid paramdump "$db@localhost" </dev/null 2>/dev/null); prc=$?
    [ $prc != 0 ] && [[ $up == *" $db "* ]] && echo "PROBE_FAILED cubrid paramdump $db ended with $prc while the server runs"
    printf '%s\n' "$pd" | awk -v db="$db" -F= '
      /[Ss]erver/ && /aram/ { srv=1 }
      srv && ($1 == "ha_copy_log_timeout" || $1 == "use_user_hosts") { print "RUN_SRV " db " " $1 "=" $2 }'
  done
  return 0
}
# apply_mark : remember the files as applied: their mtime, and a copy of each (the next probe compares the files with
# the copies key by key; a file that is missing is kept as an empty copy)
node_apply_mark() {
  local f d
  d=$(apply_saved_dir)
  mkdir -p "$CUBRID/var" "$d" || return 1
  # M14: every new copy is written first, then all are renamed: a failure leaves the old copies and mark as they were
  for f in $APPLY_SAVED_FILES; do
    if [ -f "$CUBRID/conf/$f" ]; then cp -p "$CUBRID/conf/$f" "$d/$f.tmp" || { rm -f "$d"/*.tmp; return 1; }
    else : > "$d/$f.tmp" || { rm -f "$d"/*.tmp; return 1; }
    fi
  done
  for f in cubrid_ha.conf cubrid.conf cubrid_hosts.conf; do echo "$f $(stat -c %Y "$CUBRID/conf/$f" 2>/dev/null || echo 0)"; done > "$(apply_mark_file).tmp" \
    || { rm -f "$d"/*.tmp "$(apply_mark_file).tmp"; return 1; }
  for f in $APPLY_SAVED_FILES; do mv -f "$d/$f.tmp" "$d/$f" || return 1; done
  mv -f "$(apply_mark_file).tmp" "$(apply_mark_file)" || return 1
  echo "MARKED $d"
}
# hb_restart : heartbeat stop, then heartbeat start (cub_master keeps running): the databases and replication processes
# of the node start again with the files' values
node_hb_restart() {
  local on
  hb_on; on=$?
  # unknown: no restart on a guess (a start while the old processes still run would fail half way)
  [ $on = 2 ] && { echo "heartbeat status did not answer in 30 s: the state of heartbeat is unknown"; return 1; }
  if [ $on = 0 ]; then node_detached cubrid heartbeat stop || return 1; fi
  node_ha_start
}

# repl_scan <db> <copy folder> <first page> <last page> : the log records of those pages of the copied log
# (cubrid applyinfo -L -p: one "offset:NNNN (tid:.. ... type:T)" line per record that starts on the page,
# log_applier.c), as "REC <page> <offset> <type>"; "SCAN_FAILED <page>" when a page could not be read
node_repl_scan() {
  local db=$1 dir=$2 p out
  for (( p = $3; p <= $4; p++ )); do
    out=$(timeout 30 "${EN[@]}" cubrid applyinfo -L "$dir" -p "$p" "$db" 2>&1 </dev/null)
    if ! printf '%s\n' "$out" | grep -q "^Log page $p "; then echo "SCAN_FAILED $p"; continue; fi
    printf '%s\n' "$out" | sed -n "s/^offset:0*\([0-9][0-9]*\) (.* type:\([0-9]*\)).*/REC $p \1 \2/p"
  done
  return 0
}

# undo forms: done when there is nothing left to do (the state may already be the wanted one, e.g. heartbeat stopped)
node_server_stop_ensure() {   # stop only the ones that run
  local db rc=0 up
  up=" $(running_servers) " || { echo "${up# }"; return 1; }
  for db in "$@"; do
    if [[ $up == *" $db "* ]]; then node_server_stop "$db" || rc=1; else echo "not running: $db"; fi
  done
  return $rc
}
node_reload_ensure() {   # reload when heartbeat runs; without heartbeat the files are read at the next start
  local out rc
  cub_master_running || { echo "cub_master is not running: nothing to reload"; return 0; }
  out=$(timeout 30 "${EN[@]}" cubrid heartbeat status </dev/null 2>&1)
  rc=$?
  # no answer is not "no heartbeat": the reload is not skipped then
  [ $rc -eq 124 ] && { echo "heartbeat status did not answer in 30 s"; return 1; }
  case $out in *"not configured for HA"*) echo "not in HA mode: nothing to reload"; return 0 ;; esac
  node_reload
}
repl_procs() {   # repl_procs <node>: copylogdb/applylogdb processes of this account for that node (M18)
  local f a
  for f in /proc/[0-9]*/cmdline; do
    [ -O "${f%/cmdline}" ] || continue
    a=$( { tr '\0' ' ' < "$f"; } 2>/dev/null ) || continue
    case $a in *copylogdb*"@$1 "*|*copylogdb*"@$1"|*applylogdb*"_$1 "*|*applylogdb*"_$1") echo "$a" ;; esac
  done
}
node_repl_stop_ensure() {   # repl stop <node>; done when no log copy or apply process for that node is left
  local out
  local i
  out=$(node_detached cubrid heartbeat repl stop "$1")
  echo "$out"
  for i in 1 2 3 4 5 6 7 8 9 10; do
    out=$(repl_procs "$1")
    [ -z "$out" ] && return 0
    sleep 1
  done
  echo "still running: $out"
  return 1
}

# node busy <action> [args...] : the processes of that node action that still run ("BUSY <command line>"), rc 1 if any.
# Used before undoing on a node whose connection broke while the action ran.
node_busy() {
  local action=$1 f a pat=() p hit=0
  shift
  case $action in
    restore) pat=("restoreslave" " $1 ") ;;
    first_copylog) pat=("copylogdb" "$1@$2") ;;
    cubrid|backup) pat=("backupdb" "") ;;
    ha_start|ha_stop|reload|reload_ensure|repl|repl_stop_ensure) pat=("cubrid heartbeat " "") ;;
    server_start|server_ensure|server_stop|server_stop_ensure) pat=("cubrid server " "") ;;
    master_down|master_start) pat=("cub_commdb" "") ;;
    down|ha_start_bg|up_rest|hb_restart) pat=("cubrid " "") ;;
    *) return 0 ;;
  esac
  for f in /proc/[0-9]*/cmdline; do
    # not this call itself (its shell, the ssh session's shell, the pipeline of this loop)
    case ${f%/cmdline} in "/proc/$$"|"/proc/$PPID"|"/proc/$BASHPID") continue ;; esac
    # M18: this account's processes only (another account's CUBRID is not this job's command)
    [ -O "${f%/cmdline}" ] || continue
    a=$( { tr '\0' ' ' < "$f"; } 2>/dev/null ) || continue
    [[ $a == *"${pat[0]}"* ]] || continue
    # the utilities that change something, not someone's status call
    case ${pat[0]} in
      "cubrid heartbeat "|"cubrid server ") [[ $a =~ cubrid\ (heartbeat|server)\ (start|stop|reload|repl|replication) ]] || continue ;;
      "cubrid ") [[ $a =~ cubrid\ (heartbeat|server|service|broker|manager|gateway)\ (start|stop) || $a == *cub_commdb* ]] || continue ;;
    esac
    [ -z "${pat[1]}" ] || [[ $a == *"${pat[1]}"* ]] || continue
    echo "BUSY $a"; hit=1
  done
  [ $hit = 0 ]
}

node_reload() {
  local out rc
  out=$(cubrid heartbeat reload 2>&1 </dev/null)
  rc=$?
  echo "$out"
  [ $rc -eq 0 ] && [[ $out != *fail* ]]
}

node_repl() {   # node repl <start|stop> <node> : success only when the output has no failure line
  local out rc
  # the text checked below ("not listed") is the English message: the utility runs in English (EN)
  out=$(node_detached "${EN[@]}" cubrid heartbeat repl "$1" "$2")
  rc=$?
  echo "$out"
  [ $rc -eq 0 ] && [[ $out != *": fail"* ]] && [[ $out != *"not listed"* ]]
}

node_server_pids() {   # node server_pids <db>... : "<db> <pid> <pid start time>" (none when it does not run)
  local st db pid
  st=$("${EN[@]}" cubrid server status 2>/dev/null </dev/null)
  for db in "$@"; do
    pid=$(printf '%s\n' "$st" | sed -n "s/^ *\(HA-\)\{0,1\}Server $db (.*pid \([0-9]*\)).*/\2/p" | head -1)
    echo "$db ${pid:-none} $(proc_start "${pid:-0}")"
  done
}

# hb_status: heartbeat status as it prints it, then a mark the caller decides by (not the message text, which the
# engine translates): HB_NO_MASTER when no cub_master of this account runs (HA surely does not run; the status then
# says "++ cubrid master is not running." with exit 1), HB_STATUS_TIMEOUT when it did not answer in 30 s (unknown)
node_hb_status() {
  local out rc
  out=$(timeout 30 "${EN[@]}" cubrid heartbeat status 2>&1 </dev/null); rc=$?
  printf '%s\n' "$out"
  [ $rc -eq 124 ] && { echo "HB_STATUS_TIMEOUT"; return $rc; }
  if ! cub_master_running || [[ $out == *"master is not running"* ]]; then echo "HB_NO_MASTER"; fi
  return $rc
}

node_exists() {   # a missing log copy folder of a node in the HA lists now is one HA will make: journaled (M04)
  local p
  for p in "$@"; do
    if [ -e "$p" ]; then echo "EXISTS $p"; else echo "MISSING $p"; is_copy_dir "$p" && journal_add "$p"; fi
  done
  return 0
}
# old_copies check|remove <path>... : the log copy folders an earlier node of a name being added left on this node
# (<copy base>/<db>_<node>, see is_old_copy_path). check: "OLD <path> <folder 0|1> <copy log <db>_lgat 0|1> <processes>"
# and "PROC <path> <pid> <command line>" for each copylogdb or applylogdb that runs on it (-L names the folder or its
# real path). remove: nothing is removed while such a process runs (rc 1); else "REMOVED <path> <files in it>" or
# "NONE <path>". The manual's order: replication stopped (no process), then the folder, then the applied position
old_copy_procs() {   # old_copy_procs <path>: "<pid> <command line>" of the processes that copy into or apply from it
  local f c r a=() i
  r=$(readlink -m "$1")
  for f in /proc/[0-9]*; do
    [ -O "$f" ] || continue
    c=$(tr '\0' ' ' < "$f/cmdline" 2>/dev/null) || continue
    case " $c" in *" copylogdb "*|*" applylogdb "*) ;; *) continue ;; esac
    read -ra a <<< "$c"
    for (( i = 0; i + 1 < ${#a[@]}; i++ )); do
      if [ "${a[$i]}" = -L ] && { [ "${a[$((i + 1))]}" = "$1" ] || [ "$(readlink -m "${a[$((i + 1))]}")" = "$r" ]; }; then
        echo "${f#/proc/} $c"; break
      fi
    done
  done
}
node_old_copies() {
  local op=$1 p pr n lg rc=0
  shift
  for p in "$@"; do
    pr=$(old_copy_procs "$p")
    n=0; [ -n "$pr" ] && n=$(printf '%s\n' "$pr" | wc -l)
    if [ "$op" = check ]; then
      lg=0; [ -f "$p/$(basename "$p" | sed 's/_[^_]*$//')_lgat" ] && lg=1
      echo "OLD $p $([ -d "$p" ] && echo 1 || echo 0) $lg $n"
      [ -n "$pr" ] && printf '%s\n' "$pr" | sed "s|^|PROC $p |"
      continue
    fi
    if [ "$n" -gt 0 ]; then echo "RUNNING $p $(one_line "$pr" | cut -c1-300)"; rc=1; continue; fi
    if [ -e "$p" ] || [ -L "$p" ]; then
      echo "REMOVED $p $(ls -A "$p" 2>/dev/null | tr '\n' ' ' | cut -c1-500)"
      rm -rf -- "$p" || { echo "FAILED $p"; rc=1; }
    else
      echo "NONE $p"
    fi
  done
  return $rc
}
# realpath <path>... : "REAL <path> <real path>" (links resolved; the part that does not exist yet stays as written)
node_realpath() { local p; for p in "$@"; do echo "REAL $p $(readlink -m "$p")"; done; }

# keep_old <db> [<node>...] : move what is there aside; print MOVED/PARENT/CREATED/EMPTY lines. The volume and log
# folders come from this node's databases.txt, the log copy folders are <copy base>/<db>_<node> of the given HA nodes
# only (not every <db>_* name: another database can be called <db>_something)
# (PARENT: a missing parent folder that mkdir -p creates, outermost first)
node_keep_old() {
  local suffix=".ha_add_nodes_$JOB" db=$1 vol log home p d a x paths=() parents
  shift
  vol=$(db_field "$db" 2); log=$(db_field "$db" 4); home=$(copy_base)
  [ -n "$vol" ] && [ -n "$log" ] || { echo "no databases.txt line for $db"; return 1; }
  paths=("$vol")
  [ "$log" = "$vol" ] || paths+=("$log")
  for p in "${paths[@]}"; do
    if [ -d "$p" ] && [ -n "$(ls -A "$p" 2>/dev/null)" ]; then
      mv "$p" "$p$suffix" && echo "MOVED $p" && journal_add "$p" || return 1
    fi
  done
  for x in "$@"; do
    d="$home/${db}_$x"
    [ -d "$d" ] || continue
    mv "$d" "$d$suffix" && echo "MOVED $d" && journal_add "$d" || return 1
  done
  for p in "${paths[@]}"; do
    if [ -d "$p" ]; then echo "EMPTY $p"; journal_add "$p"; continue; fi
    parents=() a=$(dirname "$p")
    while [ ! -e "$a" ] && [ "$a" != / ]; do parents=("$a" "${parents[@]}"); a=$(dirname "$a"); done
    mkdir -p "$p" || return 1
    for a in "${parents[@]}"; do echo "PARENT $a"; done
    echo "CREATED $p"
    journal_add "$p" "${parents[@]}"
  done
}

node_move_back() {   # node move_back <path> <moved path>
  [ -e "$2" ] || { echo "nothing at $2"; return 0; }
  if [ -e "$1" ]; then rm -rf "$1" || return 1; fi
  mv "$2" "$1" && echo "moved back $1"
}

# node clear <created|empty> <path> : what the job wrote into a folder it created (or found empty)
node_clear() {
  case $1 in
    created) rm -rf "$2" ;;
    empty) [ -d "$2" ] || return 0; ( shopt -s dotglob nullglob; rm -rf -- "$2"/* ) ;;
  esac
}

node_remove() { local p; for p in "$@"; do rm -rf "$p"; done; }

# ---- the HA group lock: one line "<host> <uuid> <task> <epoch>" in $CUBRID/tmp/ha_add_nodes/group_lock on every node
# of a job (its own host too), written and read under flock. A job of any manager of the group takes it on all its
# nodes at S1; the node itself does not judge the holder (the job asks the holder's host for its job state)
glock_file() { printf '%s' "$CUBRID/tmp/ha_add_nodes/group_lock"; }
# glock <take|check|free|force> <host> <uuid> <task> [<old uuid>]: GLOCK_OK, GLOCK_FREE, GLOCK_HELD <line>
node_glock() {
  local op=$1 h=$2 u=$3 t=$4 old=${5:-} f cur fd
  f=$(glock_file)
  mkdir -p "${f%/*}" || return 1
  exec {fd}>>"$f" || { echo "GLOCK_ERROR cannot open $f"; return 1; }
  # M10: every write is checked; a lock that cannot be taken, written or emptied is an error, never GLOCK_OK
  flock -x -w 30 "$fd" || { exec {fd}>&-; echo "GLOCK_ERROR cannot lock $f within 30 s"; return 1; }
  cur=$(head -1 "$f" 2>/dev/null)
  local rc=0
  case $op in
    take|check)
      if [ -z "$cur" ] || [ "$(set -- $cur; echo "${2:-}")" = "$u" ]; then
        if [ "$op" = take ] && ! printf '%s %s %s %s\n' "$h" "$u" "$t" "$(date +%s)" > "$f" 2>/dev/null; then echo "GLOCK_ERROR cannot write $f"; rc=1
        else echo GLOCK_OK
        fi
      else echo "GLOCK_HELD $cur"
      fi ;;
    free)
      if [ "$(set -- $cur; echo "${2:-}")" = "$u" ]; then
        if : > "$f" 2>/dev/null; then echo GLOCK_FREE; else echo "GLOCK_ERROR cannot empty $f"; rc=1; fi
      elif [ -z "$cur" ]; then echo GLOCK_FREE; else echo "GLOCK_HELD $cur"; fi ;;
    force)   # a stale lock of <old uuid> (its job ended; the user confirmed): taken over only if it is still that one
      if [ -z "$cur" ] || [ "$(set -- $cur; echo "${2:-}")" = "$old" ] || [ "$(set -- $cur; echo "${2:-}")" = "$u" ]; then
        if printf '%s %s %s %s\n' "$h" "$u" "$t" "$(date +%s)" > "$f" 2>/dev/null; then echo GLOCK_OK; else echo "GLOCK_ERROR cannot write $f"; rc=1; fi
      else echo "GLOCK_HELD $cur"
      fi ;;
  esac
  exec {fd}>&-
  return $rc
  return 0
}
# job_state <uuid>: the state of a job of this host's manager, for another job that found its group lock:
# STATUS= ACTION= ERROR= TASK= ALIVE=yes|no HELD=yes|no (HELD: it keeps the lock until it is rolled back)
node_job_state() {
  local d="$CUBRID/tmp/ha_add_nodes/$1" st act err task pid ps lh alive=no held=no
  if [ ! -f "$d/job" ]; then printf 'STATUS=missing\nALIVE=no\nHELD=no\n'; return 0; fi
  st=$(sed -n 's/^status=//p' "$d/job"); act=$(sed -n 's/^action=//p' "$d/job"); err=$(sed -n 's/^error=//p' "$d/job")
  task=$(sed -n 's/^task=//p' "$d/job"); pid=$(sed -n 's/^pid=//p' "$d/job"); ps=$(sed -n 's/^pid_start=//p' "$d/job")
  lh=$(sed -n 's/^lock_held=//p' "$d/job")
  [ -n "$pid" ] && [ -n "$ps" ] && [ "$(proc_start "$pid")" = "$ps" ] && alive=yes
  # died after deciding its end (ending, written before it let go of the locks): that end, else interrupted
  if [ "$st" = running ] && [ $alive = no ]; then st=$(sed -n 's/^ending=//p' "$d/job"); st=${st:-interrupted}; fi
  if [ $alive = yes ] || [ "$lh" = yes ] || [ "$st" = rollback_blocked ] || { [ "$st" = interrupted ] && [ "$act" != plan ] && [ "$act" != cleanup ]; }; then held=yes; fi
  printf 'STATUS=%s\nACTION=%s\nERROR=%s\nTASK=%s\nALIVE=%s\nHELD=%s\n' "${st:-unknown}" "$act" "$err" "$task" "$alive" "$held"
}
# apply_rows <db> <copy folder>...: is there an applied position (db_ha_apply_info) for that log copy path in this
# node's database? applyinfo -a reads it as DBA without a password (AU_DISABLE_PASSWORDS), with or without the
# folder: "ROW <path> <path of the row>", "NOROW <path>" ("Can't generate the applied info ..."), or "UNKNOWN <path> <first line>".
# "NOHA <path>": ha_mode is not on for <db> here (a single server becoming the master): no applylogdb keeps a position
# then, and applyinfo -a refuses such a server ("not configured for HA"), so it is not asked. Judged by this node's
# cubrid.conf, which applyinfo itself reads for that refusal, not by the message (written in the server's language)
node_apply_rows() {
  local db=$1 p q out c st cs hm
  shift
  hm=$(conf_get "$CUBRID/conf/cubrid.conf" "[@$db]" ha_mode)
  [ -n "$hm" ] || hm=$(conf_get "$CUBRID/conf/cubrid.conf" "[common]" ha_mode)
  case ${hm,,} in
    ""|off|no) for p in "$@"; do echo "NOHA $p"; done; return 0 ;;
  esac
  for p in "$@"; do
    # the row keeps the real path of the copy folder (applylogdb). applyinfo resolves the given path only when the
    # folder still exists (log_applier.c), so a removed folder under a symbolic link is asked for by both forms
    q=$(readlink -m "$p"); st="" cs=("$q")
    [ "$q" = "$p" ] || cs+=("$p")
    for c in "${cs[@]}"; do
      out=$(timeout 40 "${EN[@]}" cubrid applyinfo -L "$c" -a "$db" 2>&1 </dev/null)
      if printf '%s\n' "$out" | sed -n '/\*\*\* Applied Info/,/\*\*\* Copied/p' | grep -q '^Insert count'; then st="ROW $p $c"; break
      elif [[ $out == *"Can't generate the applied info"* ]]; then st=${st:-"NOROW $p"}
      else st="UNKNOWN $p $(printf '%s\n' "$out" | grep -v '^[[:space:]]*$' | head -1 | cut -c1-200)"; break
      fi
    done
    echo "$st"
  done
  return 0
}

node_restore() {   # restore <db> <backup dir> <master> <source state>
  # -u: the volumes go where this node's databases.txt says, not where they were on the master
  local log
  log=$(db_field "$1" 4)
  cp -f "$2/${1}_bkvinf" "$log/" || return 1
  cubrid restoreslave -s "$4" -m "$3" -u -B "$2" "$1" 2>&1 </dev/null
}

node_first_copylog() {   # first_copylog <db> <master> : into <copy base>/<db>_<master>
  local dir
  dir="$(copy_base)/${1}_$2"
  mkdir -p "$dir" || return 1
  echo "DIR $dir"
  "${EN[@]}" cub_admin copylogdb -L "$dir" -m async --start-page-id=-1 "$1@$2" 2>&1 </dev/null
}

node_backup() {   # backup <db> <dir> : online full backup (on the backup source)
  mkdir -p "$2" && chmod 700 "$2" || return 1
  cubrid backupdb -C -D "$2" -o "$2/backup.out" --no-check "$1@localhost" 2>&1 </dev/null
}

# recv <file> <size> <sha256> [--append] : the rest of stdin into <file>.part; when the size and sha256 match, the
# part file becomes <file>. recv_size <file> : bytes already in <file>.part (to continue after a broken transfer)
node_recv() {
  local f=$1 size=$2 sum=$3 got
  # the master's database backup: readable by this account only (folders 0700, files 0600)
  umask 077
  mkdir -p "${f%/*}" || return 1
  # folders made earlier (the transfer test, an earlier part) may have the account's default mode
  chmod 700 "${f%/*}" "${f%/*/*}" 2>/dev/null
  if [ "${4:-}" = --append ]; then cat >> "$f.part" || return 1; else cat > "$f.part" || return 1; fi
  got=$(wc -c < "$f.part" | tr -d ' ')
  [ "$got" = "$size" ] || { echo "SIZE $got"; return 1; }
  [ "$(sha256sum "$f.part" | cut -d' ' -f1)" = "$sum" ] || { echo "sha256 differs"; rm -f "$f.part"; return 1; }
  mv -f "$f.part" "$f" && echo "OK $f"
}
node_recv_size() { local n; n=$(wc -c < "$1.part" 2>/dev/null | tr -d ' '); echo "SIZE ${n:-0}"; }

node_version() {
  echo "SCRIPT_VERSION=$SCRIPT_VERSION"
  echo "CUBRID_VERSION=$("$CUBRID/bin/cubrid_rel" 2>/dev/null </dev/null | grep -m1 CUBRID | sed -n 's/.*(\([0-9][0-9.]*\)[-)].*/\1/p')"
  echo "CUBRID=$CUBRID"
  echo "SELF_SHA256=$(sha256sum "$HERE_FILE" | cut -d' ' -f1)"
  echo "ME=$(id -un)"
  echo "ME_UID=$(id -u)"
  # the owner's primary group and whether anyone else is in it (group write is allowed only for a group of one)
  local o on g p
  o=$(stat -c %u "$HERE_FILE"); on=$(getent passwd "$o" | cut -d: -f1); g=$(getent passwd "$o" | cut -d: -f4)
  echo "OWNER_GID=$g"
  echo "GROUP_OTHERS=$( { getent group "$g" | cut -d: -f4 | tr ',' '\n' | grep -vx "$on"; getent passwd | awk -F: -v g="$g" -v o="$o" '$4 == g && $3 != o { print $1 }'; } | sed '/^$/d' | sort -u | tr '\n' ' ')"
  # the file and every folder up to / (real paths: HERE_FILE is resolved)
  p=$HERE_FILE
  while :; do
    echo "PERM $(stat -c '%u %g %a' "$p" 2>/dev/null) $p"
    [ "$p" = / ] && break
    p=$(dirname "$p")
  done
}


# --------------------------------------------------------------------------- what a call may touch

# Every call names its job (--job <uuid>); the paths a call may change are this job's marked paths, the setting files,
# and the paths of the HA databases that this node computes itself from its databases.txt and cubrid_ha.conf.
CONF_FILES=()
set_conf_files() { CONF_FILES=("$CUBRID/conf/cubrid.conf" "$CUBRID/conf/cubrid_ha.conf" "$CUBRID_DATABASES/databases.txt" "$CUBRID/conf/cubrid_hosts.conf"); }
is_conf() { local f; for f in "${CONF_FILES[@]}"; do [ "$1" = "$f" ] && return 0; done; return 1; }
tag_ok() { [[ $1 =~ ^${JOB}\.[0-9]+$ ]]; }
db_field() { awk -v db="$1" -v n="$2" '{ t=$0; sub(/^[ \t]+/, "", t); split(t, g, /[ \t]+/) } t !~ /^#/ && g[1] == db { print g[n]; exit }' "$CUBRID_DATABASES/databases.txt" 2>/dev/null; }
copy_base() {
  local b
  b=$(awk -F= '/^[ \t]*ha_copy_log_base[ \t]*=/ { v = $2 } END { gsub(/[ \t]/, "", v); print v }' "$CUBRID/conf/cubrid_ha.conf" 2>/dev/null)
  printf '%s' "${b:-$CUBRID_DATABASES}"
}
ha_dbs() { awk -F= '/^[ \t]*ha_db_list[ \t]*=/ { v = $2 } END { gsub(/[ \t]/, "", v); gsub(/,/, " ", v); print v }' "$CUBRID/conf/cubrid_ha.conf" 2>/dev/null; }
is_ha_db() { [[ " $(ha_dbs) " == *" $1 "* ]] && [ -n "$(db_field "$1" 2)" ]; }
d_paths() { local db; for db in $(ha_dbs); do db_field "$db" 2; db_field "$db" 4; done; }
is_d_path() { local p; for p in $(d_paths); do [ "$1" = "$p" ] && return 0; done; return 1; }
# M04: the folders this node made, moved or saw missing for this job (restore, keep_old, the log copy folders HA is about
# to make). Their undo stays allowed after the setting files were put back (a second rollback): the checks above read
# the files as they are now
journal_file() { printf '%s/tmp/ha_add_nodes_paths.%s' "$CUBRID" "$JOB"; }
journal_add() { local p; for p in "$@"; do valid_path "$p" && ! in_journal "$p" && printf '%s\n' "$p" >> "$(journal_file)"; done; return 0; }
in_journal() { [ -f "$(journal_file)" ] && grep -qxF "$1" "$(journal_file)"; }
holds_d_path() { local p; for p in $(d_paths); do [[ $p == "$1"/* ]] && return 0; done; return 1; }
under_backup() { [[ $1 == */ha_add_nodes_backup/$JOB || $1 == */ha_add_nodes_backup/$JOB/* || $1 == */ha_add_nodes_backup/$JOB.preflight || $1 == */ha_add_nodes_backup/$JOB.preflight/* ]]; }
is_marked() { [[ $1 == *".ha_add_nodes_$JOB" ]]; }
is_copy_dir() {   # <copy base>/<HA database>_<node of ha_node_list or ha_replica_list>
  local b n db x
  b=$(copy_base); [[ $1 == "$b"/* ]] || return 1
  n=${1#"$b"/}; [[ $n == */* ]] && return 1
  for db in $(ha_dbs); do
    for x in $(awk -F= '/^[ \t]*ha_(node|replica)_list[ \t]*=/ { v = $2; sub(/^[^@]*@/, "", v); gsub(/[ \t]/, "", v); gsub(/:/, " ", v); print v }' "$CUBRID/conf/cubrid_ha.conf" 2>/dev/null); do
      [ "$n" = "${db}_$x" ] && return 0
    done
  done
  return 1
}
# <copy base>/<db>_<node>: directly under this node's copy base, <db> a database of this node's databases.txt and <node>
# a host name. An earlier node of that name may no longer be in the HA lists, so is_copy_dir does not cover it
is_old_copy_path() {
  local b n db
  b=$(copy_base); [[ $1 == "$b"/* ]] || return 1
  n=${1#"$b"/}; [[ $n == */* || $n != *_* ]] && return 1
  db=${n%_*}
  valid_name "${n##*_}" && valid_name "$db" && [ -n "$(db_field "$db" 2)" ]
}
paths_ok() { local p; for p in "$@"; do valid_path "$p" || return 1; done; }
names_ok() { local n; for n in "$@"; do valid_name "$n" || return 1; done; }
entries_ok() {   # <section> <key> <value> ...
  while [ $# -ge 3 ]; do
    [[ $1 == "[common]" || ( $1 =~ ^\[@[A-Za-z0-9][A-Za-z0-9._-]*\]$ ) || ( $1 == "[service]" && $2 == service ) ]] || return 1
    [[ $2 =~ ^[a-z_]+$ ]] || return 1
    [[ $3 =~ ^[A-Za-z0-9@:,._/-]*$ ]] || return 1
    shift 3
  done
  [ $# -eq 0 ]
}
# allowed <action> <args...> : 0 when this call may run
allowed() {
  local a=$1 p
  shift
  case $a in
    version|info|hb_status) return 0 ;;
    resolve|mode|server_pids|server_start|server_ensure|server_stop|server_stop_ensure) names_ok "$@" ;;
    free|writable|exists|realpath) paths_ok "$@" ;;
    master_down|master_start|ha_start|ha_stop|reload|reload_ensure) [ $# -eq 0 ] ;;
    down) names_ok "$@" ;;
    ha_start_bg|ha_start_result) [ $# -eq 1 ] && tag_ok "$1" ;;
    up_rest) [[ ${1:-} =~ ^[01]$ && ${2:-} =~ ^[01]$ && ${3:-} =~ ^[01]$ ]] && { shift 3; names_ok "$@"; } ;;
    repl) [[ $1 == start || $1 == stop ]] && names_ok "$2" && [ $# -eq 2 ] ;;
    repl_stop_ensure) [ $# -eq 1 ] && names_ok "$1" ;;
    repl_info) [ $# -eq 3 ] && names_ok "$1" "$2" && paths_ok "$3" ;;
    repl_scan) [ $# -eq 4 ] && names_ok "$1" && paths_ok "$2" && [[ $3 =~ ^[0-9]{1,15}$ && $4 =~ ^[0-9]{1,15}$ ]] ;;
    apply_probe) names_ok "$@" ;;
    apply_mark|hb_restart) [ $# -eq 0 ] ;;
    busy) [[ $1 =~ ^[a-z_]+$ ]] ;;
    conf_edit) [[ $1 == "$CUBRID/conf/cubrid.conf" || $1 == "$CUBRID/conf/cubrid_ha.conf" ]] && tag_ok "$2" && { shift 2; entries_ok "$@"; } ;;
    dbtxt_put) tag_ok "$1" && names_ok "$2" && paths_ok "$3" "$5" && [[ $4 =~ ^[A-Za-z0-9._:-]+$ ]] && { [ -z "${6:-}" ] || { [[ $6 == file:* ]] && valid_path "${6#file:}"; }; } ;;
    dbtxt_add_hosts) tag_ok "$1" && [[ $2 =~ ^[A-Za-z0-9._,-]+$ ]] && { shift 2; names_ok "$@"; } ;;
    undo_file) is_conf "$1" && tag_ok "$2" && { [ $# -eq 2 ] || { [ $# -eq 3 ] && tag_ok "$3"; }; } ;;
    port_listen) [ $# -eq 4 ] && tag_ok "$1" && [[ $2 == - || $2 =~ ^[0-9]{1,5}$ ]] && [[ $3 =~ ^[0-9]{1,5}$ && $4 =~ ^[0-9]{1,3}$ ]] ;;
    port_listen_end) [ $# -eq 1 ] && tag_ok "$1" ;;
    port_probe) [ $# -eq 4 ] && valid_name "$1" && [[ $2 == - || $2 =~ ^[0-9]{1,5}$ ]] && [[ $3 == - || $3 =~ ^[0-9]{1,5}$ ]] && [[ $4 =~ ^[A-Za-z0-9._-]{1,128}$ ]] ;;
    sa_utils) names_ok "$@" ;;
    sha_files) [ $# -ge 1 ] && { for p in "$@"; do is_conf "$p" || return 1; done; } ;;
    undo_sha) [ $# -ge 2 ] && [ $(( $# % 2 )) -eq 0 ] && while [ $# -ge 2 ]; do is_conf "$1" && tag_ok "$2" || return 1; shift 2; done ;;
    drop_backups) tag_ok "$1" && { shift; for p in "$@"; do is_conf "$p" || return 1; done; } ;;
    mkdir) for p in "$@"; do valid_path "$p" && { under_backup "$p" || [ "$p" = "$(copy_base)" ]; } || return 1; done ;;
    recv|recv_size) valid_path "$1" && under_backup "$1" ;;
    remove) for p in "$@"; do valid_path "$p" && { under_backup "$p" || is_marked "$p" || is_copy_dir "$p" || in_journal "$p"; } || return 1; done ;;
    apply_rows) [ $# -ge 2 ] && valid_name "$1" || return 1; shift; for p in "$@"; do valid_path "$p" || return 1; done ;;
    old_copies) [[ $1 == check || $1 == remove ]] && [ $# -ge 2 ] || return 1; shift; for p in "$@"; do valid_path "$p" && is_old_copy_path "$p" || return 1; done ;;
    glock) case $1 in take|check|free|force) ;; *) return 1 ;; esac
      valid_name "$2" && [[ $3 =~ ^[0-9a-f]{8,64}$ ]] && [[ $4 =~ ^ha_(add_nodes|apply_config)$ ]] || return 1
      [ $# -le 4 ] || [[ $5 =~ ^[0-9a-f]{8,64}$ ]] ;;
    job_state) [ $# -eq 1 ] && [[ $1 =~ ^[0-9a-f]{8,64}$ ]] ;;
    clear) [[ $1 == created || $1 == empty ]] && valid_path "$2" && { is_d_path "$2" || in_journal "$2"; } ;;
    move_back) valid_path "$1" && [ "$2" = "$1.ha_add_nodes_$JOB" ] && { is_d_path "$1" || is_copy_dir "$1" || in_journal "$1"; } ;;
    rmdir_empty) valid_path "$1" && { under_backup "$1" || [[ $1 == */ha_add_nodes_backup ]] || [ "$1" = "$(copy_base)" ] || is_d_path "$1" || holds_d_path "$1" || in_journal "$1"; } ;;
    keep_old) is_ha_db "$1" && { shift; names_ok "$@"; } ;;
    restore) is_ha_db "$1" && valid_path "$2" && under_backup "$2" && names_ok "$3" && [[ $4 == master || $4 == slave || $4 == replica ]] ;;
    first_copylog) is_ha_db "$1" && names_ok "$2" ;;
    archive_info|used_bytes|getent_ips) names_ok "$@" ;;
    hosts_write) tag_ok "$1" && { [ "$2" = - ] || valid_name "$2"; } && { shift 2; for p in "$@"; do valid_name "${p%%=*}" && [[ ${p#*=} =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1; done; } ;;
    backup) names_ok "$1" && [ -n "$(db_field "$1" 2)" ] && valid_path "$2" && under_backup "$2" ;;
    *) return 1 ;;
  esac
}

node_dispatch() {
  local action=$1
  shift
  case $action in
    info) node_info ;;
    resolve) node_resolve "$@" ;;
    free) node_free_bytes "$@" ;;
    writable) node_writable "$@" ;;
    realpath) node_realpath "$@" ;;
    mode) node_mode "$@" ;;
    repl_info) node_repl_info "$@" ;;
    repl_scan) node_repl_scan "$@" ;;
    apply_probe) node_apply_probe "$@" ;;
    apply_mark) node_apply_mark ;;
    hb_restart) node_hb_restart ;;
    conf_edit) node_conf_edit "$@" ;;
    dbtxt_put) node_dbtxt_put "$@" ;;
    dbtxt_add_hosts) node_dbtxt_add_hosts "$@" ;;
    undo_file) node_undo_file "$@" ;;
    sha_files) node_sha_files "$@" ;;
    sa_utils) node_sa_utils "$@" ;;
    port_listen) node_port_listen "$@" ;;
    port_listen_end) node_port_listen_end "$@" ;;
    port_probe) node_port_probe "$@" ;;
    undo_sha) node_undo_sha "$@" ;;
    drop_backups) node_drop_backups "$@" ;;
    server_start) node_server_start "$@" ;;
    server_ensure) node_server_ensure "$@" ;;
    server_stop) node_server_stop "$@" ;;
    master_down) node_master_down ;;
    master_start) node_master_start ;;
    ha_start) node_ha_start ;;
    ha_stop) node_ha_stop ;;
    down) node_down "$@" ;;
    ha_start_bg) node_ha_start_bg "$@" ;;
    ha_start_result) node_ha_start_result "$@" ;;
    up_rest) node_up_rest "$@" ;;
    reload) node_reload ;;
    reload_ensure) node_reload_ensure ;;
    busy) node_busy "$@" ;;
    server_stop_ensure) node_server_stop_ensure "$@" ;;
    repl_stop_ensure) node_repl_stop_ensure "$@" ;;
    repl) node_repl "$@" ;;
    hb_status) node_hb_status ;;
    server_pids) node_server_pids "$@" ;;
    exists) node_exists "$@" ;;
    keep_old) node_keep_old "$@" ;;
    move_back) node_move_back "$@" ;;
    clear) node_clear "$@" ;;
    remove) node_remove "$@" ;;
    apply_rows) node_apply_rows "$@" ;;
    old_copies) node_old_copies "$@" ;;
    glock) node_glock "$@" ;;
    job_state) node_job_state "$@" ;;
    rmdir_empty) rmdir "$1" 2>/dev/null; true ;;
    mkdir) mkdir -p "$@" ;;
    restore) node_restore "$@" ;;
    backup) node_backup "$@" ;;
    recv_size) node_recv_size "$@" ;;
    version) node_version ;;
    first_copylog) node_first_copylog "$@" ;;
    archive_info) node_archive_info "$@" ;;
    used_bytes) node_used_bytes "$@" ;;
    getent_ips) node_getent_ips "$@" ;;
    hosts_write) node_hosts_write "$@" ;;
    *) echo "unknown node action $action"; false ;;
  esac
}

# --------------------------------------------------------------------------- entry

# The command line is only this file's path (it can be put in a ForceCommand or an allow list). The call comes on
# stdin: a line with the number of arguments, then the arguments each ended by a NUL ("--job" <uuid> <action>
# <args...>). For recv the file content follows.
node_main() {
  local n i a args=() action rc
  IFS= read -r n || { echo "@@BEGIN"; echo "no call on stdin"; echo "@@END 2"; return 2; }
  [[ $n =~ ^[0-9]{1,3}$ ]] && [ "$n" -ge 3 ] || { echo "@@BEGIN"; echo "bad call"; echo "@@END 2"; return 2; }
  for ((i = 0; i < n; i++)); do IFS= read -r -d '' a || break; args+=("$a"); done
  [ ${#args[@]} -eq "$n" ] && [ "${args[0]}" = --job ] && [[ ${args[1]} =~ ^[0-9a-f]{1,64}$ ]] \
    || { echo "@@BEGIN"; echo "bad call"; echo "@@END 2"; return 2; }
  JOB=${args[1]} action=${args[2]}
  args=("${args[@]:3}")
  echo "@@BEGIN"
  node_env_bootstrap || { echo "@@END 3"; return 3; }
  set_conf_files
  if ! allowed "$action" "${args[@]}"; then echo "not allowed: $action $(one_line "${args[*]}" | cut -c1-300)"; echo "@@END 4"; return 4; fi
  set -- "${args[@]}"
  case $action in
    recv) node_recv "$@" ;;
    *) node_dispatch "$action" "$@" </dev/null ;;
  esac
  rc=$?
  echo "@@END $rc"
  return $rc
}

node_main
exit $?
}
