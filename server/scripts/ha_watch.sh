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
# ha_watch.sh - runs ha_add_nodes.sh (already open on fd 3, hashed by the manager) and, however it ends, closes the
# job's ssh connections (one ControlMaster per node) and removes their socket folder.
#   ha_watch.sh --ssh-config <file> --cp-dir <folder> -- <ha_add_nodes.sh arguments...>
# A cancel goes to the script's pid (job file), not to this shell.

# the manager runs this file from fd 4 (the descriptor it hashed): not passed on
exec 4<&- 2>/dev/null

# mark_interrupted <script arguments>: the script ended without its last state (killed): the job file says so, with
# the error and what to do, instead of status=running (the lock stays held until the job is rolled back)
mark_interrupted() {
  local a prev="" jd="" f st step name at tail act
  for a in "$@"; do [ "$prev" = --job-dir ] && jd=$a; prev=$a; done
  f="$jd/job"
  [ -n "$jd" ] && [ -f "$f" ] || return 0
  st=$(sed -n 's/^status=//p' "$f" | head -1)
  [ "$st" = running ] || return 0
  # it had decided its end (ending) and let go of the locks, then died before writing it: that end
  st=$(sed -n 's/^ending=//p' "$f" | head -1)
  if [ -n "$st" ]; then
    awk -v now="$(date +%s)" -v st="$st" '
      /^(status|phase|detail)=/ { next }
      /^ended_at=/ { e = 1 }
      { print }
      END { print "status=" st; print "phase=done"; print "detail="; if (!e) print "ended_at=" now }' "$f" > "$f.tmp.watch" && mv -f "$f.tmp.watch" "$f"
    echo "ha_watch.sh: the script ended before writing its last state ($st): job marked $st" >> "$jd/log"
    return 0
  fi
  # where it stopped, as status shows it: a rollback from the job file (the undo in hand); a run or plan from the step
  # table: the running step (else the first failed one), else the next pending one, else after the last one
  if [ "$(sed -n 's/^phase=//p' "$f" | head -1)" = rollback ]; then
    step=$(sed -n 's/^step_no=//p' "$f" | head -1)
    name=$(sed -n 's/^step_name=//p' "$f" | head -1)
    at=${step:+step $step${name:+ ($name)}}
    at="during the rollback${at:+, $at}"
  else
    at=$( [ -s "$jd/steps" ] && awk -F'\t' '
      { s = $2; if ($4 != "") s = s " " $4; if ($5 != "") s = s " " $5; r = "step " $1 " (" s ")" }
      $6 == "running" { run = r } $6 == "failed" && fail == "" { fail = r } $6 == "pending" && pend == "" { pend = r }
      { last = r }
      END { if (run != "") print "during " run; else if (fail != "") print "during " fail
            else if (pend != "") print "before " pend; else if (last != "") print "after " last }' "$jd/steps")
    if [ -z "$at" ]; then   # a job file from before the step table was the record
      step=$(sed -n 's/^step_no=//p' "$f" | head -1)
      name=$(sed -n 's/^step_name=//p' "$f" | head -1)
      at=${step:+during step $step${name:+ ($name)}}
    fi
    at=${at:-before its first step}
  fi
  # a plan changes nothing; a cleanup only removes the old database folders the job kept aside
  case $(sed -n 's/^action=//p' "$f" | head -1) in
    plan) tail="a plan changes nothing on the nodes" act="Run the plan again" ;;
    cleanup) tail="a cleanup only removes the old database folders the job kept aside, some may be gone already" act="Run the cleanup again: it removes the kept folders that are left" ;;
    *) tail="what it changed so far stays until it is rolled back"
       act="Roll the job back (action rollback): it undoes what was done, after checking that the command the job had in flight no longer runs on its node" ;;
  esac
  awk -v now="$(date +%s)" -v at="$at" -v tail="$tail" -v act="$act" '
    /^(status|phase|error|message|error_action|ended_at|detail)=/ { next }
    { print }
    END {
      print "status=interrupted"; print "phase=done"; print "error=interrupted"; print "ended_at=" now; print "detail="
      print "message=the job stopped without finishing (killed) " at "; " tail
      print "error_action=" act
    }' "$f" > "$f.tmp.watch" 2>/dev/null && mv -f "$f.tmp.watch" "$f" && {
    echo "ha_watch.sh: the script ended without its last state: job marked interrupted" >> "$jd/log"; return 0; }
  rm -f "$f.tmp.watch" 2>/dev/null
  echo "ha_watch.sh: the script ended without its last state, and the job file could not be marked (its folder cannot be written)" >> "$jd/log"
  return 0
}

main() {
  local cfg="" cp="" pid h
  while [ $# -gt 0 ]; do
    case $1 in
      --ssh-config) cfg=$2; shift 2 ;;
      --cp-dir) cp=$2; shift 2 ;;
      --) shift; break ;;
      *) echo "ha_watch.sh: unknown argument $1" >&2; return 2 ;;
    esac
  done
  [ -f "$cfg" ] && [ -n "$cp" ] || { echo "ha_watch.sh: --ssh-config and --cp-dir are required" >&2; return 2; }
  # A handler that does nothing, not an ignored signal: a signal ignored here would stay ignored in the script,
  # and bash cannot trap a signal that was ignored when it started (the cancel would do nothing).
  trap ':' TERM INT HUP
  bash /dev/fd/3 "$@" &
  pid=$!
  # 5: the dba passwords' pipe of a run (read by the script only)
  exec 3<&- 5<&-
  # the handler makes wait return early: wait again until the script is gone
  while kill -0 "$pid" 2>/dev/null; do wait "$pid"; done
  mark_interrupted "$@"
  # the node blocks only (not patterns such as the common "Host *")
  for h in $(awk '$1 == "Host" { for (i = 2; i <= NF; i++) if ($i !~ /[*?!]/) print $i }' "$cfg"); do
    timeout 10 ssh -F "$cfg" -O exit "$h" </dev/null >/dev/null 2>&1
  done
  case $cp in */hs?*) rm -rf -- "$cp" ;; esac
  return 0
}
main "$@"
exit $?
