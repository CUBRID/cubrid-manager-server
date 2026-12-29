#! /usr/bin/env python3
#
# Copyright 2008 Search Solution Corporation
# Copyright 2016 CUBRID Corporation
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
#

import atexit
import datetime
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from getpass import getpass

import fake_smtp

CONFIG_FILE = "test_tasks.conf"

TEST_CASE_ROOT = "task_test_case/"
DEFAULT_TEST_SET = "task_status_check.txt"
TEST_CONFIG_DIR = "task_test_config/"

KNOWN_VERSIONS = ("10_2", "11_0", "11_2", "11_3", "11_4", "11_5")
DEFAULT_VERSION = "11_5"
# Where start_kill_targets() records the processes it spawned, so that a run
# killed before clean_env() can be cleaned up by the next one.
HELPER_PID_FILE = "log/helper_pids"

# Every database the task list creates. They are removed before and after a run
TEST_DBS = ("alatestdb", "compactdbtest", "destinationdb", "anotherdb",
            "copydb", "destinationdb1", "renameadvdb", "renamedadvdb",
            "optionaldb", "cancelsrcdb", "cancelnewdb", "canceldestdb")

# Sets that drive an instance this host does not own. Everything the suite does
# around the task list -- reset_leftovers(), the "cubrid service" bounce in
# restart_services(), the files build_env() drops under $CUBRID, and the
# clean_env()/stop_services() pair that undoes them -- acts on the machine the
# suite runs on, never on the one the requests go to. For the HA set that work
# is at best useless and at worst destructive: run on the HA node itself, the
# "cubrid service stop" would tear down the very heartbeat the set exercises.
# These sets therefore take the server as they find it and leave it that way.
NO_LOCAL_ENV_SETS = ("task_ha_result_check",)


def resolve_test_set(listarg):
    """Return (list path, case directory, report base name) for a test set.

    The set is named by its list file. A bare name is looked up under
    task_test_case/, so both "task_result_check.txt" and
    "task_test_case/task_result_check.txt" work.
    """
    listpath = listarg
    if not os.path.dirname(listpath):
        listpath = os.path.join(TEST_CASE_ROOT.rstrip("/"), listpath)
    base = os.path.basename(listpath)
    if base.endswith(".txt"):
        base = base[:-4]
    return listpath, os.path.join(os.path.dirname(listpath), base), base


def case_path(name):
    return os.path.join(CASE_DIR, name)


def normalize_version(value):
    """Accept "11.4" or "11_4" and return the directory form, "11_4"."""
    text = value.strip().replace(".", "_")
    if not re.match(r"^\d+_\d+$", text):
        return None
    return text


def answer_dir():
    return os.path.join(CASE_DIR, VERSION)


def answer_base(slot):
    """Path of the baseline pair for one case occurrence, minus the suffix."""
    return os.path.join(answer_dir(), slot)


def parse_list_line(line):
    """Split a scenario line into (case name, expected status, status only,
    synchronous only).

    A line is either

        <case>              compared against <case>.answer by --file-check
        <case>,<status>      checked by its status field only
        <case>,sync          must succeed without being turned into an async job

    The comma form is what marks a case as status only: negative cases
    (`userverify_fail,failure`) and cases whose response cannot have a stable
    baseline (`loadaccesslog,success`). Those never get an .answer, and
    --file-check judges them by the status they declare.

    `,sync` is a status only case expecting success whose response must come
    back synchronously: no `uuid`, no `job-status`. It is how a case checks
    that "async":"yes" is ignored by a task that does not support it.
    """
    name, comma, expected = line.partition(",")
    expected = expected.strip()
    must_be_sync = (expected == "sync")
    if must_be_sync:
        expected = "success"
    return name.strip(), (expected or "success"), bool(comma), must_be_sync


# Values that differ on every run even when the server behaves identically:
# process ids, elapsed times, cpu/memory samples, free space and the sizes of
# log files the run itself writes to. --file-check replaces them so that the
# comparison is about the shape and the stable content of the response.
VOLATILE_KEYS = frozenset((
    "pid", "as_pid", "as_psize", "as_lat",
    "time", "tran_time", "tranindex",
    "cpu_kernel", "cpu_user", "cpu_idle", "cpu_iowait",
    "mem_physical", "mem_virtual", "mem_phy_free",
    "free_size", "freespace", "size", "total",
    "token", "CMS_VER", "CUBRIDVER", "dbsize", "used_size",
    "BROKERVER", "date", "freepage", "usedpage", "reserved_size",
    "file_table_size", "file_count", "totalnum", "total_size",
    # job id of an async (or timed out) request, new on every run
    "uuid",
    # lockdb: memory of the object lock table, the allocated entries and
    # resources times their struct sizes. It grows with the locks the run has
    # held so far and changes with the engine build.
    "sizelock",
))

# getenv: osinfo_detail is the OS of the host of the server, from its
# os-release file: /etc/os-release, or /usr/lib/os-release if that does not
# exist (os-release(5)). A set that sets up its server locally runs on that host, so the value
# read here is the one the server must answer and it is compared as
# "$OSINFO_DETAIL", like $HOSTNAME. For any other set it stays None and the
# value is masked as <volatile>.
# Inputs a host file cannot give (escapes, unterminated quotes, invalid UTF-8,
# truncation, over-long lines, the /usr/lib fallback) are checked by the unit
# test unit/test_os_release.
OS_RELEASE_FILES = ("/etc/os-release", "/usr/lib/os-release")
OSINFO_DETAIL = None

# Lists the server builds from readdir(), whose order depends on the file
# system rather than on the server: the name of the list, the field that orders
# it, and which items to order. getlogfileinfo answers "logfile" in a different
# order on every run, and dbspace/dbspaceinfo append the log volumes they find
# in the database directory to "spaceinfo" after the volumes spacedb lists in
# volid order. Only those log items are ordered; the rest keep their place.
UNORDERED_LISTS = {
    "logfile": ("path", None),
    "spaceinfo": ("spacename", {"type": ("Active_log", "Archive_log")}),
    # classinfo lists the classes in the order the engine finds them in the
    # catalog heap. That order moves when a catalog record grows or shrinks
    # (an engine change adding a column to a system class), not with CMS.
    "class": ("classname", None),
    # userinfo lists the users in the order of the db_user heap, where a user
    # created by a test may take the slot of one dropped before.
    "user": ("@name", None),
}


def sort_unordered(items, field, only):
    """Order the items of a list that "only" selects by "field", in place.

    The selected items are put back into the slots they came from, so the
    position of every other item is still compared as the server sent it.
    """
    def selected(item):
        if only is None:
            return True
        return isinstance(item, dict) and all(item.get(k) in v
                                              for k, v in only.items())

    slots = [i for i, item in enumerate(items) if selected(item)]
    ordered = sorted((items[i] for i in slots),
                     key=lambda item: str(item.get(field, ""))
                     if isinstance(item, dict) else str(item))
    for i, item in zip(slots, ordered):
        items[i] = item


# Timestamps and temporary file names are embedded in longer strings, so they
# are masked by shape rather than by key.
VOLATILE_PATTERNS = (
    # Temporary files the server names with a counter and a clock, e.g.
    # "$CUBRID/tmp/log_run_res_142_1787268395_295". Masked first: the
    # timestamp patterns below would otherwise cut them in half.
    (re.compile(r"((?:analyzelog_res|log_run_res2?|statustemplate_update"
                r"|loaddb_err_tmp|DBMT_task[A-Za-z_]*)_)[0-9][0-9_]*"),
     r"\1<tmpid>"),
    # "Fri Aug 21 08:11:54 2026"
    (re.compile(r"[A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \d{4}"),
     "<timestamp>"),
    # "2026.08.21 08:12", "2026/08/21 08:12:27", "2026.08.21.08.12"
    (re.compile(r"\d{4}[-./]\d{2}[-./]\d{2}[ T.]\d{2}[:.]\d{2}([:.]\d{2})?"),
     "<timestamp>"),
    # "demodb_20260821_0813.err"
    (re.compile(r"\d{8}_\d{4}(?=\.)"), "<timestamp>"),
    # "2026.08.21"
    (re.compile(r"\d{4}[-./]\d{2}[-./]\d{2}"), "<date>"),
    # "Last_lsa: 781|3000" -- the log position moves with every write
    (re.compile(r"(_lsa(?: was)?:? )-?\d+\|-?\d+"), r"\1<lsa>"),
    # Aligned counter lines of a statistics dump, "Hits:            156".
    # plandump is nothing but these, and they count everything the run did
    # before reaching the case. Masking the number keeps the shape of the dump
    # comparable -- a section that stops being reported is still caught.
    (re.compile(r"^(\s*[A-Za-z][A-Za-z0-9_ ]*:[ \t]{2,})\d+$"), r"\1<count>"),
    # The plan cache limits of plandump, "Memory Hard Limit:    171.88 MB".
    # The engine derives them from max_plan_cache_entries with a formula of its
    # own, so they change with the engine build, not with CMS. The unit stays,
    # and so does the memory in use, which is 0 right after plandrop.
    (re.compile(r"^(\s*(?:Memory Hard Limit|Max Plan Size):[ \t]+)\d+\.\d+(?= MB$)"),
     r"\1<size>"),
)


# compactdb -verbose prints, for each pass, "Class <name>" lines, each in pass
# 1 followed by "<n> instances.", and ends pass 1 with "<n> objects
# processed.". The order of the classes is the catalog heap order and the counts
# are the size of the catalog, both of which change with the engine build (a
# column added to a system class), not with CMS. The classes of each run are
# ordered by name and the counts masked, so the comparison is about the passes
# and the classes reported.
COMPACTDB_COUNT = re.compile(r"^\d+ (instances|objects processed)\.$")


def normalize_compactdb_log(lines):
    """Order the class entries of a compactdb log by name and mask counts."""
    out = []
    run = []

    def flush():
        run.sort(key=lambda group: group[0])
        for group in run:
            out.extend(group)
        del run[:]

    for line in lines:
        if isinstance(line, str) and COMPACTDB_COUNT.match(line):
            line = COMPACTDB_COUNT.sub(r"<count> \1.", line)
            if run and line.endswith(" instances.") and len(run[-1]) == 1:
                run[-1].append(line)
                continue
        if isinstance(line, str) and line.startswith("Class "):
            run.append([line])
            continue
        flush()
        out.append(line)
    flush()
    return out


def normalize_response(body):
    """Reduce a response to the part that must not change between runs.

    The raw body carries values that differ on every run (elapsed times, pids,
    the host name, absolute paths), so comparing it verbatim would fail even
    when the server behaves identically. Those are dropped or put back into the
    placeholder form the request used; everything else is compared as is.
    """
    try:
        data = json.loads(body)
    except ValueError:
        return body.strip() + "\n"

    def walk(node):
        if isinstance(node, dict):
            out = {}
            for key, value in node.items():
                if key == "__EXEC_TIME":
                    continue
                if key in VOLATILE_KEYS:
                    out[key] = "<volatile>"
                    continue
                if key == "osinfo_detail" and isinstance(value, str):
                    # A different value stays as it is and fails the case.
                    if OSINFO_DETAIL is None:
                        out[key] = "<volatile>"
                    elif value == OSINFO_DETAIL:
                        out[key] = "$OSINFO_DETAIL"
                    else:
                        out[key] = value
                    continue
                out[key] = walk(value)
                if key in UNORDERED_LISTS and isinstance(out[key], list):
                    sort_unordered(out[key], *UNORDERED_LISTS[key])
                if (key == "line" and isinstance(out[key], list)
                        and "Pass 1" in out[key]):
                    out[key] = normalize_compactdb_log(out[key])
            return out
        if isinstance(node, list):
            return [walk(v) for v in node]
        if isinstance(node, str):
            return mask_paths(node)
        return node

    text = json.dumps(walk(data), indent=3, sort_keys=True, ensure_ascii=False)
    return text + "\n"


def os_release_value(raw):
    """The value of an os-release(5) "KEY=VALUE" line, or None if malformed.

    Written from the os-release(5) rules rather than from the server code, so
    that the two are not wrong in the same way: unquoted (ends at white space
    or "#"), '...' taken literally, "..." with \\" \\\\ \\$ \\` escapes.
    Anything after the closing quote is ignored, and white space around the
    value is trimmed.
    """
    if not raw or raw[0] not in "\"'":
        return re.split(r"[ \t\r\n#]", raw, 1)[0].strip()
    quote = raw[0]
    out = []
    i = 1
    while i < len(raw):
        c = raw[i]
        if c == quote:
            return "".join(out).strip()
        if quote == '"' and c == "\\" and i + 1 < len(raw) and raw[i + 1] in '"\\$`':
            i += 1
            c = raw[i]
        out.append(c)
        i += 1
    return None  # unterminated quote


def local_os_info_detail(paths=OS_RELEASE_FILES):
    """osinfo_detail as getenv answers it, from the os-release file on this
    host (the first of paths that exists; a later one is read only when the
    one before it does not exist, as os-release(5) says): the first of "NAME VERSION", PRETTY_NAME, "NAME VERSION_ID" and NAME
    whose fields are all present and non-empty, or "Unknown" when the file
    cannot be read or none of them can be made. The last assignment of a key
    wins.
    """
    values = {}
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip(" \t\r\n")
                    for key in ("NAME", "VERSION", "PRETTY_NAME", "VERSION_ID"):
                        if line.startswith(key + "="):
                            values[key] = os_release_value(line[len(key) + 1:])
            break
        except FileNotFoundError:
            continue  # missing (or a dangling link): try the next one
        except (IOError, OSError):
            return "Unknown"
    else:
        return "Unknown"
    # The server keeps printable ASCII and valid UTF-8 only: control
    # characters (C0, DEL and C1) and bytes that are not UTF-8 are dropped.
    for key, value in values.items():
        if value is not None:
            values[key] = "".join(c for c in value
                                  if not (ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F)).strip()
    for keys in (("NAME", "VERSION"), ("PRETTY_NAME",),
                 ("NAME", "VERSION_ID"), ("NAME",)):
        if all(values.get(key) for key in keys):
            return " ".join(values[key] for key in keys)
    return "Unknown"


def mask_paths(value):
    """Put the run specific parts of a string into placeholder form."""
    if CUBRID_DATABASES:
        value = value.replace(str(CUBRID_DATABASES), "$CUBRID_DATABASES")
    if CUBRID:
        value = value.replace(str(CUBRID), "$CUBRID")
    value = value.replace(HOSTNAME, "$HOSTNAME")
    for pattern, placeholder in VOLATILE_PATTERNS:
        value = pattern.sub(placeholder, value)
    return value


def load_config():
    """Read the address of the instance under test from CONFIG_FILE.

    The port used to be read from the local $CUBRID/conf/cm.conf, which only
    describes the manager server installed on this host. The suite drives one
    that is not necessarily here, so where to send the requests is
    configuration rather than something to discover locally.

    The file is required. A default host would either test nothing or, worse,
    test whichever server happens to answer at that address, so a missing or
    unreadable file stops the run before the first request goes out.

    "cmsip 192.168.2.80" and "cmsip=192.168.2.80" are both read, "#" starts a
    comment.
    """
    conf = os.path.join(os.path.dirname(os.path.abspath(__file__)), CONFIG_FILE)
    if not os.path.isfile(conf):
        print("\033[31mno %s: the tests cannot start.\033[0m" % conf)
        print("Create it with the manager server to run against, for example")
        print("")
        print("    cmsip 192.168.2.80")
        print("    port 8001")
        sys.exit(1)

    settings = {}
    with open(conf, "r") as cf:
        for lineno, line in enumerate(cf, 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            match = re.match(r"^([A-Za-z_][A-Za-z_0-9]*)\s*=?\s*(\S+)$", line)
            if not match:
                print("\033[31m%s line %d: cannot read %r\033[0m"
                      % (conf, lineno, line))
                sys.exit(1)
            settings[match.group(1)] = match.group(2)

    missing = [key for key in ("cmsip", "port") if key not in settings]
    if missing:
        print("\033[31m%s does not set %s.\033[0m"
              % (conf, " or ".join(missing)))
        sys.exit(1)
    if not settings["port"].isdigit():
        print("\033[31m%s: port must be a number, not %r\033[0m"
              % (conf, settings["port"]))
        sys.exit(1)
    return settings["cmsip"], int(settings["port"])


cmsip, port = load_config()
url = "/cm_api"

token = ""
# The login request init_env() succeeded with, for login_again().
login_request = None
CUBRID = ""
CUBRID_DATABASES = ""

results = []

# Requests that ran synchronously past the server's http_timeout: the server
# answered "note":"timeout" and kept the task running, and the case was judged
# by the job's final result. See send_one() and do_one_job().
timeout_fallbacks = []

# Placeholders whose value is only known once the run has started, see
# start_kill_targets().
runtime_vars = {}
# "pid" of the response to the last request, None if it had none; see
# check_statdump_procs().
last_response = {"pid": None}
# Whether the manager server is a debug build; asked by debug_build () on the
# first "test_debug_only" request, None until then.
DEBUG_BUILD = None
helper_procs = []

# Authorization checks (task_auth_check): a request of a case can run as a
# CMS user the case itself logged in as, and can expect the authority check to
# refuse or let it through, see do_one_job () and judged_status ().
#
#   "token": "$CASE_LOGIN_TOKEN"   send with the token of the last successful
#                                  "login" request of the same case, instead of
#                                  the runner's own (admin) token
#   "token": "$CASE_LOGIN_TOKEN#n" the token of the n-th (1-based) successful
#                                  "login" of the same case, for cases that
#                                  hold several sessions at once
#   The same two values inside a nested object or list of the request are
#   replaced as well, wherever they appear (for cases that smuggle a second
#   token in a nested object).
#   "test_sleep": <seconds>        wait before sending this request (removed
#                                  before sending)
#   "test_expect": "<verdict>"     expectation of this request only; the key is
#                                  removed before the request is sent
#   "test_note": "<text>"          the response note must also contain <text>
#                                  (removed before sending); tells a refusal
#                                  apart from any other failure
#   "test_no_text": "<text>"       the raw response must not contain <text>
#                                  (removed before sending); checks that a
#                                  value, e.g. a password, is not returned
#   "test_no_key": "<a.b.c>"       the response must not have this key path
#                                  (removed before sending); "." separates
#                                  object keys, and a list on the way is
#                                  searched in every element
#   "test_value": {"<a.b.c>": <v>}  the value at each key path must equal <v>
#                                  (removed before sending); paths as for
#                                  test_no_key, a list on the way passes when
#                                  any element has the value. JSON types must
#                                  match: 2 is not "2", and true is not 1; an
#                                  empty object stops the run
#   "test_source_ip": "<address>"  send this request from that local address
#                                  (removed before sending), so that the
#                                  manager sees another client; see
#                                  exec_task ()
#   "test_debug_only": true        the task is built only in debug builds
#                                  (removed before sending). Against a release
#                                  build the request must fail with
#                                  "Undefined request - <task>" instead, the
#                                  other test_* checks of the request are not
#                                  made, and the case is judged by status
#                                  only (no baseline); see debug_build ()
#   "test_smtp_connections": <n>   while this request ran, the fake SMTP
#                                  servers (fake_smtp.py) accepted exactly n
#                                  connections (removed before sending);
#                                  checks that sendmail connected only where
#                                  it should, or not at all. Only in
#                                  task_sendmail_check, which starts them
#   "test_smtp_mail": ["<text>", ...]
#                                  the accepting fake SMTP server took at
#                                  least one mail while this request ran, and
#                                  each of them holds every text: its headers,
#                                  its body decoded from base64, and
#                                  "X-Fake-Auth: <user>:<password>" when it
#                                  logged in (removed before sending). Only
#                                  in task_sendmail_check
#   "test_smtp_mail_no_text": ["<text>", ...]
#                                  as "test_smtp_mail", but none of the mails
#                                  may hold any of the texts: checks that a
#                                  value went into the mail escaped, or not
#                                  at all. Only in task_sendmail_check
#   "test_build": "debug"|"release"
#                                  send the request only to a manager server
#                                  of that build; with the other it is not
#                                  sent and is recorded as skipped, which is
#                                  not a failure. For a task that exists in
#                                  both builds but behaves differently (unlike
#                                  test_debug_only, for a task only debug
#                                  builds have)
#   "test_needs_ipv6": true        the request needs the IPv6 loopback (::1):
#                                  on a host without it (the fake SMTP server
#                                  could not listen on ::1) the request is not
#                                  sent and is recorded as skipped, which is
#                                  not a failure. Only in task_sendmail_check
#   "test_file_mode": {"<path>": "<octal>"}
#                                  after the response, each file on this host
#                                  (the target, for a link) must have that
#                                  mode, e.g. "0755" (removed before sending);
#                                  checks that a refused write left the file
#                                  as it was, or the mode of a new file.
#                                  "none" instead of a mode: the path must not
#                                  exist. Only for sets that run on the CMS
#                                  host; an empty object or a value that is
#                                  neither octal nor "none" stops the run
#   "test_no_wait": true           judge the immediate response of a job
#                                  ("job-status":"running") instead of
#                                  following the job until it ends (removed
#                                  before sending). For requests that act on a
#                                  running job, e.g. canceltask; the case then
#                                  sends a gettaskstatus without this key to
#                                  wait for the end of the job
#   "test_wait_utility": "<utility> <db>"
#                                  before sending (and before "test_sleep"),
#                                  wait until that cubrid utility runs on this
#                                  host (removed before sending), so that the
#                                  request reaches a job whose utility has
#                                  started. If it does not start within
#                                  UTILITY_WAIT_SEC, the request is not sent and
#                                  is recorded as a failure
#   "test_no_utility": "<utility> <db>"
#                                  after the response, that cubrid utility must
#                                  not run on this host (removed before
#                                  sending); checks that a cancelled job left
#                                  no process. Like "test_wait_utility", only
#                                  for sets that run on the CMS host
#   "uuid": "$CASE_ASYNC_UUID"     send the uuid of the last response of the
#                                  same case that had one. $LAST_ASYNC_UUID
#                                  cannot be used for that: it is replaced when
#                                  the case file is read, before its requests
#                                  are sent
#   "test_confdata_file": "<path>"
#                                  send the lines of this file on this host as
#                                  "confdata" (removed before sending), for
#                                  broker_setparam, which rewrites the whole
#                                  file with it. The file must hold the same
#                                  lines after the response; otherwise it is
#                                  put back and the case fails. When the file
#                                  is not UTF-8, which JSON cannot carry, the
#                                  request is not sent and is recorded as
#                                  skipped, which is not a failure. Only for sets
#                                  that run on the CMS host; --dump refuses a
#                                  case that has it
#
# Besides "success" and "failure", the verdict can be
#   denied   refused by the authority check (the note below)
#   allowed  not refused by it; the task itself may still fail, which is how a
#            case checks a task it must not really run (bad parameters)
#   any      not judged (setup or cleanup that may legitimately fail)
CASE_LOGIN_TOKEN = "$CASE_LOGIN_TOKEN"
CASE_ASYNC_UUID = "$CASE_ASYNC_UUID"
CASE_LOGIN_TOKEN_N = re.compile(r"^\$CASE_LOGIN_TOKEN#([1-9][0-9]*)$")


def case_login_token(value, case_tokens, default):
    """The token a request of a case asks for with its "token" value."""
    if value == CASE_LOGIN_TOKEN:
        return case_tokens[-1] if case_tokens else ""
    m = CASE_LOGIN_TOKEN_N.match(str(value))
    if m:
        n = int(m.group(1))
        return case_tokens[n - 1] if n <= len(case_tokens) else ""
    return default


def resolve_nested_tokens(node, case_tokens, top=True):
    """Replace "$CASE_LOGIN_TOKEN[#n]" values nested in the request.

    The top-level "token" is left to case_login_token (); every other string
    value equal to one of these forms, at any depth, gets that login token.
    """
    if isinstance(node, dict):
        for key, value in node.items():
            if top and key == "token":
                continue
            if isinstance(value, str) and value.startswith(CASE_LOGIN_TOKEN):
                node[key] = case_login_token(value, case_tokens, value)
            else:
                resolve_nested_tokens(value, case_tokens, False)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            if isinstance(value, str) and value.startswith(CASE_LOGIN_TOKEN):
                node[i] = case_login_token(value, case_tokens, value)
            else:
                resolve_nested_tokens(value, case_tokens, False)


DENIED_NOTE = "The user don't have authority to execute the task"


def is_denied(data):
    return (data.get("status") == "failure"
            and str(data.get("note", "")).startswith(DENIED_NOTE))


def has_key_path(node, path):
    """Whether the key path ["a", "b", ...] exists in `node`.

    A list on the way is searched in every element, so that a path like
    "userlist.user.@passwd" reaches into the lists CMS wraps objects in.
    """
    if not path:
        return True
    if isinstance(node, list):
        return any(has_key_path(item, path) for item in node)
    if isinstance(node, dict) and path[0] in node:
        return has_key_path(node[path[0]], path[1:])
    return False


def values_at_path(node, path):
    """Every value found at the key path ["a", "b", ...] in `node`.

    Lists on the way are searched like has_key_path () does.
    """
    if not path:
        return [node]
    if isinstance(node, list):
        found = []
        for item in node:
            found.extend(values_at_path(item, path))
        return found
    if isinstance(node, dict) and path[0] in node:
        return values_at_path(node[path[0]], path[1:])
    return []


def same_json_value(a, b):
    """JSON equality: Python's == alone takes True for 1 and 2 for 2.0 only."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(
            same_json_value(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(
            same_json_value(a[key], b[key]) for key in a)
    return a == b


def value_mismatch(data, values):
    """The first test_value entry `data` does not satisfy, as a message."""
    for path, want in values.items():
        found = values_at_path(data, path.split("."))
        if not any(same_json_value(v, want) for v in found):
            if not found:
                return "no key %r" % path
            got = found[0] if len(found) == 1 else found
            return "%s is %s, not %s" % (path, json.dumps(got),
                                         json.dumps(want))
    return None


# How long "test_wait_utility" waits for the utility to start. It can take long:
# unloaddb first checks the password with csql, which opens a stopped database
# in standalone mode by itself, and on a slow disk that took more than 10
# seconds.
UTILITY_WAIT_SEC = 120


def utility_pids(utility):
    """Pids of the processes on this host that run `utility`, "<name> <db>".

    "cubrid <name> ..." runs the utility in a child and clears its own
    arguments, so the process with the database name is the one that does the
    work. A zombie has no arguments and is not listed.
    """
    name, dbname = utility.split()
    pids = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                argv = f.read().decode(errors="replace").split("\0")
        except (IOError, OSError):
            continue  # ended meanwhile
        if (os.path.basename(argv[0]) in ("cubrid", "cub_admin")
                and argv[1:2] == [name] and dbname in argv[2:]):
            pids.append(int(pid))
    return pids


def wait_for_utility(utility):
    """Whether `utility`, "<name> <db>", runs within UTILITY_WAIT_SEC."""
    deadline = time.time() + UTILITY_WAIT_SEC
    while not utility_pids(utility):
        if time.time() >= deadline:
            return False
        time.sleep(0.02)
    return True


def file_mode_mismatch(modes):
    """The first test_file_mode entry the files on this host do not satisfy."""
    for path, want in modes.items():
        if want == "none":
            if os.path.lexists(path):
                return "%s exists" % path
            continue
        try:
            got = stat.S_IMODE(os.stat(path).st_mode)
        except OSError as e:
            return "cannot stat %s: %s" % (path, e.strerror)
        if got != int(want, 8):
            return "mode of %s is %04o, not %s" % (path, got, want)
    return None


def split_conf_lines(content):
    """The lines of a conf file, whether or not the last one ends in a newline.

    Bytes in, bytes out: decoding with replacement characters would hide that
    a byte was lost.
    """
    lines = content.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    return lines


def confdata_of(content):
    """The lines of a conf file as "confdata", or None when it is not UTF-8.

    A JSON request cannot carry other bytes, so writing such a file back would
    change it.
    """
    try:
        return [line.decode("utf-8") for line in split_conf_lines(content)]
    except UnicodeDecodeError:
        return None


def restore_changed_conf(path, content):
    """Put a "test_confdata_file" back to the exact bytes of `content`.

    Returns whether its lines had changed; a newline added after the last line
    is put back too, but is not a change.
    """
    with open(path, "rb") as f:
        current = f.read()
    if current == content:
        return False
    with open(path, "wb") as f:
        f.write(content)
    return split_conf_lines(current) != split_conf_lines(content)


def judged_status(data, expected, note_text=None, no_text=None, body="",
                  no_key=None, values=None, file_modes=None, smtp_mismatch=None,
                  no_utility=None):
    """The value compared with `expected` for a response `data`."""
    if smtp_mismatch is not None:
        return "%s (%s)" % (data.get("status"), smtp_mismatch)
    if no_utility and utility_pids(no_utility):
        return "%s (%r still runs, pid %s)" % (data.get("status"), no_utility,
                                               utility_pids(no_utility))
    if file_modes:
        mismatch = file_mode_mismatch(file_modes)
        if mismatch is not None:
            return "%s (%s)" % (data.get("status"), mismatch)
    if values:
        mismatch = value_mismatch(data, values)
        if mismatch is not None:
            return "%s (%s)" % (data.get("status"), mismatch)
    if no_text is not None and no_text in body:
        return "%s (response contains %r)" % (data.get("status"), no_text)
    if no_key is not None and has_key_path(data, no_key.split(".")):
        return "%s (response has key %r)" % (data.get("status"), no_key)
    if note_text is not None and note_text not in str(data.get("note", "")):
        # Right status for the wrong reason is not a pass.
        return "%s (note without %r)" % (data.get("status"), note_text)
    if expected == "denied":
        return "denied" if is_denied(data) else data.get("status")
    if expected == "allowed":
        return "denied" if is_denied(data) else "allowed"
    if expected == "any":
        return "any"
    return data.get("status")


# The manager server serves cm_port over TLS with a self signed certificate,
# so the certificate of the host under test is not verified here.
ssl_context = ssl._create_unverified_context()


def debug_build():
    """Whether the manager server is a debug build, asked once.

    Only debug builds serve /upload: a request to it without a token cookie
    gets {"failure" : true}. A release build answers every path but /cm_api
    with {"error" : "Not Found"}. Asking this does not depend on the debug
    only tasks themselves, so a debug build that lost one of them still fails
    its cases instead of passing them as a release build.
    """
    global DEBUG_BUILD
    if DEBUG_BUILD is None:
        body = exec_task(cmsip, port, "/upload", "").decode("utf-8", "replace")
        if '"failure"' in body:
            DEBUG_BUILD = True
        elif '"error"' in body:
            DEBUG_BUILD = False
        else:
            print("\033[31mcannot tell whether the manager server is a debug "
                  "build: /upload answered %r.\033[0m" % body[:200])
            sys.exit(1)
        print("manager server: %s build" % ("debug" if DEBUG_BUILD else "release"))
    return DEBUG_BUILD


def exec_task(ip, port, url, body, source_ip=None):
    """Send one request to the manager server.

    A refused connection means the manager is not running, which is worth
    saying plainly: as a traceback out of http.client it reads like a bug in
    the runner rather than a service that has to be started first.

    `source_ip` sends the request from that local address ("test_source_ip"
    of a case), so that the manager sees it come from another client.
    """
    import http.client
    source = (source_ip, 0) if source_ip else None
    conn = http.client.HTTPSConnection(ip, port, context=ssl_context,
                                       source_address=source)
    try:
        conn.request("POST", url, body)
        return conn.getresponse().read()
    except (ConnectionError, socket.error) as exc:
        if source_ip:
            # Not a manager that is down: this host cannot send from that
            # address to cmsip (a loopback source needs a loopback cmsip).
            print("\033[31mcannot send from %s to the manager server at "
                  "%s:%s (%s).\033[0m" % (source_ip, ip, port, exc))
            print("\"test_source_ip\" needs an address of this host that can "
                  "reach cmsip; 127.0.0.2 works when cmsip is 127.0.0.1 on "
                  "Linux.")
            sys.exit(1)
        print("\033[31mcannot reach the manager server at %s:%s (%s).\033[0m"
              % (ip, port, exc))
        print("start it with 'cubrid service start' on that host, or check "
              "cmsip and port in %s." % CONFIG_FILE)
        sys.exit(1)
    finally:
        conn.close()


def replace_env_vars(contents):
    """Substitute the placeholders a test case may use.

    The $AUTO_* ones are set to the next minute so that a scheduled job created
    by the test is due right after the request.
    """
    next_minute = datetime.datetime.now() + datetime.timedelta(minutes=1)
    contents = contents.replace("$AUTO_DATE", next_minute.strftime("%Y-%m-%d"))
    contents = contents.replace("$AUTO_TIME", next_minute.strftime("%H%M"))
    contents = contents.replace("$AUTO_QUERY_TIME",
                                next_minute.strftime("%Y/%m/%d %H:%M"))
    for name, value in runtime_vars.items():
        contents = contents.replace(name, value)
    contents = contents.replace("$CUBRID_DATABASES", str(CUBRID_DATABASES))
    contents = contents.replace("$CUBRID", str(CUBRID))
    return contents


def load_task(taskfile):
    with open(taskfile, "r") as task:
        return json.loads(replace_env_vars(task.read()))


def record_skip(name, casefile, task, reason):
    """Log a request that was not sent because the host cannot run it."""
    results.append({"name": name, "file": casefile, "task": task, "ok": True,
                    "skipped": True, "note": reason, "response": None,
                    "status": "skipped", "expected": "skipped"})
    print("%s [%s] : \033[33mskipped (%s)\033[0m" % (name, task, reason))


def record(name, casefile, task, status, note, expected, response=None,
           quiet=False):
    """Log one result.

    Several cases share the same task name (renamedb, renamedb_adoff, ... all
    run the "renamedb" task), so the case file is what identifies a test. It
    leads every line, with the task it runs in brackets.

    `response` is kept for the detailed report only; the console output and the
    plain XML stay short.
    """
    ok = (status == expected)
    results.append({"name": name, "file": casefile, "task": task, "ok": ok,
                    "note": note, "response": response,
                    "status": status, "expected": expected})
    if quiet:
        # --file-check reports one verdict per case, from the comparison; the
        # per request status lines would only double every line of the log.
        return ok
    label = "%s [%s]" % (name, task)
    if ok:
        print(label + " : " + '\033[32m{0}\033[0m'.format(status))
    else:
        print(label + " : " + '\033[31mexpected {0}, got {1} ({2})\033[0m'.format(
            expected, status, note))
        print("    case file: %s" % casefile)
        print_response(response)
        if task in DIAGNOSE_TASKS:
            diagnose_db_state(task, casefile)
    return ok


# A failed response usually says more than its "note". Tasks that run a utility
# put its output in the response as well (ts_loaddb feeds both the stdout and
# the stderr of loaddb through file_to_nvpairs, then deletes the files), so the
# only place that output survives is the response itself. It used to reach the
# detailed XML and nowhere else, which meant reading an artifact to find out
# why a case failed.
RESPONSE_LINES = 40
RESPONSE_CHARS = 4000


def print_response(response):
    if not response:
        return
    try:
        text = json.dumps(json.loads(response), indent=3, sort_keys=True,
                          ensure_ascii=False)
    except (ValueError, TypeError):
        text = str(response)
    lines = text.split("\n")
    print("    --- response")
    for line in lines[:RESPONSE_LINES]:
        print("    " + line[:RESPONSE_CHARS])
    if len(lines) > RESPONSE_LINES:
        print("    ... %d more lines (full text in log/%s_detail.xml)"
              % (len(lines) - RESPONSE_LINES, REPORT_BASE))


# A request answered with "job-status":"running" and a "uuid" has not finished:
# either it asked for "async":"yes" on a task that supports it ("note":"none"),
# or it ran synchronously past the server's http_timeout and was left running
# in the background ("status":"failure", "note":"timeout").
# The runner then polls gettaskstatus with that uuid and judges the case by the
# job's final response, never by the immediate one.
#
# The second kind is still worth knowing about: a task that used to answer in
# a few seconds and now needs more than http_timeout is a regression even when
# it ends in "success". Such requests are flagged, listed at the end of the run
# as a warning, and with --strict-timeout counted as failures.
ASYNC_POLL_SEC = 1.0
ASYNC_WAIT_SEC = 600


def is_running_job(data):
    return (isinstance(data, dict) and data.get("job-status") == "running"
            and data.get("uuid") not in (None, ""))


def is_timeout_fallback(data):
    """A request that ran synchronously past the server's http_timeout.

    The server tells the two kinds of running job apart by the note alone: a
    task started with "async":"yes" answers "note":"none" right away, a
    synchronous run it gave up waiting on answers "note":"timeout". The
    request is not looked at: "async":"yes" on a task that does not support it
    is ignored and runs synchronously, and can time out like any other.
    """
    return is_running_job(data) and data.get("note") == "timeout"


def follow_job(name, data, token):
    """Poll gettaskstatus until the job `data` announced is no longer running.

    Returns (final data, final body, problem). `problem` is None when the job
    ended, otherwise a (status, note) pair to record instead: the job outlived
    ASYNC_WAIT_SEC, or a poll did not answer in JSON.

    The uuid is sent back exactly as received (a string): it can be 19 digits,
    more than a double holds, so it must never go through a number.
    """
    uuid = str(data["uuid"])
    # A later case can look the same job up again ("uuid":"$LAST_ASYNC_UUID").
    runtime_vars["$LAST_ASYNC_UUID"] = uuid
    started = time.time()
    print("%s : job %s running (note: %s), polling gettaskstatus"
          % (name, uuid, data.get("note", "none")))
    poll = {"task": "gettaskstatus", "token": token, "uuid": uuid}
    while True:
        time.sleep(ASYNC_POLL_SEC)
        body = exec_task(cmsip, port, url, json.dumps(poll)).decode(
            errors="replace")
        try:
            data = json.loads(body)
        except ValueError:
            return None, body, ("invalid",
                                "non JSON gettaskstatus response: %s"
                                % body[:200])
        if data.get("job-status") != "running":
            print("    job %s ended after %.0f s: %s"
                  % (uuid, time.time() - started,
                     data.get("job-status", data.get("note", ""))))
            return data, body, None
        if time.time() - started >= ASYNC_WAIT_SEC:
            return None, body, ("timeout",
                                "job %s still running after %d s"
                                % (uuid, ASYNC_WAIT_SEC))


def smtp_connection_mismatch(expected, before, mail_texts=None,
                             mails_before=0, mail_no_texts=None):
    """What is wrong with what the fake SMTP servers got, or None.

    `expected` is the "test_smtp_connections" of the request,
    `mail_texts` its "test_smtp_mail" and `mail_no_texts` its
    "test_smtp_mail_no_text" (None: not checked); `before` and
    `mails_before` are the counts when the request was sent.
    """
    if expected is not None:
        made = fake_smtp.connections() - before
        if made != expected:
            return "%d SMTP connection(s), expected %d" % (made, expected)
    if mail_texts is not None:
        mails = fake_smtp.mails()[mails_before:]
        if not mails:
            return "the fake SMTP server took no mail"
        for mail in mails:
            for text in mail_texts:
                if text not in mail:
                    return "a mail without %r" % text
    if mail_no_texts is not None:
        mails = fake_smtp.mails()[mails_before:]
        if not mails:
            return "the fake SMTP server took no mail"
        for mail in mails:
            for text in mail_no_texts:
                if text in mail:
                    return "a mail with %r" % text
    return None


def send_one(name, req, token, expected="success", casefile="",
             must_be_sync=False, note_text=None, no_text=None, no_key=None,
             values=None, source_ip=None, file_modes=None,
             smtp_connections=None, smtp_mail=None, smtp_mail_no_text=None,
             no_wait=False, no_utility=None):
    req["token"] = token
    task = req.get("task", name)
    started = time.time()
    last_response["pid"] = None
    smtp_before = fake_smtp.connections()
    smtp_mails_before = len(fake_smtp.mails())
    response = exec_task(cmsip, port, url, json.dumps(req), source_ip)
    # Tasks that echo a log file back (loadaccesslog) can carry bytes that are
    # not valid UTF-8, because the server writes error messages with an
    # uninitialized buffer into the log. That is a server defect, but it must
    # not turn into a failure of whatever case happens to read the log.
    body = response.decode(errors="replace")
    try:
        data = json.loads(body)
    except ValueError:
        record(name, casefile, task, "invalid",
               "non JSON response: %s" % response[:200], expected, body,
               quiet=file_check)
        return {"task": task, "status": "failure"}
    if must_be_sync:
        if "uuid" in data or "job-status" in data:
            record(name, casefile, task, "async",
                   "expected a synchronous response, got job %s (%s)"
                   % (data.get("uuid"), data.get("job-status")),
                   expected, body, quiet=file_check)
            return data
    elif is_running_job(data) and not no_wait:
        timed_out = is_timeout_fallback(data)
        uuid = str(data["uuid"])
        if timed_out:
            print("    \033[33mwarning: %s ran past http_timeout "
                  "(\"note\":\"timeout\"); %s\033[0m"
                  % (name, "counted as a failure (--strict-timeout)"
                     if strict_timeout else "judged by the final result"))
        final, final_body, problem = follow_job(name, data, token)
        if problem:
            record(name, casefile, task, problem[0], problem[1], expected,
                   final_body, quiet=file_check)
            if timed_out:
                flag_timeout_fallback(name, uuid, started)
            return {"task": task, "status": "failure"}
        data, body = final, final_body
        last_response["pid"] = data.get("pid")
        if timed_out:
            # The final result is recorded as usual. Under --strict-timeout,
            # do_one_job() turns it into a failure once the case is judged and
            # prints that verdict instead of this status line.
            record(name, casefile, task,
                   judged_status(data, expected, note_text, no_text, body,
                                 no_key, values, file_modes,
                                 smtp_connection_mismatch(smtp_connections,
                                                          smtp_before,
                                                          smtp_mail,
                                                          smtp_mails_before,
                                                          smtp_mail_no_text),
                                 no_utility),
                   data.get("note", ""), expected, body,
                   quiet=(file_check or strict_timeout))
            flag_timeout_fallback(name, uuid, started)
            return data
    last_response["pid"] = data.get("pid")
    # The raw body is kept verbatim: docs/api/*.md quote the server's own
    # formatting, so a re-serialized copy would not be comparable.
    record(name, casefile, task,
           judged_status(data, expected, note_text, no_text, body,
                         no_key, values, file_modes,
                         smtp_connection_mismatch(smtp_connections,
                                                  smtp_before, smtp_mail,
                                                  smtp_mails_before,
                                                  smtp_mail_no_text),
                         no_utility),
           data.get("note", ""), expected, body, quiet=file_check)
    return data


def flag_timeout_fallback(name, uuid, started):
    """Mark the result just recorded as a request that outlived http_timeout."""
    item = results[-1]
    item["timeout_fallback"] = True
    timeout_fallbacks.append({"name": name, "file": item.get("file", ""),
                              "task": item.get("task", name), "uuid": uuid,
                              "status": item.get("status"),
                              "elapsed": time.time() - started})


case_runs = {}


def result_slot(name):
    """Baseline name for this occurrence of a case.

    A case may be listed more than once (startinfo runs before and after the
    databases the scenario creates), and the two runs answer differently. The
    second occurrence gets its own baseline instead of overwriting the first.
    """
    seen = case_runs.get(name, 0) + 1
    case_runs[name] = seen
    return name if seen == 1 else "%s.%d" % (name, seen)


def do_one_job(name, taskfile, token, expected="success", record_files=True,
               status_only=False, must_be_sync=False):
    """Run one case: every request in it, then the answer handling.

    `status_only` comes from the ",<status>" form in the scenario file. Such a
    case is judged by its status field in every mode and never gets a baseline.
    """
    before = len(results)
    request = load_task(taskfile)
    # Tokens of the successful "login" requests of this case, in order, for
    # the requests that ask for one with "$CASE_LOGIN_TOKEN[#n]".
    case_tokens = []
    # a "test_debug_only" request against a release build: judged by status
    undefined_in_release = False
    # for "$CASE_ASYNC_UUID"
    case_async_uuid = ""
    data = {}
    requests = request if isinstance(request, list) else [request]
    for index, req in enumerate(requests):
        req_debug_only = req.pop("test_debug_only", False)
        req_expected = req.pop("test_expect", expected)
        req_note = req.pop("test_note", None)
        req_no_text = req.pop("test_no_text", None)
        req_no_key = req.pop("test_no_key", None)
        req_values = req.pop("test_value", None)
        if req_values is not None and (not isinstance(req_values, dict)
                                       or not req_values):
            # an empty object would compare nothing and always pass
            print("\033[31m%s: \"test_value\" must be a non-empty object of "
                  "key path to value.\033[0m" % taskfile)
            sys.exit(1)
        req_file_modes = req.pop("test_file_mode", None)
        if req_file_modes is not None and (
                not isinstance(req_file_modes, dict) or not req_file_modes
                or not all(isinstance(v, str)
                           and (v == "none" or re.match(r"^0?[0-7]{3,4}$", v))
                           for v in req_file_modes.values())):
            # an empty object would check nothing and always pass
            print("\033[31m%s: \"test_file_mode\" must be a non-empty object "
                  "of path to octal mode or \"none\".\033[0m" % taskfile)
            sys.exit(1)
        req_sleep = req.pop("test_sleep", None)
        req_no_wait = req.pop("test_no_wait", False)
        req_wait_utility = req.pop("test_wait_utility", None)
        req_no_utility = req.pop("test_no_utility", None)
        for utility in (req_wait_utility, req_no_utility):
            if utility is not None and len(str(utility).split()) != 2:
                print("\033[31m%s: \"test_wait_utility\" and "
                      "\"test_no_utility\" must be \"<utility> <db>\"."
                      "\033[0m" % taskfile)
                sys.exit(1)
        req_source_ip = req.pop("test_source_ip", None)
        req_smtp = req.pop("test_smtp_connections", None)
        req_needs_ipv6 = req.pop("test_needs_ipv6", False)
        req_smtp_mail = req.pop("test_smtp_mail", None)
        req_smtp_mail_no_text = req.pop("test_smtp_mail_no_text", None)
        req_confdata_file = req.pop("test_confdata_file", None)
        req_build = req.pop("test_build", None)
        if req_build not in (None, "debug", "release"):
            print("\033[31m%s: \"test_build\" must be \"debug\" or "
                  "\"release\".\033[0m" % taskfile)
            sys.exit(1)
        for key, texts in (("test_smtp_mail", req_smtp_mail),
                           ("test_smtp_mail_no_text", req_smtp_mail_no_text)):
            if texts is not None and (
                    not isinstance(texts, list)
                    or not all(isinstance(t, str) for t in texts)):
                print("\033[31m%s: \"%s\" must be a list of texts."
                      "\033[0m" % (taskfile, key))
                sys.exit(1)
        if req_smtp is not None and (isinstance(req_smtp, bool)
                                     or not isinstance(req_smtp, int)
                                     or req_smtp < 0):
            print("\033[31m%s: \"test_smtp_connections\" must be a number of "
                  "connections, 0 or more.\033[0m" % taskfile)
            sys.exit(1)
        if req_debug_only and not debug_build():
            # A release build does not have the task at all, whoever asks.
            req_expected = "failure"
            req_note = "Undefined request - %s" % req.get("task")
            req_no_text = req_no_key = req_values = req_file_modes = None
            req_smtp = req_smtp_mail = req_smtp_mail_no_text = None
            undefined_in_release = True
        label = ("%s[%d]" % (name, index)) if isinstance(request, list) else name
        if req_build is not None and \
                req_build != ("debug" if debug_build() else "release"):
            record_skip(label, taskfile, req.get("task", name),
                        "only against a %s build" % req_build)
            continue
        if req_needs_ipv6 and not fake_smtp.ipv6_available():
            record_skip(label, taskfile, req.get("task", name),
                        "no IPv6 loopback (::1) on this host")
            continue
        req_token = case_login_token(req.get("token"), case_tokens, token)
        resolve_nested_tokens(req, case_tokens)
        if req.get("uuid") == CASE_ASYNC_UUID:
            req["uuid"] = case_async_uuid
        if req_wait_utility and not wait_for_utility(req_wait_utility):
            record(label, taskfile, req.get("task", name), "not sent",
                   "%r did not start within %d s"
                   % (req_wait_utility, UTILITY_WAIT_SEC), req_expected,
                   quiet=file_check)
            continue
        if req_sleep:
            time.sleep(float(req_sleep))
        if req_confdata_file is not None:
            with open(req_confdata_file, "rb") as f:
                conf_content = f.read()
            req["confdata"] = confdata_of(conf_content)
            if req["confdata"] is None:
                record_skip(label, taskfile, req.get("task", name),
                            "%s is not UTF-8" % req_confdata_file)
                continue
        data = send_one(label, req, req_token, req_expected, taskfile,
                        must_be_sync, req_note, req_no_text, req_no_key,
                        req_values, req_source_ip, req_file_modes, req_smtp,
                        req_smtp_mail, req_smtp_mail_no_text, req_no_wait,
                        req_no_utility)
        # a string as received: never through a number, see follow_job ()
        case_async_uuid = data.get("uuid") or case_async_uuid
        if (req_confdata_file is not None
                and restore_changed_conf(req_confdata_file, conf_content)):
            record(label, taskfile, req.get("task", name), "conf changed",
                   "%s was changed by the request; it is put back"
                   % req_confdata_file, "conf unchanged", quiet=file_check)
        if (req.get("task") == "login" and data.get("status") == "success"
                and data.get("token")):
            case_tokens.append(data["token"])
    # An array case sends several requests; its answer covers all of them, in
    # order, so that the file is the record of the whole case.
    entries = results[before:]
    bodies = [r["response"] for r in entries if r.get("response") is not None]
    text = "".join(normalize_response(b) for b in bodies)
    task = entries[0].get("task", name) if entries else name
    if record_files:
        slot = answer_base(result_slot(name))
        if status_only or undefined_in_release:
            # The status verdict already recorded is the whole answer here.
            # The baseline of a debug only task is the answer of a debug
            # build, so a release build is not compared with it.
            if file_check:
                report_status_only(name, entries)
        elif file_check:
            check_against_answer(name, slot, text, entries)
        elif make_answer:
            write_answer(slot, text)
    if any(e.get("timeout_fallback") for e in entries):
        # --file-check replaces the per request results with one verdict of
        # the comparison; carry the flag over to it so the report keeps it.
        for item in results[before:]:
            if not any(item is e for e in entries):
                item["timeout_fallback"] = True
        if strict_timeout:
            fail_timeout_fallback(name, before)
    return data


def fail_timeout_fallback(name, before):
    """--strict-timeout: a case with a request that outlived http_timeout fails.

    This runs after the case has been judged, because --file-check replaces
    the per request results with a single verdict of the comparison; that
    verdict is turned into a failure too, so the timeout cannot be hidden by
    a matching baseline.
    """
    note = "ran past http_timeout (--strict-timeout)"
    for item in results[before:]:
        if not item.get("timeout_fallback"):
            continue
        if item["ok"]:
            item["ok"] = False
            item["note"] = note
        elif note not in item.get("note", ""):
            item["note"] = "%s; %s" % (note, item.get("note", ""))
        print("%s [%s] : " % (item["name"], item.get("task", name))
              + '\033[31mfailed ({0})\033[0m'.format(item["note"]))
        print("    case file: %s" % item.get("file", ""))


def write_answer(taskfile, text):
    """Record the response of this run as the baseline for `--file-check`.

    Only written with --answer. Regenerating a baseline is an explicit act: a
    plain run would otherwise quietly adopt whatever the server answered today
    as the thing to compare against tomorrow.
    """
    directory = os.path.dirname(taskfile)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    with open(taskfile + ".answer", "w") as out:
        out.write(text)


def check_against_answer(name, taskfile, text, entries):
    """Compare this run against the stored baseline.

    In --file-check mode the verdict of a case is the comparison, not the
    status field: a case that answers "success" with different content is a
    failure, and a negative case that keeps failing the same way passes.

    A case that has no baseline is a failure: it is listed as one to compare,
    so the missing file is a gap to fill with --answer, not something to pass
    over quietly. Cases that cannot have a baseline say so in the scenario file
    with the ",<status>" form instead.
    """
    answerfile = taskfile + ".answer"
    if not os.path.isfile(answerfile):
        del results[len(results) - len(entries):]
        task = entries[0].get("task", name) if entries else name
        note = ("no %s; run with --answer %s once to create it"
                % (answerfile, VERSION.replace("_", ".")))
        results.append({"name": name, "file": taskfile, "task": task,
                        "ok": False, "note": note, "response": text})
        print("%s [%s] : " % (name, task)
              + '\033[31mfailed ({0})\033[0m'.format(note))
        return
    resultfile = taskfile + ".result"
    directory = os.path.dirname(resultfile)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    with open(resultfile, "w") as out:
        out.write(text)
    with open(answerfile, "r") as f:
        expected_txt = f.read()
    ok = (expected_txt == text)
    note = "" if ok else "differs from %s" % answerfile
    # The requests of this case were already recorded by their status; replace
    # them with the single verdict of the comparison.
    del results[len(results) - len(entries):]
    task = entries[0].get("task", name) if entries else name
    results.append({"name": name, "file": taskfile, "task": task, "ok": ok,
                    "note": note, "response": text})
    label = "%s [%s]" % (name, task)
    if ok:
        print(label + " : " + '\033[32msuccess\033[0m')
    else:
        print(label + " : " + '\033[31mfailed ({0})\033[0m'.format(note))
        print("    %s" % first_difference(expected_txt, text))


def report_status_only(name, entries):
    """Print the status verdict of a case the scenario marked as status only.

    The per request lines were recorded quietly because --file-check normally
    prints one verdict per case; for these they are the verdict, so they are
    printed here.
    """
    for item in entries:
        item["status_only"] = True
        label = "%s [%s]" % (item["name"], item.get("task", name))
        if item["ok"]:
            print(label + " : " + '\033[32m{0}\033[0m (status only)'
                  .format(item["status"]))
        else:
            print(label + " : "
                  + '\033[31mexpected {0}, got {1} ({2})\033[0m'.format(
                      item["expected"], item["status"], item["note"]))


# The set whose cases send mail to the fake SMTP servers of fake_smtp.py.
SENDMAIL_SET = "task_sendmail_check"
# The set whose cases cancel running jobs, see make_cancel_input().
CANCEL_SET = "task_cancel_check"

SLEEP_LINE = re.compile(r"^sleep[ \t]+(\d+(?:\.\d+)?)$")
# "cm_conf <key>=<value>" sets a cm.conf entry, "cm_conf <key>" removes it;
# either restarts the manager server, see change_cm_conf().
CM_CONF_LINE = re.compile(r"^cm_conf[ \t]+([A-Za-z_][A-Za-z_0-9]*)"
                          r"(?:[ \t]*=[ \t]*(\S+))?[ \t]*$")
# "cm_restart" restarts the manager server and leaves cm.conf alone.
CM_RESTART_LINE = re.compile(r"^cm_restart[ \t]*$")
# "statdump_procs <db> <count>" checks the statdump processes of <db> on this
# host, see check_statdump_procs().
# "autojobs_conf <service>.<key>=<value>" writes a string member into
# $CUBRID/conf/autojobs.conf directly, "autojobs_conf <service>.<key>"
# removes it; see change_autojobs_conf().
STATDUMP_PROCS_LINE = re.compile(r"^statdump_procs[ \t]+(\S+)[ \t]+(\d+)[ \t]*$")
AUTOJOBS_CONF_LINE = re.compile(r"^autojobs_conf[ \t]+([A-Za-z_][A-Za-z_0-9]*)"
                                r"\.([A-Za-z_][A-Za-z_0-9]*)"
                                r"(?:[ \t]*=[ \t]*(\S+))?[ \t]*$")
# "no_tmp_file <prefix>" checks that no file of $CUBRID/tmp starts with
# <prefix>, see check_no_tmp_file().
NO_TMP_FILE_LINE = re.compile(r"^no_tmp_file[ \t]+(\S+)[ \t]*$")


def do_all_jobs(token):
    with open(LIST_FILE, "r") as tasks:
        for line in tasks:
            line = line.rstrip()
            if line == "":
                continue
            if line[0] == '/':
                print('\n\033[33m{0}\033[0m'.format(line))
                continue
            # "sleep <seconds>" waits before the next case. Tasks that answer
            # before their work is done need it: the request returns, but the
            # database is still busy, and the next case on the same database is
            # refused while it is. It is a scenario decision, not a property of
            # a case, so it lives in the list rather than in a case file.
            wait = SLEEP_LINE.match(line)
            if wait:
                if no_sleep:
                    # A server that answers only when the work is done has
                    # nothing to wait for, and the waits are the bulk of the
                    # run; the same list then serves both kinds of server.
                    print("\033[33m%s (ignored, --no-sleep)\033[0m" % line)
                    continue
                seconds = float(wait.group(1))
                print("sleep %s" % wait.group(1))
                time.sleep(seconds)
                continue
            conf = CM_CONF_LINE.match(line)
            if conf:
                # The restart ends every session, the runner's own as well.
                token = change_cm_conf(conf.group(1), conf.group(2))
                continue
            if CM_RESTART_LINE.match(line):
                token = restart_manager("cm_restart")
                continue
            procs = STATDUMP_PROCS_LINE.match(line)
            if procs:
                check_statdump_procs(line, procs.group(1), int(procs.group(2)))
                continue
            jobs = AUTOJOBS_CONF_LINE.match(line)
            if jobs:
                change_autojobs_conf(jobs.group(1), jobs.group(2), jobs.group(3))
                continue
            tmp_file = NO_TMP_FILE_LINE.match(line)
            if tmp_file:
                check_no_tmp_file(line, tmp_file.group(1))
                continue
            name, expected, status_only, must_be_sync = parse_list_line(line)
            do_one_job(name, case_path(name), token, expected,
                       status_only=status_only, must_be_sync=must_be_sync)


def first_difference(expected_txt, actual):
    """Point at the first differing line, so the log says what moved."""
    exp = expected_txt.split("\n")
    got = actual.split("\n")
    for i in range(max(len(exp), len(got))):
        a = exp[i] if i < len(exp) else "<missing>"
        b = got[i] if i < len(got) else "<missing>"
        if a != b:
            return "line %d: answer %s / result %s" % (i + 1, a.strip(), b.strip())
    return "no line differs (trailing content only)"


def dump_one(name, token):
    """Run a single task case with the real token and print its raw response.

    Used to capture actual response values, e.g. to verify or update the API
    documentation. The stale token in the case file is replaced with `token`.

    A case with "test_confdata_file" is refused before anything is sent: only
    do_one_job() fills confdata in and puts the file back, and without confdata
    broker_setparam empties cubrid_broker.conf.
    """
    request = load_task(case_path(name))
    reqs = request if isinstance(request, list) else [request]
    if any("test_confdata_file" in req for req in reqs):
        print("\033[31m%s: a case with \"test_confdata_file\" cannot be "
              "dumped, it would overwrite the conf file.\033[0m" % name)
        sys.exit(1)
    for req in reqs:
        req["token"] = token
        response = exec_task(cmsip, port, url, json.dumps(req))
        try:
            data = json.loads(response.decode(errors="replace"))
            print(json.dumps(data, indent=3, sort_keys=True, ensure_ascii=False))
        except ValueError:
            print(response.decode(errors="replace"))
            continue
        # Print the final response of a job too: the immediate one of an
        # async request only says that it started.
        if is_running_job(data):
            final, final_body, problem = follow_job(name, data, token)
            print(final_body if problem else
                  json.dumps(final, indent=3, sort_keys=True,
                             ensure_ascii=False))


def stop_test_servers():
    """Shut down any server still running for a database the suite creates.

    A stopdb that does not finish leaves "cub_server <db>" behind. Deleting the
    directory underneath it does not kill it, and the next run then fails on
    "database is active" or on volumes it cannot mount, so the damage carries
    over from run to run until someone kills the process by hand.
    """
    cubrid_bin = os.path.join(CUBRID, "bin", "cubrid")
    for name in TEST_DBS:
        if subprocess.call(["pgrep", "-f", "^cub_server %s$" % name],
                           stdout=subprocess.DEVNULL) != 0:
            continue
        subprocess.call([cubrid_bin, "server", "stop", name],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.call(["pkill", "-9", "-f", "^cub_server %s$" % name],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def reset_test_dbs():
    """Drop whatever a previous run left behind.

    A run that dies half way through leaves database directories and
    databases.txt entries around, and the next run then fails on names that are
    already taken. Only the databases the suite creates itself are touched.
    """
    stop_test_servers()
    for name in TEST_DBS:
        shutil.rmtree(os.path.join(CUBRID_DATABASES, name), ignore_errors=True)

    dblist = os.path.join(CUBRID_DATABASES, "databases.txt")
    try:
        with open(dblist, "r") as f:
            lines = f.readlines()
    except IOError:
        return
    def is_test_db(line):
        fields = line.split()
        return not line.startswith("#") and fields and fields[0] in TEST_DBS

    kept = [l for l in lines if not is_test_db(l)]
    if len(kept) != len(lines):
        with open(dblist, "w") as f:
            f.writelines(kept)


def probe(request):
    """Run a task without recording it, for the setup code below."""
    request["token"] = token
    try:
        return json.loads(exec_task(cmsip, port, url, json.dumps(request)).decode())
    except ValueError:
        return {}


def find_tranindex(pid, timeout=15):
    """Return the transaction index demodb gave the client running as `pid`.

    The index is reported as "1(ACTIVE)" but killtran wants a bare number.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        data = probe({"task": "gettransactioninfo", "dbname": "demodb"})
        for entry in data.get("transactioninfo", []):
            for tran in entry.get("transaction", []):
                if tran.get("pid") == str(pid):
                    match = re.match(r"\d+", tran.get("tranindex", ""))
                    if match:
                        return match.group(0)
        time.sleep(0.5)
    return ""


def record_helper_pid(proc):
    """Remember a helper process so a killed run can be cleaned up later.

    clean_env() is skipped when the run dies on SIGKILL, and the sleep would
    then sit there for an hour while the csql session keeps a transaction open
    on demodb. The pid is written together with the command line so the next
    run only kills a pid that is still the process we started.
    """
    helper_procs.append(proc)
    directory = os.path.dirname(HELPER_PID_FILE)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    with open(HELPER_PID_FILE, "a") as f:
        f.write("%d %s\n" % (proc.pid, " ".join(proc.args)))


def sweep_stale_helpers():
    """Kill helpers a previous run left behind, and only those."""
    try:
        with open(HELPER_PID_FILE) as f:
            entries = [line.split(None, 1) for line in f if line.strip()]
    except IOError:
        return
    for pid, cmdline in entries:
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                running = f.read().replace(b"\0", b" ").decode().strip()
        except IOError:
            continue        # already gone, or not ours any more
        if running == cmdline.strip():
            print("killing helper left over from an earlier run: %s %s"
                  % (pid, running))
            try:
                os.kill(int(pid), signal.SIGKILL)
            except OSError:
                pass
    os.remove(HELPER_PID_FILE)


def open_transaction():
    """Open a transaction on demodb and leave it open.

    With autocommit off the transaction lives until the process exits, and the
    process exits on its own when the runner dies, because stdin is a pipe.
    """
    csql = subprocess.Popen(
        [os.path.join(CUBRID, "bin", "csql"), "--CS-mode", "-u", "dba", "demodb"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, universal_newlines=True)
    record_helper_pid(csql)
    csql.stdin.write(";autocommit off\nselect count(*) from db_class;\n")
    csql.stdin.flush()
    return csql


def start_kill_targets():
    """Give killprocess and killtransaction something that really exists.

    Both cases used to carry a hardcoded id (pid 99999, tranindex "2(+)"), so
    they failed on every host. The suite now creates its own victims and passes
    their real ids in through $TEST_KILL_PID / $TEST_TRANINDEX.
    """
    sweep_stale_helpers()

    dummy = subprocess.Popen(["sleep", "3600"], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    record_helper_pid(dummy)
    runtime_vars["$TEST_KILL_PID"] = str(dummy.pid)

    # Two transactions, not one: killtransaction reports the transactions that
    # are still there after the kill, so with a single victim it can only ever
    # answer "transactioninfo": null. The second one is the bystander.
    victim, bystander = (open_transaction(), open_transaction())

    tranindex = find_tranindex(victim.pid)
    if not tranindex:
        print("\033[33mno transaction found on demodb, killtransaction will "
              "fail.\033[0m")
    runtime_vars["$TEST_TRANINDEX"] = tranindex
    if not find_tranindex(bystander.pid):
        print("\033[33monly one transaction on demodb, killtransaction will "
              "report an empty list.\033[0m")


def stop_kill_targets():
    for proc in helper_procs:
        try:
            if proc.stdin:
                proc.stdin.close()
            proc.kill()
            proc.wait(timeout=5)
        except Exception:
            pass
    del helper_procs[:]
    try:
        os.remove(HELPER_PID_FILE)
    except OSError:
        pass


def make_loaddb_input(tmpdir):
    """Unload demodb into a throwaway schema/objects pair for the loaddb case.

    loaddb runs with delete_orignal_files=y, so it consumes whatever it is
    pointed at. It used to be pointed at demodb's own dump, which the unloaddb
    case (much later in the list) regenerates -- meaning loaddb was really
    reading the *previous* run's output, and a run that died in between broke
    the next one with "file does not exists". Its input is now produced here,
    in $CUBRID_DATABASES: loaddb reads only files under allowed_db_dirs of
    cm.conf (default $CUBRID_DATABASES), and with delete_orignal_files=y it
    really deletes them.
    """
    for suffix in ("schema", "objects", "indexes", "trigger"):
        try:
            os.remove(os.path.join(tmpdir, "test_loaddb_%s" % suffix))
        except OSError:
            pass
    subprocess.call([os.path.join(CUBRID, "bin", "cubrid"), "unloaddb",
                     "--CS-mode", "-u", "dba", "-O", tmpdir,
                     "--output-prefix", "test_loaddb", "demodb"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# Input of the loaddb cases of task_cancel_check, in $CUBRID_DATABASES: a table
# of a million rows (about 300 MB), so that loaddb, unloaddb and backupdb of it
# still run when the case cancels them.
CANCEL_INPUT_ROWS = 1000000
CANCEL_INPUT_SCHEMA = "test_cancel_schema"
CANCEL_INPUT_OBJECTS = "test_cancel_objects"


def make_cancel_input():
    schema = ("CREATE TABLE [dba].[cancel_data] "
              "([id] INTEGER, [val] STRING);\n")
    with open(os.path.join(CUBRID_DATABASES, CANCEL_INPUT_SCHEMA), "w") as f:
        f.write(schema)
    val = "x" * 300
    with open(os.path.join(CUBRID_DATABASES, CANCEL_INPUT_OBJECTS), "w") as f:
        f.write("%id [dba].[cancel_data] 1\n"
                "%class [dba].[cancel_data] ([id] [val])\n")
        for i in range(CANCEL_INPUT_ROWS):
            f.write("%d '%s'\n" % (i, val))
    # cancel_loaddb checks with "test_file_mode" that loaddb kept the file
    os.chmod(os.path.join(CUBRID_DATABASES, CANCEL_INPUT_OBJECTS), 0o644)


def remove_cancel_input():
    if not CUBRID_DATABASES:
        # Not known yet: the paths would resolve against the current directory.
        return
    for name in (CANCEL_INPUT_SCHEMA, CANCEL_INPUT_OBJECTS):
        try:
            os.remove(os.path.join(CUBRID_DATABASES, name))
        except OSError:
            pass


# checkdb_inputclassfile reads the list under $CUBRID_DATABASES, which is in
# allowed_db_dirs of cm.conf by default. checkdb_inputclassfile_tmp asks for
# the same list in $CUBRID/tmp, which is not, and must be refused although
# the file is there.
CHECKDB_CLASS_LIST = "test_checkdb_class_list"


def checkdb_class_list_paths():
    return [os.path.join(CUBRID_DATABASES, CHECKDB_CLASS_LIST),
            os.path.join(CUBRID, "tmp", CHECKDB_CLASS_LIST)]


def make_checkdb_class_lists():
    for path in checkdb_class_list_paths():
        with open(path, "w") as f:
            f.write("public.athlete\npublic.event\n")


def remove_checkdb_class_lists():
    for path in checkdb_class_list_paths():
        try:
            os.remove(path)
        except OSError:
            pass


def demodb_is_up():
    return subprocess.call(["pgrep", "-f", "^cub_server demodb$"],
                           stdout=subprocess.DEVNULL) == 0


def wait_for_mon_data(timeout=120):
    """Wait until the monitoring gather has registered the volumes.

    set_mon_interval resizes vol_mon, and that file is only created once a
    gather run has registered the volumes of a database. Called straight after
    a restart it would find no file and fail, and the failed reset_meta leaves
    the meta inconsistent for good, so the run has to wait for the first sample
    before it touches any of the monitoring cases.

    The volumes come from spacedb, so they are only registered while the
    database is up. With demodb down the gather still writes db_mon and leaves
    k_total_vol_num at 0 for good -- waiting the full timeout would only delay
    the run before the same failure, so that case is reported at once.
    """
    meta = os.path.join(CUBRID, "var", "manager", "mon_data", "meta.json")
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with open(meta) as f:
                if json.load(f).get("k_total_vol_num", 0) > 0:
                    return True
        except (IOError, ValueError):
            pass
        if not demodb_is_up():
            print("\033[33mdemodb is not running, so the monitoring gather "
                  "cannot register its volumes: set_mon_interval and the "
                  "volume cases of get_mon_statistic will fail. Start demodb "
                  "and run again.\033[0m")
            return False
        time.sleep(2)
    print("\033[33mno monitoring data collected within %d s; the "
          "set_mon_interval and get_mon_statistic cases will fail. Check "
          "support_mon_statistic in cm.conf.\033[0m" % timeout)
    return False


def copy_extra_files():
    """Copy task_test_config/copy_files/ into $CUBRID, keeping its folders.

    Whatever sits under that directory lands at the same relative path under
    $CUBRID (copy_files/log/manager/x.log -> $CUBRID/log/manager/x.log).
    Does nothing when the directory is absent.
    """
    srcroot = os.path.join(TEST_CONFIG_DIR, "copy_files")
    if not os.path.isdir(srcroot):
        return
    for root, _dirs, files in os.walk(srcroot):
        rel = os.path.relpath(root, srcroot)
        destdir = CUBRID if rel == "." else os.path.join(CUBRID, rel)
        if not os.path.isdir(destdir):
            os.makedirs(destdir)
        for name in files:
            shutil.copy(os.path.join(root, name), destdir)


# Decoys for the log file name matching of getlogfileinfo, getloginfo and
# getdberrorlog (CBRD-26446). A broker or database name can hold '_', which is
# also the separator after the name in its log file names, so each decoy
# starts with the name of an instance the suite uses (query_editor, demodb)
# but belongs to another one, or is a directory named like a log file.
#
# The "listed" files are the other way round: logs of query_editor that the
# engine names otherwise than "<name>_<cas>.*" (the log of the connections
# the ACL rejects, the backups, the query replace log), which a rule that is
# too strict would drop. The SHARD=ON names of query_editor (a SHARD=OFF
# broker) are decoys, and so is "<name>.err": the engine writes nothing to
# the broker error log path.
#
# getlogfileinfo is compared against its .answer, which must list the
# "listed" files and none of the decoys. getlogfileinfo_query_editor_1 asks
# for a broker "query_editor_1": the CAS 1 logs of query_editor, its
# error log "query_editor_1.err" included, must not be listed for it.
# getloginfo grows with every run and is checked for status only, so the
# database side is checked through getdberrorlog, which filters by mtime: every
# file here gets NAME_MATCH_MTIME, and getdberrorlog_name_match asks for that
# day only, which leaves out the live logs of demodb. Of the server logs only
# the "own" file belongs to demodb and is to be listed.
NAME_MATCH_DECOYS = (
    # (path under $CUBRID, kind)
    ("log/broker/query_editor_a.access", "file"),
    ("log/broker/error_log/query_editor_a_1.err", "file"),
    ("log/broker/sql_log/query_editor_a_1.sql.log", "file"),
    ("log/broker/sql_log/query_editor_9.sql.log", "dir"),
    # names of a SHARD=ON broker: proxy access log, <proxy>_<shard>_<cas>
    ("log/broker/query_editor_7.access", "file"),
    ("log/broker/sql_log/query_editor_1_0_1.sql.log", "file"),
    # the broker error log path, which the engine does not write
    ("log/broker/query_editor.err", "file"),
    ("log/broker/query_editor.err.1261117.1030", "file"),
    # the CAS 1 error log of query_editor, not a log of "query_editor_1"
    ("log/broker/error_log/query_editor_1.err", "listed"),
    # logs of query_editor that have no "_<cas>"
    ("log/broker/query_editor.access.20261117103000", "listed"),
    ("log/broker/query_editor.access.denied", "listed"),
    ("log/broker/error_log/query_editor_qr_rule.err", "listed"),
    ("log/server/demodb_20010101_1200.err", "own"),
    ("log/server/demodb_a_20010101_1200.err", "file"),
    ("log/server/demodbx_20010101_1200.err", "file"),
    ("log/server/demodb_20010101_1201.err", "dir"),
)
NAME_MATCH_MTIME = time.mktime((2001, 1, 1, 12, 0, 0, 0, 0, -1))
# What the suite writes into each decoy. The decoy paths can also be the real
# logs of a broker or database of the host (a broker named query_editor_a),
# so a path is only ever overwritten or removed when it holds exactly this:
# a file with this content, or a directory holding only NAME_MATCH_MARKER.
NAME_MATCH_CONTENT = {
    "own": "own error log of demodb for getdberrorlog_name_match\n",
    "file": "decoy that must not be listed (CBRD-26446)\n",
    "listed": "log of query_editor laid by test_tasks.py (CBRD-26446)\n",
    "dir": "decoy directory laid by test_tasks.py (CBRD-26446)\n",
}
NAME_MATCH_MARKER = ".cbrd26446_decoy"
# Temporary name of a decoy being laid, "<prefix><pid>.<decoy name>". It
# starts with '.', so no instance name matches it as a log file name.
NAME_MATCH_TMP_PREFIX = ".cbrd26446_decoy_tmp."


def is_name_match_decoy(path, kind):
    """Tell whether path is a decoy this suite laid, not a file of the host."""
    if os.path.islink(path):
        return False
    if kind == "dir":
        if not os.path.isdir(path):
            return False
        try:
            if os.listdir(path) != [NAME_MATCH_MARKER]:
                return False
            path = os.path.join(path, NAME_MATCH_MARKER)
        except OSError:
            return False
        if os.path.islink(path):
            return False
    if not os.path.isfile(path):
        return False
    expected = NAME_MATCH_CONTENT[kind]
    try:
        if os.path.getsize(path) != len(expected.encode()):
            return False
        with open(path, "r") as f:
            return f.read() == expected
    except (OSError, UnicodeDecodeError):
        return False


def make_name_match_decoys():
    """Lay NAME_MATCH_DECOYS under $CUBRID (see there).

    A path that already holds something other than a decoy of this suite is
    left alone: it is a real log of the host, and it stays as it is.

    Each decoy is completed under a temporary name (NAME_MATCH_TMP_PREFIX) and
    then renamed to its path, so a run killed half way leaves a temporary
    entry, which the next run removes, never a partial decoy at the path. A
    partial decoy would not pass is_name_match_decoy(), so it would block the
    path for every later run.
    """
    remove_name_match_decoys()
    for rel, kind in NAME_MATCH_DECOYS:
        path = os.path.join(CUBRID, rel)
        if os.path.lexists(path):
            print("warning: %s already exists and is not a decoy of this "
                  "suite; left as it is" % path)
            continue
        parent = os.path.dirname(path)
        if not os.path.isdir(parent):
            os.makedirs(parent)
        tmp = os.path.join(parent, "%s%d.%s" % (NAME_MATCH_TMP_PREFIX,
                                                os.getpid(),
                                                os.path.basename(path)))
        if kind == "dir":
            os.mkdir(tmp)
            with open(os.path.join(tmp, NAME_MATCH_MARKER), "w") as f:
                f.write(NAME_MATCH_CONTENT[kind])
        else:
            with open(tmp, "w") as f:
                f.write(NAME_MATCH_CONTENT[kind])
        if os.path.lexists(path):
            # Appeared while the decoy was being written: keep it, drop ours.
            remove_name_match_tmp(tmp)
            continue
        os.rename(tmp, path)
        # After the rename: a run killed before this leaves a complete decoy
        # with the wrong mtime, which the next run removes and lays again.
        os.utime(path, (NAME_MATCH_MTIME, NAME_MATCH_MTIME))


def remove_name_match_tmp(tmp):
    """Remove a temporary entry of make_name_match_decoys()."""
    try:
        if os.path.isdir(tmp) and not os.path.islink(tmp):
            marker = os.path.join(tmp, NAME_MATCH_MARKER)
            if os.path.lexists(marker):
                os.remove(marker)
            os.rmdir(tmp)
        else:
            os.remove(tmp)
    except OSError:
        pass


def remove_name_match_decoys():
    """Remove the decoys make_name_match_decoys() laid, and nothing else.

    A path is removed only when it still holds what the suite wrote
    (is_name_match_decoy()), so a real log that shares a decoy name survives.
    """
    if not CUBRID:
        # Not known yet: the paths would resolve against the current directory.
        return
    # Temporary entries of a run killed while laying the decoys.
    for parent in sorted(set(os.path.dirname(os.path.join(CUBRID, rel))
                             for rel, _kind in NAME_MATCH_DECOYS)):
        try:
            names = os.listdir(parent)
        except OSError:
            continue
        for name in names:
            if name.startswith(NAME_MATCH_TMP_PREFIX):
                remove_name_match_tmp(os.path.join(parent, name))
    for rel, kind in NAME_MATCH_DECOYS:
        path = os.path.join(CUBRID, rel)
        if not is_name_match_decoy(path, kind):
            continue
        try:
            if kind == "dir":
                os.remove(os.path.join(path, NAME_MATCH_MARKER))
                os.rmdir(path)
            else:
                os.remove(path)
        except OSError:
            pass


# Files of the file_exec_* cases of task_auth_check (CBRD-27831), under
# $CUBRID/tmp: executable files with each execute bit on its own, a link to
# one, files that are not executable, and a file whose backup (.bak) is
# executable. (name, mode); a mode of None is the link to
# authtest_exec_0755.sh.
EXEC_WRITE_FILES = (("authtest_exec_0755.sh", 0o755),
                    ("authtest_exec_0700.sh", 0o700),
                    ("authtest_exec_0744.sh", 0o744),
                    ("authtest_exec_0654.sh", 0o654),
                    ("authtest_exec_0645.sh", 0o645),
                    ("authtest_exec_link.conf", None),
                    ("authtest_noexec_0640.conf", 0o640),
                    ("authtest_noexec_0600.conf", 0o600),
                    ("authtest_bak_target.conf", 0o640),
                    ("authtest_bak_target.conf.bak", 0o755))
EXEC_WRITE_TEXT = "#!/bin/sh\necho authtest exec fixture\n"
# what the cases write and must find created without an execute bit
EXEC_WRITE_NEW_FILES = ("authtest_exec_new.conf", "authtest_exec_new_private.conf")


def remove_exec_write_files():
    """Remove the files of make_exec_write_files() and what the case wrote.

    writeandsaveconf backs a file up to <file>.bak before writing it, so the
    backups go as well.
    """
    if not CUBRID:
        # Not known yet: the paths would resolve against the current directory.
        return
    tmpdir = os.path.join(CUBRID, "tmp")
    names = [name for name, _mode in EXEC_WRITE_FILES] + list(EXEC_WRITE_NEW_FILES)
    for name in names:
        for path in (os.path.join(tmpdir, name),
                     os.path.join(tmpdir, name + ".bak")):
            try:
                if os.path.lexists(path):
                    os.remove(path)
            except OSError:
                pass


def make_exec_write_files():
    """Lay EXEC_WRITE_FILES under $CUBRID/tmp (see there)."""
    remove_exec_write_files()
    tmpdir = os.path.join(CUBRID, "tmp")
    for name, mode in EXEC_WRITE_FILES:
        path = os.path.join(tmpdir, name)
        if mode is None:
            os.symlink("authtest_exec_0755.sh", path)
            continue
        with open(path, "w") as f:
            f.write(EXEC_WRITE_TEXT)
        # chmod, not the mode of open(): the umask must not take bits away
        os.chmod(path, mode)


# The script of the runscript cases of task_status_check and
# task_result_check, in $CUBRID/conf.
RUNSCRIPT_FILE = "test_runscript.sh"
# Files of the script_path case of task_auth_check: (path, mode), the path
# relative to $CUBRID, or to $CUBRID_DATABASES when it starts with "@db/". A
# mode of None makes a link to tmp/authtest_script_tmp.sh instead.
SCRIPT_PATH_FILES = (("conf/authtest_script_ok.sh", 0o700),
                     ("conf/authtest_script_group_w.sh", 0o775),
                     ("conf/authtest_script_others_w.sh", 0o757),
                     ("conf/authtest_script_link.sh", None),
                     ("conf/authtest_script_sub/sub.sh", 0o700),
                     ("tmp/authtest_script_tmp.sh", 0o700),
                     ("@db/authtest_script_db.sh", 0o700))
# what the case creates with writeandsaveconf
SCRIPT_PATH_NEW_FILE = "conf/authtest_script_new.sh"
SCRIPT_PATH_SUBDIR = "conf/authtest_script_sub"


def make_script(path, mode):
    """A script that only prints a line, with `mode` whatever the umask."""
    if os.path.lexists(path):
        os.remove(path)
    with open(path, "w") as f:
        f.write("#!/bin/sh\necho runscript test\n")
    os.chmod(path, mode)


def script_path_file(rel):
    """The path of an entry of SCRIPT_PATH_FILES."""
    if rel.startswith("@db/"):
        return os.path.join(CUBRID_DATABASES, rel[len("@db/"):])
    return os.path.join(CUBRID, rel)


def remove_script_files():
    """Remove the runscript scripts, of the script_path case too."""
    if not CUBRID or not CUBRID_DATABASES:
        # Not known yet: the paths would resolve against the current directory.
        return
    paths = [os.path.join(CUBRID, "conf", RUNSCRIPT_FILE),
             os.path.join(CUBRID, SCRIPT_PATH_NEW_FILE)]
    paths += [script_path_file(rel) for rel, _mode in SCRIPT_PATH_FILES]
    for path in paths:
        try:
            if os.path.lexists(path):
                os.remove(path)
        except OSError:
            pass
    try:
        os.rmdir(os.path.join(CUBRID, SCRIPT_PATH_SUBDIR))
    except OSError:
        pass


def make_script_path_files():
    """Lay SCRIPT_PATH_FILES (see there)."""
    new_file = os.path.join(CUBRID, SCRIPT_PATH_NEW_FILE)
    if os.path.lexists(new_file):
        os.remove(new_file)
    subdir = os.path.join(CUBRID, SCRIPT_PATH_SUBDIR)
    if not os.path.isdir(subdir):
        os.makedirs(subdir)
    for rel, mode in SCRIPT_PATH_FILES:
        path = script_path_file(rel)
        if mode is not None:
            make_script(path, mode)
            continue
        if os.path.lexists(path):
            os.remove(path)
        os.symlink(os.path.join(CUBRID, "tmp", "authtest_script_tmp.sh"), path)


# Directories of the file_exec_copy case of task_auth_check, under
# $CUBRID/tmp: {directory: {file: mode}}. copyfolder must not overwrite the
# executable job.sh of authtest_copy_dest with job.sh of authtest_copy_src,
# and copies run.sh of authtest_copy_exec_src without its execute bits.
COPY_DIRS = {"authtest_copy_src": {"job.sh": 0o644},
             "authtest_copy_dest": {"job.sh": 0o755},
             "authtest_copy_exec_src": {"run.sh": 0o755}}
# what the case creates with copyfolder
COPY_NEW_DIRS = ("authtest_copy_new_exec", "authtest_copy_new_plain")


def remove_copy_dirs():
    """Remove the directories of make_copy_dirs() and what the case copied."""
    if not CUBRID:
        # Not known yet: the paths would resolve against the current directory.
        return
    for name in list(COPY_DIRS) + list(COPY_NEW_DIRS):
        shutil.rmtree(os.path.join(CUBRID, "tmp", name), ignore_errors=True)


def make_copy_dirs():
    """Lay COPY_DIRS under $CUBRID/tmp (see there)."""
    remove_copy_dirs()
    for name, files in COPY_DIRS.items():
        directory = os.path.join(CUBRID, "tmp", name)
        os.makedirs(directory)
        for filename, mode in files.items():
            path = os.path.join(directory, filename)
            with open(path, "w") as f:
                f.write(EXEC_WRITE_TEXT if mode & 0o111
                        else "#!/bin/sh\necho authtest copied\n")
            # chmod, not the mode of open(): the umask must not take bits away
            os.chmod(path, mode)


# Directories of the file_exec_createdb case of task_auth_check, under
# $CUBRID_DATABASES: {directory: executable file in it}. createdb must not
# write cubrid.conf or extvol.spec there while they are executable.
CREATEDB_DIRS = {"authtest_exec_conf": "cubrid.conf",
                 "authtest_exec_spec": "extvol.spec"}


def remove_createdb_dirs():
    """Remove the directories of make_createdb_dirs()."""
    if not CUBRID_DATABASES:
        # Not known yet: the paths would resolve against the current directory.
        return
    for name in CREATEDB_DIRS:
        shutil.rmtree(os.path.join(CUBRID_DATABASES, name), ignore_errors=True)


def make_createdb_dirs():
    """Lay CREATEDB_DIRS under $CUBRID_DATABASES (see there)."""
    remove_createdb_dirs()
    for name, filename in CREATEDB_DIRS.items():
        directory = os.path.join(CUBRID_DATABASES, name)
        os.makedirs(directory)
        path = os.path.join(directory, filename)
        with open(path, "w") as f:
            f.write(EXEC_WRITE_TEXT)
        # chmod, not the mode of open(): the umask must not take bits away
        os.chmod(path, 0o755)


def build_env():
    """Create what the test cases expect to find on the host."""
    # reset_leftovers() already did this with the paths from the environment;
    # repeat it with the ones getenv reported, in case they are not the same.
    reset_test_dbs()
    # copydb_advance copies a database into this directory.
    dest = os.path.join(CUBRID_DATABASES, "destinationdb1")
    if not os.path.isdir(dest):
        os.makedirs(dest)
    # getcaslogtopresult and removecasrunnertmpfile read these files.
    tmpdir = os.path.join(CUBRID, "tmp")
    srcdir = os.path.join(TEST_CONFIG_DIR, "tmp_file_for_test")
    for name in os.listdir(srcdir):
        shutil.copy(os.path.join(srcdir, name), tmpdir)
    # removelog deletes the file it is given, so give it a disposable one.
    with open(os.path.join(tmpdir, "test_removelog.log"), "w") as f:
        f.write("dummy log line for removelog test\n")
    # runscript runs only a script directly under $CUBRID/conf that only the
    # user CMS runs as (this suite runs as that user) and root can change.
    make_script(os.path.join(CUBRID, "conf", RUNSCRIPT_FILE), 0o700)
    # analyzecaslog runs broker_log_top over a broker SQL log. Pointed at a live
    # CAS log it answers "resultlist": null, because nothing in this suite sends
    # SQL through a broker and broker_log_top then writes an empty report. This
    # fixture carries two executed queries so the parsing is actually covered.
    shutil.copy(os.path.join(TEST_CONFIG_DIR, "test_analyzecaslog.sql.log"), tmpdir)
    # getfolderswithkeyword searches for directories whose name contains the
    # keyword ("res"). Without one it answers "folders": null.
    folder = os.path.join(tmpdir, "test_result_folder")
    if not os.path.isdir(folder):
        os.makedirs(folder)
    # getfolderswithkeyword_multi: two folders and a file that "test_multi_*"
    # matches. Both folders must be in the response, and the file must not
    # (CBRD-29031).
    for name in ("test_multi_folder_1", "test_multi_folder_2"):
        folder = os.path.join(tmpdir, name)
        if not os.path.isdir(folder):
            os.makedirs(folder)
    with open(os.path.join(tmpdir, "test_multi_file"), "w") as f:
        f.write("not a folder\n")
    make_loaddb_input(CUBRID_DATABASES)
    make_checkdb_class_lists()
    copy_extra_files()
    # Decoys for the log file name matching cases (CBRD-26446).
    make_name_match_decoys()
    # Files writeandsaveconf must refuse to write (CBRD-27831).
    make_exec_write_files()
    # Scripts runscript must refuse to run, and one it runs.
    make_script_path_files()
    # Executable files copyfolder must not overwrite.
    make_copy_dirs()
    # Executable files createdb must not write.
    make_createdb_dirs()
    # adddbmtuser creates "yifan" and deletedbmtuser drops it again. A run that
    # died between the two leaves the user behind, and the next adddbmtuser
    # then fails with "already exist"; this is a no-op when it is not there.
    probe({"task": "deletedbmtuser", "targetid": "yifan"})
    wait_for_mon_data()
    start_kill_targets()
    if REPORT_BASE == CANCEL_SET:
        make_cancel_input()
    if REPORT_BASE == SENDMAIL_SET:
        # The SMTP servers sendmail and automail are pointed at by "cm_conf smtp_server=..."
        # lines; a taken port stops the run (OSError).
        for warning in fake_smtp.start():
            print("\033[33mwarning: %s\033[0m" % warning)


def clean_env():
    """Remove what this run created. Runs from the finally block."""
    stop_kill_targets()
    fake_smtp.stop()
    reset_test_dbs()
    remove_name_match_decoys()
    remove_exec_write_files()
    remove_script_files()
    remove_copy_dirs()
    remove_createdb_dirs()
    remove_checkdb_class_lists()
    remove_cancel_input()


def reset_leftovers():
    """Do the end of run cleanup again, before this run starts.

    clean_env() only runs when the run reaches its finally block; a run killed
    with SIGKILL, or one that died on a service that would not come back, never
    gets there and leaves its databases, its stray cub_server processes and its
    helper processes behind. Repeating the work up front means a broken run
    poisons at most itself.

    It runs before restart_services() on purpose: a stray "cub_server <db>" has
    to go before "cubrid service stop", not after, or the service comes back up
    with it still holding volumes that are about to be deleted.

    The paths come from the environment here, because the authoritative ones
    are only known after getenv, which needs a server that is not up yet.
    build_env() repeats reset_test_dbs() with those values in case the two
    disagree.
    """
    global CUBRID, CUBRID_DATABASES
    CUBRID = os.environ["CUBRID"]
    CUBRID_DATABASES = os.environ["CUBRID_DATABASES"]
    print("cleaning up after any earlier run ...")
    sweep_stale_helpers()
    reset_test_dbs()
    remove_name_match_decoys()
    remove_exec_write_files()
    remove_script_files()
    remove_copy_dirs()
    remove_createdb_dirs()
    remove_cancel_input()


def xml_escape(text):
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def detail_xml_path(path):
    """`log/result.xml` -> `log/result_detail.xml`."""
    root, ext = os.path.splitext(path)
    return root + "_detail" + ext


def write_junit_xml(path, with_response=False):
    """Write the report the CI job collects.

    Two files are produced: the plain one stays small enough to skim, and the
    "_detail" one carries the full response of every case in <system-out>, so
    that the documented samples in docs/api/*.md can be checked against what
    the server really answers without re-running anything.
    """
    failures = sum(1 for r in results if not r["ok"])
    directory = os.path.dirname(path)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)

    with open(path, "w") as out:
        out.write('<?xml version="1.0" encoding="UTF-8"?>\n')
        out.write('<testsuites tests="%d" failures="%d" disabled="0" '
                  'errors="0" time="0" name="AllTests">\n'
                  % (len(results), failures))
        out.write('<testsuite name="CMSERVER_TEST" tests="%d" failures="%d" '
                  'disabled="0" errors="0" time="0">\n'
                  % (len(results), failures))
        for item in results:
            out.write('<testcase name="%s" file="%s" task="%s" status="run" '
                      'time="0" classname="CMSERVER_TEST">\n'
                      % (xml_escape(item["name"]), xml_escape(item["file"]),
                         xml_escape(item.get("task", ""))))
            if item.get("timeout_fallback"):
                out.write('<properties><property name="timeout_fallback" '
                          'value="yes"/></properties>\n')
            if item.get("skipped"):
                out.write('<skipped message="%s"/>\n' % xml_escape(item["note"]))
            elif not item["ok"]:
                out.write('<failure message="%s" type=""></failure>\n'
                          % xml_escape(item["note"]))
            if with_response and item.get("response") is not None:
                # A "]]>" inside the payload would close the section early.
                body = item["response"].replace("]]>", "]]]]><![CDATA[>")
                out.write('<system-out><![CDATA[\n%s\n]]></system-out>\n' % body)
            out.write('</testcase>\n')
        out.write('</testsuite>\n</testsuites>\n')


def wait_for_manager(timeout=90):
    """Block until the manager server answers on cm_port again."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            exec_task(cmsip, port, url, json.dumps({"task": "keepalive"}))
            return True
        except Exception:
            time.sleep(1)
    print("\033[31mthe manager server did not come back up within %d s.\033[0m"
          % timeout)
    return False


def set_cm_conf_entry(cubrid_home, key, value):
    """Set "key=value" in the [cm] section of cm.conf, or remove the key.

    Only lines that set the key are touched; a commented one ("#key=...", as
    the default cm.conf has) is left as it is. value None removes the key, so
    that the manager uses its default.
    """
    path = os.path.join(cubrid_home, "conf", "cm.conf")
    with open(path, "r") as f:
        lines = f.read().split("\n")
    pattern = re.compile(r"^\s*%s\s*[=\s]" % re.escape(key))
    lines = [l for l in lines if not pattern.match(l)]
    if value is not None:
        pos = next((i + 1 for i, l in enumerate(lines) if l.strip() == "[cm]"),
                   len(lines))
        lines.insert(pos, "%s=%s" % (key, value))
    with open(path, "w") as f:
        f.write("\n".join(lines))


def wait_for_port(timeout=90):
    """Block until something accepts connections on cmsip:port.

    exec_task() stops the run on a refused connection, which is right for a
    case but not while waiting for a manager that is still starting.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection((cmsip, port), timeout=2).close()
            return True
        except OSError:
            time.sleep(1)
    return False


def change_cm_conf(key, value):
    """Handle a "cm_conf" line of the list: change cm.conf, restart the manager.

    The manager reads cm.conf only at start, so the change needs a restart,
    and the restart ends every session, the runner's own too. Returns the new
    token of the runner. prepare_confs() puts cm.conf back at the start of
    the next run, so a run that stops halfway does not leave the change
    behind; the list should still undo it at its end.
    """
    require_local_manager("cm_conf")
    cubrid_home = os.environ["CUBRID"]
    set_cm_conf_entry(cubrid_home, key, value)
    if value is None:
        print("cm.conf: removed %s" % key)
    else:
        print("cm.conf: %s=%s" % (key, value))
    return restart_manager("cm_conf")


def change_autojobs_conf(service, key, value):
    """Handle an "autojobs_conf" line of the list: write autojobs.conf directly.

    Sets the string member `key` of the object `service` in
    $CUBRID/conf/autojobs.conf to `value`, or removes it when value is None,
    bypassing setautojobconf. That is how a list makes the file of an older
    version, with a member the current setautojobconf would not store (for
    example smtp_server of mail_config), and checks that the manager does
    not use it. The manager reads the file on every request, so no restart
    is needed. The file is replaced by a rename, as the manager writes it.
    """
    require_local_manager("autojobs_conf")
    path = os.path.join(os.environ["CUBRID"], "conf", "autojobs.conf")
    root = {}
    if os.path.isfile(path):
        with open(path, "r") as f:
            text = f.read()
        if text.strip():
            try:
                root = json.loads(text)
            except ValueError:
                print("\033[31m%s is not JSON; \"autojobs_conf\" cannot change it."
                      "\033[0m" % path)
                sys.exit(1)
    if not isinstance(root, dict):
        print("\033[31m%s is not a JSON object.\033[0m" % path)
        sys.exit(1)
    section = root.get(service)
    if not isinstance(section, dict):
        section = {}
        root[service] = section
    if value is None:
        section.pop(key, None)
        print("autojobs.conf: removed %s.%s" % (service, key))
    else:
        section[key] = value
        print("autojobs.conf: %s.%s=%s" % (service, key, value))
    partial = path + ".cmstest"
    with open(partial, "w") as f:
        json.dump(root, f, indent=2)
        f.write("\n")
    if os.path.isfile(path):
        shutil.copymode(path, partial)
    os.replace(partial, path)


def require_local_manager(directive):
    """Stop the run if the list uses a directive that needs the manager
    server on this host in a set that does not set one up."""
    if not local_env:
        print("\033[31m%s: \"%s\" needs the manager server on this host "
              "(%s does not set one up).\033[0m" % (LIST_FILE, directive, REPORT_BASE))
        sys.exit(1)


def restart_manager(directive):
    """Restart the manager server with "cubrid manager stop" / "start".

    Handles a "cm_restart" line of the list, and the restart of a "cm_conf"
    line. The restart ends every session, the runner's own too, so this
    returns the new token of the runner. The processes the manager server
    started and left running (a statdump) are not touched: a "cm_restart"
    line is how a list checks what the restarted server makes of them.
    """
    require_local_manager(directive)
    cubrid_bin = os.path.join(os.environ["CUBRID"], "bin", "cubrid")
    run_service_cmd([cubrid_bin, "manager", "stop"], "manager stop")
    run_service_cmd([cubrid_bin, "manager", "start"], "manager start")
    if not wait_for_port() or not wait_for_manager():
        print("\033[31mthe manager server did not start after %s.\033[0m"
              % directive)
        sys.exit(1)
    return login_again()


# How long "statdump_procs" waits for the count to settle: a statdump that
# stop_statdump signaled takes a moment to exit.
STATDUMP_PROCS_TIMEOUT = 10


def statdump_workers(dbname):
    """Pids of the statdump workers of dbname run by this user, sorted.

    The dispatcher ("cubrid statdump") wipes its own arguments after it forks
    the worker (hide_cmd_line_args () of the engine), so only the worker still
    shows "statdump -i <interval> <db>[@host]": one statdump is one match.
    """
    pids = []
    uid = os.geteuid()
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            if os.stat("/proc/" + entry).st_uid != uid:
                continue
            with open("/proc/%s/cmdline" % entry, "rb") as f:
                args = [a.decode(errors="replace")
                        for a in f.read().split(b"\0") if a]
        except OSError:
            continue
        if (len(args) == 5 and args[1] == "statdump" and args[2] == "-i"
                and args[4].split("@")[0] == dbname):
            pids.append(int(entry))
    return sorted(pids)


def check_statdump_procs(line, dbname, count):
    """Handle a "statdump_procs <db> <count>" line of the list.

    Passes when exactly <count> statdump workers of <db> run on this host. With
    a count of 1 the statdump must also be the one seen by the previous
    "statdump_procs <db> 1", and if the last response had a "pid", that pid.
    That is how a list checks that a request after a manager restart answered
    the statdump started before it, rather than running a second one. A count
    of 0 forgets the statdump seen.
    """
    require_local_manager("statdump_procs")
    deadline = time.time() + STATDUMP_PROCS_TIMEOUT
    while True:
        pids = statdump_workers(dbname)
        if len(pids) == count or time.time() >= deadline:
            break
        time.sleep(0.5)

    key = "$STATDUMP_PID_" + dbname
    note = ""
    if len(pids) != count:
        note = ("%d statdump process(es) of %s running %s, expected %d"
                % (len(pids), dbname, pids, count))
    elif count == 1:
        pid = str(pids[0])
        answered = last_response["pid"]
        seen = runtime_vars.get(key)
        if answered is not None and str(answered) != pid:
            note = ("the last response answered pid %s, but the statdump of "
                    "%s running is %s" % (answered, dbname, pid))
        elif seen is not None and seen != pid:
            note = ("the statdump of %s running is %s, not %s seen before"
                    % (dbname, pid, seen))
        else:
            runtime_vars[key] = pid
    elif count == 0:
        runtime_vars.pop(key, None)

    record(line, LIST_FILE, "statdump_procs",
           "failure" if note else "success", note, "success")


def check_no_tmp_file(line, prefix):
    """Handle a "no_tmp_file <prefix>" line of the list.

    Passes when no file of $CUBRID/tmp, where the manager writes its temporary
    files, starts with <prefix>. A task that writes a temporary file of its
    own (checkdb and compactdb write "class-names" to one) is followed by this
    line after each way it ends, so that every one of them is seen to remove
    the file.
    """
    require_local_manager("no_tmp_file")
    tmp_dir = os.path.join(CUBRID, "tmp")
    try:
        left = sorted(name for name in os.listdir(tmp_dir)
                      if name.startswith(prefix))
        note = ""
        if left:
            note = "%d file(s) left in %s: %s" % (len(left), tmp_dir,
                                                  ", ".join(left))
    except OSError as e:
        note = "cannot list %s: %s" % (tmp_dir, e)

    record(line, LIST_FILE, "no_tmp_file",
           "failure" if note else "success", note, "success")


def login_again():
    """Log the runner in again with the login init_env() used."""
    data = json.loads(exec_task(cmsip, port, url, json.dumps(login_request))
                      .decode(errors="replace"))
    if data.get("status") != "success" or not data.get("token"):
        print("\033[31mlogin after the manager restart failed: %s\033[0m"
              % data.get("note", ""))
        sys.exit(1)
    return data["token"]


def reset_mon_data(cubrid_home):
    """Throw away the monitoring statistics files.

    They have to go while the service is down. cub_manager rebuilds them on the
    way up, and only a rebuilt set is guaranteed to be consistent: reset_meta()
    resizes broker/db/volume/os files one by one and updates k_interval last, so
    a failure in the middle (a missing vol_mon, for instance) leaves the files
    sized for the new interval and the meta claiming the old one. Once that
    happens set_mon_interval fails on every later call and the yearly
    get_mon_statistic reads past the end of the file.
    """
    mon_dir = os.path.join(cubrid_home, "var", "manager", "mon_data")
    if not os.path.isdir(mon_dir):
        return
    for name in os.listdir(mon_dir):
        try:
            os.remove(os.path.join(mon_dir, name))
        except OSError:
            pass


def run_service_cmd(args, what, timeout=300):
    """Run one cubrid service command, bounded and not silenced.

    These used to be subprocess.call with the output thrown away, which meant a
    command that never returned looked exactly like a suite that had stopped
    printing.

    The output goes to a file rather than a pipe on purpose. "cubrid service"
    forks children that inherit its stdout, so a pipe stays open after the
    command itself is killed and reading it would block for as long as any
    grandchild lives -- the timeout would expire and the run would still hang,
    which is what a pipe version of this did. For the same reason the command
    gets its own process group, so the whole tree can be killed at once.
    """
    print("  %s ..." % what)
    outfile = tempfile.NamedTemporaryFile(prefix="cubrid_service_",
                                          suffix=".log", delete=False)
    returncode = None
    try:
        proc = subprocess.Popen(args, stdout=outfile, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, start_new_session=True)
        try:
            returncode = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            print("    \033[31m'%s' did not return within %d s; killing it\033[0m"
                  % (" ".join(args), timeout))
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                pass
            proc.wait(timeout=30)
    finally:
        outfile.close()
    with open(outfile.name, errors="replace") as f:
        output = f.read().strip()
    os.remove(outfile.name)
    for line in output.split("\n")[-20:]:
        if line:
            print("    " + line)
    if not output:
        print("    (no output)")
    return returncode


# Tasks whose failure message says what did not happen but nothing about why.
# "stopdb: execute timeout" only means the database did not come down inside
# the 30 s the manager waits; what was still holding it has to be looked at
# while it is still true, so it is collected here rather than guessed at later.
DIAGNOSE_TASKS = frozenset(("stopdb", "get_mon_statistic", "loaddb"))


def diagnose_mon_meta():
    """Print what the monitoring meta actually holds.

    "Can't find volname[...]" says the volume asked for is not registered, but
    not what is registered instead, and the answer changes as gathers run.
    """
    meta = os.path.join(CUBRID, "var", "manager", "mon_data", "meta.json")
    print("    --- monitoring meta")
    try:
        with open(meta) as f:
            data = json.load(f)
    except (IOError, ValueError) as exc:
        print("      cannot read %s: %s" % (meta, exc))
        return
    print("      k_total_vol_num: %s" % data.get("k_total_vol_num"))
    print("      k_interval: %s" % data.get("k_interval"))
    print("      k_db_rrd: %s" % json.dumps(data.get("k_db_rrd"), indent=None))
    print("      meta.json mtime: %s"
          % time.strftime("%H:%M:%S", time.localtime(os.path.getmtime(meta))))
    print("      now:             %s" % time.strftime("%H:%M:%S"))


def diagnose_loaddb(request):
    """Print what loaddb was pointed at, and its own log.

    loaddb consumes files this suite produced earlier in the run, and a case
    ahead of it may have deleted them (delete_orignal_files) or left them
    half written. Whether they are there at all is the first thing to know.
    """
    print("    --- loaddb input")
    for key in ("schema", "object", "index"):
        value = request.get(key)
        if not value or value == "none":
            print("      %-8s %s" % (key, value or "(not given)"))
            continue
        path = replace_env_vars(value)
        if os.path.isfile(path):
            print("      %-8s %s (%d bytes)"
                  % (key, path, os.path.getsize(path)))
        else:
            print("      %-8s %s \033[31m(missing)\033[0m" % (key, path))

    # loaddb writes <db>_loaddb.log next to wherever it ran.
    dbname = request.get("dbname", "")
    for root in (os.getcwd(), CUBRID, CUBRID_DATABASES,
                 os.path.join(CUBRID_DATABASES, dbname)):
        log = os.path.join(root, "%s_loaddb.log" % dbname)
        if os.path.isfile(log):
            print("    %s (last 20 lines):" % log)
            with open(log, errors="replace") as f:
                for line in f.read().split("\n")[-20:]:
                    if line:
                        print("      " + line)
            return
    print("    no %s_loaddb.log found" % dbname)


def diagnose_db_state(task, casefile):
    """Print who still has the database of a failed case."""
    if task == "get_mon_statistic":
        diagnose_mon_meta()
        return
    if task == "loaddb":
        try:
            request = load_task(casefile)
        except Exception:
            return
        if isinstance(request, list):
            request = request[0] if request else {}
        diagnose_loaddb(request)
        return
    try:
        request = load_task(casefile)
    except Exception:
        return
    if isinstance(request, list):
        request = request[0] if request else {}
    dbname = request.get("dbname")
    if not dbname:
        return

    print("    --- state after %s(%s) failed" % (task, dbname))
    cubrid_bin = os.path.join(CUBRID, "bin", "cubrid")
    for args, what in (([cubrid_bin, "server", "status"], "server status"),
                       ([cubrid_bin, "broker", "status"], "broker status")):
        try:
            done = subprocess.run(args, timeout=30, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT)
            out = done.stdout.decode(errors="replace").strip()
        except Exception as exc:
            out = "could not run: %s" % exc
        print("    %s:" % what)
        for line in out.split("\n")[:15]:
            print("      " + line)

    # Processes that keep a database open are what a stop waits for.
    try:
        done = subprocess.run(["ps", "-eo", "pid,user,args"], timeout=30,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        lines = [l for l in done.stdout.decode(errors="replace").split("\n")
                 if ("cub_server" in l or "cub_cas" in l or "csql" in l)
                 and "grep" not in l]
    except Exception as exc:
        lines = ["could not list processes: %s" % exc]
    print("    processes holding a database:")
    for line in lines[:15]:
        print("      " + line.strip())

    logdir = os.path.join(CUBRID, "log", "server")
    try:
        logs = sorted((os.path.join(logdir, f) for f in os.listdir(logdir)
                       if f.startswith(dbname)), key=os.path.getmtime)
    except OSError:
        logs = []
    if logs:
        print("    %s (last 20 lines):" % logs[-1])
        with open(logs[-1], errors="replace") as f:
            for line in f.read().split("\n")[-20:]:
                if line:
                    print("      " + line)
    else:
        print("    no server log for %s under %s" % (dbname, logdir))


# The cases below rewrite these files under $CUBRID/conf: setsysparam_cmconf and
# setsysparam_cubridconf replace cm.conf and cubrid.conf, and deletebroker
# rewrites cubrid_broker.conf even for a broker that does not exist.
CONF_FILES = ("cm.conf", "cubrid.conf", "cubrid_broker.conf", "autoaddvoldb.conf")
CONF_BACKUP_NAME = "cmstest_backup"


def prepare_confs(cubrid_home):
    """Start every run from the same CONF_FILES.

    The first run copies them to $CUBRID/conf/cmstest_backup. Later runs find
    that folder and copy the files back from it, which undoes whatever the
    previous run did to them. The backup is never removed; delete the folder to
    take a new one.
    """
    confdir = os.path.join(cubrid_home, "conf")
    backup = os.path.join(confdir, CONF_BACKUP_NAME)
    if os.path.isdir(backup):
        for name in os.listdir(backup):
            shutil.copy2(os.path.join(backup, name), os.path.join(confdir, name))
        print("restored %s from %s" % (", ".join(sorted(os.listdir(backup))),
                                       backup))
        return
    # Copy next to the final name and rename, so an interrupted copy does not
    # leave a half-filled folder that the next run would take for the original.
    partial = backup + ".partial"
    shutil.rmtree(partial, ignore_errors=True)
    os.makedirs(partial)
    for name in CONF_FILES:
        src = os.path.join(confdir, name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(partial, name))
    os.rename(partial, backup)
    print("backed up %s to %s" % (", ".join(sorted(os.listdir(backup))), backup))


def enable_mon_statistic(cubrid_home):
    """Make sure cm.conf has support_mon_statistic=YES before the manager starts.

    A fresh install ships it as NO, and the manager reads cm.conf only at start,
    so the setsysparam_cmconf case further down the list comes too late for the
    monitoring gather that wait_for_mon_data() waits on.
    """
    path = os.path.join(cubrid_home, "conf", "cm.conf")
    if not os.path.isfile(path):
        return
    with open(path, "r") as f:
        lines = f.read().split("\n")
    key = re.compile(r"^\s*support_mon_statistic\s*[=\s]\s*(\S*)")
    for i, line in enumerate(lines):
        m = key.match(line)
        if m:
            if m.group(1).upper() == "YES":
                return
            lines[i] = "support_mon_statistic=YES"
            break
    else:
        pos = next((i + 1 for i, l in enumerate(lines) if l.strip() == "[cm]"),
                   len(lines))
        lines.insert(pos, "support_mon_statistic=YES")
    with open(path, "w") as f:
        f.write("\n".join(lines))
    print("set support_mon_statistic=YES in %s" % path)


def restart_services():
    """Start the run from a known state.

    A run that was killed can leave a csql session holding a transaction on
    demodb, a cub_server that stopdb never managed to stop, or monitoring files
    that no longer match their meta. None of that is repaired by deleting
    directories, so the suite bounces the whole service first.
    """
    cubrid_home = os.environ["CUBRID"]
    cubrid_bin = os.path.join(cubrid_home, "bin", "cubrid")
    print("restarting the CUBRID service to start from a known state ...")
    run_service_cmd([cubrid_bin, "service", "stop"], "service stop")
    reset_mon_data(cubrid_home)
    enable_mon_statistic(cubrid_home)
    run_service_cmd([cubrid_bin, "service", "start"], "service start")
    # demodb is what most of the cases run against; "service start" only starts
    # it when cubrid.conf lists it, so ask for it explicitly.
    run_service_cmd([cubrid_bin, "server", "start", "demodb"],
                    "server start demodb")
    # And check that it really came up. Everything after this assumes it did:
    # the monitoring gather only registers volumes while the database is up, so
    # a silent failure here turns into a two minute wait and five failed cases
    # much later, where the cause is no longer visible.
    deadline = time.time() + 60
    while time.time() < deadline and not demodb_is_up():
        time.sleep(1)
    if not demodb_is_up():
        print("\033[31mdemodb did not start; run 'cubrid server start demodb' "
              "by hand to see why.\033[0m")
    wait_for_manager()


def stop_services():
    """Leave the host with the service down, the way the run found it.

    restart_services() brings the whole service up at the start, so a finished
    run would otherwise leave cub_manager, the brokers and cub_server demodb
    behind on a machine that was idle before. Runs from the finally block, so a
    failed or interrupted run stops them too.
    """
    cubrid_bin = os.path.join(os.environ["CUBRID"], "bin", "cubrid")
    print("stopping the CUBRID service ...")
    run_service_cmd([cubrid_bin, "service", "stop"], "service stop")


def init_env():
    global login_request
    login_request = load_task(case_path("login"))
    response = do_one_job("login", case_path("login"), "", record_files=False)
    if response["status"] == "failure":
        request = load_task(case_path("login"))
        if not sys.stdin.isatty():
            # Asking for a password with nothing attached to stdin would wait
            # for an answer that cannot come; in CI that shows up as a job that
            # hangs until it is cancelled rather than as a failed login.
            print("login as %s failed (%s), and there is no terminal to ask "
                  "for a password on. Fix the credentials in %s."
                  % (request.get("id"), response.get("note", ""),
                     case_path("login")))
            sys.exit(1)
        request["password"] = getpass(
            "Please input the passwd for %s: " % (request["id"]))
        response = send_one("login", request, "")
        if response["status"] == "failure":
            print("login failed, cannot run the tests.")
            sys.exit(1)
        login_request = request
    token = response["token"]
    response = do_one_job("getenv", case_path("getenv"), token,
                          record_files=False)
    return token, response["CUBRID"], response["CUBRID_DATABASES"]


# Command line:
#   test_tasks.py [<test set>] [-fc|--file-check] [-ns|--no-sleep]
#                 [-st|--strict-timeout]
#   test_tasks.py --dump <case> [<case> ...]
#
# <test set> is the list file of the set to run, "task_status_check.txt" by
# default. A bare name is looked up under task_test_case/.
#
# --file-check judges every case by comparing its response with the .answer
# file stored next to the case, instead of by the status field.
#
# --answer regenerates those .answer files. Nothing else writes them: adopting
# today's response as tomorrow's baseline has to be asked for.
#
# --no-sleep drops the "sleep <seconds>" lines of the list. They are there for
# servers whose tasks answer before their work is done; against one that does
# not, they are only lost time.
#
# --strict-timeout fails a case whose request ran synchronously past the
# server's http_timeout (an immediate "note":"timeout"). By default such a case is judged by the
# job's final result and only listed as a warning at the end of the run.
#
# Both -fc and -a take the CUBRID version the baseline belongs to, "11.4" or "11_4", as a
# bare argument; without one, DEFAULT_VERSION is used. The same request answers
# differently across engines, so a baseline is only meaningful next to the
# version it was taken from.
#
# A case listed as "<case>,<status>" is status only in every mode -- it gets no
# baseline and --file-check judges it by the status it declares.
#
# --dump logs in and prints the raw response of the named cases instead of
# running a list. It is a probe, so it uses the server as it finds it and never
# restarts anything.
args = sys.argv[1:]
dump_mode = bool(args) and args[0] == "--dump"
file_check = False
make_answer = False
no_sleep = False
strict_timeout = False
listarg = DEFAULT_TEST_SET
VERSION = DEFAULT_VERSION

if not dump_mode:
    rest = []
    for arg in args:
        if arg in ("-fc", "--file-check"):
            file_check = True
        elif arg in ("-a", "--answer"):
            make_answer = True
        elif arg in ("-ns", "--no-sleep"):
            no_sleep = True
        elif arg in ("-st", "--strict-timeout"):
            strict_timeout = True
        elif arg.startswith("-"):
            print("unknown option: %s" % arg)
            sys.exit(2)
        elif normalize_version(arg):
            # A bare "11.4" is the version of the baseline, not a test set: a
            # set is named by a list file and those end in .txt.
            VERSION = normalize_version(arg)
        else:
            rest.append(arg)
    if len(rest) > 1:
        print("only one test set can be run at a time: %s" % " ".join(rest))
        sys.exit(2)
    if rest:
        listarg = rest[0]
    if VERSION not in KNOWN_VERSIONS:
        print("unknown version %s; known ones are %s"
              % (VERSION.replace("_", "."),
                 ", ".join(v.replace("_", ".") for v in KNOWN_VERSIONS)))
        sys.exit(2)
    if file_check and make_answer:
        print("--file-check compares against the baseline, --answer replaces "
              "it; pick one")
        sys.exit(2)

LIST_FILE, CASE_DIR, REPORT_BASE = resolve_test_set(listarg)
HOSTNAME = socket.gethostname()
local_env = REPORT_BASE not in NO_LOCAL_ENV_SETS
if local_env:
    OSINFO_DETAIL = local_os_info_detail()
    print("osinfo_detail of this host: %s" % OSINFO_DETAIL)

if not dump_mode:
    if not os.path.isfile(LIST_FILE):
        print("no such test set: %s" % LIST_FILE)
        sys.exit(2)
    if not os.path.isdir(CASE_DIR):
        print("no case directory for the set: %s" % CASE_DIR)
        sys.exit(2)
    if local_env:
        # Before restart_services(), which already edits cm.conf.
        prepare_confs(os.environ["CUBRID"])
        reset_leftovers()
        restart_services()
    else:
        # The login in init_env() is the reachability check: exec_task() reports
        # a manager that does not answer and stops the run there.
        print("%s runs against the instance as it is; skipping the local "
              "fixture setup and the CUBRID service bounce." % REPORT_BASE)

token, CUBRID, CUBRID_DATABASES = init_env()
# The calls above only set up the session, the report covers the task list.
results = []

if dump_mode:
    for name in args[1:]:
        print("===== %s =====" % name)
        dump_one(name, token)
    sys.exit(0)

# A plain "kill" skips the finally below, so make the helper processes go away
# on the usual termination signals as well.
atexit.register(stop_kill_targets)
for _signum in (signal.SIGTERM, signal.SIGHUP):
    signal.signal(_signum, lambda signum, frame: sys.exit(128 + signum))

try:
    if local_env:
        build_env()
    do_all_jobs(token)
finally:
    if local_env:
        clean_env()
        stop_services()

# The reports are named after the test set, so running both sets leaves both
# reports behind instead of one overwriting the other.
xmlfile = os.path.join("log", REPORT_BASE + ".xml")
write_junit_xml(xmlfile)
write_junit_xml(detail_xml_path(xmlfile), with_response=True)

if file_check or make_answer:
    print("\n\033[33mbaselines: %s\033[0m" % answer_dir())

nstatus = sum(1 for r in results if r.get("status_only"))
if nstatus:
    print("\n\033[33m%d request(s) are marked status only in %s.\033[0m"
          % (nstatus, os.path.basename(LIST_FILE)))

if timeout_fallbacks:
    print("\n\033[33m%d request(s) ran past http_timeout "
          "(\"note\":\"timeout\") and were followed to the end (%s):\033[0m"
          % (len(timeout_fallbacks),
             "counted as failures, --strict-timeout" if strict_timeout
             else "judged by the final result; -st fails them"))
    for item in timeout_fallbacks:
        print("  \033[33m%s\033[0m (%s): %s after %.0f s, job %s"
              % (item["name"], item["file"], item["status"], item["elapsed"],
                 item["uuid"]))

nfailed = sum(1 for r in results if not r["ok"])
if nfailed:
    print("\n\033[31m%d of %d task(s) failed.\033[0m" % (nfailed, len(results)))
    for item in results:
        if not item["ok"]:
            print("  \033[31m%s\033[0m (%s): %s"
                  % (item["name"], item["file"], item["note"]))
    sys.exit(1)

nskipped = sum(1 for r in results if r.get("skipped"))
if nskipped:
    print("\n\033[32mall %d tasks succeeded\033[0m, \033[33m%d of them skipped:\033[0m"
          % (len(results), nskipped))
    for item in results:
        if item.get("skipped"):
            print("  \033[33m%s\033[0m (%s): %s"
                  % (item["name"], item["file"], item["note"]))
else:
    print("\n\033[32mall %d tasks succeeded.\033[0m" % len(results))
