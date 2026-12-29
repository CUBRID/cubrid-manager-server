/*
 * Copyright 2016 CUBRID Corporation
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */

/*
 * cm_ha_applyinfo.cpp - HA log copy and apply information of this host's HA databases.
 *
 * For each pair (HA database of this host, other node) "cub_admin applyinfo -L <copy log folder> -r <node> -a -v <db>"
 * runs with a time limit; its output is cut into sections by their titles and every "name : value" line is read.
 * The exit code is 0 even when sections fail, so each section is judged by itself. The pairs come from the HA
 * settings (ha_db_list x ha_node_list without this node, ha_replica_list on request); the heartbeat list adds the
 * process and node states and the copy log folders the engine really uses.
 */

#include "cm_log.h"
#include "cm_dep.h"
#include "cm_server_util.h"
#include "cm_server_extend_interface.h"
#include "cm_ha_applyinfo.h"

#include <algorithm>
#include <atomic>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#if defined(WINDOWS)
#include <winsock2.h>		/* struct timeval, gethostname (); gettimeofday () is in cm_server_util */
#else
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
#endif

using std::string;
using std::vector;

namespace
{
  const int PAIR_LIMIT_MS = 60000;	/* one applyinfo run: the one pair of detail=yes, each pair of all=yes */
  const int ALL_TOTAL_LIMIT_MS = 300000;	/* an all=yes request (within the manager's 360 s) */
  const int PARALLEL = 4;
  const unsigned MAX_DB_NAMES = 256;	/* db_names of an all=yes request (a host has far fewer HA databases) */
  const size_t RAW_MAX = 64 * 1024;

  /* ------------------------------------------------------------------ small helpers */

  string trim (const string &s)
  {
    size_t b = s.find_first_not_of (" \t\r\n");
    if (b == string::npos)
      {
	return "";
      }
    return s.substr (b, s.find_last_not_of (" \t\r\n") - b + 1);
  }

  string lower (string s)
  {
    for (size_t i = 0; i < s.size (); i++)
      {
	s[i] = (char) tolower ((unsigned char) s[i]);
      }
    return s;
  }

  vector<string> split (const string &s, char sep)
  {
    vector<string> out;
    string cur;
    std::istringstream in (s);
    while (std::getline (in, cur, sep))
      {
	cur = trim (cur);
	if (!cur.empty ())
	  {
	    out.push_back (cur);
	  }
      }
    return out;
  }

  long long now_ms ()
  {
    struct timeval tv;
    gettimeofday (&tv, NULL);
    return (long long) tv.tv_sec * 1000 + tv.tv_usec / 1000;
  }

  string env_or (const char *name, const string &def)
  {
    const char *v = getenv (name);
    return (v != NULL && *v != '\0') ? string (v) : def;
  }

  bool valid_db_name (const string &s)
  {
    /* not '-' first: it would be an option of cub_admin applyinfo */
    if (s.empty () || s.size () > 64 || s[0] == '-')
      {
	return false;
      }
    for (size_t i = 0; i < s.size (); i++)
      {
	char c = s[i];
	if (!isalnum ((unsigned char) c) && c != '_' && c != '-' && c != '.')
	  {
	    return false;
	  }
      }
    return true;
  }

  bool file_exists (const string &p)
  {
    struct stat st;
    return stat (p.c_str (), &st) == 0;
  }

  /* JSON strings must be valid UTF-8: bytes of a server message in another character set become '?' */
  string clean_utf8 (const string &s)
  {
    string out;
    size_t i = 0;
    while (i < s.size ())
      {
	unsigned char c = (unsigned char) s[i];
	int n = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0;
	bool ok = n > 0 && i + n <= s.size ();
	for (int k = 1; ok && k < n; k++)
	  {
	    ok = ((unsigned char) s[i + k] >> 6) == 2;
	  }
	if (ok && (n > 1 || c >= 0x20 || c == '\n' || c == '\t'))
	  {
	    out.append (s, i, n);
	    i += n;
	  }
	else
	  {
	    out += '?';
	    i++;
	  }
      }
    return out;
  }

  /* ------------------------------------------------------------------ settings */

  /* value of key in [common] of a CUBRID conf file (the last one wins, like the engine) */
  string conf_common (const string &file, const string &key)
  {
    FILE *fp = fopen (file.c_str (), "r");
    if (fp == NULL)
      {
	return "";
      }
    char buf[4096];
    string section, val;
    while (fgets (buf, sizeof (buf), fp) != NULL)
      {
	string t = trim (buf);
	if (t.empty () || t[0] == '#')
	  {
	    continue;
	  }
	if (t[0] == '[')
	  {
	    section = lower (t);
	    continue;
	  }
	size_t eq = t.find ('=');
	if (eq == string::npos || section != "[common]")
	  {
	    continue;
	  }
	if (lower (trim (t.substr (0, eq))) == key)
	  {
	    val = trim (t.substr (eq + 1));
	  }
      }
    fclose (fp);
    return val;
  }

  /* "group@a:b:c" -> a, b, c */
  vector<string> node_names (const string &list)
  {
    size_t at = list.find ('@');
    return split (at == string::npos ? list : list.substr (at + 1), ':');
  }

  /* the engine's own-node check: case-insensitive, a short name equals the same name with a domain */
  bool same_node (const string &a, const string &b)
  {
    string x = lower (a), y = lower (b);
    if (x == y)
      {
	return true;
      }
    string xs = x.substr (0, x.find ('.')), ys = y.substr (0, y.find ('.'));
    return (x.find ('.') == string::npos || y.find ('.') == string::npos) && xs == ys;
  }

  string host_name ()
  {
    char buf[256] = { 0 };
    gethostname (buf, sizeof (buf) - 1);
    return buf;
  }

  /* ------------------------------------------------------------------ running a command with a time limit */

  struct run_result
  {
    int exit_code = -1;
    bool timed_out = false;
    bool exec_failed = false;
    string out, err;
    long long elapsed_ms = 0;
  };

#if !defined(WINDOWS) && !defined(AIX)
  /* stdout and stderr apart (the engine prints sections to stdout and connection errors to stderr) */
  run_result run_limited (const vector<string> &argv, int limit_ms)
  {
    run_result r;
    long long t0 = now_ms ();
    int po[2], pe[2];
    /* close-on-exec from the start: the pairs run in threads, and a child another thread forks in between must not
       keep a write end of this pipe (the reader would never see its end) */
    if (pipe2 (po, O_CLOEXEC) != 0)
      {
	r.exec_failed = true;
	r.err = string ("pipe: ") + strerror (errno);
	return r;
      }
    if (pipe2 (pe, O_CLOEXEC) != 0)
      {
	close (po[0]);
	close (po[1]);
	r.exec_failed = true;
	r.err = string ("pipe: ") + strerror (errno);
	return r;
      }
    vector<char *> args;
    for (size_t i = 0; i < argv.size (); i++)
      {
	args.push_back (const_cast<char *> (argv[i].c_str ()));
      }
    args.push_back (NULL);
    /* the environment is built before fork: the child of a threaded process only calls exec-safe functions */
    vector<string> envs;
    for (char **e = environ; e != NULL && *e != NULL; e++)
      {
	if (strncmp (*e, "CUBRID_MSG_LANG=", 16) != 0)
	  {
	    envs.push_back (*e);
	  }
      }
    envs.push_back ("CUBRID_MSG_LANG=en_US");
    vector<char *> envp;
    for (size_t i = 0; i < envs.size (); i++)
      {
	envp.push_back (const_cast<char *> (envs[i].c_str ()));
      }
    envp.push_back (NULL);

    pid_t pid = fork ();
    if (pid < 0)
      {
	close (po[0]);
	close (po[1]);
	close (pe[0]);
	close (pe[1]);
	r.exec_failed = true;
	r.err = string ("fork: ") + strerror (errno);
	return r;
      }
    if (pid == 0)
      {
	setpgid (0, 0);
	int dn = open ("/dev/null", O_RDONLY);
	if (dn >= 0)
	  {
	    dup2 (dn, 0);
	  }
	dup2 (po[1], 1);
	dup2 (pe[1], 2);
	for (int fd = 3; fd < 1024; fd++)
	  {
	    close (fd);
	  }
	execve (args[0], &args[0], &envp[0]);
	_exit (127);
      }
    close (po[1]);
    close (pe[1]);
    bool open_o = true, open_e = true, poll_failed = false;
    char buf[8192];
    while (open_o || open_e)
      {
	long long left = limit_ms - (now_ms () - t0);
	if (left <= 0)
	  {
	    r.timed_out = true;
	    break;
	  }
	struct pollfd p[2];
	int n = 0, io = -1, ie = -1;
	if (open_o)
	  {
	    p[n].fd = po[0];
	    p[n].events = POLLIN;
	    io = n++;
	  }
	if (open_e)
	  {
	    p[n].fd = pe[0];
	    p[n].events = POLLIN;
	    ie = n++;
	  }
	int rc = poll (p, n, (int) (left > 1000 ? 1000 : left));
	if (rc < 0 && errno != EINTR)
	  {
	    /* the output cannot be read any more: the command is ended as on the time limit, and said */
	    poll_failed = true;
	    r.err += string ("poll: ") + strerror (errno);
	    break;
	  }
	if (rc <= 0)
	  {
	    continue;
	  }
	if (io >= 0 && (p[io].revents & (POLLIN | POLLHUP | POLLERR)))
	  {
	    ssize_t k;
	    while ((k = read (po[0], buf, sizeof (buf))) < 0 && errno == EINTR)
	      {
		;
	      }
	    if (k < 0)
	      {
		/* the output cannot be read on: what came so far is kept, and the error said (a line of its own: errors) */
		r.err += string ("\nread: ") + strerror (errno) + "\n";
	      }
	    if (k <= 0)
	      {
		open_o = false;
	      }
	    else if (r.out.size () < RAW_MAX)
	      {
		r.out.append (buf, (size_t) k);
	      }
	  }
	if (ie >= 0 && (p[ie].revents & (POLLIN | POLLHUP | POLLERR)))
	  {
	    ssize_t k;
	    while ((k = read (pe[0], buf, sizeof (buf))) < 0 && errno == EINTR)
	      {
		;
	      }
	    if (k < 0)
	      {
		/* the output cannot be read on: what came so far is kept, and the error said (a line of its own: errors) */
		r.err += string ("\nread: ") + strerror (errno) + "\n";
	      }
	    if (k <= 0)
	      {
		open_e = false;
	      }
	    else if (r.err.size () < RAW_MAX)
	      {
		r.err.append (buf, (size_t) k);
	      }
	  }
      }
    if (r.timed_out || poll_failed)
      {
	kill (-pid, SIGKILL);
	kill (pid, SIGKILL);
      }
    close (po[0]);
    close (pe[0]);
    int st = 0;
    pid_t wr;
    while ((wr = waitpid (pid, &st, 0)) < 0 && errno == EINTR)
      {
	;
      }
    if (wr < 0)
      {
	/* how it ended is not known: not a success */
	r.err += string ("\nwaitpid: ") + strerror (errno) + "\n";
      }
    if (!r.timed_out)
      {
	if (wr < 0)
	  {
	    r.exit_code = -1;
	  }
	else if (WIFEXITED (st))
	  {
	    r.exit_code = WEXITSTATUS (st);
	    r.exec_failed = (r.exit_code == 127 && r.out.empty ());
	  }
	else
	  {
	    r.exit_code = -1;
	  }
      }
    if (poll_failed)
      {
	r.exec_failed = true;
      }
    r.elapsed_ms = now_ms () - t0;
    return r;
  }
#endif

  /* ------------------------------------------------------------------ the heartbeat list */

  struct hb_proc
  {
    string db, node, path, state;
    int pid = 0;
  };

  struct hb_info
  {
    bool ok = false;
    string current_node, current_state;
    std::map<string, string> node_state;	/* lower-case node name -> state */
    std::map<string, string> server_state;	/* db -> active / standby / ... */
    vector<hb_proc> copylog, applylog;
  };

  /* "name (pid 123, state registered_and_active)" -> pid and state */
  void pid_state (const string &rest, int *pid, string *state)
  {
    size_t p = rest.find ("pid ");
    if (p != string::npos)
      {
	*pid = atoi (rest.c_str () + p + 4);
      }
    size_t s = rest.find ("state ");
    if (s != string::npos)
      {
	*state = trim (rest.substr (s + 6, rest.find (')', s) - s - 6));
      }
  }

  hb_info read_heartbeat (const string &cubrid)
  {
    hb_info h;
#if !defined(WINDOWS) && !defined(AIX)
    run_result r = run_limited ({ cubrid + "/bin/cubrid", "heartbeat", "list" }, 10000);
    if (r.timed_out || r.exit_code != 0)
      {
	return h;
      }
    std::istringstream in (r.out);
    string line;
    while (std::getline (in, line))
      {
	string t = trim (line);
	if (t.compare (0, 13, "HA-Node Info ") == 0)
	  {
	    size_t c = t.find ("current "), s = t.find ("state ");
	    if (c != string::npos)
	      {
		h.current_node = trim (t.substr (c + 8, t.find (',', c) - c - 8));
	      }
	    if (s != string::npos)
	      {
		h.current_state = trim (t.substr (s + 6, t.find (')', s) - s - 6));
	      }
	    h.ok = true;
	  }
	else if (t.compare (0, 5, "Node ") == 0 || t.compare (0, 8, "Replica ") == 0)
	  {
	    size_t sp = t.find (' ');
	    string rest = t.substr (sp + 1);
	    string name = trim (rest.substr (0, rest.find (' ')));
	    size_t s = rest.find ("state ");
	    if (s != string::npos)
	      {
		h.node_state[lower (name)] = trim (rest.substr (s + 6, rest.find (')', s) - s - 6));
	      }
	  }
	else if (t.compare (0, 7, "Server ") == 0)
	  {
	    string rest = t.substr (7);
	    string db = trim (rest.substr (0, rest.find (' ')));
	    int pid = 0;
	    string st;
	    pid_state (rest, &pid, &st);
	    h.server_state[db] = (st.compare (0, 15, "registered_and_") == 0) ? st.substr (15) : st;
	  }
	else if (t.compare (0, 10, "Copylogdb ") == 0 || t.compare (0, 11, "Applylogdb ") == 0)
	  {
	    bool copy = t[0] == 'C';
	    string rest = t.substr (copy ? 10 : 11);
	    string target = trim (rest.substr (0, rest.find (" (")));
	    hb_proc p;
	    size_t at = target.find ('@'), colon = target.find (':');
	    if (at == string::npos || colon == string::npos || colon < at)
	      {
		continue;
	      }
	    p.db = target.substr (0, at);
	    p.node = target.substr (at + 1, colon - at - 1);
	    p.path = target.substr (colon + 1);
	    pid_state (rest, &p.pid, &p.state);
	    (copy ? h.copylog : h.applylog).push_back (p);
	  }
      }
#endif
    return h;
  }

  /* ------------------------------------------------------------------ the applyinfo output */

  struct section
  {
    string name;
    vector<std::pair<string, string> > items;	/* label, value */
    vector<string> other;			/* lines that are not "label : value" (error messages on stdout) */
  };

  string section_key (const string &title)
  {
    string t = lower (title);
    if (t.find ("applied info") != string::npos)
      {
	return "applied";
      }
    if (t.find ("replica-specific") != string::npos)
      {
	return "replica";
      }
    if (t.find ("copied active info") != string::npos)
      {
	return "copied_active";
      }
    if (t.find ("copied archive info") != string::npos)
      {
	return "copied_archive";
      }
    if (t.find ("active info") != string::npos)
      {
	return "active";
      }
    if (t.find ("delay in copying") != string::npos)
      {
	return "copy_delay";
      }
    if (t.find ("delay in applying") != string::npos)
      {
	return "apply_delay";
      }
    return "";
  }

  /* titles look like " *** Applied Info. *** " (Active Info has two blanks after the stars) */
  vector<section> cut_sections (const string &out, vector<string> *before)
  {
    vector<section> secs;
    std::istringstream in (out);
    string line;
    while (std::getline (in, line))
      {
	string t = trim (line);
	if (t.empty ())
	  {
	    continue;
	  }
	if (t.size () > 6 && t.compare (0, 3, "***") == 0 && t.compare (t.size () - 3, 3, "***") == 0)
	  {
	    section s;
	    s.name = section_key (trim (t.substr (3, t.size () - 6)));
	    if (s.name.empty ())
	      {
		s.name = "unknown:" + trim (t.substr (3, t.size () - 6));
	      }
	    secs.push_back (s);
	    continue;
	  }
	/* "%-30s : value": the label is the text before the first " : " */
	size_t c = line.find (" : ");
	if (c != string::npos && c <= 40)
	  {
	    string label = trim (line.substr (0, c)), value = trim (line.substr (c + 3));
	    if (!secs.empty ())
	      {
		secs.back ().items.push_back (std::make_pair (label, value));
	      }
	    else
	      {
		before->push_back (t);
	      }
	    continue;
	  }
	if (secs.empty ())
	  {
	    before->push_back (t);
	  }
	else
	  {
	    secs.back ().other.push_back (t);
	  }
      }
    return secs;
  }

  /* "120 | 4096" -> "120|4096"; "-1 | -1" -> null */
  Json::Value lsa_value (const string &v)
  {
    size_t bar = v.find ('|');
    if (bar == string::npos)
      {
	return Json::Value (Json::nullValue);
      }
    string a = trim (v.substr (0, bar)), b = trim (v.substr (bar + 1));
    if (a == "-1" && b == "-1")
      {
	return Json::Value (Json::nullValue);
      }
    return Json::Value (a + "|" + b);
  }

  /* "10:11:12.000 AM 11/30/2026" -> "2026-11-30T10:11:12.000" ("" when it does not look like that) */
  string iso_time (const string &text)
  {
    int hh = 0, mm = 0, ss = 0, ms = 0, mo = 0, dd = 0, yy = 0;
    char ap[3] = { 0 };
    if (sscanf (text.c_str (), "%d:%d:%d.%d %2s %d/%d/%d", &hh, &mm, &ss, &ms, ap, &mo, &dd, &yy) == 8)
      {
	if (strcmp (ap, "PM") == 0 && hh < 12)
	  {
	    hh += 12;
	  }
	if (strcmp (ap, "AM") == 0 && hh == 12)
	  {
	    hh = 0;
	  }
	char buf[64];
	snprintf (buf, sizeof (buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03d", yy, mo, dd, hh, mm, ss, ms);
	return buf;
      }
    /* the replica's "YYYY-MM-DD hh:mm:ss[.mmm]" */
    if (sscanf (text.c_str (), "%d-%d-%d %d:%d:%d", &yy, &mo, &dd, &hh, &mm, &ss) == 6)
      {
	string s = text;
	size_t sp = s.find (' ');
	return s.substr (0, sp) + "T" + s.substr (sp + 1);
      }
    return "";
  }

  /* a time of the engine: {"text", "iso"[, "epoch"]}; a log header time has "(epoch)" at the end. epoch 0 -> null */
  Json::Value time_value (const string &v, bool zero_is_null)
  {
    Json::Value t;
    string text = v, epoch;
    size_t lp = v.rfind (" (");
    if (lp != string::npos && v[v.size () - 1] == ')')
      {
	text = trim (v.substr (0, lp));
	epoch = trim (v.substr (lp + 2, v.size () - lp - 3));
	if (zero_is_null && epoch == "0")
	  {
	    return Json::Value (Json::nullValue);
	  }
      }
    t["text"] = clean_utf8 (text);
    string iso = iso_time (text);
    t["iso"] = iso.empty () ? Json::Value (Json::nullValue) : Json::Value (iso);
    if (!epoch.empty ())
      {
	t["epoch"] = epoch;
      }
    return t;
  }

  Json::Value num_value (const string &v)
  {
    char *end = NULL;
    long n = strtol (v.c_str (), &end, 10);
    if (end != NULL && *end == '\0' && !v.empty ())
      {
	return Json::Value ((int) n);
      }
    return Json::Value (clean_utf8 (v));
  }

  enum value_kind { V_STR, V_BIG, V_NUM, V_LSA, V_TIME, V_TIME0, V_BOOL, V_CHARSET, V_DELAY };

  struct label_map
  {
    const char *label;
    const char *key;
    value_kind kind;
  };

  const label_map APPLIED[] =
  {
    {"Insert count", "insert_count", V_BIG}, {"Update count", "update_count", V_BIG},
    {"Delete count", "delete_count", V_BIG}, {"Schema count", "schema_count", V_BIG},
    {"Commit count", "commit_count", V_BIG}, {"Fail count", "fail_count", V_BIG},
    {"DB creation time", "db_creation_time", V_TIME},
    {"Last committed LSA", "last_committed_lsa", V_LSA}, {"Last committed replog LSA", "last_committed_replog_lsa", V_LSA},
    {"Last append LSA", "last_append_lsa", V_LSA}, {"Last EOF LSA", "last_eof_lsa", V_LSA},
    {"Final LSA", "final_lsa", V_LSA}, {"Required LSA", "required_lsa", V_LSA},
    {"Log record time", "log_record_time", V_TIME}, {"Log committed time", "log_committed_time", V_TIME},
    {"Last access time", "last_access_time", V_TIME}, {"Start time", "start_time", V_TIME},
    {NULL, NULL, V_STR}
  };
  const label_map REPLICA[] =
  {
    {"Deliberate lag", "deliberate_lag_sec", V_DELAY},
    {"Last applied log record time", "last_applied_log_record_time", V_TIME},
    {"Will apply log records up to", "apply_up_to", V_STR},
    {NULL, NULL, V_STR}
  };
  const label_map HEADER[] =
  {
    {"Magic", "magic", V_STR}, {"DB name", "db_name", V_STR},
    {"DB creation time", "db_creation_time", V_TIME}, {"Vol creation time", "vol_creation_time", V_TIME},
    {"EOF LSA", "eof_lsa", V_LSA}, {"Append LSA", "append_lsa", V_LSA},
    {"HA server state", "ha_server_state", V_STR}, {"CUBRID release", "cubrid_release", V_STR},
    {"DB iopagesize", "db_iopagesize", V_NUM}, {"DB logpagesize", "db_logpagesize", V_NUM},
    {"Is log shutdown", "is_log_shutdown", V_NUM}, {"Next transaction identifier", "next_transaction_identifier", V_NUM},
    {"Number of pages", "number_of_pages", V_NUM}, {"Charset", "charset", V_CHARSET},
    {"Logical pageid", "logical_pageid", V_BIG}, {"CHKPT LSA", "chkpt_lsa", V_LSA},
    {"Next archive pageid", "next_archive_pageid", V_BIG}, {"Next archive physical pageid", "next_archive_physical_pageid", V_BIG},
    {"Next archive number", "next_archive_number", V_NUM}, {"HA file status", "ha_file_status", V_STR},
    {"HA promotion time", "ha_promotion_time", V_TIME0}, {"DB restore time", "db_restore_time", V_TIME0},
    {"Mark will be deleted", "mark_will_be_deleted", V_BOOL}, {"Archive number", "archive_number", V_NUM},
    {NULL, NULL, V_STR}
  };
  const label_map DELAY[] =
  {
    {"Delayed log page count", "delayed_log_page_count", V_BIG},
    {"Estimated Delay", "estimated_delay_sec", V_DELAY},
    {NULL, NULL, V_STR}
  };

  const label_map *labels_of (const string &sec)
  {
    if (sec == "applied")
      {
	return APPLIED;
      }
    if (sec == "replica")
      {
	return REPLICA;
      }
    if (sec == "copied_active" || sec == "copied_archive" || sec == "active")
      {
	return HEADER;
      }
    if (sec == "copy_delay" || sec == "apply_delay")
      {
	return DELAY;
      }
    return NULL;
  }

  Json::Value convert (value_kind kind, const string &v)
  {
    switch (kind)
      {
      case V_BIG:
	return Json::Value (clean_utf8 (v));
      case V_NUM:
	return num_value (v);
      case V_LSA:
	return lsa_value (v);
      case V_TIME:
	return time_value (v, false);
      case V_TIME0:
	return time_value (v, true);
      case V_BOOL:
	return Json::Value (v == "true");
      case V_CHARSET:
      {
	Json::Value c;
	c["id"] = atoi (v.c_str ());
	size_t lp = v.find ('('), rp = v.find (')');
	c["name"] = (lp != string::npos && rp != string::npos && rp > lp) ? v.substr (lp + 1, rp - lp - 1) : string ("");
	return c;
      }
      case V_DELAY:
      {
	/* "12 second(s)" -> 12, "- second(s)" -> null */
	string n = trim (v.substr (0, v.find (' ')));
	if (n.empty () || n == "-")
	  {
	    return Json::Value (Json::nullValue);
	  }
	return num_value (n);
      }
      default:
	return Json::Value (clean_utf8 (v));
      }
  }

  /* ------------------------------------------------------------------ one pair */

  struct pair_spec
  {
    string db, node, kind;	/* kind: node | replica */
    string copy_log_path;	/* empty: -r only */
    bool applies = false;
    bool hb_known = false;	/* the heartbeat list was read: node_state, applies and the processes are known */
    string node_state;
    hb_proc copylog, applylog;
    bool has_copylog = false, has_applylog = false;
  };

  void add_error (Json::Value &errors, const string &section, const string &code, const string &message)
  {
    Json::Value e;
    e["section"] = section;
    e["code"] = code;
    e["message"] = clean_utf8 (message);
    errors.append (e);
  }

  /* the connection failure messages name the host they could not reach */
  string conn_error_code (const string &msg, const string &node)
  {
    string m = lower (msg);
    if (m.find ("localhost") != string::npos || m.find (lower (host_name ())) != string::npos)
      {
	return "local_server_down";
      }
    if (!node.empty () && m.find (lower (node)) != string::npos)
      {
	return "peer_server_down";
      }
    return "unknown";
  }

  /* what the pair has from the heartbeat list, also for a pair that did not run (not_run) */
  void pair_fields (const pair_spec &p, Json::Value &v)
  {
    v["node"] = p.node;
    v["node_state"] = p.node_state.empty () ? Json::Value (Json::nullValue) : Json::Value (p.node_state);
    v["kind"] = p.kind;
    v["copy_log_path"] = p.copy_log_path.empty () ? Json::Value (Json::nullValue) : Json::Value (p.copy_log_path);
    /* not known (the heartbeat list could not be read, or it does not show that node's state): no value, not "does not
       apply" or "not running" */
    v["applies"] = p.hb_known && !p.node_state.empty () ? Json::Value (p.applies) : Json::Value (Json::nullValue);
    if (p.hb_known && p.has_copylog)
      {
	Json::Value c;
	c["state"] = p.copylog.state;
	c["pid"] = p.copylog.pid;
	v["copylogdb"] = c;
      }
    else
      {
	v["copylogdb"] = Json::Value (Json::nullValue);
      }
    if (p.hb_known && p.has_applylog)
      {
	Json::Value a;
	a["state"] = p.applylog.state;
	a["pid"] = p.applylog.pid;
	v["applylogdb"] = a;
      }
    else
      {
	v["applylogdb"] = Json::Value (Json::nullValue);
      }
  }

  Json::Value run_pair (const string &cubrid, const pair_spec &p, int limit_ms, bool raw)
  {
    Json::Value v;
    pair_fields (p, v);
    Json::Value errors (Json::arrayValue), unparsed (Json::arrayValue);
    const char *sec_names[] = { "applied", "replica", "copied_active", "copied_archive", "active", "copy_delay", "apply_delay" };
    for (size_t i = 0; i < sizeof (sec_names) / sizeof (sec_names[0]); i++)
      {
	v[sec_names[i]] = Json::Value (Json::nullValue);
      }

#if defined(WINDOWS) || defined(AIX)
    v["result"] = "failed";
    add_error (errors, "all", "exec_failed", "HA is not supported on this platform");
    v["errors"] = errors;
    return v;
#else
    vector<string> argv;
    argv.push_back (cubrid + "/bin/cub_admin");
    argv.push_back ("applyinfo");
    bool want_copied = !p.copy_log_path.empty ();
    if (want_copied)
      {
	argv.push_back ("-L");
	argv.push_back (p.copy_log_path);
      }
    argv.push_back ("-r");
    argv.push_back (p.node);
    if (want_copied)
      {
	argv.push_back ("-a");
      }
    argv.push_back ("-v");
    argv.push_back (p.db);

    run_result r = run_limited (argv, limit_ms);
    v["exit_code"] = r.exit_code;
    v["elapsed_ms"] = (int) r.elapsed_ms;
    if (raw)
      {
	v["raw_stdout"] = clean_utf8 (r.out);
	v["raw_stderr"] = clean_utf8 (r.err);
      }
    if (r.timed_out)
      {
	add_error (errors, "all", "timeout",
		   "applyinfo did not end in " + std::to_string (limit_ms / 1000) + " s and was stopped");
      }
    if (r.exec_failed)
      {
	add_error (errors, "all", "exec_failed", "cannot run " + argv[0] + ": " + trim (r.err));
      }
    else if (!r.timed_out && r.exit_code != 0)
      {
	add_error (errors, "all", "exec_failed", "applyinfo ended with " + std::to_string (r.exit_code) + ": " + trim (r.err));
      }

    vector<string> before;
    vector<section> secs = cut_sections (r.out, &before);
    std::map<string, bool> got;
    for (size_t i = 0; i < secs.size (); i++)
      {
	const section &s = secs[i];
	const label_map *lm = labels_of (s.name);
	if (lm == NULL)
	  {
	    for (size_t k = 0; k < s.items.size (); k++)
	      {
		unparsed.append (s.name + ": " + clean_utf8 (s.items[k].first + " : " + s.items[k].second));
	      }
	    continue;
	  }
	/* a section that failed has its title and an error line instead of values */
	for (size_t k = 0; k < s.other.size (); k++)
	  {
	    const string &o = s.other[k];
	    if (s.name == "copied_active" && o.find ("Unable to mount") != string::npos)
	      {
		string lgat = p.copy_log_path + "/" + p.db + "_lgat";
		add_error (errors, s.name, file_exists (lgat) ? "copied_log_reinit" : "copied_log_missing", o);
	      }
	    else if (s.name == "applied")
	      {
		add_error (errors, s.name, "apply_query_failed", o);
	      }
	    else
	      {
		add_error (errors, s.name, "unknown", o);
	      }
	  }
	if (s.items.empty ())
	  {
	    continue;
	  }
	Json::Value obj (Json::objectValue);
	for (size_t k = 0; k < s.items.size (); k++)
	  {
	    const string &label = s.items[k].first, &val = s.items[k].second;
	    const label_map *m = lm;
	    while (m->label != NULL && label != m->label)
	      {
		m++;
	      }
	    if (m->label == NULL)
	      {
		unparsed.append (s.name + ": " + clean_utf8 (label + " : " + val));
		continue;
	      }
	    obj[m->key] = convert (m->kind, val);
	  }
	v[s.name] = obj;
	got[s.name] = true;
      }
    for (size_t i = 0; i < before.size (); i++)
      {
	unparsed.append (clean_utf8 (before[i]));
      }

    /* stderr: connection failures, "not configured for HA", no applied record */
    std::istringstream es (r.err);
    string line;
    while (std::getline (es, line))
      {
	string t = trim (line);
	if (t.empty () || r.exec_failed || (!r.timed_out && r.exit_code != 0))
	  {
	    continue;
	  }
	if (t.find ("not configured for HA") != string::npos)
	  {
	    add_error (errors, "applied", "not_ha_server", t);
	  }
	else if (t.find ("applied info") != string::npos || t.find ("Can't generate") != string::npos)
	  {
	    add_error (errors, "applied", "no_apply_record", t);
	  }
	else if (lower (t).find ("connect") != string::npos || lower (t).find ("server") != string::npos)
	  {
	    string code = conn_error_code (t, p.node);
	    string sec = code == "local_server_down" ? "applied" : code == "peer_server_down" ? "active" : "unknown";
	    add_error (errors, sec, code, t);
	  }
	else if (t.compare (0, 5, "Time:") == 0 || t.find ("previous error") != string::npos)
	  {
	    continue;
	  }
	else
	  {
	    add_error (errors, "unknown", "unknown", t);
	  }
      }

    /* the engine computes the apply delay with an empty LSA when the copy log could not be read */
    if (want_copied && !got["copied_active"] && got["apply_delay"])
      {
	v["apply_delay"] = Json::Value (Json::nullValue);
	got["apply_delay"] = false;
	add_error (errors, "apply_delay", "apply_delay_dropped",
		   "the copy log could not be read, so the apply delay is not meaningful");
      }

    int want = 1 + (want_copied ? 2 : 0), have = (got["active"] ? 1 : 0);
    if (want_copied)
      {
	have += (got["applied"] ? 1 : 0) + (got["copied_active"] ? 1 : 0);
      }
    v["result"] = r.timed_out ? "timeout" : have == want ? "ok" : have == 0 ? "failed" : "partial";
    v["errors"] = errors;
    v["unparsed"] = unparsed;
    return v;
#endif
  }

  /* ------------------------------------------------------------------ the host and its pairs */

  struct host_view
  {
    string cubrid, ha_mode, copy_log_base, self;
    vector<string> dbs, nodes, replicas;
    hb_info hb;
  };

  bool load_host (host_view *h, string *why)
  {
    h->cubrid = env_or ("CUBRID", "");
    if (h->cubrid.empty ())
      {
	*why = "CUBRID is not set for the manager";
	return false;
      }
    string conf = h->cubrid + "/conf/cubrid.conf", ha = h->cubrid + "/conf/cubrid_ha.conf";
    h->ha_mode = lower (conf_common (conf, "ha_mode"));
    if (h->ha_mode == "yes")
      {
	h->ha_mode = "on";
      }
    if (h->ha_mode != "on" && h->ha_mode != "replica")
      {
	*why = "this host is not an HA node (ha_mode is " + (h->ha_mode.empty () ? string ("off") : h->ha_mode) + ")";
	return false;
      }
    h->dbs = split (conf_common (ha, "ha_db_list"), ',');
    h->nodes = node_names (conf_common (ha, "ha_node_list"));
    h->replicas = node_names (conf_common (ha, "ha_replica_list"));
    h->copy_log_base = conf_common (ha, "ha_copy_log_base");
    if (h->copy_log_base.empty ())
      {
	h->copy_log_base = env_or ("CUBRID_DATABASES", h->cubrid + "/databases");
      }
    if (h->dbs.empty () || h->nodes.empty ())
      {
	*why = "cubrid_ha.conf has no ha_db_list or ha_node_list";
	return false;
      }
    h->hb = read_heartbeat (h->cubrid);
    h->self = h->hb.current_node.empty () ? host_name () : h->hb.current_node;
    return true;
  }

  /* the state of the pair's node and its log copy and apply processes from the heartbeat list (all=yes and one pair
     alike); the applylogdb is the one on the pair's log copy folder (copy_log_path, else its copylogdb's folder) */
  void fill_from_hb (const hb_info &hb, pair_spec *p)
  {
    p->hb_known = hb.ok;
    std::map<string, string>::const_iterator ns = hb.node_state.find (lower (p->node));
    p->node_state = ns == hb.node_state.end () ? "" : ns->second;
    p->applies = (p->node_state == "master");
    if (p->kind != "node")
      {
	return;
      }
    for (size_t k = 0; k < hb.copylog.size (); k++)
      {
	const hb_proc &c = hb.copylog[k];
	if (c.db == p->db && same_node (c.node, p->node))
	  {
	    p->copylog = c;
	    p->has_copylog = true;
	  }
      }
    string path = !p->copy_log_path.empty () ? p->copy_log_path : (p->has_copylog ? p->copylog.path : "");
    for (size_t k = 0; k < hb.applylog.size (); k++)
      {
	const hb_proc &a = hb.applylog[k];
	if (a.db == p->db && !path.empty () && a.path == path)
	  {
	    p->applylog = a;
	    p->has_applylog = true;
	  }
      }
  }

  vector<pair_spec> pairs_of (const host_view &h, const string &db, bool include_replicas, const string &only_node)
  {
    vector<pair_spec> out;
    vector<std::pair<string, string> > peers;	/* node, kind */
    for (size_t i = 0; i < h.nodes.size (); i++)
      {
	if (!same_node (h.nodes[i], h.self))
	  {
	    peers.push_back (std::make_pair (h.nodes[i], string ("node")));
	  }
      }
    for (size_t i = 0; i < h.replicas.size (); i++)
      {
	if (!same_node (h.replicas[i], h.self) && (include_replicas || !only_node.empty ()))
	  {
	    peers.push_back (std::make_pair (h.replicas[i], string ("replica")));
	  }
      }
    for (size_t i = 0; i < peers.size (); i++)
      {
	if (!only_node.empty () && !same_node (peers[i].first, only_node))
	  {
	    continue;
	  }
	pair_spec p;
	p.db = db;
	p.node = peers[i].first;
	p.kind = peers[i].second;
	if (p.kind == "node")
	  {
	    /* the folder the engine uses: from the heartbeat list when its copylogdb runs, else <base>/<db>_<node> */
	    p.copy_log_path = h.copy_log_base + "/" + db + "_" + p.node;
	    for (size_t k = 0; k < h.hb.copylog.size (); k++)
	      {
		const hb_proc &c = h.hb.copylog[k];
		if (c.db == db && same_node (c.node, p.node))
		  {
		    p.copy_log_path = c.path;
		  }
	      }
	  }
	fill_from_hb (h.hb, &p);
	out.push_back (p);
      }
    return out;
  }

  Json::Value host_json (const host_view &h)
  {
    Json::Value v;
    v["current_node"] = h.self;
    const string &cs = h.hb.current_state;
    v["current_node_state"] = cs.empty () ? Json::Value (Json::nullValue) : Json::Value (cs);
    v["ha_mode"] = h.ha_mode;
    v["heartbeat"] = h.hb.ok ? "running" : "stopped";
    v["copy_log_base"] = h.copy_log_base;
    return v;
  }

  /* a pair that could not be run (an exception in its thread, or no thread started for it): failed */
  Json::Value failed_pair (const pair_spec &p, const string &why)
  {
    Json::Value v;
    pair_fields (p, v);
    v["result"] = "failed";
    Json::Value errors (Json::arrayValue);
    add_error (errors, "all", "exec_failed", why);
    v["errors"] = errors;
    return v;
  }

  /* run the pairs, PARALLEL at a time, each within pair_ms, all within total_ms (pairs not started by then: not_run) */
  vector<Json::Value> run_pairs (const string &cubrid, const vector<pair_spec> &pairs, bool raw, int pair_ms,
				 int total_ms)
  {
    vector<Json::Value> res (pairs.size ());
    std::atomic<size_t> next (0);
    long long t0 = now_ms ();
    auto work = [&] ()
    {
      for (;;)
	{
	  size_t i = next++;
	  if (i >= pairs.size ())
	    {
	      return;
	    }
	  /* an exception left in this thread would end the manager (std::terminate): the pair fails instead */
	  try
	    {
	      long long left = total_ms - (now_ms () - t0);
	      if (left < 1000)
		{
		  Json::Value v;
		  pair_fields (pairs[i], v);
		  v["result"] = "not_run";
		  Json::Value errors (Json::arrayValue);
		  add_error (errors, "all", "not_run", "not started: the request's time limit was reached");
		  v["errors"] = errors;
		  res[i] = v;
		  continue;
		}
	      res[i] = run_pair (cubrid, pairs[i], (int) (left < pair_ms ? left : pair_ms), raw);
	    }
	  catch (const std::exception &e)
	    {
	      res[i] = failed_pair (pairs[i], string ("not run: ") + e.what ());
	    }
	  catch (...)
	    {
	      res[i] = failed_pair (pairs[i], "not run: an error in its thread");
	    }
	}
    };
    vector<std::thread> threads;
    int n = (int) (pairs.size () < (size_t) PARALLEL ? pairs.size () : PARALLEL);
    threads.reserve ((size_t) n);	/* no reallocation while threads are in it */
    for (int i = 0; i < n; i++)
      {
	/* a thread that cannot be started: no more are started; the ones started take the pairs */
	try
	  {
	    threads.emplace_back (work);
	  }
	catch (const std::exception &e)
	  {
	    LOG_WARN ("gethaapplyinfo: thread %d of %d not started: %s", i + 1, n, e.what ());
	    break;
	  }
      }
    for (size_t i = 0; i < threads.size (); i++)
      {
	threads[i].join ();
      }
    /* no thread started at all: the pairs were not run */
    for (size_t i = 0; i < res.size (); i++)
      {
	if (res[i].isNull ())
	  {
	    res[i] = failed_pair (pairs[i], "not run: no thread could be started for it");
	  }
      }
    return res;
  }

  /* the 8 values gethaapplyinfo always gave (strings, "" when the section did not come out) */
  void old_values (Json::Value &v, Json::Value &out)
  {
    Json::Value &cd = v["copy_delay"], &ad = v["apply_delay"];
    out["copyinglog_count"] = cd.isObject () ? cd["delayed_log_page_count"].asString () : "";
    out["copyinglog_estimated_time"] = (cd.isObject () && cd["estimated_delay_sec"].isInt ())
				       ? std::to_string (cd["estimated_delay_sec"].asInt ()) : "";
    out["applyinglog_count"] = ad.isObject () ? ad["delayed_log_page_count"].asString () : "";
    out["applyinglog_estimated_time"] = (ad.isObject () && ad["estimated_delay_sec"].isInt ())
					? std::to_string (ad["estimated_delay_sec"].asInt ()) : "";
    const char *src[] = { "copied_active", "active" };
    const char *dst[] = { "copied_active_eof_lsa", "active_eof_lsa" };
    for (size_t i = 0; i < 2; i++)
      {
	Json::Value lsa;
	string s = v[src[i]].isObject () && v[src[i]]["eof_lsa"].isString () ? v[src[i]]["eof_lsa"].asString () : "";
	size_t bar = s.find ('|');
	lsa["pageid"] = bar == string::npos ? "" : s.substr (0, bar);
	lsa["offset"] = bar == string::npos ? "" : s.substr (bar + 1);
	out[dst[i]] = lsa;
      }
  }

  /* detail=yes: every field of the run (the sections of applyinfo -v, exit_code, elapsed_ms, unparsed, the log
     copy and apply processes, raw output when asked for); without it the result and the errors only */
  void run_fields (Json::Value &v, Json::Value &out, bool detail)
  {
    if (detail)
      {
	Json::Value::Members keys = v.getMemberNames ();
	for (size_t i = 0; i < keys.size (); i++)
	  {
	    if (keys[i] != "node" && keys[i] != "copy_log_path")	/* named remotehostname and copylogpath here */
	      {
		out[keys[i]] = v[keys[i]];
	      }
	  }
      }
    out["result"] = v.isMember ("result") ? v["result"] : Json::Value ("failed");
    out["errors"] = v.isMember ("errors") ? v["errors"] : Json::Value (Json::arrayValue);
  }

  int fail_resp (Json::Value &response, const string &note)
  {
    return build_server_header (response, ERR_WITH_MSG, note.c_str ());
  }

  bool yes (const Json::Value &request, const char *key, bool def)
  {
    if (!request.isMember (key) || !request[key].isString ())
      {
	return def;
      }
    string v = lower (request[key].asString ());
    return v == "yes" || v == "y" || v == "true" || v == "1";
  }
}

bool
ha_applyinfo_new_request (const Json::Value &request)
{
  return yes (request, "all", false) || yes (request, "detail", false) || request.isMember ("db_names");
}

/*
 * gethaapplyinfo
 * Only for the requests with all=yes, detail=yes or db_names (ha_applyinfo_new_request); any other request is the one
 * pair as before (ext_get_ha_apply_info_one in cm_server_extend_interface.cpp, the monitor thread's too).
 * - one pair with detail=yes: dbname, remotehostname, copylogpath, the 8 values as before and the parsed applyinfo -v
 *   (result, errors, the sections ...; a failed run is in result and errors, not a failed request), copylogpath may be
 *   left out (-r only: a peer without a log copy, a replica). raw=yes: the output of applyinfo too
 * - all=yes with db_names (a list of database names, required and not empty; dbname is refused with all=yes): those
 *   of them that are HA databases of this host (ha_db_list; the others are in skipped[] with the reason, and do not
 *   fail the request) x every other node of ha_node_list
 *   (include_replica_peers=yes: ha_replica_list too), the log copy folder from the heartbeat list or the setting;
 *   PARALLEL at a time, PAIR_LIMIT_MS each, ALL_TOTAL_LIMIT_MS in all (pairs not started by then: not_run).
 *   pairs[]: dbname, remotehostname, copylogpath, kind, node_state, server_state, the 8 values, result, errors
 *   (detail=yes: every field of the run). One pair failing does not fail the request. remotehostname and copylogpath
 *   are not used
 */
int
ha_applyinfo_task (Json::Value &request, Json::Value &response)
{
#if defined(WINDOWS) || defined(AIX)
  return fail_resp (response, "HA is not supported on this platform");
#else
  long long t0 = now_ms ();
  bool detail = yes (request, "detail", false), raw = detail && yes (request, "raw", false);
  bool all = yes (request, "all", false);
  if (request.isMember ("db_names") && !all)
    {
      return fail_resp (response, "db_names is only for all=yes");
    }
  if (all)
    {
      /* the databases come from the caller (the ones it may look at); a request without them is refused */
      if (!request.isMember ("db_names"))
	{
	  return build_server_header (response, ERR_PARAM_MISSING, "Parameter(db_names) missing in the request");
	}
      const Json::Value &names = request["db_names"];
      if (!names.isArray () || names.size () == 0)
	{
	  return fail_resp (response, "db_names must be a list of database names, not empty");
	}
      if (names.size () > MAX_DB_NAMES)
	{
	  return fail_resp (response, "db_names has more than " + std::to_string (MAX_DB_NAMES) + " names");
	}
      for (Json::Value::ArrayIndex k = 0; k < names.size (); k++)
	{
	  if (!names[k].isString () || !valid_db_name (trim (names[k].asString ())))
	    {
	      string bad = names[k].isString () ? names[k].asString () : string ("(not text)");
	      return fail_resp (response, "db_names: not a database name: " + bad);
	    }
	}
      if (request.isMember ("dbname"))
	{
	  return fail_resp (response, "dbname is not used with all=yes: give the databases in db_names");
	}
      host_view h;
      string why;
      if (!load_host (&h, &why))
	{
	  return fail_resp (response, why);
	}
      vector<string> dbs;
      Json::Value skipped (Json::arrayValue);
      for (Json::Value::ArrayIndex k = 0; k < names.size (); k++)
	{
	  string n = trim (names[k].asString ());
	  if (std::find (dbs.begin (), dbs.end (), n) != dbs.end ())
	    {
	      continue;
	    }
	  if (std::find (h.dbs.begin (), h.dbs.end (), n) == h.dbs.end ())
	    {
	      bool seen = false;
	      for (Json::Value::ArrayIndex q = 0; q < skipped.size (); q++)
		{
		  seen = seen || skipped[q]["dbname"].asString () == n;
		}
	      if (!seen)
		{
		  Json::Value e;
		  e["dbname"] = n;
		  e["reason"] = "not_ha_db";
		  e["message"] = "not an HA database of this host (not in ha_db_list of cubrid_ha.conf)";
		  skipped.append (e);
		}
	      continue;
	    }
	  dbs.push_back (n);
	}
      bool reps = yes (request, "include_replica_peers", false);
      vector<pair_spec> all;
      for (size_t i = 0; i < dbs.size (); i++)
	{
	  vector<pair_spec> ps = pairs_of (h, dbs[i], reps, "");
	  all.insert (all.end (), ps.begin (), ps.end ());
	}
      response["collected_at"] = std::to_string ((long long) time (NULL));
      vector<Json::Value> res = run_pairs (h.cubrid, all, raw, PAIR_LIMIT_MS, ALL_TOTAL_LIMIT_MS);
      Json::Value pairs (Json::arrayValue);
      for (size_t k = 0; k < all.size (); k++)
	{
	  Json::Value e;
	  e["dbname"] = all[k].db;
	  e["remotehostname"] = all[k].node;
	  e["copylogpath"] = all[k].copy_log_path;
	  e["kind"] = all[k].kind;
	  e["node_state"] = all[k].node_state.empty () ? Json::Value (Json::nullValue) : Json::Value (all[k].node_state);
	  std::map<string, string>::const_iterator s = h.hb.server_state.find (all[k].db);
	  e["server_state"] = s == h.hb.server_state.end () ? Json::Value (Json::nullValue) : Json::Value (s->second);
	  old_values (res[k], e);
	  run_fields (res[k], e, detail);
	  pairs.append (e);
	}
      response["host"] = host_json (h);
      response["pairs"] = pairs;
      response["skipped"] = skipped;
      response["elapsed_ms"] = (int) (now_ms () - t0);
      return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
    }

  const char *keys[] = { "copylogpath", "remotehostname", "dbname" };	/* the order of the old checks */
  for (size_t i = 0; i < 3; i++)
    {
      /* detail=yes: copylogpath may be left out (-r only) */
      if ((!request.isMember (keys[i]) || !request[keys[i]].isString ()) && ! (detail && i == 0))
	{
	  return build_server_header (response, ERR_PARAM_MISSING,
				      (string ("Parameter(") + keys[i] + ") missing in the request").c_str ());
	}
    }
  char err[DBMT_ERROR_MSG_SIZE] = { 0 };
  pair_spec p;
  bool has_path = request.isMember ("copylogpath") && request["copylogpath"].isString ();
  p.copy_log_path = has_path ? request["copylogpath"].asString () : "";
  p.node = request["remotehostname"].asString ();
  p.db = request["dbname"].asString ();
  p.kind = "node";
  if ((!detail || !p.copy_log_path.empty ()) && !is_authorized_filename (p.copy_log_path.c_str (), FOR_READ, err))
    {
      return build_server_header (response, ERR_FILE_OPEN_FAIL, err);
    }
  if (!valid_db_name (p.db) || p.node.empty () || p.node[0] == '-')
    {
      return fail_resp (response, "invalid dbname or remotehostname");
    }
  string cubrid = env_or ("CUBRID", "");
  /* detail=yes: the node's state and the log copy and apply processes from the heartbeat list, as with all=yes (not
     read: no value) */
  if (detail && !cubrid.empty ())
    {
      fill_from_hb (read_heartbeat (cubrid), &p);
    }
  Json::Value v = run_pair (cubrid, p, PAIR_LIMIT_MS, raw);
  response["dbname"] = p.db;
  response["remotehostname"] = p.node;
  response["copylogpath"] = p.copy_log_path;
  old_values (v, response);
  response["collected_at"] = std::to_string ((long long) time (NULL));
  run_fields (v, response, true);
  response["elapsed_ms"] = (int) (now_ms () - t0);
  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
#endif
}
