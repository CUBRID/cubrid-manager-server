/*
 * Copyright 2008 Search Solution Corporation
 * Copyright 2016 CUBRID Corporation
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *	http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */

/*
 * cm_ha_add_nodes.cpp - the manager side of adding HA nodes: it runs $CUBRID/share/scripts/ha/ha_task.sh and judges nothing of HA.
 *
 * The script decides and checks everything about the nodes and the databases. The manager
 *   - turns the request into the script's arguments by one fixed rule (cm_ha_task_args.cpp): it knows no argument name,
 *   - checks that the script is the file of this build (sha256), that nobody else can write it, and that it speaks the
 *     interface this manager was built for (its major number),
 *   - takes the job lock (busy while another job starts or runs on this host) and makes the job folder
 *     $CUBRID/tmp/ha_add_nodes/<uuid>,
 *   - logs in to the nodes of the request with the OpenSSH client of this server: the script's ssh_prepare reads and
 *     pins the host keys first (no password), then one ControlMaster per node. The password goes to ssh through a FIFO
 *     that ha_task.sh reads in its askpass mode, once, and is not kept anywhere after the login. A failed login is
 *     classified by the script's ssh_classify,
 *   - starts the script with arguments only (no password; the database passwords come once through a pipe), detached
 *     from the manager. The script reaches the nodes through the ControlMasters, with the ssh settings file ssh_prepare
 *     wrote for this run,
 *   - answers status with the script's own files as they are (status.json, check.json, plan, the log), deciding only
 *     what the script cannot tell (it did not start, or it died), and sends it SIGTERM to cancel.
 * OS passwords are never written to a file, an argument or the environment; only the askpass mode reads each one, once,
 * from its FIFO for ssh, and the job never sees them.
 */

#if !defined(WINDOWS)

#include "cm_log.h"
#include "cm_dep.h"
#include "cm_server_util.h"
#include "cm_server_extend_interface.h"
#include "cm_ha_add_nodes.h"

#include <cmath>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <thread>

#include <grp.h>
#include <arpa/inet.h>
#include <pwd.h>

#include <openssl/evp.h>

#include "cm_ha_task_args.h"

using std::string;
using std::vector;

extern char **environ;

/* the major number of the script interface this manager speaks (ha_task.sh --interface-version prints "<major>.<minor>") */
#define HA_TASK_INTERFACE_MAJOR 1

namespace
{
  void wipe (string &s)
  {
    volatile char *p = s.empty () ? NULL : &s[0];
    for (size_t i = 0; p != NULL && i < s.size (); i++)
      {
	p[i] = 0;
      }
    s.clear ();
    s.shrink_to_fit ();
  }

  string env_or (const char *name, const string &def)
  {
    const char *v = getenv (name);
    return (v != NULL && *v != '\0') ? string (v) : def;
  }

  /* letters, digits, '.', '_', '-' and starting with a letter or a digit */
  bool valid_name (const string &s)
  {
    if (s.empty () || s.size () > 255 || !isalnum ((unsigned char) s[0]))
      {
	return false;
      }
    for (char c : s)
      {
	if (!isalnum ((unsigned char) c) && c != '.' && c != '_' && c != '-')
	  {
	    return false;
	  }
      }
    return true;
  }

  bool valid_path (const string &s)
  {
    if (s.size () < 2 || s.size () > 1000 || s[0] != '/' || s.find ("..") != string::npos)
      {
	return false;
      }
    for (char c : s)
      {
	if (!isalnum ((unsigned char) c) && c != '.' && c != '_' && c != '-' && c != '/')
	  {
	    return false;
	  }
      }
    return true;
  }

  /* dotted IPv4 only (what cubrid_hosts.conf takes) */
  bool valid_ipv4 (const string &s)
  {
    struct in_addr a;
    return s.size () <= 15 && s.find_first_not_of ("0123456789.") == string::npos
	   && inet_pton (AF_INET, s.c_str (), &a) == 1;
  }

  bool valid_fp (const string &s)
  {
    if (s.compare (0, 7, "SHA256:") != 0 || s.size () > 80)
      {
	return false;
      }
    for (size_t i = 7; i < s.size (); i++)
      {
	char c = s[i];
	if (!isalnum ((unsigned char) c) && c != '+' && c != '/')
	  {
	    return false;
	  }
      }
    return true;
  }

  /* NCA sends numbers as strings ("22"); accept both. A number with no fraction (2222.0) is that integer, as the
   * request-to-argument rule takes it; one with a fraction is given as it is, so that the field check refuses it */
  string req_str (const Json::Value &req, const char *key, const string &def = "")
  {
    const Json::Value &v = req[key];
    if (v.isString ())
      {
	return v.asString ();
      }
    if (v.isInt ())
      {
	return std::to_string (v.asInt ());
      }
    if (v.isUInt ())
      {
	return std::to_string (v.asUInt ());	/* asInt () throws above INT_MAX */
      }
    if (v.type () == Json::realValue)
      {
	char buf[64];
	double d = v.asDouble ();
	snprintf (buf, sizeof (buf), std::isfinite (d) && d == std::floor (d) && std::fabs (d) < 1e15 ? "%.0f" : "%.17g", d);
	return buf;
      }
    return def;
  }

  bool valid_port (const string &s)
  {
    if (s.empty () || s.size () > 5 || s.find_first_not_of ("0123456789") != string::npos)
      {
	return false;
      }
    int p = atoi (s.c_str ());
    return p >= 1 && p <= 65535;
  }

  string plain_port (const string &s)
  {
    return std::to_string (atoi (s.c_str ()));
  }

  bool read_file (const string &path, string *data)
  {
    std::ifstream in (path.c_str (), std::ios::binary);
    if (!in)
      {
	return false;
      }
    std::ostringstream ss;
    ss << in.rdbuf ();
    *data = ss.str ();
    return true;
  }

  /* a state file that may be missing: true with its content (empty when it does not exist), false with *why when it
     is there and cannot be read */
  bool read_state (const string &path, string *data, string *why)
  {
    data->clear ();
    int fd = open (path.c_str (), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
      {
	if (errno == ENOENT)
	  {
	    return true;
	  }
	*why = "cannot read " + path + ": " + strerror (errno);
	return false;
      }
    char buf[4096];
    ssize_t n;
    while ((n = read (fd, buf, sizeof (buf))) > 0)
      {
	data->append (buf, (size_t) n);
      }
    int e = errno;
    close (fd);
    if (n < 0)
      {
	*why = "cannot read " + path + ": " + strerror (e);
	return false;
      }
    return true;
  }

  vector<string> split (const string &s, char sep)
  {
    vector<string> out;
    string cur;
    for (char c : s)
      {
	if (c == sep)
	  {
	    out.push_back (cur);
	    cur.clear ();
	  }
	else
	  {
	    cur += c;
	  }
      }
    out.push_back (cur);
    return out;
  }

  string trim (const string &s)
  {
    size_t b = s.find_first_not_of (" \t\r\n");
    if (b == string::npos)
      {
	return "";
      }
    return s.substr (b, s.find_last_not_of (" \t\r\n") - b + 1);
  }

  int fail_resp (Json::Value &response, const string &note)
  {
    return build_server_header (response, ERR_WITH_MSG, note.c_str ());
  }

  string cubrid_dir ()
  {
    return env_or ("CUBRID", "");
  }

  string jobs_root ()
  {
    return cubrid_dir () + "/tmp/ha_add_nodes";
  }

  string script_path ()
  {
    return cubrid_dir () + "/share/scripts/ha/ha_task.sh";
  }


  string to_hex (const unsigned char *d, size_t n)
  {
    static const char *x = "0123456789abcdef";
    string out;
    for (size_t i = 0; i < n; i++)
      {
	out += x[d[i] >> 4];
	out += x[d[i] & 15];
      }
    return out;
  }

  /* sha256 of everything a descriptor has (read from the start with pread: the offset is left alone) */
  bool sha256_fd (int fd, string *hex)
  {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new ();
    if (ctx == NULL || EVP_DigestInit_ex (ctx, EVP_sha256 (), NULL) != 1)
      {
	EVP_MD_CTX_free (ctx);
	return false;
      }
    unsigned char buf[8192], md[EVP_MAX_MD_SIZE];
    off_t off = 0;
    ssize_t n;
    while ((n = pread (fd, buf, sizeof (buf), off)) > 0)
      {
	EVP_DigestUpdate (ctx, buf, (size_t) n);
	off += n;
      }
    unsigned int len = 0;
    bool ok = n == 0 && EVP_DigestFinal_ex (ctx, md, &len) == 1;
    EVP_MD_CTX_free (ctx);
    if (ok)
      {
	*hex = to_hex (md, len);
      }
    return ok;
  }

  int run_cmd (const vector<string> &argv, const vector<string> *env, const string *in, string *out, string *err,
	       double limit_sec, int keep_fd = -1);
  string find_program (const char *name);

  /*
   * The users of a group besides `owner`: the members the group database lists, and the accounts whose primary
   * group it is. "" when the group is the owner's alone: what such a group may write, only the owner can write.
   * *known is false when the accounts cannot be listed (then the answer says why): nothing is assumed, the
   * caller refuses. The accounts come from getent, so a directory service counts as far as it lists them.
   */
  string other_users_of_group (gid_t gid, uid_t owner, bool *known)
  {
    string owner_name, others;
    struct passwd pw, *pwp = NULL;
    vector<char> buf (65536);
    *known = true;
    if (getpwuid_r (owner, &pw, buf.data (), buf.size (), &pwp) == 0 && pwp != NULL)
      {
	owner_name = pw.pw_name;
      }
    struct group gr, *grp = NULL;
    if (getgrgid_r (gid, &gr, buf.data (), buf.size (), &grp) != 0)
      {
	*known = false;
	return "the group database cannot be read";
      }
    for (char **m = grp != NULL ? gr.gr_mem : NULL; m != NULL && *m != NULL; m++)
      {
	if (owner_name != *m)
	  {
	    others += string (*m) + " ";
	  }
      }
    string all, getent = find_program ("getent");
    if (getent.empty () || run_cmd ({ getent, "passwd" }, NULL, NULL, &all, NULL, 10) != 0)
      {
	*known = false;
	return "the accounts cannot be listed: getent passwd failed";
      }
    for (const string &line : split (all, '\n'))
      {
	vector<string> f = split (line, ':');
	if (f.size () >= 4 && f[3] == std::to_string ((unsigned long) gid) && f[2] != std::to_string ((unsigned long) owner)
	    && (" " + others).find (" " + f[0] + " ") == string::npos)
	  {
	    others += f[0] + " ";
	  }
      }
    return trim (others);
  }

  /* what one check of the scripts has already found out about a group (the account list is read once) */
  struct group_facts
  {
    bool asked, known;
    gid_t gid;
    string others;
    group_facts () : asked (false), known (false), gid (0)
    {
    }
  };

  /*
   * A file the manager runs, and every folder above it up to /, has to be safe from other accounts: whoever can
   * write one of them can change what runs. It has to belong to this account or to root; nobody else may write
   * it; its group may write it only when that group is the primary group of the scripts' owner and has no other
   * user (then the group's write is the owner's own). "" when safe, else why, with what to do about it.
   */
  string unsafe_reason (const string &path, const struct stat &st, uid_t script_owner, group_facts *g)
  {
    char mode[16];
    snprintf (mode, sizeof (mode), "%o", (unsigned) (st.st_mode & 07777));
    if (st.st_uid != getuid () && st.st_uid != 0)
      {
	return path + " is owned by another account (uid " + std::to_string ((unsigned long) st.st_uid)
	       + "); it has to belong to this account or to root";
      }
    if ((st.st_mode & S_IWOTH) != 0)
      {
	return path + " is writable by everyone (mode " + mode + "); run: chmod o-w " + path;
      }
    if ((st.st_mode & S_IWGRP) != 0)
      {
	struct passwd pw, *pwp = NULL;
	vector<char> buf (16384);
	if (getpwuid_r (script_owner, &pw, buf.data (), buf.size (), &pwp) != 0 || pwp == NULL || pw.pw_gid != st.st_gid)
	  {
	    return path + " is writable by its group (mode " + mode + ", gid " + std::to_string ((unsigned long) st.st_gid)
		   + "), which is not the primary group of the scripts' owner; run: chmod g-w " + path;
	  }
	if (!g->asked || g->gid != st.st_gid)
	  {
	    g->others = other_users_of_group (st.st_gid, script_owner, &g->known);
	    g->gid = st.st_gid;
	    g->asked = true;
	  }
	if (!g->known)
	  {
	    return path + " is writable by its group (mode " + mode + "), and whether the group has other users cannot be checked ("
		   + g->others + "); run: chmod g-w " + path;
	  }
	if (!g->others.empty ())
	  {
	    return path + " is writable by its group (mode " + mode + "), and the group has other users (" + g->others
		   + "); run: chmod g-w " + path;
	  }
      }
    return "";
  }

  /* every folder above `path`, up to / (a link among them is followed: its target folder is what counts) */
  bool safe_parents (const string &path, uid_t script_owner, group_facts *g, string *why)
  {
    string cur = path;
    for (;;)
      {
	size_t p = cur.rfind ('/');
	if (p == string::npos)
	  {
	    return true;
	  }
	cur = p == 0 ? "/" : cur.substr (0, p);
	struct stat st;
	if (stat (cur.c_str (), &st) != 0 || !S_ISDIR (st.st_mode))
	  {
	    *why = cur + " is not a folder";
	    return false;
	  }
	*why = unsafe_reason (cur, st, script_owner, g);
	if (!why->empty ())
	  {
	    return false;
	  }
	if (cur == "/")
	  {
	    return true;
	  }
      }
  }

  /*
   * The script on this server: "" when it is there and safe, else the error code (script_missing, script_unsafe)
   * with *why. The file is taken by its real path (links resolved); the folders above the real file and the folders
   * above the path as it is written (where a link sits) are both checked. *hash: its sha256, which the job compares
   * with the script on each node. keep_fd: the descriptor the file was hashed through is handed back open, so that
   * what was checked is what runs.
   */
  string check_script (const string &path, int *keep_fd, string *hash, string *why)
  {
    errno = 0;
    char *rp = realpath (path.c_str (), NULL);
    int rp_errno = errno;
    string real = rp != NULL ? rp : "";
    free (rp);
    int fd = real.empty () ? -1 : open (real.c_str (), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    string code;
    group_facts g;
    if (real.empty () && rp_errno == ENOENT)
      {
	code = "script_missing";
	*why = path + " is missing";
      }
    else if (fd < 0 || fstat (fd, &st) != 0)
      {
	code = "script_unsafe";
	*why = path + " cannot be read";
      }
    else if (!S_ISREG (st.st_mode))
      {
	code = "script_unsafe";
	*why = path + " is not a regular file";
      }
    else if (! (*why = unsafe_reason (real, st, st.st_uid, &g)).empty () || !safe_parents (real, st.st_uid, &g, why)
	     || (real != path && !safe_parents (path, st.st_uid, &g, why)))
      {
	code = "script_unsafe";
      }
    else if (!sha256_fd (fd, hash))
      {
	code = "script_unsafe";
	*why = path + " cannot be read";
      }
    if (fd >= 0 && (keep_fd == NULL || !code.empty ()))
      {
	close (fd);
	fd = -1;
      }
    if (keep_fd != NULL)
      {
	*keep_fd = fd;
      }
    return code;
  }

  string new_uuid ()
  {
    unsigned char r[8];
    FILE *fp = fopen ("/dev/urandom", "rb");
    if (fp == NULL || fread (r, 1, sizeof (r), fp) != sizeof (r))
      {
	for (size_t i = 0; i < sizeof (r); i++)
	  {
	    r[i] = (unsigned char) (rand () & 0xff);
	  }
      }
    if (fp != NULL)
      {
	fclose (fp);
      }
    char buf[40];
    snprintf (buf, sizeof (buf), "%lx", (unsigned long) time (NULL));
    string out = buf;
    for (size_t i = 0; i < sizeof (r); i++)
      {
	snprintf (buf, sizeof (buf), "%02x", r[i]);
	out += buf;
      }
    return out;
  }

  bool valid_uuid (const string &u)
  {
    return !u.empty () && u.size () <= 64 && u.find_first_not_of ("0123456789abcdef") == string::npos;
  }

  string proc_start (pid_t pid)
  {
    string data;
    if (pid <= 0 || !read_file ("/proc/" + std::to_string ((int) pid) + "/stat", &data))
      {
	return "";
      }
    size_t p = data.rfind (')');
    if (p == string::npos)
      {
	return "";
      }
    vector<string> f;
    std::istringstream in (data.substr (p + 2));
    string t;
    while (in >> t)
      {
	f.push_back (t);
      }
    return f.size () > 19 ? f[19] : ""; /* field 22 of stat; f[0] is field 3 */
  }

  /* ------------------------------------------------------------ the job lock (shared with the script) */

  /*
   * "starting <uuid> <epoch> <job> <action>" (the manager reserves it for a job it is starting) or "running <uuid> <pid>
   * <pid start>" (the script writes it): running is in use while that script runs, starting for a minute (also for
   * the same job: a second request of it, as a double click, while the first one starts)
   */
  bool lock_in_use (const string &content, string *why)
  {
    std::istringstream in (content);
    string what, uuid, a, b;
    in >> what >> uuid >> a >> b;
    if (what == "running" && !b.empty () && proc_start ((pid_t) atoi (a.c_str ())) == b)
      {
	*why = "job " + uuid + " is running";
	return true;
      }
    if (what == "starting" && time (NULL) - atol (a.c_str ()) < 60)
      {
	*why = "job " + uuid + " is starting";
	return true;
      }
    return false;
  }

  bool write_file (const string &path, const string &data, mode_t mode);

  bool mkdir_p (const string &path)
  {
    string cur;
    for (const string &part : split (path, '/'))
      {
	if (part.empty ())
	  {
	    continue;
	  }
	cur += "/" + part;
	if (mkdir (cur.c_str (), 0755) != 0 && errno != EEXIST)
	  {
	    return false;
	  }
      }
    return true;
  }

  /*
   * reserve the lock for a new job; the script turns it into "running" when it starts.
   * 0: reserved, 1: another job holds it (*holder), -1: the lock file cannot be used (*holder)
   */
  int lock_reserve (const string &uuid, string *holder, const string &job, const string &action)
  {
    string path = jobs_root () + "/lock";
    int fd = (mkdir_p (jobs_root ())) ? open (path.c_str (), O_RDWR | O_CREAT | O_CLOEXEC, 0600) : -1;
    if (fd < 0)
      {
	*holder = "cannot open " + path + ": " + strerror (errno);
	return -1;
      }
    flock (fd, LOCK_EX);
    string content, why;
    read_file (path, &content);
    bool ok = !lock_in_use (content, &why);
    if (ok)
      {
	/* row 42: the job and the action go on the line too (its job file may not be there yet) */
	string line = "starting " + uuid + " " + std::to_string ((long) time (NULL)) + " " + job + " " + action + "\n";
	/* written over the old line (no truncation first): a full disk must not leave the lock empty (U15) */
	ssize_t w = pwrite (fd, line.data (), line.size (), 0);
	if (w != (ssize_t) line.size ())
	  {
	    int e = errno;
	    ssize_t r = pwrite (fd, content.data (), content.size (), 0);
	    if (r == (ssize_t) content.size ())
	      {
		ftruncate (fd, (off_t) content.size ());
	      }
	    *holder = "cannot write " + path + ": " + (w < 0 ? strerror (e) : "short write");
	    flock (fd, LOCK_UN);
	    close (fd);
	    return -1;
	  }
	ftruncate (fd, (off_t) line.size ());
      }
    else
      {
	*holder = why;
      }
    flock (fd, LOCK_UN);
    close (fd);
    return ok ? 0 : 1;
  }

  /* a job that could not start: its reservation goes (not a line another job wrote since) */
  void lock_release_if (const string &uuid)
  {
    string path = jobs_root () + "/lock";
    int fd = open (path.c_str (), O_RDWR | O_CLOEXEC);
    if (fd < 0)
      {
	return;
      }
    flock (fd, LOCK_EX);
    string content;
    read_file (path, &content);
    if (content.compare (0, 9 + uuid.size (), "starting " + uuid) == 0)
      {
	ftruncate (fd, 0);
      }
    flock (fd, LOCK_UN);
    close (fd);
  }

  /*
   * A long start (the host key check, the logins) must not let the reservation run out before the script takes
   * the lock over: renews it. 0 renewed, 1 the lock is not this job's reservation any more, -1 it could not be
   * written (*os_error; 0 on a short write)
   */
  int lock_touch (const string &uuid, int *os_error)
  {
    string path = jobs_root () + "/lock";
    int fd = open (path.c_str (), O_RDWR | O_CLOEXEC);
    *os_error = 0;
    if (fd < 0)
      {
	return 1;
      }
    flock (fd, LOCK_EX);
    string content;
    read_file (path, &content);
    bool ours = content.compare (0, 9 + uuid.size (), "starting " + uuid) == 0;
    if (ours)
      {
	std::istringstream was (content);
	string w, u, e, rest;
	was >> w >> u >> e;
	std::getline (was, rest);	/* the job and the action, kept */
	rest = trim (rest);
	string line = "starting " + uuid + " " + std::to_string ((long) time (NULL)) + (rest.empty () ? "" : " " + rest) + "\n";
	/* written over the old line (no truncation first): a full disk must not leave the lock empty (U15); a short
	   write leaves "starting <uuid>" in front, which the caller's lock_release_if takes away */
	ssize_t n = pwrite (fd, line.data (), line.size (), 0);
	if (n != (ssize_t) line.size ())
	  {
	    *os_error = n < 0 ? errno : 0;
	    flock (fd, LOCK_UN);
	    close (fd);
	    return -1;
	  }
	ftruncate (fd, (off_t) line.size ());
      }
    flock (fd, LOCK_UN);
    close (fd);
    return ours ? 0 : 1;
  }

  /* ------------------------------------------------------------ starting programs */

  long long now_ms ()
  {
    struct timespec ts;
    clock_gettime (CLOCK_MONOTONIC, &ts);
    return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
  }

  string random_hex (size_t bytes)
  {
    vector<unsigned char> r (bytes);
    FILE *fp = fopen ("/dev/urandom", "rb");
    if (fp == NULL || fread (r.data (), 1, bytes, fp) != bytes)
      {
	for (size_t i = 0; i < bytes; i++)
	  {
	    r[i] = (unsigned char) (rand () & 0xff);
	  }
      }
    if (fp != NULL)
      {
	fclose (fp);
      }
    return to_hex (r.data (), bytes);
  }

  struct spawn_opts
  {
    int in_fd, out_fd, err_fd;	/* -1: /dev/null */
    int keep_fd, keep_fd2, keep_fd3;	/* -1, or descriptors the program gets as 3, 4 and 5 (each only with the one before) */
    bool detach_twice;		/* the program belongs to init, so the manager never has to reap it */
    const vector<string> *env;	/* NULL: the manager's environment */
    pid_t *detached;		/* detach_twice: the program's pid, or -1 when it could not be forked */
    int *exec_error;		/* detach_twice: 0 when the program started, else the errno of why not */
    spawn_opts () : in_fd (-1), out_fd (-1), err_fd (-1), keep_fd (-1), keep_fd2 (-1), keep_fd3 (-1),
      detach_twice (false), env (NULL), detached (NULL), exec_error (NULL)
    {
    }
  };

  /*
   * fork + exec in a new session (no controlling terminal), with the given stdin/stdout/stderr, keep_fd as 3
   * and every other descriptor closed. Only async-signal-safe calls after fork.
   */
  pid_t spawn (const vector<string> &argv, const spawn_opts &o)
  {
    vector<char *> av, ev;
    for (const string &a : argv)
      {
	av.push_back (const_cast<char *> (a.c_str ()));
      }
    av.push_back (NULL);
    if (o.env != NULL)
      {
	for (const string &e : *o.env)
	  {
	    ev.push_back (const_cast<char *> (e.c_str ()));
	  }
	ev.push_back (NULL);
      }
    char **envp = o.env != NULL ? ev.data () : environ;
    long maxfd = sysconf (_SC_OPEN_MAX);
    if (maxfd < 0 || maxfd > 65536)
      {
	maxfd = 65536;
      }
    int devnull = open ("/dev/null", O_RDWR | O_CLOEXEC);
    int sp[2] = { -1, -1 };
    if (o.detach_twice && pipe2 (sp, O_CLOEXEC) != 0)
      {
	if (devnull >= 0)
	  {
	    close (devnull);
	  }
	return -1;
      }
    pid_t pid = fork ();
    if (pid != 0)
      {
	if (devnull >= 0)
	  {
	    close (devnull);
	  }
	if (sp[1] >= 0)
	  {
	    close (sp[1]);
	  }
	if (sp[0] >= 0)
	  {
	    /* the first child sends the program's pid; then the pipe closes when the program has started (exec),
	       or the program sends why it could not */
	    pid_t prog = -1;
	    int err = 0;
	    struct pollfd pf = { sp[0], POLLIN, 0 };
	    if (pid < 0 || poll (&pf, 1, 5000) <= 0 || read (sp[0], &prog, sizeof (prog)) != (ssize_t) sizeof (prog) || prog <= 0)
	      {
		prog = -1;
		err = EAGAIN;
	      }
	    else if (poll (&pf, 1, 5000) <= 0)
	      {
		err = ETIMEDOUT;
	      }
	    else if (read (sp[0], &err, sizeof (err)) != (ssize_t) sizeof (err))
	      {
		err = 0;	/* closed without a word: it runs */
	      }
	    close (sp[0]);
	    if (o.detached != NULL)
	      {
		*o.detached = prog;
	      }
	    if (o.exec_error != NULL)
	      {
		*o.exec_error = err;
	      }
	  }
	return pid;
      }
    /* child */
    setsid ();
    if (o.detach_twice)
      {
	pid_t prog = fork ();
	if (prog != 0)
	  {
	    ssize_t n = write (sp[1], &prog, sizeof (prog));
	    (void) n;
	    _exit (0);
	  }
      }
    /* the sources go above the numbers they are copied to, so no copy overwrites a source */
    int src[6] = { o.in_fd, o.out_fd, o.err_fd, o.keep_fd, o.keep_fd2, o.keep_fd3 };
    int dn = fcntl (devnull, F_DUPFD, 10);
    int status_fd = sp[1] >= 0 ? fcntl (sp[1], F_DUPFD_CLOEXEC, 10) : -1;
    for (int i = 0; i < 6; i++)
      {
	if (src[i] >= 0)
	  {
	    src[i] = fcntl (src[i], F_DUPFD, 10);
	  }
      }
    for (int i = 0; i < 3; i++)
      {
	dup2 (src[i] >= 0 ? src[i] : dn, i);
      }
    long first = 3;
    if (src[3] >= 0)
      {
	dup2 (src[3], 3);
	first = 4;
	if (src[4] >= 0)
	  {
	    dup2 (src[4], 4);
	    first = 5;
	    if (src[5] >= 0)
	      {
		dup2 (src[5], 5);
		first = 6;
	      }
	  }
      }
    for (long fd = first; fd < maxfd; fd++)
      {
	if (fd != status_fd)
	  {
	    close ((int) fd);
	  }
      }
    /* nothing of the manager's signal settings goes along: an ignored signal would stay ignored in the program
       and in what it starts (a script could not even trap it) */
    struct sigaction sa;
    memset (&sa, 0, sizeof (sa));
    sa.sa_handler = SIG_DFL;
    for (int sig = 1; sig < NSIG; sig++)
      {
	sigaction (sig, &sa, NULL);
      }
    sigset_t none;
    sigemptyset (&none);
    sigprocmask (SIG_SETMASK, &none, NULL);
    execve (av[0], av.data (), envp);
    if (status_fd >= 0)
      {
	int e = errno;
	ssize_t n = write (status_fd, &e, sizeof (e));
	(void) n;
      }
    _exit (127);
  }

  /*
   * 1: the child has ended (*st is its status). 2: it is gone and left no status (SIGCHLD is ignored in this
   * process, so the kernel took it): nothing may be signalled by its pid any more. 0: it is still there.
   */
  int child_ended (pid_t pid, int *st, bool wait_for_it)
  {
    for (;;)
      {
	pid_t r = waitpid (pid, st, wait_for_it ? 0 : WNOHANG);
	if (r == pid)
	  {
	    return 1;
	  }
	if (r == 0)
	  {
	    return 0;
	  }
	if (errno != EINTR)
	  {
	    return 2;
	  }
      }
  }

  void close_fd (int *fd)
  {
    if (*fd >= 0)
      {
	close (*fd);
	*fd = -1;
      }
  }

  /*
   * runs a program to its end: stdin from *in (or /dev/null), stdout and stderr collected (either may be NULL), keep_fd
   * (when not -1) as its descriptor 3. returns the exit status, -1 when it could not run or was killed, -2 when it took
   * longer than the limit (the program and what it started in its session are then killed).
   */
  int run_cmd (const vector<string> &argv, const vector<string> *env, const string *in, string *out, string *err,
	       double limit_sec, int keep_fd)
  {
    int ip[2] = { -1, -1 }, op[2] = { -1, -1 }, ep[2] = { -1, -1 };
    if ((in != NULL && pipe2 (ip, O_CLOEXEC) != 0) || pipe2 (op, O_CLOEXEC) != 0 || pipe2 (ep, O_CLOEXEC) != 0)
      {
	close_fd (&ip[0]);
	close_fd (&ip[1]);
	close_fd (&op[0]);
	close_fd (&op[1]);
	return -1;
      }
    spawn_opts o;
    o.in_fd = ip[0];
    o.out_fd = op[1];
    o.err_fd = ep[1];
    o.keep_fd = keep_fd;
    o.env = env;
    pid_t pid = spawn (argv, o);
    close_fd (&ip[0]);
    close_fd (&op[1]);
    close_fd (&ep[1]);
    if (pid < 0)
      {
	close_fd (&ip[1]);
	close_fd (&op[0]);
	close_fd (&ep[0]);
	return -1;
      }
    if (ip[1] >= 0)
      {
	fcntl (ip[1], F_SETFL, fcntl (ip[1], F_GETFL) | O_NONBLOCK);
      }
    int rfd[2] = { op[0], ep[0] };
    string *dst[2] = { out, err };
    size_t sent = 0;
    bool exited = false, timed_out = false, no_status = false;
    int st = 0;
    long long end = now_ms () + (long long) (limit_sec * 1000), drain_end = 0;
    char buf[4096];
    for (;;)
      {
	long long now = now_ms ();
	int ended = exited ? 0 : child_ended (pid, &st, false);
	if (ended != 0)
	  {
	    exited = true;
	    no_status = ended == 2;
	    drain_end = now + 300;	/* something it started may still hold the pipes: do not wait for that */
	  }
	if (exited && ((rfd[0] < 0 && rfd[1] < 0) || now >= drain_end))
	  {
	    break;
	  }
	if (!exited && now >= end)
	  {
	    kill (-pid, SIGKILL);
	    kill (pid, SIGKILL);
	    child_ended (pid, &st, true);
	    timed_out = true;
	    break;
	  }
	if (ip[1] >= 0 && sent >= in->size ())
	  {
	    close_fd (&ip[1]);	/* end of input */
	  }
	struct pollfd pf[3];
	int which[3], n = 0;
	for (int i = 0; i < 2; i++)
	  {
	    if (rfd[i] >= 0)
	      {
		pf[n].fd = rfd[i];
		pf[n].events = POLLIN;
		which[n++] = i;
	      }
	  }
	if (ip[1] >= 0)
	  {
	    pf[n].fd = ip[1];
	    pf[n].events = POLLOUT;
	    which[n++] = 2;
	  }
	if (poll (pf, (nfds_t) n, 50) <= 0)
	  {
	    continue;
	  }
	for (int k = 0; k < n; k++)
	  {
	    if (pf[k].revents == 0)
	      {
		continue;
	      }
	    if (which[k] == 2)
	      {
		ssize_t w = write (ip[1], in->data () + sent, in->size () - sent);
		if (w > 0)
		  {
		    sent += (size_t) w;
		  }
		else if (errno != EAGAIN && errno != EINTR)
		  {
		    close_fd (&ip[1]);
		  }
		continue;
	      }
	    int i = which[k];
	    ssize_t r = read (rfd[i], buf, sizeof (buf));
	    if (r > 0)
	      {
		if (dst[i] != NULL && dst[i]->size () < 1024 * 1024)
		  {
		    dst[i]->append (buf, (size_t) r);
		  }
	      }
	    else if (r == 0 || (errno != EAGAIN && errno != EINTR))
	      {
		close_fd (&rfd[i]);
	      }
	  }
      }
    close_fd (&ip[1]);
    close_fd (&rfd[0]);
    close_fd (&rfd[1]);
    if (timed_out)
      {
	return -2;
      }
    return !no_status && WIFEXITED (st) ? WEXITSTATUS (st) : -1;
  }

  struct node_in
  {
    string host, port, user, fp, pw;
    string ip;			/* optional: the address to log in to (the node keeps its name) */
  };

  /* every password of a request emptied, read or not (a refused request keeps none either); adds no key */
  void blank_passwords (Json::Value &request)
  {
    const char *const where[][2] = { { "login", "os_password" }, { "dba_passwords", "password" },
      { "db_accounts", "password" }
    };
    for (const auto &w : where)
      {
	if (!request.isMember (w[0]) || request[w[0]].type () != Json::arrayValue)
	  {
	    continue;
	  }
	Json::Value &arr = request[w[0]];
	for (Json::UInt i = 0; i < arr.size (); i++)
	  {
	    Json::Value &e = arr[i];
	    if (e.type () == Json::objectValue && e.isMember (w[1]) && e[w[1]].type () == Json::stringValue)
	      {
		e[w[1]] = "";
	      }
	  }
      }
  }

  /*
   * login of a request: [{host, ssh_port, os_user, hostkey_sha256, ip, os_password}], the nodes to log in to. The
   * passwords are taken out of the request. hostkey_sha256 and os_password may be left out only together (a node's
   * first check, which reads its host key to confirm).
   */
  bool read_logins (Json::Value &request, vector<node_in> *out, string *bad)
  {
    if (!request.isMember ("login"))
      {
	return true;
      }
    Json::Value &arr = request["login"];
    if (arr.type () != Json::arrayValue)
      {
	*bad = "login (an array of objects)";
	return false;
      }
    out->reserve (arr.size ());	/* no growth while passwords are in it (the old block is not wiped) */
    for (Json::UInt i = 0; i < arr.size (); i++)
      {
	Json::Value &e = arr[i];
	string where = "login[" + std::to_string (i) + "].";
	if (e.type () != Json::objectValue)
	  {
	    *bad = where;
	    return false;
	  }
	node_in n;
	if (e["os_password"].isString ())
	  {
	    n.pw = e["os_password"].asString ();
	    e["os_password"] = "";
	  }
	n.host = req_str (e, "host");
	n.port = req_str (e, "ssh_port", "22");
	if (valid_port (n.port))
	  {
	    n.port = plain_port (n.port);
	  }
	n.user = req_str (e, "os_user");
	n.fp = req_str (e, "hostkey_sha256");
	n.ip = req_str (e, "ip");
	string field;
	if (!valid_name (n.host))
	  {
	    field = "host";
	  }
	else if (!valid_port (n.port))
	  {
	    field = "ssh_port";
	  }
	else if (!valid_name (n.user))
	  {
	    field = "os_user";
	  }
	else if (!n.fp.empty () && !valid_fp (n.fp))
	  {
	    field = "hostkey_sha256";
	  }
	else if (!n.ip.empty () && !valid_ipv4 (n.ip))
	  {
	    field = "ip";
	  }
	else if ((n.pw.empty () && !n.fp.empty ()) || n.pw.find ('\n') != string::npos)
	  {
	    field = "os_password";
	  }
	for (size_t k = 0; field.empty () && k < out->size (); k++)
	  {
	    if ((*out)[k].host == n.host)
	      {
		field = "host (listed twice)";
	      }
	  }
	if (!field.empty ())
	  {
	    *bad = where + field;
	    wipe (n.pw);
	    return false;
	  }
	out->push_back (n);
	wipe (n.pw);		/* the copy in the list is the only one */
      }
    return true;
  }

  void wipe_nodes (vector<node_in> &v)
  {
    for (node_in &n : v)
      {
	wipe (n.pw);
      }
  }

  string state_of (const string &dir, const string &file)
  {
    string data;
    read_file (dir + "/" + file, &data);
    return data;
  }

  std::map<string, string> key_values (const string &data)
  {
    std::map<string, string> kv;
    std::istringstream in (data);
    string line;
    while (std::getline (in, line))
      {
	size_t eq = line.find ('=');
	if (eq != string::npos)
	  {
	    kv[line.substr (0, eq)] = line.substr (eq + 1);
	  }
      }
    return kv;
  }

  /* ------------------------------------------------------------ ssh: the OpenSSH client of this server */

  struct ssh_tools
  {
    string ssh;
  };

  string find_program (const char *name)
  {
    const char *dirs[] = { "/usr/bin/", "/bin/", "/usr/local/bin/", "/usr/sbin/" };
    for (const char *d : dirs)
      {
	string p = string (d) + name;
	if (access (p.c_str (), X_OK) == 0)
	  {
	    return p;
	  }
      }
    return "";
  }

  /* the ssh client of this server ("" when there is none) */
  ssh_tools local_ssh ()
  {
    ssh_tools t;
    t.ssh = find_program ("ssh");
    return t;
  }

  /* the temporary file a status or job list request writes the job file through: its own per process and thread, so
   * two requests that mark the same job at once do not write into one file (the last rename wins, both whole) */
  string status_tmp (const string &dir)
  {
    long tid = (long) syscall (SYS_gettid);
    return dir + "/job.tmp.status." + std::to_string ((long) getpid ()) + "." + std::to_string (tid);
  }

  /* a job that died after deciding its end: the job file gets that status (the rest of the file is already final) */
  void settle_ending (const string &dir, std::map<string, string> &job)
  {
    job["status"] = job["ending"];
    job["phase"] = "done";
    if (job["ended_at"].empty ())
      {
	job["ended_at"] = std::to_string ((long) time (NULL));
      }
    string text;
    for (const auto &kv : job)
      {
	text += kv.first + "=" + kv.second + "\n";
      }
    string tmp = status_tmp (dir);
    if (!write_file (tmp, text, 0600) || rename (tmp.c_str (), (dir + "/job").c_str ()) != 0)
      {
	/* the answer still has the end; the file keeps "running" and the next call settles it again */
	LOG_WARN ("ha_task: cannot write the end (%s) of %s: %s", job["ending"].c_str (), dir.c_str (), strerror (errno));
	unlink (tmp.c_str ());
      }
  }

  /* where a killed job stopped, for its message, as status shows it: a rollback from the job file (step_no, step_name:
   * the undo in hand); a run or plan from the step table: the running step (else the first failed one), else the next
   * pending one, else after the last one */
  string interrupted_at (const string &dir, std::map<string, string> &job)
  {
    if (job["phase"] == "rollback")
      {
	string no = job["step_no"], name = job["step_name"];
	return "during the rollback"
	       + (no.empty () ? string ("") : ", step " + no + (name.empty () ? string ("") : " (" + name + ")"));
      }
    string run, fail, pend, last;
    for (const string &l : split (state_of (dir, "steps"), '\n'))
      {
	vector<string> f = split (l, '\t');
	if (f.size () < 6)
	  {
	    continue;
	  }
	string r = "step " + f[0] + " (" + f[1] + (f[3].empty () ? "" : " " + f[3]) + (f[4].empty () ? "" : " " + f[4]) + ")";
	if (f[5] == "running")
	  {
	    run = r;
	  }
	else if (f[5] == "failed" && fail.empty ())
	  {
	    fail = r;
	  }
	else if (f[5] == "pending" && pend.empty ())
	  {
	    pend = r;
	  }
	last = r;
      }
    if (!run.empty () || !fail.empty ())
      {
	return "during " + (run.empty () ? fail : run);
      }
    if (!pend.empty () || !last.empty ())
      {
	return pend.empty () ? "after " + last : "before " + pend;
      }
    /* a job file from before the step table was the record */
    string no = job["step_no"], name = job["step_name"];
    return no.empty () ? "before its first step" : "during step " + no + (name.empty () ? "" : " (" + name + ")");
  }

  /* what the user can do about an error the manager finds itself (the script's errors come with their own) */
  string action_of (const string &code)
  {
    static const char *table[][2] =
    {
      { "local_ssh_missing", "Install the OpenSSH client (openssh-clients) on this server" },
      { "auth_failed", "Check the password. If it is right, ask the node's administrator whether the account is locked or may log in." },
      { "script_missing", "Install a CUBRID package that has ha_task.sh in $CUBRID/share/scripts/ha on this server." },
      { "script_unsafe", "Fix the owner or the permission on this server as the message says." },
      { "interface_mismatch", "Install the CUBRID package whose manager server and ha_task.sh belong together on this server." },
      { "login_timeout", "Find out why logins to the node are slow (sshd UseDNS, PAM), then try again" },
      { "ssh_failed", "Check the ssh message and the node's sshd settings" },
      { "job_dir_unwritable", "Check the free space and the permissions of the job folder ($CUBRID/tmp/ha_add_nodes) on this server." },
      { "remote_shell_failed", "Check the account's login shell on the node" },
      { "busy", "Open the job named in lock_owner (or in the message) and wait until it ends; then run again" },
      { "interrupted", "Roll the job back (action rollback): it undoes what was done, after checking that the command the job had in flight no longer runs on its node." },
    };
    for (auto &row : table)
      {
	if (code == row[0])
	  {
	    return row[1];
	  }
      }
    return "";
  }

  /* a job whose script and watcher are gone without finishing: the job file is marked interrupted (where it stopped,
   * what to do), as the watcher does when only the script died. status shows it so */
  void mark_interrupted (const string &dir, std::map<string, string> &job)
  {
    string at = interrupted_at (dir, job);	/* before phase is set to done */
    job["status"] = "interrupted";
    job["phase"] = "done";
    job["error"] = "interrupted";
    /* a plan (and a check) changes nothing; a cleanup only removes the databases the job kept (a second one removes the
       rest) */
    string act = job["action"];
    bool plan_like = act == "plan" || act == "check_server" || act == "check_node" || act == "check_options";
    string tail = plan_like ? string ("; a ") + act + " changes nothing on the nodes"
		  : act == "cleanup" ?
		  string ("; a cleanup only removes the old database folders the job kept aside, some may be gone already")
		  : string ("; what it changed so far stays until it is rolled back");
    string again = plan_like ? "Run the " + act + " again."
		   : act == "cleanup" ? string ("Run the cleanup again: it removes the kept folders that are left.") :
		   action_of ("interrupted");
    /* the job folder cannot be written (read-only, or its disk is full): the script could not record its end there
       either, so the message does not say it was killed, and the folder has to be writable before anything else */
    auto unwritable = [&] ()
    {
      job["message"] = "the job stopped without recording its end (its folder " + dir
		       + " cannot be written: read-only or full) " + at + tail;
      again[0] = (char) tolower ((unsigned char) again[0]);
      job["error_action"] = "Make " + dir + " writable again (free space on its disk, or a read-only mount), then " + again;
      /* not recorded, so each call marks it again: the end is the last write of its job file or log (not now) */
      struct stat st;
      time_t last = 0;
      const char *files[] = { "/job", "/log" };
      for (const char *f : files)
	{
	  if (stat ((dir + f).c_str (), &st) == 0 && st.st_mtime > last)
	    {
	      last = st.st_mtime;
	    }
	}
      if (last > 0)
	{
	  job["ended_at"] = std::to_string ((long) last);
	}
    };
    job["message"] = "the job stopped without finishing (killed) " + at + tail;
    job["error_action"] = again;
    job["ended_at"] = std::to_string ((long) time (NULL));
    /* the new file replaces the old one by rename: only the folder has to be writable */
    bool ro = access (dir.c_str (), W_OK) != 0;
    if (ro)
      {
	unwritable ();
      }
    string text;
    for (const auto &kv : job)
      {
	text += kv.first + "=" + kv.second + "\n";
      }
    string tmp = status_tmp (dir);
    if (!write_file (tmp, text, 0600) || rename (tmp.c_str (), (dir + "/job").c_str ()) != 0)
      {
	unlink (tmp.c_str ());
	if (!ro)
	  {
	    unwritable ();	/* a full disk: the folder looked writable */
	  }
      }
  }

  /* the manager's environment for the script (the watch that runs the job, the interface version check): without the
     askpass variables, which would turn ha_task.sh into its askpass mode */
  vector<string> job_env ()
  {
    vector<string> env;
    for (char **e = environ; e != NULL && *e != NULL; e++)
      {
	if (strncmp (*e, "HA_TASK_MODE=", 13) != 0 && strncmp (*e, "HA_ASKPASS_FIFO=", 16) != 0)
	  {
	    env.push_back (*e);
	  }
      }
    return env;
  }

  /* the manager's environment for ssh: nothing that changes how ssh asks or what it reaches, plus `extra` */
  vector<string> ssh_env (const vector<string> &extra)
  {
    const char *drop[] = { "SSH_ASKPASS=", "SSH_ASKPASS_REQUIRE=", "SSH_AUTH_SOCK=", "DISPLAY=", "HA_ASKPASS_FIFO=", "HA_TASK_MODE=",
			   "LC_ALL=", "LANG=", "LANGUAGE="
			 };
    vector<string> env;
    for (char **e = environ; e != NULL && *e != NULL; e++)
      {
	bool skip = false;
	for (const char *d : drop)
	  {
	    skip = skip || strncmp (*e, d, strlen (d)) == 0;
	  }
	if (!skip)
	  {
	    env.push_back (*e);
	  }
      }
    env.push_back ("LC_ALL=C");
    env.insert (env.end (), extra.begin (), extra.end ());
    return env;
  }

  string last_line (const string &text)
  {
    string last;
    for (const string &l : split (text, '\n'))
      {
	if (!trim (l).empty ())
	  {
	    last = trim (l);
	  }
      }
    for (char &c : last)
      {
	if (c == '\t' || (unsigned char) c < 0x20)
	  {
	    c = ' ';
	  }
      }
    return last.size () > 300 ? last.substr (0, 300) : last;
  }

  bool write_file (const string &path, const string &data, mode_t mode)
  {
    string tmp = path + ".tmp";
    int fd = open (tmp.c_str (), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0)
      {
	return false;
      }
    /* errno tells the caller why: a short write without an error is a full disk */
    errno = 0;
    bool ok = write (fd, data.data (), data.size ()) == (ssize_t) data.size ();
    int e = ok ? 0 : (errno != 0 ? errno : ENOSPC);
    if (close (fd) != 0 && ok)
      {
	ok = false;
	e = errno;
      }
    if (ok && rename (tmp.c_str (), path.c_str ()) != 0)
      {
	ok = false;
	e = errno;
      }
    if (!ok)
      {
	unlink (tmp.c_str ());
	errno = e;
      }
    return ok;
  }

  /* one node of a run: what ssh_prepare found (the pinned host key, the login method), then the login */
  struct node_result
  {
    string host, port, user;
    string target;		/* where ssh connects: the given address, else the name */
    string code, message, action;	/* code: "ok" or an error code */
    string alias;		/* the name the confirmed key is kept under (HostKeyAlias) */
    string alg, kh, ctl, auth, log;
    bool classify;		/* the login failed in a way ssh_classify tells */
    node_result () : classify (false)
    {
    }
  };

  const string &target (const node_result &r)
  {
    return r.target;
  }

  void set_error (node_result *r, const string &code, const string &message)
  {
    r->code = code;
    r->message = r->host + ": " + message;
  }

  /* the options of every ssh call the manager makes for one node, on top of the settings file */
  vector<string> node_opts (const string &cfg, const node_result &r)
  {
    return { "-F", cfg, "-o", "ControlPath=" + r.ctl, "-o", "UserKnownHostsFile=" + r.kh,
	     "-o", "HostKeyAlgorithms=" + r.alg, "-o", "HostKeyAlias=" + r.alias, "-p", r.port, "-l", r.user
	   };
  }

  bool master_alive (const ssh_tools &t, const string &ctl, double limit_sec)
  {
    vector<string> env = ssh_env ({ });
    return run_cmd ({ t.ssh, "-F", "/dev/null", "-o", "ControlPath=" + ctl, "-O", "check", "ha_node" },
		    &env, NULL, NULL, NULL, limit_sec) == 0;
  }

  void master_exit (const ssh_tools &t, const string &ctl)
  {
    vector<string> env = ssh_env ({ });
    run_cmd ({ t.ssh, "-F", "/dev/null", "-o", "ControlPath=" + ctl, "-O", "exit", "ha_node" }, &env, NULL, NULL, NULL, 5);
    unlink (ctl.c_str ());
  }

  /*
   * The one login of a node. ssh starts as a ControlMaster in a session without a terminal and asks
   * for the password through ha_task.sh in its askpass mode (HA_TASK_MODE=askpass), which reads the FIFO named in
   * HA_ASKPASS_FIFO. The FIFO is opened
   * without blocking: no reader (askpass not called: ssh failed earlier) never holds the manager. The password
   * is written once. A second reader after that means the server asked for something more (a one-time code, a
   * new password): nothing is answered and ssh is stopped. The password is wiped in every case.
   */
  void master_login (const ssh_tools &t, const string &cfg, const string &dir, node_result *r, string &pw,
		     long long deadline)
  {
    string fifo = dir + "/pw." + random_hex (8);
    int log_fd = open (r->log.c_str (), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (log_fd < 0 || mkfifo (fifo.c_str (), 0600) != 0)
      {
	close_fd (&log_fd);
	wipe (pw);
	set_error (r, "ssh_failed", "cannot create a file in " + dir);
	return;
      }
    vector<string> argv = { t.ssh, "-M", "-N", "-f", "-o", "ControlMaster=yes", "-o", "ControlPersist=yes", "-o", "BatchMode=no",
			    "-o", "PreferredAuthentications=" + r->auth, "-o", "NumberOfPasswordPrompts=1"
			  };
    if (r->auth == "password")
      {
	argv.insert (argv.end (), { "-o", "PasswordAuthentication=yes" });
      }
    else
      {
	argv.insert (argv.end (), { "-o", "KbdInteractiveAuthentication=yes" });
      }
    vector<string> opts = node_opts (cfg, *r);
    argv.insert (argv.end (), opts.begin (), opts.end ());
    argv.push_back (target (*r));
    vector<string> env = ssh_env ({ "SSH_ASKPASS=" + script_path (), "SSH_ASKPASS_REQUIRE=force", "DISPLAY=x",
				    "HA_TASK_MODE=askpass", "HA_ASKPASS_FIFO=" + fifo
				  });
    spawn_opts o;
    o.out_fd = log_fd;
    o.err_fd = log_fd;
    o.env = &env;
    pid_t pid = spawn (argv, o);
    close_fd (&log_fd);
    if (pid <= 0)
      {
	unlink (fifo.c_str ());
	wipe (pw);
	set_error (r, "ssh_failed", "cannot start " + t.ssh);
	return;
      }
    long long end = now_ms () + 20000;
    if (end > deadline)
      {
	end = deadline;
      }
    bool given = false, asked_more = false, timed_out = false, no_fifo = false;
    int st = 0, ended = 0;
    while ((ended = child_ended (pid, &st, false)) == 0)
      {
	if (now_ms () >= end)
	  {
	    timed_out = true;
	  }
	else
	  {
	    int w = open (fifo.c_str (), O_WRONLY | O_NONBLOCK | O_CLOEXEC);
	    if (w >= 0 && !given)
	      {
		/*
		 * askpass reads. Before the password goes out the path gets a new FIFO: the reader keeps the one
		 * it has open, and whoever opens the path from now on is a second question, never this reader.
		 */
		string next = fifo + ".n";
		if (mkfifo (next.c_str (), 0600) != 0 || rename (next.c_str (), fifo.c_str ()) != 0)
		  {
		    unlink (next.c_str ());
		    no_fifo = true;
		  }
		else
		  {
		    string line = pw + "\n";
		    ssize_t n = write (w, line.data (), line.size ());
		    (void) n;
		    wipe (line);
		    given = true;
		  }
		wipe (pw);
	      }
	    else if (w >= 0)
	      {
		asked_more = true;
	      }
	    if (asked_more || no_fifo)
	      {
		/* ssh goes first, askpass with it: nothing, not even an empty answer, reaches the node */
		kill (-pid, SIGKILL);
		kill (pid, SIGKILL);
	      }
	    if (w >= 0)
	      {
		close (w);
	      }
	  }
	if (asked_more || timed_out || no_fifo)
	  {
	    kill (-pid, SIGKILL);
	    kill (pid, SIGKILL);
	    ended = child_ended (pid, &st, true);
	    break;
	  }
	poll (NULL, 0, 20);
      }
    unlink (fifo.c_str ());
    wipe (pw);
    string log;
    read_file (r->log, &log);
    /* what is left of the run's time for the checks after the login */
    auto left = [&] (double most)
    {
      double l = (double) (deadline - now_ms ()) / 1000;
      return l > most ? most : l < 1 ? 1 : l;
    };
    if (asked_more)
      {
	set_error (r, "auth_failed", "the node asked for more than the password (a one-time code or a new password);"
		   " only a login with the password alone is supported");
      }
    else if (no_fifo)
      {
	set_error (r, "ssh_failed", "cannot create a file in " + dir);
      }
    else if (timed_out)
      {
	set_error (r, "login_timeout", !given ? "the login did not get as far as the password in time (step: login)"
		   : "the node did not answer the password in time (step: login)");
      }
    else if ((ended == 1 && WIFEXITED (st) && WEXITSTATUS (st) == 0) || (ended == 2 && master_alive (t, r->ctl, left (5))))
      {
	if (!master_alive (t, r->ctl, left (5)))
	  {
	    set_error (r, "ssh_failed", "the connection closed right after the login");
	  }
	else
	  {
	    /* an expired password logs in, but the node then runs nothing: found here, not at the first step */
	    vector<string> cmd = { t.ssh };
	    cmd.insert (cmd.end (), opts.begin (), opts.end ());
	    cmd.insert (cmd.end (), { "-T", target (*r), "true" });
	    string out, err;
	    vector<string> cenv = ssh_env ({ });
	    int trc = run_cmd (cmd, &cenv, NULL, &out, &err, left (10));
	    if ((out + err).find ("Password change required") != string::npos)
	      {
		set_error (r, "auth_failed", "the password of " + r->user + " has expired on the node; change it there first");
	      }
	    else if (trc > 0 && trc != 255)
	      {
		/* the node's own wording may be in another language: the exit status of "true" says it ran nothing */
		string said = trim (out + err).substr (0, 160);
		set_error (r, "remote_shell_failed", "the login works, but the node runs no command for " + r->user + " (exit "
			   + std::to_string (trc) + (said.empty () ? string ("") : ": " + said) + ")");
	      }
	  }
      }
    else if (log.find ("Permission denied") != string::npos
	     || log.find ("Too many authentication failures") != string::npos)
      {
	if (!given)
	  {
	    set_error (r, "ssh_failed", "the password was not asked for (" + last_line (log) + ")");
	  }
	else
	  {
	    /* ssh says the same for all of these; only the node's sshd log tells them apart */
	    set_error (r, "auth_failed", "the node refused the login of " + r->user +
		       ": a wrong password, a locked account (faillock),"
		       " an account that may not log in (AllowUsers, DenyUsers, pam_access), an expired password, or too many"
		       " tries (MaxAuthTries)");
	  }
      }
    else
      {
	/* the rest is told by what ssh printed: ssh_classify, once the logins are over */
	set_error (r, "ssh_failed", last_line (log));
	r->classify = true;
      }
  }

  /*
   * a new folder for the ControlMaster sockets of one run: $CUBRID/tmp/hs<8 hex>, ours alone. `owner` (the job
   * or check folder the run belongs to) is noted in it, for the sweep that ends what nobody else will end.
   */
  string make_control_dir (const string &owner)
  {
    mkdir ((cubrid_dir () + "/tmp").c_str (), 0755);
    for (int i = 0; i < 5; i++)
      {
	string d = cubrid_dir () + "/tmp/hs" + random_hex (4);
	if (mkdir (d.c_str (), 0700) == 0)
	  {
	    /* without its owner the sweep would take the folder of a running job for a left one */
	    if (!write_file (d + "/owner", owner + "\n", 0600))
	      {
		LOG_WARN ("ha_task: cannot write %s/owner: %s", d.c_str (), strerror (errno));
		rmdir (d.c_str ());
		return "";
	      }
	    return d;
	  }
      }
    return "";
  }

  /* ends the ControlMasters of a folder and removes it; only a folder make_control_dir () made */
  bool remove_control_dir (const ssh_tools &t, const string &d)
  {
    string prefix = cubrid_dir () + "/tmp/hs";
    if (d.compare (0, prefix.size (), prefix) != 0 || d.find ('/', prefix.size ()) != string::npos
	|| d.size () <= prefix.size ())
      {
	return true;
      }
    DIR *dp = opendir (d.c_str ());
    if (dp == NULL)
      {
	if (errno == ENOENT)
	  {
	    return true;
	  }
	LOG_WARN ("ha_task: cannot open %s to end its ssh connections: %s", d.c_str (), strerror (errno));
	return false;
      }
    struct dirent *e;
    while ((e = readdir (dp)) != NULL)
      {
	string name = e->d_name;
	if (name == "." || name == "..")
	  {
	    continue;
	  }
	string p = d + "/" + name;
	struct stat st;
	if (lstat (p.c_str (), &st) == 0 && S_ISSOCK (st.st_mode) && !t.ssh.empty ())
	  {
	    master_exit (t, p);
	  }
	if (unlink (p.c_str ()) != 0 && errno != ENOENT)
	  {
	    LOG_WARN ("ha_task: cannot remove %s: %s", p.c_str (), strerror (errno));
	  }
      }
    closedir (dp);
    if (rmdir (d.c_str ()) != 0 && errno != ENOENT)
      {
	LOG_WARN ("ha_task: cannot remove %s: %s", d.c_str (), strerror (errno));
	return false;
      }
    return true;
  }

  /* the ControlMasters a job's last run left behind (its watcher is gone too): end them */
  void end_old_masters (const string &dir)
  {
    string d;
    if (!read_file (dir + "/control_dir", &d) || trim (d).empty ())
      {
	return;
      }
    ssh_tools t = local_ssh ();
    /* the record stays while the folder does: the next status call or start tries again */
    if (remove_control_dir (t, trim (d)))
      {
	unlink ((dir + "/control_dir").c_str ());
      }
  }

  /*
   * The same for a job that is over, whatever way it ended: its watcher normally did this already. Not while
   * a new run of the job is starting: that run's folder is written after the job's last state, and its script
   * has not written a state yet (unless it has been that way for a minute: then it never started).
   */
  void end_finished_masters (const string &dir)
  {
    struct stat cs, js;
    if (stat ((dir + "/control_dir").c_str (), &cs) != 0)
      {
	return;
      }
    bool newer_than_job = stat ((dir + "/job").c_str (), &js) != 0 || cs.st_mtim.tv_sec > js.st_mtim.tv_sec
			  || (cs.st_mtim.tv_sec == js.st_mtim.tv_sec && cs.st_mtim.tv_nsec > js.st_mtim.tv_nsec);
    if (newer_than_job && time (NULL) - cs.st_mtim.tv_sec < 60)
      {
	return;
      }
    end_old_masters (dir);
  }

  /*
   * ControlMaster folders nobody else will end: of a manager that stopped in the middle of the logins, or of a
   * job whose watcher and whose status calls both went away. Older than two minutes, and not the current
   * folder of a job that still runs or is watched. Called when a new check or job starts.
   */
  void sweep_control_dirs ()
  {
    ssh_tools t = local_ssh ();
    string tmp = cubrid_dir () + "/tmp", root = jobs_root () + "/";
    vector<string> found;
    DIR *dp = opendir (tmp.c_str ());
    if (dp == NULL)
      {
	return;
      }
    struct dirent *e;
    while ((e = readdir (dp)) != NULL)
      {
	string name = e->d_name;
	if (name.size () == 10 && name.compare (0, 2, "hs") == 0
	    && name.find_first_not_of ("0123456789abcdef", 2) == string::npos)
	  {
	    found.push_back (tmp + "/" + name);
	  }
      }
    closedir (dp);
    for (const string &d : found)
      {
	struct stat st;
	if (lstat (d.c_str (), &st) != 0 || !S_ISDIR (st.st_mode) || st.st_uid != getuid () || time (NULL) - st.st_mtime < 120)
	  {
	    continue;
	  }
	string owner;
	read_file (d + "/owner", &owner);
	owner = trim (owner);
	string base = owner.compare (0, root.size (), root) == 0 ? owner.substr (root.size ()) : "";
	if (valid_uuid (base) && trim (state_of (owner, "control_dir")) == d)
	  {
	    std::map<string, string> job = key_values (state_of (owner, "job"));
	    std::istringstream ws (state_of (owner, "watch_pid"));
	    string wpid, wstart;
	    ws >> wpid >> wstart;
	    bool running = job["status"] == "running" && !job["pid_start"].empty ()
			   && proc_start ((pid_t) atoi (job["pid"].c_str ())) == job["pid_start"];
	    bool watched = !wstart.empty () && proc_start ((pid_t) atoi (wpid.c_str ())) == wstart;
	    if (running || watched)
	      {
		continue;
	      }
	  }
	LOG_INFO ("ha_task: ending the ssh connections left in %s (of %s)", d.c_str (), owner.c_str ());
	if (!remove_control_dir (t, d))
	  {
	    LOG_WARN ("ha_task: %s is left (see the lines above)", d.c_str ());
	  }
      }
  }

  struct login_set
  {
    ssh_tools tools;
    string cfg, ctl_dir, run;
    vector<node_result> nodes;
    Json::Value prepared;	/* ssh_prepare's answer (the host keys it read), null when it did not answer */
  };

  /* a helper mode of the script, through the checked descriptor: its JSON answer, or false with *why */
  bool helper_json (int script_fd, const vector<string> &args, const string &in, double limit_sec, Json::Value *answer,
		    int *rc, string *why)
  {
    vector<string> argv = { "/dev/fd/3" };
    argv.insert (argv.end (), args.begin (), args.end ());
    vector<string> env = ssh_env ({ });
    string out, err;
    *rc = run_cmd (argv, &env, &in, &out, &err, limit_sec, script_fd);
    Json::Reader r;
    if (*rc == -2)
      {
	*why = "ha_task.sh " + args[0] + " did not end in time";
	return false;
      }
    if (!r.parse (out, *answer) || answer->type () != Json::objectValue)
      {
	*why = "ha_task.sh " + args[0] + " gave no answer (exit " + std::to_string (*rc) + ")"
	       + (last_line (err).empty () ? string ("") : ": " + last_line (err));
	return false;
      }
    return true;
  }

  string json_str (const Json::Value &v, const char *key)
  {
    const Json::Value &x = v[key];
    return x.isString () ? x.asString () : "";
  }

  /*
   * C3: logs in to the nodes of a request (the nodes side by side, one login try each) and leaves a ControlMaster per
   * node. ssh_prepare of the script first reads each node's host keys and login method without a password, pins the
   * confirmed key and writes the run's settings file; a node whose key is not the confirmed one (or none was confirmed
   * yet) is not logged in to. Whatever the node's script does runs afterwards, in the job.
   * true: all are in. false: *code and *message say why, s->nodes has every node's result (the nodes that did get in
   * are logged out again). dir: where the run's files go; the passwords in `nodes` are wiped. uuid: the job whose lock
   * reservation is renewed between ssh_prepare and the logins (each stays under the reservation's minute).
   */
  bool login_all (const string &uuid, const string &dir, int script_fd, vector<node_in> &nodes, login_set *s,
		  string *code, string *message)
  {
    string why;
    auto fail = [&] (const string &c, const string &m)
    {
      *code = c;
      *message = m;
      for (node_in &n : nodes)
	{
	  wipe (n.pw);
	}
      remove_control_dir (s->tools, s->ctl_dir);
      unlink ((dir + "/control_dir").c_str ());
      return false;
    };
    s->tools = local_ssh ();
    if (s->tools.ssh.empty ())
      {
	return fail ("local_ssh_missing", "this server has no ssh");
      }
    s->run = random_hex (4);
    s->ctl_dir = make_control_dir (dir);
    /* the folder is on record before the first login, so that whatever happens to the manager it can be found */
    if (s->ctl_dir.empty () || !write_file (dir + "/control_dir", s->ctl_dir + "\n", 0600))
      {
	return fail ("job_dir_unwritable", "cannot create the files of the run under " + cubrid_dir () + "/tmp");
      }
    string lines;
    for (const node_in &n : nodes)
      {
	lines += n.host + "\t" + (n.ip.empty () ? n.host : n.ip) + "\t" + n.port + "\t" + n.user + "\t" + n.fp + "\n";
      }
    int rc;
    /* ssh_prepare keeps itself under 55 s; the wait stays under the reservation's minute */
    if (!helper_json (script_fd, { "--ssh-prepare", "--job-dir", dir, "--run", s->run, "--control-dir", s->ctl_dir }, lines,
		      57,
		      &s->prepared, &rc, &why))
      {
	s->prepared = Json::Value ();
	return fail ("ssh_failed", why);
      }
    const Json::Value &pn = s->prepared["nodes"];
    if (rc == 2 || pn.type () != Json::arrayValue || pn.size () != nodes.size ())
      {
	string c = json_str (s->prepared, "code"), m = json_str (s->prepared, "message");
	return fail (c.empty () ? string ("ssh_failed") : c,
		     m.empty () ? "ha_task.sh --ssh-prepare failed (exit " + std::to_string (rc)
		     + ")" : m);
      }
    s->cfg = json_str (s->prepared, "config");
    s->nodes.assign (nodes.size (), node_result ());
    const node_result *bad = NULL;
    for (size_t i = 0; i < nodes.size (); i++)
      {
	node_result *r = &s->nodes[i];
	const Json::Value &e = pn[ (Json::UInt) i];
	r->host = nodes[i].host;
	r->port = nodes[i].port;
	r->user = nodes[i].user;
	r->target = nodes[i].ip.empty () ? nodes[i].host : nodes[i].ip;
	r->code = json_str (e, "code");
	r->message = json_str (e, "message");
	r->action = json_str (e, "action");
	r->alias = json_str (e, "alias");
	r->alg = json_str (e, "alg");
	r->kh = json_str (e, "known_hosts");
	r->ctl = json_str (e, "control_path");
	r->auth = json_str (e, "auth");
	r->log = dir + "/login." + s->run + "." + std::to_string (i) + ".log";
	if (json_str (e, "host") != r->host || r->code.empty ())
	  {
	    set_error (r, "ssh_failed", "ha_task.sh --ssh-prepare answered for another node");
	  }
	if (r->code != "ok" && bad == NULL)
	  {
	    bad = r;
	  }
      }
    /* a refusal before the logins: a node ssh_prepare passed was not logged in to, so it is not_started, not ok */
    auto not_logged_in = [&] (const string &why)
    {
      for (node_result &r : s->nodes)
	{
	  if (r.code == "ok")
	    {
	      set_error (&r, "not_started", "not logged in: " + why);
	    }
	}
    };
    if (bad != NULL)
      {
	not_logged_in (bad->host + " was refused first");
	/* a host key to confirm, or one that changed, is said as it is; anything else is a node that cannot be logged in to */
	string c = bad->code == "hostkey_unknown" || bad->code == "hostkey_mismatch" ? bad->code : string ("login_failed");
	return fail (c, bad->message);
      }
    int te, lt = lock_touch (uuid, &te);
    if (lt != 0)
      {
	not_logged_in (lt < 0 ? "the lock file could not be written" : "another job took the lock");
      }
    if (lt < 0)
      {
	return fail ("job_dir_unwritable", "cannot write " + jobs_root () + "/lock"
		     + (te != 0 ? string (": ") + strerror (te) : string ("")));
      }
    if (lt > 0)
      {
	return fail ("busy", "another job took the lock while this one was checking the nodes");
      }
    /* every step has its own limit (the login 20 s, the check after it); the logins stay under half a minute */
    long long deadline = now_ms () + 30000;
    auto one = [&] (size_t i)
    {
      master_login (s->tools, s->cfg, dir, &s->nodes[i], nodes[i].pw, deadline);
      wipe (nodes[i].pw);
    };
    vector<std::thread> threads;
    for (size_t i = 0; i < nodes.size (); i++)
      {
	try
	  {
	    threads.emplace_back (one, i);
	  }
	catch (...)
	  {
	    one (i);		/* no thread to spare: in turn */
	  }
      }
    for (std::thread &th : threads)
      {
	th.join ();
      }
    for (node_result &r : s->nodes)
      {
	if (r.classify)
	  {
	    /* what ssh printed (no password in it) tells the cause; the code stays ssh_failed when it cannot be told */
	    string log;
	    Json::Value a;
	    read_file (r.log, &log);
	    if (helper_json (script_fd, { "--ssh-classify", "--host", r.host, "--port", r.port }, log, 10, &a, &rc, &why)
		&& !json_str (a, "code").empty ())
	      {
		r.code = json_str (a, "code");
		r.message = json_str (a, "message");
		r.action = json_str (a, "action");
	      }
	    else
	      {
		LOG_WARN ("ha_task: the login failure of %s is not classified: %s", r.host.c_str (), why.c_str ());
	      }
	  }
	if (r.code != "ok" && r.action.empty ())
	  {
	    r.action = action_of (r.code);
	  }
	if (r.code != "ok" && bad == NULL)
	  {
	    bad = &r;
	  }
	LOG_INFO ("ha_task: login %s port %s user %s: %s %s", r.host.c_str (), r.port.c_str (), r.user.c_str (),
		  r.code.c_str (),
		  r.message.c_str ());
      }
    if (bad != NULL)
      {
	return fail ("login_failed", bad->message);
      }
    return true;
  }

  /* the files a run left in a job folder (settings, known_hosts, login logs) */
  void remove_run_files (const string &dir, const string &run)
  {
    DIR *dp = run.empty () ? NULL : opendir (dir.c_str ());
    if (dp == NULL)
      {
	return;
      }
    string mark = "." + run;
    struct dirent *e;
    while ((e = readdir (dp)) != NULL)
      {
	string name = e->d_name;
	if (name.find (mark) != string::npos || name.compare (0, 3, "pw.") == 0)
	  {
	    unlink ((dir + "/" + name).c_str ());
	  }
      }
    closedir (dp);
  }

  /* a job folder with everything in it (plain files only) */
  bool remove_job_dir (const string &dir)
  {
    DIR *dp = opendir (dir.c_str ());
    if (dp == NULL)
      {
	if (errno == ENOENT)
	  {
	    return true;
	  }
	LOG_WARN ("ha_task: cannot open %s to remove it: %s", dir.c_str (), strerror (errno));
	return false;
      }
    struct dirent *e;
    while ((e = readdir (dp)) != NULL)
      {
	string name = e->d_name;
	if (name != "." && name != ".." && unlink ((dir + "/" + name).c_str ()) != 0 && errno != ENOENT)
	  {
	    LOG_WARN ("ha_task: cannot remove %s/%s: %s", dir.c_str (), name.c_str (), strerror (errno));
	  }
      }
    closedir (dp);
    if (rmdir (dir.c_str ()) != 0 && errno != ENOENT)
      {
	LOG_WARN ("ha_task: cannot remove %s: %s", dir.c_str (), strerror (errno));
	return false;
      }
    return true;
  }

  string one_line (string s)
  {
    for (char &c : s)
      {
	if (c == '\t' || c == '\n' || c == '\r')
	  {
	    c = ' ';
	  }
      }
    return s;
  }

  /* node_checks of a job folder: node, code, message, action per line (the script rewrites its nodes' lines) */
  string node_checks_text (const vector<node_result> &nodes)
  {
    string s;
    for (const node_result &r : nodes)
      {
	s += r.host + "\t" + r.code + "\t" + one_line (r.message) + "\t" + one_line (r.action) + "\n";
      }
    return s;
  }

  Json::Value node_checks_json (const string &text)
  {
    Json::Value arr (Json::arrayValue);
    for (const string &line : split (text, '\n'))
      {
	vector<string> f = split (line, '\t');
	if (f.size () >= 2 && !f[0].empty ())
	  {
	    Json::Value e;
	    e["node"] = f[0];
	    e["code"] = f[1];
	    e["message"] = f.size () > 2 ? f[2] : "";
	    e["action"] = f.size () > 3 ? f[3] : "";
	    arr.append (e);
	  }
      }
    return arr;
  }

}

/* ---------------------------------------------------------------- tasks */

static int ha_job (Json::Value &request, Json::Value &response);
static int ha_jobs (Json::Value &response);
static int ha_status (Json::Value &request, Json::Value &response);
static int ha_cancel (Json::Value &request, Json::Value &response);

/*
 * ha_task: the one task of HA jobs, by action:
 *   check_server, check_node, check_options, plan, run, rollback, cleanup
 *                                the script's actions (ha_job): every other key of the request becomes an argument of
 *                                the script (cm_ha_task_args.cpp); login, dba_passwords and db_accounts the manager uses
 *   status, cancel               uuid: the job is the one written in its folder
 *   jobs                         this host's jobs and locks
 */
int
ext_ha_task (Json::Value &request, Json::Value &response)
{
  string action = req_str (request, "action");
  if (action == "status")
    {
      return ha_status (request, response);
    }
  if (action == "cancel")
    {
      return ha_cancel (request, response);
    }
  if (action == "jobs")
    {
      return ha_jobs (response);
    }
  if (ha_task_script_action (action))
    {
      return ha_job (request, response);
    }
  Json::Value c;
  c["code"] = "invalid_request";
  c["message"] =
	  "invalid action (check_server, check_node, check_options, plan, run, rollback, cleanup, status, jobs or cancel)";
  c["action"] = "";
  response["cms"] = c;
  return fail_resp (response, c["message"].asString ());
}

/*
 * action=jobs: the jobs of this host's manager whose script runs (they hold the lock), so the screen can
 * open one again; plus the lock line.
 */
static int
ha_jobs (Json::Value &response)
{
  Json::Value list (Json::arrayValue);
  string root = jobs_root ();
  DIR *dp = opendir (root.c_str ());
  if (dp == NULL && errno != ENOENT)
    {
      /* not an empty list: the jobs cannot be seen */
      return fail_resp (response, "cannot read " + root + ": " + strerror (errno));
    }
  struct dirent *e;
  while (dp != NULL && (e = readdir (dp)) != NULL)
    {
      string u = e->d_name;
      if (!valid_uuid (u))
	{
	  continue;
	}
      string jtext, jwhy;
      if (!read_state (root + "/" + u + "/job", &jtext, &jwhy))
	{
	  /* a job that cannot be read may be running: not an empty list */
	  closedir (dp);
	  return fail_resp (response, jwhy);
	}
      std::map<string, string> job = key_values (jtext);
      string st = job["status"];
      if (st.empty ())
	{
	  continue;	/* a folder whose script has not written its first state yet (or no job folder) */
	}
      if (job["pid_start"].empty () || proc_start ((pid_t) atoi (job["pid"].c_str ())) != job["pid_start"])
	{
	  continue;
	}
      Json::Value j;
      j["uuid"] = u;
      j["task"] = "ha_task";
      j["job"] = job["job"];
      j["action"] = job["action"];
      j["job_status"] = st;
      j["error"] = job["error"];
      j["message"] = job["message"];
      j["group_down"] = job["group_down"] == "yes";
      j["rollback_not_started"] = job["rollback_not_started"];	/* empty unless its last rollback did not start */
      j["started_at"] = atoi (job["started_at"].c_str ());
      j["ended_at"] = atoi (job["ended_at"].c_str ());
      list.append (j);
    }
  if (dp != NULL)
    {
      closedir (dp);
    }
  response["jobs"] = list;
  string ll, lwhy;
  if (!read_state (root + "/lock", &ll, &lwhy))
    {
      return fail_resp (response, lwhy);
    }
  response["lock"] = trim (ll);
  return build_server_header (response, ERR_NO_ERROR, "none");
}

/*
 * the script's actions: check_server, check_node, check_options, plan, run (a new job folder each), rollback, cleanup
 * (uuid: an earlier plan or run's folder). The request's keys become the script's arguments by the fixed rule; the
 * manager reads only action, uuid, login (the nodes to log in to, with their passwords), dba_passwords and db_accounts
 * (passwords: given to the script once through a pipe, never in its arguments or a file).
 * A refusal of the manager comes as cms {code, message, action} (with node_checks[] when a node cannot be logged in to,
 * and for check_node the host keys ssh_prepare read), and no job is started. Else uuid: the screen follows the job with
 * status.
 */
static int
ha_job (Json::Value &request, Json::Value &response)
{
  string action = req_str (request, "action");
  const string job_kind = "add_nodes";
  bool fresh = action != "rollback" && action != "cleanup";
  vector<node_in> logins;
  vector<string> req_args;
  string bad, why;
  int script_fd = -1;
  /* the arguments first, through a const reference: nothing here may add a key to the request before it is read */
  bool args_ok = ha_task_request_args (static_cast<const Json::Value &> (request), &req_args, &bad);
  bool logins_ok = args_ok && read_logins (request, &logins, &bad);
  /* the database passwords, one pipe to the script's descriptor 5: "dba" NUL <db> NUL <password> NUL and "account" NUL
     <db> NUL <user> NUL <password> NUL records. Never in an argument, the environment or a file; wiped in every case */
  struct wiped_string
  {
    string v;
    ~wiped_string ()
    {
      wipe (v);
    }
  } fd5;
  vector<string> fd5_flags;
  fd5.v.reserve (32768);	/* no growth while passwords are in it (the old block is not wiped) */
  struct fd5_kind
  {
    const char *key, *kind, *flag;
    vector<const char *> fields;
  };
  const fd5_kind kinds[] = { { "dba_passwords", "dba", "--dba-passwords-fd5", { "db", "password" } },
    { "db_accounts", "account", "--db-accounts-fd5", { "db", "user", "password" } }
  };
  for (const fd5_kind &k : kinds)
    {
      if (!args_ok || !logins_ok || !bad.empty () || !request.isMember (k.key))
	{
	  continue;
	}
      Json::Value &arr = request[k.key];
      if (arr.type () != Json::arrayValue)
	{
	  bad = string (k.key) + " (an array of objects)";
	  break;
	}
      for (Json::UInt i = 0; i < arr.size () && bad.empty (); i++)
	{
	  Json::Value &e = arr[i];
	  string rec = string (k.kind) + '\0';
	  for (const char *f : k.fields)
	    {
	      if (e.type () != Json::objectValue || !e[f].isString ())
		{
		  bad = string (k.key) + "[" + std::to_string (i) + "]." + f;
		  break;
		}
	      rec.append (e[f].asString ()).push_back ('\0');
	    }
	  if (e.type () == Json::objectValue && e["password"].isString ())
	    {
	      e["password"] = "";
	    }
	  if (bad.empty () && fd5.v.size () + rec.size () >= 32768)
	    {
	      bad = string (k.key) + " (over 32 KiB)";
	    }
	  if (bad.empty ())
	    {
	      fd5.v += rec;
	    }
	  wipe (rec);
	}
      fd5_flags.push_back (k.flag);
    }
  blank_passwords (request);
  auto give_up = [&] (const string &note)
  {
    wipe_nodes (logins);
    wipe (fd5.v);
    close_fd (&script_fd);
    return fail_resp (response, note);
  };
  /* a refusal with a code: what the screen shows per cause */
  auto refuse = [&] (const string &code, const string &message, const string &act)
  {
    Json::Value c;
    c["code"] = code;
    c["message"] = message;
    c["action"] = act;
    response["cms"] = c;
    return give_up (message);
  };
  auto refuse_code = [&] (const string &code, const string &message)
  {
    return refuse (code, message, action_of (code));
  };
  if (!args_ok || !logins_ok || !bad.empty ())
    {
      return refuse_code ("invalid_request", "invalid " + bad);
    }
  if (!valid_path (cubrid_dir ()))
    {
      return refuse_code ("invalid_request",
			  "CUBRID is not set for the manager, or its path has characters this feature does not support");
    }
  /* ha_task.sh stays open and is run through this descriptor (C4), so what was checked is what runs (the watch, the
     job and the helpers; the node calls and askpass run the installed file, checked here and by the job on each node,
     which compares each node's file with script_hash) */
  string script_hash;
  string sc = check_script (script_path (), &script_fd, &script_hash, &why);
  if (!sc.empty ())
    {
      return refuse_code (sc, why);
    }
  /* the script has to speak this manager's interface: its major number */
  {
    string out, err;
    vector<string> env = job_env ();
    int rc = run_cmd ({ "/dev/fd/3", "--interface-version" }, &env, NULL, &out, &err, 10, script_fd);
    string v = trim (out), major = v.substr (0, v.find ('.'));
    if (rc != 0 || major.empty () || major.find_first_not_of ("0123456789") != string::npos)
      {
	return refuse_code ("interface_mismatch",
			    script_path () + " does not tell its interface version (exit " + std::to_string (
				    rc) + (last_line (err).empty () ? string ("") : ": " + last_line (err)) + ")");
      }
    if (major != std::to_string (HA_TASK_INTERFACE_MAJOR))
      {
	return refuse_code ("interface_mismatch", script_path () + " speaks interface " + v + ", this manager "
			    + std::to_string (HA_TASK_INTERFACE_MAJOR) + ".x");
      }
  }

  string uuid, dir, old_pid;
  bool still_running = false;
  if (fresh)
    {
      uuid = new_uuid ();
      dir = jobs_root () + "/" + uuid;
    }
  else
    {
      /* rollback / cleanup act on an earlier plan or run's folder; the script reads the arguments that job was given */
      uuid = req_str (request, "uuid");
      if (!valid_uuid (uuid))
	{
	  return refuse_code ("invalid_request", "invalid uuid");
	}
      dir = jobs_root () + "/" + uuid;
      struct stat as;
      if (stat ((dir + "/args").c_str (), &as) != 0)
	{
	  return refuse_code ("no_such_job", "no such job: " + uuid);
	}
      std::map<string, string> job = key_values (state_of (dir, "job"));
      old_pid = job["pid"];
      still_running = job["status"] == "running" && proc_start ((pid_t) atoi (job["pid"].c_str ())) == job["pid_start"];
      if (job["status"] == "running" && !job["ending"].empty () && !still_running)
	{
	  settle_ending (dir, job);	/* it had ended: a rollback or cleanup sees that end, not a killed job */
	}
    }

  /* C2 could not use the job folder */
  auto give_up_job_dir = [&] (const string &what, int os_error)
  {
    return refuse_code ("job_dir_unwritable", what + (os_error != 0 ? string (": ") + strerror (os_error) : string ("")));
  };
  /* busy, with the job that holds this host's lock, so the screen can open it again */
  auto refuse_busy = [&] (const string &busy_why)
  {
    string lc, w, lu, le, lt, la;
    read_file (jobs_root () + "/lock", &lc);
    std::istringstream ls (lc);
    ls >> w >> lu >> le >> lt >> la;
    if (valid_uuid (lu))
      {
	std::map<string, string> hj = key_values (state_of (jobs_root () + "/" + lu, "job"));
	char hn[256] = "";
	gethostname (hn, sizeof (hn) - 1);
	Json::Value o;
	o["host"] = hn;
	o["uuid"] = lu;
	o["task"] = "ha_task";
	/* row 42: a job that is starting has no job file yet: its job is on the lock line (empty when unknown) */
	o["job"] = w == "starting" ? (lt == "add_nodes" ? lt : string ("")) : hj["job"];
	o["status"] = w == "starting" ? string ("starting") : hj["status"];
	/* the action, so the screen opens it as what it is (empty when unknown) */
	string act = w == "starting" ? la : hj["action"];
	o["action"] = ha_task_script_action (act) ? act : string ("");
	response["lock_owner"] = o;
      }
    return refuse_code ("busy", "busy: " + busy_why);
  };
  /* the job is still writing its end after it let the lock go: a rollback or cleanup must not rewrite its file */
  if (still_running)
    {
      return refuse_busy ("the job is still running: " + uuid);
    }
  int lr = lock_reserve (uuid, &why, job_kind, action);
  if (lr > 0)
    {
      return refuse_busy (why);
    }
  if (lr < 0)
    {
      return give_up_job_dir (why, 0);	/* the lock file of the job folder: why already says which and how */
    }
  if (fresh)
    {
      mkdir_p (jobs_root ());
      if (mkdir (dir.c_str (), 0700) != 0)
	{
	  int e = errno;
	  lock_release_if (uuid);
	  return give_up_job_dir ("cannot create " + dir, e);
	}
      /* a plan or run's arguments (the request's only), for its rollback and cleanup */
      if (action == "plan" || action == "run")
	{
	  string saved;
	  for (const string &a : req_args)
	    {
	      saved += a + "\n";
	    }
	  if (!write_file (dir + "/args", saved, 0600))
	    {
	      int e = errno;
	      remove_job_dir (dir);
	      lock_release_if (uuid);
	      return give_up_job_dir ("cannot write " + dir + "/args", e);
	    }
	}
    }
  sweep_control_dirs ();
  if (!fresh)
    {
      end_old_masters (dir);	/* of the job's last run, when its watcher did not get to it */
    }
  /* C3: one login per node, the nodes side by side */
  login_set ls;
  string code, message;
  int te;
  if (lock_touch (uuid, &te) < 0)
    {
      if (fresh)
	{
	  remove_job_dir (dir);
	}
      lock_release_if (uuid);
      return give_up_job_dir ("cannot write " + jobs_root () + "/lock", te);
    }
  bool in = logins.empty () || login_all (uuid, dir, script_fd, logins, &ls, &code, &message);
  wipe_nodes (logins);
  /* check_node: the host keys ssh_prepare read, refused or not (the first call's are the ones to confirm) */
  if (action == "check_node" && ls.prepared["nodes"].type () == Json::arrayValue && ls.prepared["nodes"].size () > 0)
    {
      const Json::Value &n0 = ls.prepared["nodes"][0u];
      response["hostkey_type"] = n0["hostkey_type"];
      response["hostkey_sha256"] = n0["hostkey_sha256"];
      response["hostkeys"] = n0["hostkeys"];
    }
  /* everything a start that did not happen leaves behind */
  auto undo_start = [&] ()
  {
    remove_control_dir (ls.tools, ls.ctl_dir);
    unlink ((dir + "/control_dir").c_str ());
    unlink ((dir + "/watch_pid").c_str ());
    if (fresh)
      {
	remove_job_dir (dir);
      }
    else
      {
	remove_run_files (dir, ls.run);
      }
    lock_release_if (uuid);
  };
  if (!in)
    {
      if (!ls.nodes.empty ())
	{
	  response["node_checks"] = node_checks_json (node_checks_text (ls.nodes));
	}
      string act = action_of (code);
      for (const node_result &r : ls.nodes)
	{
	  if (r.code != "ok" && r.message == message)
	    {
	      act = r.action;
	      break;
	    }
	}
      undo_start ();
      if (code == "busy")
	{
	  return refuse_busy (message);
	}
      return refuse (code, message, act);
    }
  int lt = lock_touch (uuid, &te);
  if (lt < 0)
    {
      undo_start ();
      return give_up_job_dir ("cannot write " + jobs_root () + "/lock", te);
    }
  if (lt > 0)
    {
      undo_start ();
      return refuse_busy ("another job took the lock while this one was logging in to the nodes");
    }
  if (!ls.nodes.empty () && !write_file (dir + "/node_checks", node_checks_text (ls.nodes), 0600))
    {
      /* the status would show no node checks: nothing starts */
      int e = errno;
      undo_start ();
      return give_up_job_dir ("cannot write " + dir + "/node_checks", e);
    }
  /* C4: the job runs as the child of the watch (ha_task.sh --watch), which logs out of every node when the job ends.
     Both run from the descriptor the file was checked through: the watch from 4, the job it starts from 3 (the same
     file; 4 is there too so that the passwords' pipe stays 5). */
  int pw_pipe[2] = { -1, -1 };
  if (!fd5_flags.empty ())
    {
      if (pipe2 (pw_pipe, O_CLOEXEC) != 0)
	{
	  int e = errno;
	  undo_start ();
	  return give_up_job_dir ("cannot make a pipe for the passwords", e);
	}
      /* the whole of it fits in the pipe (under 32 KiB): written and closed before the script starts */
      size_t off = 0;
      while (off < fd5.v.size ())
	{
	  ssize_t w = write (pw_pipe[1], fd5.v.data () + off, fd5.v.size () - off);
	  if (w <= 0)
	    {
	      break;
	    }
	  off += (size_t) w;
	}
      close_fd (&pw_pipe[1]);
      if (off != fd5.v.size ())
	{
	  close_fd (&pw_pipe[0]);
	  undo_start ();
	  return give_up_job_dir ("cannot write the passwords into a pipe", 0);
	}
    }
  wipe (fd5.v);
  vector<string> argv = ha_task_job_argv (action, dir, ls.cfg, ls.ctl_dir, script_hash, std::to_string (sco.iCMS_port),
					  fd5_flags, req_args);
  /* row 325: a rollback is noted in its job file right before its script starts (removed again when it does not
     start); a script that ends before it writes anything leaves the job as it was, and status says so
     (rollback_died_before_start) */
  auto note_rollback = [&] (bool on)
  {
    string jt, out, line;
    read_file (dir + "/job", &jt);
    std::istringstream jin (jt);
    while (std::getline (jin, line))
      {
	if (!line.empty () && line.compare (0, 22, "rollback_requested_at=") != 0)
	  {
	    out += line + "\n";
	  }
      }
    if (on)
      {
	out += "rollback_requested_at=" + std::to_string ((long) time (NULL)) + "\n";
      }
    if (!write_file (dir + "/job.tmp.request", out, 0600)
	|| rename ((dir + "/job.tmp.request").c_str (), (dir + "/job").c_str ()) != 0)
      {
	LOG_WARN ("ha_task: cannot note the rollback request in %s/job: %s", dir.c_str (), strerror (errno));
	unlink ((dir + "/job.tmp.request").c_str ());
      }
  };
  if (action == "rollback")
    {
      note_rollback (true);
      /* a new rollback can be cancelled again: the markers of the cancels sent before go */
      unlink ((dir + "/cancel").c_str ());
      unlink ((dir + "/cancel_rollback").c_str ());
    }
  /* a rollback or cleanup the script refuses keeps the job's pid and changes its job file (rollback_not_started,
     cleanup_not_started): that it changed tells it ran */
  string job_before = fresh ? string ("") : state_of (dir, "job");
  pid_t watcher = -1;
  int exec_error = 0;
  vector<string> env = job_env ();
  spawn_opts so;
  so.env = &env;
  so.keep_fd = script_fd;
  so.keep_fd2 = script_fd;
  so.keep_fd3 = pw_pipe[0];
  so.detach_twice = true;
  so.detached = &watcher;
  so.exec_error = &exec_error;
  pid_t pid = spawn (argv, so);
  close_fd (&script_fd);
  close_fd (&pw_pipe[0]);
  int st = 0;
  bool spawned = pid > 0 && child_ended (pid, &st, true) != 0 && watcher > 0 && exec_error == 0;
  if (!spawned && action == "rollback")
    {
      note_rollback (false);
    }
  string watcher_start = spawned ? proc_start (watcher) : "";
  bool started = false, watching = spawned;
  if (spawned)
    {
      if (!write_file (dir + "/watch_pid", std::to_string ((long) watcher) + " " + watcher_start + "\n", 0600))
	{
	  /* the job runs: its own pid (job file) keeps its ssh folder from the sweep; only the first 2 minutes'
	     status before its first state go by the folder's age */
	  LOG_WARN ("ha_task: cannot write %s/watch_pid: %s", dir.c_str (), strerror (errno));
	}
      /* answer once the script has written its first state: a status call right after this answer then sees
       this job running at its first step (rollback and cleanup: not the earlier job's end state) */
      for (int i = 0; i < 100 && !started && watching; i++)
	{
	  string now_text = state_of (dir, "job");
	  std::map<string, string> now = key_values (now_text);
	  started = (!now["pid"].empty () && now["pid"] != old_pid) || (!fresh && now_text != job_before);
	  if (!started)
	    {
	      usleep (100 * 1000);
	      watching = !watcher_start.empty () && proc_start (watcher) == watcher_start;
	    }
	}
    }
  if (!started && !watching)
    {
      /* the watcher could not be started, or it ended before the script wrote a state: nothing runs */
      undo_start ();
      /* a cleanup writes its first state only once it holds the lock: another job took it first */
      string lc;
      read_file (jobs_root () + "/lock", &lc);
      if (spawned && action == "cleanup" && lock_in_use (lc, &why))
	{
	  return refuse_busy (why);
	}
      return refuse_code ("not_started", spawned ? "the script ended before it wrote its first state"
			  : string ("cannot start ") + script_path () + (exec_error != 0 ? string (": ") + strerror (exec_error) : string ("")));
    }
  LOG_INFO ("ha_task: %s %s job %s started", job_kind.c_str (), action.c_str (), uuid.c_str ());
  response["uuid"] = uuid;
  response["action"] = action;
  response["job_status"] = "running";
  if (!ls.nodes.empty ())
    {
      response["node_checks"] = node_checks_json (node_checks_text (ls.nodes));
    }
  return build_server_header (response, ERR_NO_ERROR, "none");
}

/*
 * status: uuid, offset -> job_status and phase as the manager decides them, now, the script's files as they are
 * (status_json, check, plan), the log from offset, and cms {code, message, action} for what only the manager can tell:
 * not_started, interrupted (the script died), rollback_died_before_start, no_such_job
 */
static int
ha_status (Json::Value &request, Json::Value &response)
{
  string uuid = req_str (request, "uuid"), off_s = req_str (request, "offset", "0");
  auto cms = [&] (const string &code, const string &message, const string &act)
  {
    Json::Value c;
    c["code"] = code;
    c["message"] = message;
    c["action"] = act;
    response["cms"] = c;
  };
  if (!valid_uuid (uuid) || off_s.empty () || off_s.find_first_not_of ("0123456789") != string::npos)
    {
      cms ("invalid_request", "invalid uuid or offset", "");
      return fail_resp (response, "invalid uuid or offset");
    }
  string dir = jobs_root () + "/" + uuid, jobdata;
  response["uuid"] = uuid;
  response["now"] = (Json::Int) time (NULL);
  if (!read_file (dir + "/job", &jobdata))
    {
      /* the script may not have written its first state yet: as long as its watcher lives, or (before the
       watcher is on record) while the folder is young */
      struct stat ds;
      if (stat (dir.c_str (), &ds) != 0)
	{
	  cms ("no_such_job", "no such job: " + uuid, "");
	  return fail_resp (response, "no such job: " + uuid);
	}
      std::istringstream ws (state_of (dir, "watch_pid"));
      string wpid, wstart;
      ws >> wpid >> wstart;
      bool alive = wstart.empty () ? time (NULL) - ds.st_mtime < 120 : proc_start ((pid_t) atoi (wpid.c_str ())) == wstart;
      if (!alive)
	{
	  end_old_masters (dir);
	  response["job_status"] = "failure";
	  response["phase"] = "done";
	  cms ("not_started", "the script did not start, or ended before it wrote its first state",
	       "Start the job again; if it happens again, see the manager's log on this server.");
	}
      else
	{
	  response["job_status"] = "running";
	  response["phase"] = "start";
	}
    }
  else
    {
      std::map<string, string> job = key_values (jobdata);
      string status = job["status"];
      bool gone = proc_start ((pid_t) atoi (job["pid"].c_str ())) != job["pid_start"];
      if (status == "running" && gone && !job["ending"].empty ())
	{
	  status = job["ending"];	/* it died after deciding its end, before writing it (the lock was let go) */
	  settle_ending (dir, job);
	}
      else if (status == "running" && gone)
	{
	  status = "interrupted";	/* the script is gone without finishing: `rollback` can undo what it did */
	  /* the watcher marks the job file; when it is gone too (killed, a reboot), this does */
	  mark_interrupted (dir, job);
	}
      /* every time, from the job file (whoever marked it): status.json may still be from before (the watcher died too) */
      if (status == "interrupted")
	{
	  cms ("interrupted", job["message"], job["error_action"]);
	}
      /* the watcher does this when the script ends, unless it died itself. Not while the script still runs: it writes
       its end state before its last calls on the nodes (letting go of the lock) */
      if (status != "running" && (job["pid_start"].empty () || gone))
	{
	  end_finished_masters (dir);
	}
      /* row 325: a rollback was asked for over a minute ago, and its script never got to write (the job file is the one
       from before and no live script of it holds this host's lock) */
      if (status != "interrupted" && job["rollback_not_started"].empty () && !job["rollback_requested_at"].empty ()
	  && job["action"] != "rollback" && time (NULL) - atol (job["rollback_requested_at"].c_str ()) > 60)
	{
	  string lc, w, u, p, ps;
	  read_file (jobs_root () + "/lock", &lc);
	  std::istringstream ls (lc);
	  ls >> w >> u >> p >> ps;
	  bool alive = u == uuid && w == "running" && !ps.empty () && proc_start ((pid_t) atoi (p.c_str ())) == ps;
	  if (!alive)
	    {
	      cms ("rollback_died_before_start", "the rollback asked for at " + job["rollback_requested_at"]
		   + " ended before it wrote anything; the job is as it was: roll it back again", "Roll the job back again.");
	    }
	}
      response["job_status"] = status;
      response["phase"] = status == "interrupted" ? "done" : job["phase"];
    }

  /* the script's files as they are: a file that is not there is left out, one that cannot be read or parsed is said
     (<name>_error) */
  const char *files[][3] = { { "status.json", "status_json", "status_json_error" }, { "check.json", "check", "check_error" },
    { "plan", "plan", "plan_error" }
  };
  for (auto &f : files)
    {
      string text, fwhy;
      struct stat fst;
      if (stat ((dir + "/" + f[0]).c_str (), &fst) != 0)
	{
	  continue;
	}
      if (!read_state (dir + "/" + f[0], &text, &fwhy))
	{
	  response[f[2]] = fwhy;
	  continue;
	}
      Json::Value v;
      Json::Reader r;
      if (r.parse (text, v))
	{
	  response[f[1]] = v;
	}
      else
	{
	  response[f[2]] = string ("the ") + f[0] + " file cannot be parsed: " + r.getFormatedErrorMessages ().substr (0, 200);
	}
    }

  /* the log from offset only (it grows for as long as the job runs) */
  string log;
  struct stat lst;
  unsigned long long offset = strtoull (off_s.c_str (), NULL, 10);
  int lfd = open ((dir + "/log").c_str (), O_RDONLY | O_CLOEXEC);
  if (lfd < 0 || fstat (lfd, &lst) != 0)
    {
      if (lfd >= 0 || errno != ENOENT)
	{
	  response["log_error"] = string ("the log cannot be read: ") + strerror (errno);
	}
      offset = 0;
    }
  else
    {
      if (offset > (unsigned long long) lst.st_size)
	{
	  offset = (unsigned long long) lst.st_size;
	}
      log.resize ((size_t) ((unsigned long long) lst.st_size - offset));
      size_t got = 0;
      while (got < log.size ())
	{
	  ssize_t n = pread (lfd, &log[got], log.size () - got, (off_t) (offset + got));
	  if (n < 0 && errno == EINTR)
	    {
	      continue;
	    }
	  if (n <= 0)
	    {
	      if (n < 0)
		{
		  response["log_error"] = string ("the log cannot be read: ") + strerror (errno);
		}
	      break;
	    }
	  got += (size_t) n;
	}
      log.resize (got);
    }
  if (lfd >= 0)
    {
      close (lfd);
    }
  response["output"] = log;
  response["next_offset"] = std::to_string (offset + log.size ());
  return build_server_header (response, ERR_NO_ERROR, "none");
}

/* cancel: uuid -> SIGTERM to the script only (it decides when the cancel takes effect) */
static int
ha_cancel (Json::Value &request, Json::Value &response)
{
  string uuid = req_str (request, "uuid");
  if (!valid_uuid (uuid))
    {
      return fail_resp (response, "invalid uuid");
    }
  string dir = jobs_root () + "/" + uuid;
  std::map<string, string> job = key_values (state_of (dir, "job"));
  bool known = !job.empty ();
  pid_t pid = (pid_t) atoi (job["pid"].c_str ());
  if (job["status"] != "running" || pid <= 0 || proc_start (pid) != job["pid_start"])
    {
      /* no_such_job: no job of that uuid here; job_not_running: it has ended (nothing to cancel) */
      response["error"] = known ? "job_not_running" : "no_such_job";
      return fail_resp (response, "no such running job: " + uuid);
    }
  /* D21: one cancel of the rollback (the automatic one, or one by request); a cancel of the run that came before
     does not keep it from being sent. In the run every cancel is sent: the script takes one that comes after the
     run's steps ended (the job file still says phase run) as the cancel of the automatic rollback, and a repeated
     one in the run does nothing more */
  bool in_rollback = job["phase"] == "rollback";
  string marker = dir + (in_rollback ? "/cancel_rollback" : "/cancel");
  if (!in_rollback || access (marker.c_str (), F_OK) != 0)
    {
      if (kill (pid, SIGTERM) != 0)
	{
	  /* it ended in between (ESRCH), or the signal was refused: nothing was cancelled */
	  int e = errno;
	  response["error"] = e == ESRCH ? "job_not_running" : "cancel_failed";
	  return fail_resp (response, string ("the cancel could not be sent to the job: ") + strerror (e));
	}
      std::ofstream out (marker.c_str ());
      out << time (NULL) << "\n";
    }
  response["uuid"] = uuid;
  response["job_status"] = "running";
  response["phase"] = job["phase"];
  return build_server_header (response, ERR_NO_ERROR, "none");
}

#endif /* !WINDOWS */

