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
 * cm_ha_add_nodes.cpp - the manager side of adding HA nodes: thin on purpose.
 *
 * The work is done by $CUBRID/share/cms/ha_task.sh. The manager
 *   - checks the shape of the request (names, paths, ports),
 *   - checks that the script is the file of this build (sha256) and that nobody else can write it,
 *   - takes the job lock and makes the job folder $CUBRID/tmp/ha_add_nodes/<uuid>,
 *   - logs in to every node with the OpenSSH client of this server: one ControlMaster per node. The password
 *     goes to ssh through a FIFO that ha_task.sh reads in its askpass mode, once, and is not kept anywhere after
 *     the login,
 *   - starts the script with arguments only (no password), detached from the manager. The script reaches the
 *     nodes through the ControlMasters, with the ssh settings file the manager wrote for this run,
 *   - reads the script's files for the status, and sends it SIGTERM to cancel.
 * Passwords are never written to a file, an argument or the environment; the script never sees them.
 */

#if !defined(WINDOWS)

#include "cm_log.h"
#include "cm_dep.h"
#include "cm_server_util.h"
#include "cm_server_extend_interface.h"
#include "cm_ha_add_nodes.h"

#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include <dirent.h>
#include <errno.h>
#include <pty.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <thread>

#include <grp.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <pwd.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <openssl/evp.h>

#include "cm_ha_script_hash.h"

using std::string;
using std::vector;

extern char **environ;

/* U15: the free room the job folder needs before a job starts */
#define JOB_DIR_MIN_ROOM (64ULL * 1048576)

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

  /* NCA sends numbers as strings ("22"); accept both */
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
    return cubrid_dir () + "/share/cms/ha_task.sh";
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

  /* "SHA256:<base64 without padding>" of a public key given in base64, as ssh-keygen -l prints it */
  string key_fingerprint (const string &b64)
  {
    if (b64.empty () || b64.size () % 4 != 0 || b64.size () > 16384)
      {
	return "";
      }
    vector<unsigned char> blob (b64.size ());
    int n = EVP_DecodeBlock (blob.data (), (const unsigned char *) b64.data (), (int) b64.size ());
    if (n <= 0)
      {
	return "";
      }
    for (size_t i = b64.size (); i > 0 && b64[i - 1] == '='; i--)
      {
	n--;
      }
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (EVP_Digest (blob.data (), (size_t) n, md, &len, EVP_sha256 (), NULL) != 1)
      {
	return "";
      }
    unsigned char enc[EVP_MAX_MD_SIZE * 2];
    int e = EVP_EncodeBlock (enc, md, (int) len);
    string out ((const char *) enc, (size_t) e);
    while (!out.empty () && out[out.size () - 1] == '=')
      {
	out.erase (out.size () - 1);
      }
    return "SHA256:" + out;
  }

  int run_cmd (const vector<string> &argv, const vector<string> *env, const string *in, string *out, string *err,
	       double limit_sec);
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
   * One of the scripts of this build: "" when it is the built-in file and safe, else the error code
   * (script_tampered, script_unsafe) with *why. The file is taken by its real path (links resolved); the folders
   * above the real file and the folders above the path as it is written (where a link sits) are both checked.
   * keep_fd: the descriptor the file was hashed through is handed back open, so that what was checked is what runs.
   */
  string check_script (const string &path, const char *want, int *keep_fd, string *why)
  {
    char *rp = realpath (path.c_str (), NULL);
    string real = rp != NULL ? rp : "";
    free (rp);
    int fd = real.empty () ? -1 : open (real.c_str (), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    string hex;
    string code;
    group_facts g;
    if (fd < 0 || fstat (fd, &st) != 0 || !S_ISREG (st.st_mode))
      {
	code = "script_tampered";
	*why = path + " is missing";
      }
    else if (! (*why = unsafe_reason (real, st, st.st_uid, &g)).empty () || !safe_parents (real, st.st_uid, &g, why)
	     || (real != path && !safe_parents (path, st.st_uid, &g, why)))
      {
	code = "script_unsafe";
      }
    else if (want[0] == '\0')
      {
	code = "script_tampered";
	*why = path + " was not part of the build of this manager";
      }
    else if (!sha256_fd (fd, &hex) || hex != want)
      {
	code = "script_tampered";
	*why = path + " is not the file this manager was built with";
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

  /* "starting <uuid> <epoch>" or "running <uuid> <pid> <pid start>"; free when the holder is gone */
  std::map<string, string> key_values (const string &text);
  string state_of (const string &dir, const string &name);
  bool valid_uuid (const string &u);
  string jobs_root ();
  bool write_file (const string &path, const string &data, mode_t mode);

  /*
   * running: held while the script lives, and after it died without finishing (interrupted) until that job is rolled
   * back (a plan or cleanup changes nothing and does not hold it). blocked: a job that stopped with rollback_blocked,
   * held until it is rolled back. The job's own rollback (me) passes.
   */
  bool lock_in_use (const string &content, const string &me, string *why)
  {
    std::istringstream in (content);
    string what, uuid, a, b;
    in >> what >> uuid >> a >> b;
    bool mine = !uuid.empty () && uuid == me;
    if (what == "running")
      {
	if (proc_start ((pid_t) atoi (a.c_str ())) == b && !b.empty ())
	  {
	    *why = "job " + uuid + " is running";
	    return true;
	  }
	if (mine || !valid_uuid (uuid))
	  {
	    return false;
	  }
	std::map<string, string> job = key_values (state_of (jobs_root () + "/" + uuid, "job"));
	if (job["status"] == "running" && !job["ending"].empty ())
	  {
	    /* it died after deciding its end, before it let go of this lock: held only if that end keeps it */
	    if (job["lock_held"] == "yes" || job["ending"] == "rollback_blocked")
	      {
		*why = "job " + uuid + " ended (" + job["ending"] + ") holding the HA lock; roll it back first";
		return true;
	      }
	    return false;
	  }
	if ((job["status"] == "running" || job["status"] == "interrupted") && job["action"] != "plan"
	    && job["action"] != "cleanup")
	  {
	    *why = "job " + uuid + " stopped without finishing (interrupted); roll it back first";
	    return true;
	  }
	return false;
      }
    if (what == "blocked")
      {
	/* rollback_blocked, or a job that stopped with its changes not undone or with the HA group stopped */
	std::map<string, string> job = valid_uuid (uuid) ? key_values (state_of (jobs_root () + "/" + uuid, "job"))
				       : std::map<string, string> ();
	*why = "job " + uuid + " stopped (" + (job["status"].empty () ? string ("rollback_blocked") : job["status"])
	       + (job["error"].empty () ? string ("") : ": " + job["error"])
	       + (job["group_down"] == "yes" ? string (", the HA group is stopped") : string ("")) + "); roll it back first";
	return !mine;
      }
    if (what == "starting" && time (NULL) - atol (a.c_str ()) < 60)
      {
	/* also for the job's own uuid: a second rollback or cleanup request while the first one is starting */
	*why = mine ? "job " + uuid + " is starting" : "a job is starting";
	return true;
      }
    return false;
  }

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
  int lock_reserve (const string &uuid, string *holder, string *prev, const string &task)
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
    bool ok = !lock_in_use (content, uuid, &why);
    if (ok)
      {
	*prev = content;	/* this job's own blocked/interrupted mark comes back if it cannot start */
	/* row 42: the task goes on the line too (its job file may not be there yet) */
	string line = "starting " + uuid + " " + std::to_string ((long) time (NULL)) + " " + task + "\n";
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

  void lock_release_if (const string &uuid, const string &prev)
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
	std::istringstream was (prev);
	string w, u;
	was >> w >> u;
	if (u == uuid && (w == "blocked" || w == "running"))
	  {
	    if (pwrite (fd, prev.data (), prev.size (), 0) != (ssize_t) prev.size ())
	      {
		LOG_WARN ("ha_task: cannot write back the lock line of job %s in %s: %s", uuid.c_str (), path.c_str (),
			  strerror (errno));
	      }
	  }
      }
    flock (fd, LOCK_UN);
    close (fd);
  }

  /*
   * A long start (the database checks, the logins) must not let the reservation run out before the script takes
   * the lock over: renews it. false when the lock is not this job's reservation any more.
   */
  bool lock_touch (const string &uuid)
  {
    string path = jobs_root () + "/lock";
    int fd = open (path.c_str (), O_RDWR | O_CLOEXEC);
    if (fd < 0)
      {
	return false;
      }
    flock (fd, LOCK_EX);
    string content;
    read_file (path, &content);
    bool ours = content.compare (0, 9 + uuid.size (), "starting " + uuid) == 0;
    if (ours)
      {
	std::istringstream was (content);
	string w, u, e, t;
	was >> w >> u >> e >> t;
	string line = "starting " + uuid + " " + std::to_string ((long) time (NULL));
	line += (t.empty () ? string ("") : " " + t) + "\n";
	ftruncate (fd, 0);
	pwrite (fd, line.data (), line.size (), 0);
      }
    flock (fd, LOCK_UN);
    close (fd);
    return ours;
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
   * runs a program to its end: stdin from *in (or /dev/null), stdout and stderr collected (either may be NULL).
   * returns the exit status, -1 when it could not run or was killed, -2 when it took longer than the limit
   * (the program and what it started in its session are then killed).
   */
  int run_cmd (const vector<string> &argv, const vector<string> *env, const string *in, string *out, string *err,
	       double limit_sec)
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
    string role, host, port, user, fp, pw;
    string ip;			/* optional: the address to log in to (the node keeps its name in the job) */
  };

  /* new_nodes / existing_nodes of a request; the passwords are taken out of the request */
  bool read_nodes (Json::Value &request, const char *key, bool with_role, vector<node_in> *out, string *bad)
  {
    Json::Value &arr = request[key];
    if (arr.isNull ())
      {
	return true;
      }
    if (!arr.isArray ())
      {
	*bad = string (key) + " (must be an array)";
	return false;
      }
    out->reserve (out->size () + arr.size ());	/* no growth while passwords are in it (the old block is not wiped) */
    for (Json::UInt i = 0; i < arr.size (); i++)
      {
	Json::Value &e = arr[i];
	string where = string (key) + "[" + std::to_string (i) + "].";
	if (!e.isObject ())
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
	n.role = with_role ? req_str (e, "role") : "";
	n.host = req_str (e, "host");
	n.port = req_str (e, "ssh_port", "22");
	if (valid_port (n.port))
	  {
	    n.port = plain_port (n.port);
	  }
	n.user = req_str (e, "os_user");
	n.fp = req_str (e, "hostkey_sha256");
	n.ip = req_str (e, "ip");
	bool ok = true;
	if (with_role && n.role != "slave" && n.role != "replica")
	  {
	    *bad = where + "role";
	    ok = false;
	  }
	else if (!valid_name (n.host))
	  {
	    *bad = where + "host";
	    ok = false;
	  }
	else if (!valid_port (n.port))
	  {
	    *bad = where + "ssh_port";
	    ok = false;
	  }
	else if (!valid_name (n.user))
	  {
	    *bad = where + "os_user";
	    ok = false;
	  }
	else if (!valid_fp (n.fp))
	  {
	    *bad = where + "hostkey_sha256";
	    ok = false;
	  }
	else if (!n.ip.empty () && !valid_ipv4 (n.ip))
	  {
	    *bad = where + "ip";
	    ok = false;
	  }
	else if (n.pw.empty () || n.pw.find ('\n') != string::npos || n.pw.find ('\0') != string::npos)
	  {
	    *bad = where + "os_password";
	    ok = false;
	  }
	if (!ok)
	  {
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

  /*
   * Tables without a primary key in one database (HA does not replicate them), read with the account the screen
   * logged in with. csql asks for a password only on a terminal, so it runs on a pseudo terminal and the password
   * is typed at its prompt: it never goes into an argument, the environment or a file.
   * returns "ok", "partial" (not dba: other users' tables are not visible) or "failed"; *tables: owner.name list
   */
  string pk_check (const string &db, const string &user, string &password, string *tables, string *msg, int limit_sec)
  {
    const char *q = "select 'PKCHK|' || c.owner_name || '.' || c.class_name from db_class c where c.is_system_class = 'NO'"
		    " and c.class_type = 'CLASS' and not exists (select 1 from db_index i where i.class_name = c.class_name"
		    " and i.is_primary_key = 'YES');";
    string csql = cubrid_dir () + "/bin/csql";
    string target = db + "@localhost";
    int master = -1;
    pid_t pid = forkpty (&master, NULL, NULL, NULL);
    if (pid < 0)
      {
	wipe (password);
	*msg = "cannot open a pseudo terminal";
	return "failed";
      }
    if (pid == 0)
      {
	long maxfd = sysconf (_SC_OPEN_MAX);
	for (long fd = 3; fd < (maxfd > 0 && maxfd < 65536 ? maxfd : 65536); fd++)
	  {
	    close ((int) fd);
	  }
	/* the prompts and messages read here ("Enter Password", "csql>", "ERROR") are the English ones */
	setenv ("CUBRID_MSG_LANG", "en_US", 1);
	setenv ("LANG", "C", 1);
	setenv ("LC_ALL", "C", 1);
	execl (csql.c_str (), csql.c_str (), "-u", user.c_str (), target.c_str (), (char *) NULL);
	_exit (127);
      }
    string out;
    bool sent_pw = false, sent_q = false;
    time_t end = time (NULL) + limit_sec;
    char buf[4096];
    while (time (NULL) < end)
      {
	if (!sent_pw && out.find ("assword") != string::npos)
	  {
	    string line = password + "\n";
	    ssize_t w = write (master, line.data (), line.size ());
	    (void) w;
	    wipe (line);
	    sent_pw = true;
	  }
	if (sent_pw && out.find ("assword", out.find ("assword") + 7) != string::npos)
	  {
	    break;		/* asked again: the password was wrong */
	  }
	if (!sent_q && out.find ("csql>") != string::npos)
	  {
	    string line = string (q) + "\n;exit\n";
	    ssize_t w = write (master, line.data (), line.size ());
	    (void) w;
	    sent_q = true;
	  }
	struct pollfd pf = { master, POLLIN, 0 };
	if (poll (&pf, 1, 500) <= 0)
	  {
	    continue;
	  }
	ssize_t n = read (master, buf, sizeof (buf));
	if (n <= 0)
	  {
	    break;		/* csql ended */
	  }
	out.append (buf, (size_t) n);
      }
    wipe (password);
    kill (pid, SIGKILL);
    close (master);
    waitpid (pid, NULL, 0);
    if (!sent_q)
      {
	*msg = sent_pw ? "login failed" : "csql did not start";
	return "failed";
      }
    /* result rows look like  'PKCHK|PUBLIC.t1' ; the echoed query has 'PKCHK|' with nothing after the bar */
    size_t pos = 0;
    while ((pos = out.find ("'PKCHK|", pos)) != string::npos)
      {
	size_t b = pos + 7, e = out.find ('\'', b);
	if (e != string::npos && e > b)
	  {
	    *tables += (tables->empty () ? "" : " ") + out.substr (b, e - b);
	  }
	pos = b;
      }
    if (out.find ("ERROR") != string::npos && tables->empty ())
      {
	*msg = "the query failed";
	return "failed";
      }
    string u = user;
    for (char &c : u)
      {
	c = (char) toupper ((unsigned char) c);
      }
    return u == "DBA" ? "ok" : "partial";
  }

  /* ------------------------------------------------------------ ssh: the OpenSSH client of this server */

  struct ssh_tools
  {
    string ssh, keyscan;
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

  /* *missing: what this server lacks ("ssh ssh-keyscan setsid"); the script needs setsid */
  bool find_ssh_tools (ssh_tools *t, string *missing)
  {
    t->ssh = find_program ("ssh");
    t->keyscan = find_program ("ssh-keyscan");
    const char *names[] = { "ssh", "ssh-keyscan", "setsid" };
    for (const char *n : names)
      {
	if (find_program (n).empty ())
	  {
	    *missing += (missing->empty () ? "" : " ") + string (n);
	  }
      }
    return missing->empty ();
  }

  /* what the user can do about an error, one line */
  /* the end of a job whose script is gone while its file still says running: the end it had decided (ending, written
   * before it let go of the locks; it died before writing its status), else interrupted */
  string ended_as (std::map<string, string> &job)
  {
    return job["ending"].empty () ? string ("interrupted") : job["ending"];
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

  string action_of (const string &code)
  {
    static const char *table[][2] =
    {
      { "local_ssh_missing", "Install the OpenSSH client (openssh-clients) on this server." },
      { "abandon_node_alive", "The node is up: give its account and roll back without abandoning it, so that its settings are put back too." },
      { "name_unresolved", "Register the node's name in /etc/hosts or DNS on this server." },
      { "port_refused", "Check that sshd runs on the node and that the port number is right." },
      { "port_timeout", "Check the firewall and the network path to the node." },
      { "hostkey_mismatch", "Find out why the node's host key changed, then confirm the fingerprint again." },
      { "no_password_auth", "Allow PasswordAuthentication or KbdInteractiveAuthentication in the node's sshd." },
      { "auth_failed", "Check the password. If it is right, ask the node's administrator whether the account is locked or may log in." },
      { "cubrid_not_found", "Enter the account that CUBRID is installed for." },
      { "node_script_missing", "Check the node's CUBRID package: it has to include the manager server." },
      { "node_script_version_mismatch", "Install the same CUBRID package on the node." },
      { "node_script_tampered", "Put the package's file back on the node and find out how it changed." },
      { "node_script_unsafe", "Fix the owner or the permission on the node as the message says." },
      { "version_mismatch", "Bring every node to the same CUBRID version." },
      { "controlpath_too_long", "Install CUBRID under a shorter path." },
      { "script_tampered", "Put the package's file back on this server and find out how it changed." },
      { "script_unsafe", "Fix the owner or the permission on this server as the message says." },
      { "login_timeout", "Find out why logins to the node are slow (sshd UseDNS, PAM), then try again." },
      { "ssh_failed", "See the message and the node's sshd log." },
      { "job_dir_unwritable", "Check the free space and the permissions of the job folder ($CUBRID/tmp/ha_add_nodes) on this server." },
      { "abandon_node_unchecked", "The node's name does not resolve on this server, so nothing could tell whether it is gone. Check it from another machine; if it is gone for good, roll back again with confirm_abandon_unchecked=yes." },
      { "node_tool_missing", "Install the missing tool on the node (sha256sum is in coreutils), then try again." },
      { "remote_shell_failed", "Check the account's login shell on the node (a password that expired, or a shell that does not run commands), then try again." },
      { "job_dir_no_room", "Free room on the disk of $CUBRID/tmp/ha_add_nodes on this server (at least 64 MB: the folders of old ended jobs there can go, and a backup folder on the same disk may be the cause), then try again." },
      { "busy", "Open the job named in lock_owner and wait until it ends, or roll it back if it stopped without finishing; then run again. If two jobs were started at the same time and both were refused as busy, start one of them again in a moment. If the host that ran that job is gone, the plan lists its lines in stale_locks as owner_unreachable once that host does not answer: run again with take_over_lost_owner=yes. By hand: on each node of the job, $CUBRID/tmp/ha_add_nodes/group_lock holds one line '<host> <job uuid> <job> <time>'; empty that file only where the line has that job's uuid, and only after making sure that job no longer runs." },
      { "lock_owner_unreachable", "The host that ran the job holding the HA group lock does not answer (stale_locks with status owner_unreachable). If that machine is gone or its job will not go on, run again with take_over_lost_owner=yes (the host is tried again first; nothing is taken while it answers); lines of ended jobs need clear_stale_locks=yes too. By hand: empty $CUBRID/tmp/ha_add_nodes/group_lock on each listed node where the line has that job's uuid." },
      { "stale_group_lock", "See stale_locks in the plan (the ended jobs whose HA group lock remains on the nodes), then run again with clear_stale_locks=yes to take it over." },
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
   * what to do), as the watcher does when only the script died. status and the job list both show it so */
  void mark_interrupted (const string &dir, std::map<string, string> &job)
  {
    string at = interrupted_at (dir, job);	/* before phase is set to done */
    job["status"] = "interrupted";
    job["phase"] = "done";
    job["error"] = "interrupted";
    /* a plan changes nothing; a cleanup only removes the databases the job kept (a second one removes the rest) */
    string act = job["action"];
    string tail = act == "plan" ? string ("; a plan changes nothing on the nodes")
		  : act == "cleanup" ?
		  string ("; a cleanup only removes the old database folders the job kept aside, some may be gone already")
		  : string ("; what it changed so far stays until it is rolled back");
    string again = act == "plan" ? string ("Run the plan again.")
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

  /* the manager's environment for the job (watch, job, this server's node calls): without the askpass variables,
     which would turn ha_task.sh into its askpass mode */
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

  /*
   * The settings every ssh call of a run starts from (-F): the account's ~/.ssh/config is not read, the system's
   * settings (crypto policies) still are, after ours - the first value of a setting wins. Every way to log in is
   * off: a command that finds its ControlMaster gone ends with 255 instead of trying a login of its own.
   */
  string system_ssh_include ()
  {
    /* ssh refuses a settings file that includes a file it cannot read, or one that others can write: a system
       file in such a state is left out (its settings are then not applied) rather than failing every call */
    const char *sys = "/etc/ssh/ssh_config";
    struct stat st;
    if (stat (sys, &st) != 0 || !S_ISREG (st.st_mode) || access (sys, R_OK) != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0
	|| (st.st_uid != 0 && st.st_uid != getuid ()))
      {
	return "";
      }
    return string ("Include ") + sys + "\n";
  }

  string common_ssh_config ()
  {
    return string ("Host *\n"
		   "  IgnoreUnknown ChallengeResponseAuthentication\n"
		   "  LogLevel INFO\n"
		   "  CanonicalizeHostname no\n"
		   "  ControlMaster no\n"
		   "  BatchMode yes\n"
		   "  PubkeyAuthentication no\n"
		   "  GSSAPIAuthentication no\n"
		   "  HostbasedAuthentication no\n"
		   "  PasswordAuthentication no\n"
		   "  KbdInteractiveAuthentication no\n"
		   "  ChallengeResponseAuthentication no\n"
		   "  ProxyJump none\n"
		   "  StrictHostKeyChecking yes\n"
		   "  GlobalKnownHostsFile /dev/null\n"
		   "  UpdateHostKeys no\n"
		   "  CheckHostIP no\n"
		   "  ConnectTimeout 10\n"
		   "  ServerAliveInterval 15\n"
		   "  ServerAliveCountMax 12\n"
		   "  ForwardAgent no\n"
		   "  ForwardX11 no\n"
		   "  ClearAllForwardings yes\n"
		   "  EscapeChar none\n") + system_ssh_include ();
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

  struct host_key
  {
    string type, b64, fp;
  };

  struct node_result
  {
    string host, port, user;
    string ip;			/* given: ssh goes to this address, the name stays the node's name */
    string code, message;	/* code: "ok" or an error code */
    vector<host_key> keys;	/* what the node offers */
    host_key key;		/* the confirmed one */
    string alias;		/* the name the confirmed key is kept under (HostKeyAlias) */
    string alg, kh, ctl, auth, log;
    bool master;		/* a ControlMaster was started */
    node_result () : master (false)
    {
    }
  };

  /* where ssh connects: the given address, else the name */
  const string &target (const node_result &r)
  {
    return r.ip.empty () ? r.host : r.ip;
  }

  void set_error (node_result *r, const string &code, const string &message)
  {
    r->code = code;
    r->message = r->host + ": " + message;
  }

  /* 0: connected, 1: refused, 2: no answer in time (or no route) */
  int tcp_probe (struct addrinfo *ai, int timeout_ms)
  {
    int worst = 2;
    for (struct addrinfo *a = ai; a != NULL; a = a->ai_next)
      {
	int s = socket (a->ai_family, a->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, a->ai_protocol);
	if (s < 0)
	  {
	    continue;
	  }
	int rc = connect (s, a->ai_addr, a->ai_addrlen), e = errno;
	if (rc != 0 && e == EINPROGRESS)
	  {
	    struct pollfd pf = { s, POLLOUT, 0 };
	    e = ETIMEDOUT;
	    if (poll (&pf, 1, timeout_ms) > 0)
	      {
		socklen_t len = sizeof (e);
		getsockopt (s, SOL_SOCKET, SO_ERROR, &e, &len);
		rc = e == 0 ? 0 : -1;
	      }
	  }
	close (s);
	if (rc == 0)
	  {
	    return 0;
	  }
	if (e == ECONNREFUSED)
	  {
	    worst = 1;
	  }
      }
    return worst;
  }

  /*
   * The host key algorithms this server's ssh settings allow (the system's crypto policy comes in through the
   * settings file). An empty list when ssh does not tell: then nothing is left out. false when ssh cannot read
   * the settings at all (*err: what it said): no ssh call of the run would work then.
   */
  bool allowed_hostkey_algs (const ssh_tools &t, const string &cfg, vector<string> *algs, string *err)
  {
    string out, e;
    vector<string> env = ssh_env ({ });
    algs->clear ();
    if (run_cmd ({ t.ssh, "-F", cfg, "-G", "ha_node" }, &env, NULL, &out, &e, 5) != 0)
      {
	*err = last_line (e);
	return false;
      }
    for (const string &l : split (out, '\n'))
      {
	if (l.compare (0, 18, "hostkeyalgorithms ") == 0)
	  {
	    *algs = split (trim (l.substr (18)), ',');
	    for (const string &a : *algs)
	      {
		if (a.empty () || a[0] == '+' || a[0] == '-' || a[0] == '^')
		  {
		    algs->clear ();
		    break;
		  }
	      }
	    break;
	  }
      }
    return true;
  }

  bool fips_mode ()
  {
    string v;
    return read_file ("/proc/sys/crypto/fips_enabled", &v) && trim (v) == "1";
  }

  /*
   * The signature algorithms ssh is held to for one host key type, out of what this server allows; "" when
   * this server's ssh cannot use the type (a FIPS system has no ed25519).
   */
  string alg_for (const string &type, const vector<string> &allowed)
  {
    if (type == "ssh-ed25519" && fips_mode ())
      {
	return "";
      }
    vector<string> mine = type == "ssh-rsa" ? vector<string> { "rsa-sha2-512", "rsa-sha2-256" } :
			  vector<string> { type };
    string out;
    for (const string &m : mine)
      {
	bool ok = allowed.empty ();
	for (const string &a : allowed)
	  {
	    ok = ok || a == m;
	  }
	if (ok)
	  {
	    out += (out.empty () ? "" : ",") + m;
	  }
      }
    return out;
  }

  int key_rank (const string &type)
  {
    return type == "ssh-ed25519" ? 0 : type.compare (0, 6, "ecdsa-") == 0 ? 1 : type == "ssh-rsa" ? 2 : 3;
  }

  /* an ssh failure before the login, by what ssh printed */
  void classify_ssh_error (node_result *r, const string &err)
  {
    auto has = [&] (const char *s)
    {
      return err.find (s) != string::npos;
    };
    if (has ("Could not resolve hostname"))
      {
	set_error (r, "name_unresolved", "the name cannot be resolved on this server");
      }
    else if (has ("Connection refused"))
      {
	set_error (r, "port_refused", "connection refused on port " + r->port);
      }
    else if (has ("timed out") || has ("No route to host") || has ("Network is unreachable"))
      {
	set_error (r, "port_timeout", "no answer on port " + r->port);
      }
    else if (has ("Host key verification failed") || has ("HOST IDENTIFICATION HAS CHANGED") || has ("host key is known"))
      {
	set_error (r, "hostkey_mismatch", "the host key is not the confirmed one any more");
      }
    else
      {
	string l = last_line (err);
	set_error (r, "ssh_failed", l.empty () ? "ssh ended without a message" : l);
      }
  }

  /*
   * Step 1 for a node: resolve the name, read the host keys (no login), and pin the one whose fingerprint the
   * user confirmed (want): it goes alone into a known_hosts file of its own (kh), and its type is the only one
   * ssh will accept from the node. Without `want` the result is hostkey_unknown with the key to confirm: the
   * best of the types this server's ssh can use (allowed).
   */
  void scan_node (const ssh_tools &t, const vector<string> &allowed, const string &want, const string &kh, node_result *r,
		  long long deadline)
  {
    struct addrinfo hints, *ai = NULL;
    memset (&hints, 0, sizeof (hints));
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo (target (*r).c_str (), r->port.c_str (), &hints, &ai) != 0 || ai == NULL)
      {
	set_error (r, "name_unresolved", "the name cannot be resolved on this server");
	return;
      }
    auto scan = [&] ()
    {
      string out, err;
      vector<string> env = ssh_env ({ });
      double limit = (double) (deadline - now_ms ()) / 1000;
      run_cmd ({ t.keyscan, "-T", "10", "-p", r->port, target (*r) }, &env, NULL, &out, &err,
	       limit > 12 ? 12 : limit < 1 ? 1 : limit);
      for (const string &line : split (out, '\n'))
	{
	  std::istringstream in (line);
	  string spec;
	  host_key k;
	  in >> spec >> k.type >> k.b64;
	  if (spec.empty () || spec[0] == '#' || k.b64.empty ())
	    {
	      continue;
	    }
	  k.fp = key_fingerprint (k.b64);
	  bool have = k.fp.empty ();
	  for (const host_key &old : r->keys)
	    {
	      have = have || (old.type == k.type && old.fp == k.fp);
	    }
	  if (!have)
	    {
	      r->keys.push_back (k);
	    }
	}
    };
    auto has_key = [&] (const string &fp)
    {
      for (const host_key &k : r->keys)
	{
	  if (k.fp == fp)
	    {
	      return true;
	    }
	}
      return false;
    };
    scan ();
    if (!r->keys.empty () && !want.empty () && !has_key (want))
      {
	scan ();	/* one key type may have missed its answer: a key that is merely missing is not a changed key */
      }
    if (r->keys.empty ())
      {
	int pr = tcp_probe (ai, 3000);
	freeaddrinfo (ai);
	if (pr == 1)
	  {
	    set_error (r, "port_refused", "connection refused on port " + r->port);
	  }
	else if (pr == 2)
	  {
	    set_error (r, "port_timeout", "no answer on port " + r->port);
	  }
	else
	  {
	    set_error (r, "ssh_failed", "port " + r->port + " answers, but no ssh host key came back");
	  }
	return;
      }
    freeaddrinfo (ai);
    const host_key *best = NULL, *match = NULL;
    string types;
    for (const host_key &k : r->keys)
      {
	types += (types.empty () ? "" : ", ") + k.type;
	if (!alg_for (k.type, allowed).empty () && (best == NULL || key_rank (k.type) < key_rank (best->type)))
	  {
	    best = &k;
	  }
	if (k.fp == want)
	  {
	    match = &k;
	  }
      }
    if (best == NULL)
      {
	set_error (r, "ssh_failed", "this server's ssh settings allow none of the node's host key types (" + types + ")");
	return;
      }
    if (want.empty ())
      {
	r->key = *best;
	r->code = "hostkey_unknown";
	r->message = "confirm the host key " + best->fp + " and check again with it";
	return;
      }
    if (match == NULL)
      {
	r->key = *best;
	set_error (r, "hostkey_mismatch", "the host key is " + best->fp + ", not " + want);
	return;
      }
    r->key = *match;
    r->alg = alg_for (match->type, allowed);
    r->kh = kh;
    if (r->alg.empty ())
      {
	set_error (r, "ssh_failed", "the confirmed host key is " + match->type +
		   ", which this server's ssh settings do not allow;"
		   " check the node again and confirm the key shown then");
	return;
      }
    /* kept under a name of our own (HostKeyAlias), so nothing depends on how ssh spells a host and a port */
    r->alias = r->host + "_" + r->port;
    for (char &c : r->alias)
      {
	c = (char) tolower ((unsigned char) c);
      }
    if (!write_file (kh, r->alias + " " + match->type + " " + match->b64 + "\n", 0600))
      {
	set_error (r, "ssh_failed", "cannot write " + kh);
      }
  }

  /* the options of every ssh call the manager makes for one node, on top of the settings file */
  vector<string> node_opts (const string &cfg, const node_result &r, bool with_master)
  {
    return { "-F", cfg, "-o", "ControlPath=" + (with_master ? r.ctl : string ("none")), "-o", "UserKnownHostsFile=" + r.kh,
	     "-o", "HostKeyAlgorithms=" + r.alg, "-o", "HostKeyAlias=" + r.alias, "-p", r.port, "-l", r.user
	   };
  }

  /*
   * Step 2: which ways to log in the node's sshd allows for this account. A connection that tries none of them
   * gets the list from the server; nothing is counted as a failed login. password is used when it is allowed,
   * else keyboard-interactive, and only that one.
   */
  void probe_auth (const ssh_tools &t, const string &cfg, node_result *r, long long deadline)
  {
    vector<string> argv = { t.ssh };
    vector<string> opts = node_opts (cfg, *r, false);
    argv.insert (argv.end (), opts.begin (), opts.end ());
    argv.insert (argv.end (), { "-T", target (*r), "true" });
    string out, err;
    vector<string> env = ssh_env ({ });
    double limit = (double) (deadline - now_ms ()) / 1000;
    int rc = run_cmd (argv, &env, NULL, &out, &err, limit > 12 ? 12 : limit < 1 ? 1 : limit);
    size_t b = err.find ("Permission denied ("), e = b == string::npos ? b : err.find (')', b);
    if (b == string::npos || e == string::npos)
      {
	if (rc == 0)
	  {
	    set_error (r, "no_password_auth", "the node let " + r->user + " in without any login; a password login is needed");
	  }
	else if (rc == -2)
	  {
	    set_error (r, "login_timeout", "sshd did not answer in time (step: reading the allowed login methods)");
	  }
	else
	  {
	    classify_ssh_error (r, err);
	  }
	return;
      }
    string list = "," + err.substr (b + 19, e - b - 19) + ",";
    if (list.find (",password,") != string::npos)
      {
	r->auth = "password";
      }
    else if (list.find (",keyboard-interactive,") != string::npos)
      {
	r->auth = "keyboard-interactive";
      }
    else
      {
	set_error (r, "no_password_auth", "sshd allows only " + list.substr (1, list.size () - 2) + " for " + r->user);
      }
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
   * Step 3: the one login of a node. ssh starts as a ControlMaster in a session without a terminal and asks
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
    vector<string> opts = node_opts (cfg, *r, true);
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
	r->master = true;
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
	classify_ssh_error (r, log);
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

  /* a unix socket path holds 108 bytes, and ssh adds a 17 character suffix while it creates the socket */
  bool control_path_fits (const string &ctl)
  {
    struct sockaddr_un un;
    return ctl.size () + 17 < sizeof (un.sun_path);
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
    ssh_tools t;
    string missing;
    find_ssh_tools (&t, &missing);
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
    ssh_tools t;
    string missing, tmp = cubrid_dir () + "/tmp", root = jobs_root () + "/";
    find_ssh_tools (&t, &missing);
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
  };

  /* the settings file of a run: one Host block per node, then the common part */
  string run_ssh_config (const vector<node_result> &nodes)
  {
    string s = "# written by the manager for one run of ha_add_nodes; it holds no secret\n";
    for (const node_result &r : nodes)
      {
	s += "Host " + r.host + "\n  HostName " + target (r) + "\n	Port " + r.port + "\n  User " + r.user + "\n  ControlPath " +
	     r.ctl
	     + "\n  UserKnownHostsFile " + r.kh + "\n  HostKeyAlgorithms " + r.alg + "\n  HostKeyAlias " + r.alias + "\n";
      }
    return s + common_ssh_config ();
  }

  void check_node (const ssh_tools &t, const string &cfg, node_result *r, std::map<string, string> *kv,
		   const string &local_version, double limit_sec);
  string quick_version ();

  /*
   * C3: logs in to every node (the nodes side by side, one login try each) and leaves a ControlMaster per node.
   * After its login a node's CUBRID version and node script (sha256, owner, permissions) are read by a shell of
   * our own, so that nothing of a node's script runs before it has been checked.
   * true: all are in, and the run's settings file is written. false: *code and *message say why (the first node
   * that failed), the nodes that did get in are logged out again. s->nodes has every node's result either way.
   * dir: where the run's files go (settings, known_hosts, login logs); the passwords in `nodes` are wiped.
   */
  bool login_all (const string &dir, vector<node_in> &nodes, login_set *s, string *code, string *message)
  {
    string missing, why;
    auto fail = [&] (const string &c, const string &m)
    {
      *code = c;
      *message = m;
      for (node_in &n : nodes)
	{
	  wipe (n.pw);
	}
      return false;
    };
    if (!find_ssh_tools (&s->tools, &missing))
      {
	return fail ("local_ssh_missing", "this server has no " + missing);
      }
    string sc = check_script (script_path (), HA_TASK_SHA256, NULL, &why);
    if (!sc.empty ())
      {
	return fail (sc, why);
      }
    s->run = random_hex (4);
    s->cfg = dir + "/ssh_config." + s->run;
    s->ctl_dir = make_control_dir (dir);
    /* the folder is on record before the first login, so that whatever happens to the manager it can be found */
    if (s->ctl_dir.empty () || !write_file (s->cfg, common_ssh_config (), 0600)
	|| !write_file (dir + "/control_dir", s->ctl_dir + "\n", 0600))
      {
	remove_control_dir (s->tools, s->ctl_dir);
	return fail ("ssh_failed", "cannot create the files of the run under " + cubrid_dir () + "/tmp");
      }
    s->nodes.assign (nodes.size (), node_result ());
    vector<string> allowed;
    if (!allowed_hostkey_algs (s->tools, s->cfg, &allowed, &why))
      {
	remove_control_dir (s->tools, s->ctl_dir);
	unlink ((dir + "/control_dir").c_str ());
	return fail ("ssh_failed", "this server's ssh settings cannot be read: " + why);
      }
    /* every step has its own limit (keys 12, methods 12, login 20, checks after it); the whole stays under the
       minute a screen waits for an answer */
    string local_version = quick_version ();
    long long deadline = now_ms () + 55000;
    auto one = [&] (size_t i)
    {
      node_result *r = &s->nodes[i];
      r->host = nodes[i].host;
      r->ip = nodes[i].ip;
      r->port = nodes[i].port;
      r->user = nodes[i].user;
      r->code = "ok";
      r->ctl = s->ctl_dir + "/" + std::to_string (i);
      r->log = dir + "/login." + s->run + "." + std::to_string (i) + ".log";
      if (!control_path_fits (r->ctl))
	{
	  set_error (r, "controlpath_too_long", r->ctl + " is too long for a socket");
	}
      if (r->code == "ok")
	{
	  scan_node (s->tools, allowed, nodes[i].fp, dir + "/known_hosts." + s->run + "." + std::to_string (i), r, deadline);
	}
      if (r->code == "ok")
	{
	  probe_auth (s->tools, s->cfg, r, deadline);
	}
      if (r->code == "ok")
	{
	  master_login (s->tools, s->cfg, dir, r, nodes[i].pw, deadline);
	}
      if (r->code == "ok")
	{
	  /* the node's CUBRID and its node script, read by a shell of our own before anything of the node's
	     script runs: checked first, run afterwards */
	  std::map<string, string> kv;
	  double left = (double) (deadline - now_ms ()) / 1000;
	  check_node (s->tools, s->cfg, r, &kv, local_version, left > 15 ? 15 : left < 1 ? 1 : left);
	}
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
    const node_result *bad = NULL;
    for (const node_result &r : s->nodes)
      {
	if (r.code != "ok" && bad == NULL)
	  {
	    bad = &r;
	  }
	LOG_INFO ("ha_task: login %s port %s user %s: %s %s", r.host.c_str (), r.port.c_str (), r.user.c_str (),
		  r.code.c_str (), r.message.c_str ());
      }
    if (bad == NULL && !write_file (s->cfg, run_ssh_config (s->nodes), 0600))
      {
	remove_control_dir (s->tools, s->ctl_dir);
	unlink ((dir + "/control_dir").c_str ());
	return fail ("ssh_failed", "cannot write " + s->cfg);
      }
    if (bad != NULL)
      {
	string c = bad->code, m = bad->message;
	remove_control_dir (s->tools, s->ctl_dir);
	unlink ((dir + "/control_dir").c_str ());
	return fail (c, m);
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
	s += r.host + "\t" + r.code + "\t" + one_line (r.message) + "\t" + action_of (r.code) + "\n";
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

  /* "11.4.5.1908" out of what cubrid_rel prints */
  string version_in (const string &out)
  {
    size_t p = out.find ('(');
    while (p != string::npos)
      {
	size_t e = p + 1;
	while (e < out.size () && (isdigit ((unsigned char) out[e]) || out[e] == '.'))
	  {
	    e++;
	  }
	if (e > p + 1 && out.find ('.', p) < e)
	  {
	    return out.substr (p + 1, e - p - 1);
	  }
	p = out.find ('(', p + 1);
      }
    return "";
  }

  string quick_version ()
  {
    string out;
    run_cmd ({ cubrid_dir () + "/bin/cubrid_rel" }, NULL, NULL, &out, NULL, 10);
    return version_in (out);
  }

  /* SCRIPT_VERSION=<value> of a node script's text */
  string script_version_in (const string &text)
  {
    for (const string &l : split (text, '\n'))
      {
	if (l.compare (0, 15, "SCRIPT_VERSION=") == 0)
	  {
	    string v = trim (l.substr (15));
	    while (!v.empty () && (v[0] == '"' || v[0] == '\''))
	      {
		v.erase (0, 1);
	      }
	    while (!v.empty () && (v[v.size () - 1] == '"' || v[v.size () - 1] == '\''))
	      {
		v.erase (v.size () - 1);
	      }
	    return v;
	  }
      }
    return "";
  }

  /*
   * What ha_check_ssh reads on a node once it is logged in, sent to /bin/sh on stdin (the command line is
   * "/bin/sh" alone, so the account's login shell has nothing to interpret). The CUBRID environment comes from
   * the account's login shell (bash/sh: a login shell, csh/tcsh: .cshrc).
   */
  const char *NODE_QUERY = R"SH(u=$(id -un); sh_=$(getent passwd "$u" | cut -d: -f7)
echo "LOGIN_SHELL=$sh_"
echo "HOSTNAME=$(uname -n)"
q='echo "CUBRID=$CUBRID"; echo "CUBRID_DATABASES=$CUBRID_DATABASES"; "$CUBRID/bin/cubrid_rel" | grep -m1 CUBRID'
case "$sh_" in
  */csh|*/tcsh) e=$("$sh_" -c "$q" </dev/null 2>/dev/null) ;;
  *) e=$(bash -lc "$q" </dev/null 2>/dev/null) ;;
esac
printf '%s\n' "$e"
c=$(printf '%s\n' "$e" | sed -n 's/^CUBRID=//p' | head -1)
f="$c/share/cms/ha_task.sh"
if [ -n "$c" ] && [ -f "$f" ]; then
  rf=$(readlink -f "$f")
  if command -v sha256sum >/dev/null 2>&1; then echo "NODE_SCRIPT_SHA256=$(sha256sum "$rf" | cut -d' ' -f1)"; else echo "NODE_SCRIPT_SHA256=no_tool"; fi
  echo "NODE_SCRIPT_VERSION=$(sed -n 's/^SCRIPT_VERSION=//p' "$rf" | head -1)"
  echo "NODE_UID=$(id -u)"
  o=$(stat -c %u "$rf")
  on=$(getent passwd "$o" | cut -d: -f1)
  g=$(getent passwd "$o" | cut -d: -f4)
  echo "OWNER_GID=$g"
  gm=$(getent group "$g"); grc=$?
  if all=$(getent passwd) && [ -n "$on" ] && { [ $grc -eq 0 ] || [ $grc -eq 2 ]; }; then
    echo "GROUP_KNOWN=yes"
    echo "GROUP_OTHERS=$( { printf '%s\n' "$gm" | cut -d: -f4 | tr ',' '\n' | grep -vx "$on"; printf '%s\n' "$all" | awk -F: -v g="$g" -v o="$o" '$4 == g && $3 != o { print $1 }'; } | sed '/^$/d' | sort -u | tr '\n' ' ')"
  else
    echo "GROUP_KNOWN=no"
  fi
  for p in "$rf" "$f"; do
    while :; do
      echo "PERM=$(stat -L -c '%u %g %a' "$p") $p"
      [ "$p" = / ] && break
      p=$(dirname "$p")
    done
  done
elif [ -n "$c" ]; then
  echo "NODE_SCRIPT_SHA256=missing"
fi
echo "CHECK_DONE=yes"
)SH";

  /* after the login: the node's name, CUBRID and node script, through the ControlMaster. Fills *kv. */
  void check_node (const ssh_tools &t, const string &cfg, node_result *r, std::map<string, string> *kv,
		   const string &local_version, double limit_sec)
  {
    vector<string> argv = { t.ssh };
    vector<string> opts = node_opts (cfg, *r, true);
    argv.insert (argv.end (), opts.begin (), opts.end ());
    argv.insert (argv.end (), { "-T", target (*r), "/bin/sh" });
    string in = NODE_QUERY, out, err;
    vector<string> env = ssh_env ({ });
    int rc = run_cmd (argv, &env, &in, &out, &err, limit_sec);
    *kv = key_values (out);
    string rel, bad_perm;
    for (const string &l : split (out, '\n'))
      {
	if (l.compare (0, 7, "CUBRID ") == 0 && rel.empty ())
	  {
	    rel = l;
	  }
	if (l.compare (0, 5, "PERM=") == 0 && bad_perm.empty ())
	  {
	    /*
	     * PERM=<uid> <gid> <octal mode> <path>: the same rule as for this server's scripts (unsafe_reason):
	     * the node's account or root, no write for others, group write only for the primary group of the
	     * script's owner when that group has no other user (OWNER_GID, GROUP_OTHERS; GROUP_KNOWN=no: the node
	     * could not list its accounts or read the group, so nothing is assumed; getent's status 2 only says
	     * that the group has no entry, i.e. no listed member). The lines cover the folders above the real
	     * file and above the path as it is written (where a link sits).
	     */
	    std::istringstream ps (l.substr (5));
	    string uid, gid, mode, path;
	    ps >> uid >> gid >> mode;
	    std::getline (ps, path);
	    path = trim (path);
	    long m = strtol (mode.c_str (), NULL, 8);
	    string others = trim ((*kv)["GROUP_OTHERS"]);
	    if (mode.empty () || (uid != (*kv)["NODE_UID"] && uid != "0"))
	      {
		bad_perm = path + " is owned by another account (uid " + uid + "); it has to belong to " + r->user + " or to root";
	      }
	    else if ((m & 002) != 0)
	      {
		bad_perm = path + " is writable by everyone (mode " + mode + "); run on the node: chmod o-w " + path;
	      }
	    else if ((m & 020) != 0 && ((*kv)["OWNER_GID"].empty () || gid != (*kv)["OWNER_GID"]))
	      {
		bad_perm = path + " is writable by its group (mode " + mode + ", gid " + gid
			   + "), which is not the primary group of the script's owner; run on the node: chmod g-w " + path;
	      }
	    else if ((m & 020) != 0 && (*kv)["GROUP_KNOWN"] != "yes")
	      {
		bad_perm = path + " is writable by its group (mode " + mode + "), and whether the group has other users cannot be"
			   " checked (getent failed on the node); run on the node: chmod g-w " + path;
	      }
	    else if ((m & 020) != 0 && !others.empty ())
	      {
		bad_perm = path + " is writable by its group (mode " + mode + "), and the group has other users (" + others
			   + "); run on the node: chmod g-w " + path;
	      }
	  }
      }
    (*kv)["CUBRID_REL"] = rel;
    (*kv)["VERSION"] = version_in (rel);
    string local_script;
    read_file (script_path (), &local_script);
    if ((*kv)["CHECK_DONE"] != "yes")
      {
	if (rc == 255 || rc == -2)
	  {
	    set_error (r, "ssh_failed", rc == -2 ? "the node did not answer in time" : last_line (err));
	  }
	else
	  {
	    set_error (r, "remote_shell_failed", "cannot run commands as " + r->user + " (" + last_line (out + "\n" + err) + ")");
	  }
      }
    else if ((*kv)["CUBRID"].empty () || rel.empty ())
      {
	set_error (r, "cubrid_not_found", "CUBRID was not found for " + r->user);
      }
    else if ((*kv)["VERSION"] != local_version)
      {
	set_error (r, "version_mismatch", "CUBRID " + (*kv)["VERSION"] + ", this server " + local_version);
      }
    else if ((*kv)["NODE_SCRIPT_SHA256"] == "missing")
      {
	set_error (r, "node_script_missing", (*kv)["CUBRID"] + "/share/cms/ha_task.sh is missing");
      }
    else if ((*kv)["NODE_SCRIPT_SHA256"] == "no_tool")
      {
	/* the node script cannot be checked: not taken as changed */
	set_error (r, "node_tool_missing", "sha256sum (coreutils) is not installed on the node: the node script cannot be checked");
      }
    else if ((*kv)["NODE_SCRIPT_SHA256"] != HA_TASK_SHA256)
      {
	/* both read the same way (quotes and blanks around the value do not count) */
	string theirs = script_version_in ("SCRIPT_VERSION=" + (*kv)["NODE_SCRIPT_VERSION"]), ours = script_version_in (local_script);
	/* an older package's file has no version line */
	theirs = theirs.empty () ? "unknown" : theirs;
	ours = ours.empty () ? "unknown" : ours;
	if (theirs != ours)
	  {
	    set_error (r, "node_script_version_mismatch", "ha_task.sh is version " + theirs + ", this server has " + ours);
	  }
	else
	  {
	    set_error (r, "node_script_tampered", (*kv)["CUBRID"] + "/share/cms/ha_task.sh is not the package's file");
	  }
      }
    else if (!bad_perm.empty ())
      {
	set_error (r, "node_script_unsafe", bad_perm);
      }
  }
}

/* ---------------------------------------------------------------- tasks */

/*
 * ha_check_ssh: host key first (no password), then the login with the confirmed key.
 * request: host, ssh_port, os_user, hostkey_sha256 (after the first call), os_password (with the key),
 *	    ip (optional: log in to this IPv4 address; host stays the node's name)
 * response: result ("ok", "hostkey_unknown" or an error code), message, action (what the user can do),
 *	     hostkey_type, hostkey_sha256, hostkeys[], and after a login what the node has (remote_*)
 */
static int
ha_check_ssh (Json::Value &request, Json::Value &response)
{
  string pw;
  if (request["os_password"].isString ())
    {
      pw = request["os_password"].asString ();
      request["os_password"] = "";
    }
  string host = req_str (request, "host"), port = req_str (request, "ssh_port", "22"), user = req_str (request, "os_user");
  string fp = req_str (request, "hostkey_sha256"), ip = req_str (request, "ip");
  if (!valid_name (host) || !valid_port (port) || !valid_name (user) || (!fp.empty () && !valid_fp (fp))
      || (!ip.empty () && !valid_ipv4 (ip)) || pw.find ('\n') != string::npos)
    {
      wipe (pw);
      return fail_resp (response, "invalid host, ssh_port, os_user or hostkey_sha256");
    }
  if (!valid_path (cubrid_dir ()))
    {
      wipe (pw);
      return fail_resp (response, "CUBRID is not set for the manager, or its path has characters this feature does not support");
    }
  port = plain_port (port);
  sweep_control_dirs ();
  ssh_tools t;
  node_result r;
  std::map<string, string> kv;
  string missing, why, local_version;
  r.host = host;
  r.ip = ip;
  r.port = port;
  r.user = user;
  r.code = "ok";
  string dir = jobs_root () + "/check." + random_hex (6), ctl_dir;
  string cfg = dir + "/ssh_config";
  long long deadline = now_ms () + 55000;
  if (!find_ssh_tools (&t, &missing))
    {
      r.code = "local_ssh_missing";
      r.message = "this server has no " + missing;
    }
  else if (!mkdir_p (jobs_root ()) || mkdir (dir.c_str (), 0700) != 0 || !write_file (cfg, common_ssh_config (), 0600))
    {
      r.code = "job_dir_unwritable";
      r.message = "cannot create " + dir + ": " + strerror (errno);
    }
  vector<string> allowed;
  if (r.code == "ok" && !allowed_hostkey_algs (t, cfg, &allowed, &why))
    {
      r.code = "ssh_failed";
      r.message = "this server's ssh settings cannot be read: " + why;
    }
  if (r.code == "ok")
    {
      scan_node (t, allowed, fp, dir + "/known_hosts", &r, deadline);
    }
  if (r.code == "ok" && pw.empty ())
    {
      r.code = "error";
      r.message = "a password is needed once the host key is confirmed";
    }
  if (r.code == "ok")
    {
      string sc = check_script (script_path (), HA_TASK_SHA256, NULL, &why);
      if (!sc.empty ())
	{
	  r.code = sc;
	  r.message = why;
	}
    }
  if (r.code == "ok")
    {
      ctl_dir = make_control_dir (dir);
      r.ctl = ctl_dir + "/0";
      r.log = dir + "/login.log";
      if (ctl_dir.empty ())
	{
	  set_error (&r, "ssh_failed", "cannot create a folder under " + cubrid_dir () + "/tmp");
	}
      else if (!control_path_fits (r.ctl))
	{
	  set_error (&r, "controlpath_too_long", r.ctl + " is too long for a socket");
	}
    }
  if (r.code == "ok")
    {
      probe_auth (t, cfg, &r, deadline);
    }
  if (r.code == "ok")
    {
      master_login (t, cfg, dir, &r, pw, deadline);
    }
  wipe (pw);
  if (r.code == "ok")
    {
      local_version = quick_version ();
      double left = (double) (deadline - now_ms ()) / 1000;
      check_node (t, cfg, &r, &kv, local_version, left > 15 ? 15 : left < 1 ? 1 : left);
    }
  if (!ctl_dir.empty ())
    {
      remove_control_dir (t, ctl_dir);
    }
  remove_job_dir (dir);
  LOG_INFO ("ha_check_ssh: %s port %s user %s: %s %s", host.c_str (), port.c_str (), user.c_str (), r.code.c_str (),
	    r.message.c_str ());
  response["result"] = r.code;
  response["message"] = r.code == "ok" ? "" : r.message;
  response["action"] = action_of (r.code);
  response["hostkey_type"] = r.key.type;
  response["hostkey_sha256"] = r.key.fp;
  Json::Value keys (Json::arrayValue);
  for (const host_key &k : r.keys)
    {
      Json::Value e;
      e["type"] = k.type;
      e["sha256"] = k.fp;
      keys.append (e);
    }
  response["hostkeys"] = keys;
  response["auth_method"] = r.auth;
  response["remote_hostname"] = kv["HOSTNAME"];
  response["remote_login_shell"] = kv["LOGIN_SHELL"];
  response["remote_cubrid"] = kv["CUBRID"];
  response["remote_cubrid_databases"] = kv["CUBRID_DATABASES"];
  response["remote_cubrid_rel"] = kv["CUBRID_REL"];
  response["remote_version"] = kv["VERSION"];
  response["local_version"] = local_version.empty () ? quick_version () : local_version;
  return build_server_header (response, ERR_NO_ERROR, "none");
}

/*
 * ha_task plan | run (job=add_nodes or restart) | rollback | cleanup:
 * job=restart: existing_nodes[] (every other node of this server's HA lists), confirm_full_restart (run), auto_rollback,
 *	     repl_verify_sec, clear_stale_locks, take_over_lost_owner; the keys of node adding are refused (usage)
 * plan/run: new_nodes[], existing_nodes[], db_names, confirm_master_restart, confirm_other_db_restart, master_host,
 *	     repl_log_home, backup_path, remote_backup_path, ha_group, ha_port_id, rollback_convert, start_ha,
 *	     confirm_full_restart / restart_later (yes), service_heartbeat (yes|no),
 *	     repl_verify_sec (30..99999), auto_rollback (yes|no, default no),
 *	     confirm_old_records_removal (yes: remove what an earlier node of a name being added left, the plan's
 *	     old_records) with dba_passwords[] ({db, password}, run only: the databases of the plan's
 *	     dba_password_needed; given to the script once through a pipe, never in its arguments or a file)
 * rollback/cleanup: uuid of the earlier job + the nodes' passwords (new_nodes / existing_nodes as before)
 * A node that cannot be logged in to fails the request itself: error (code), message, error_action and
 * node_checks[] (node, code, message, action) come with the failure, and no job is started.
 */
static int ha_job (Json::Value &request, Json::Value &response, const string &job);
static int ha_jobs (Json::Value &response);
static int ha_force_unlock (Json::Value &request, Json::Value &response);
static int ha_status (Json::Value &request, Json::Value &response);
static int ha_cancel (Json::Value &request, Json::Value &response);

/*
 * ha_task: the one task of HA jobs, by action:
 *   check_ssh                    a node's host key and login (ha_check_ssh above)
 *   plan, run                    job=add_nodes|restart (required)
 *   status, cancel, rollback, cleanup, force_unlock
 *                                uuid: the job is the one written in its folder (no job key)
 *   jobs                         this host's jobs and locks
 */
int
ext_ha_task (Json::Value &request, Json::Value &response)
{
  string action = req_str (request, "action");
  if (action == "check_ssh")
    {
      return ha_check_ssh (request, response);
    }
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
  if (action == "force_unlock")
    {
      return ha_force_unlock (request, response);
    }
  if (action == "plan" || action == "run")
    {
      string job = req_str (request, "job");
      if (job != "add_nodes" && job != "restart")
	{
	  response["error"] = "usage";
	  return fail_resp (response, "invalid or missing job (add_nodes or restart)");
	}
      /* D21: the wait for the old master has no time limit (a cancel ends it): its old limit is refused, not ignored */
      if (request.isMember ("master_active_idle_sec"))
	{
	  const Json::Value &v = request["master_active_idle_sec"];
	  if (!v.isNull () && !(v.isString () && v.asString ().empty ()))
	    {
	      response["error"] = "usage";
	      return fail_resp (response, "invalid master_active_idle_sec (removed: the wait for the old master has no time limit, a cancel ends it)");
	    }
	}
      if (job == "restart")
	{
	  /* the restart of a running group takes its nodes from this server's HA lists and changes no file: the keys
	     of node adding are refused, not ignored. An empty value counts as not given; keys this task does not know
	     are ignored as for every task */
	  const char *not_for_restart[] = { "new_nodes", "master_host", "db_names", "db_name",
	    "plan_uuid", "changed_keys", "restart_later", "confirm_node_restart", "confirm_master_restart",
	    "confirm_other_db_restart", "confirm_new_node_db_restart", "confirm_old_records_removal", "dba_passwords",
	    "db_accounts", "name_resolution", "hosts_entries", "start_ha", "service_heartbeat", "transfer_limit_mb_per_sec",
	    "repl_log_home", "backup_path", "remote_backup_path", "ha_group", "ha_port_id", "rollback_convert"
	  };
	  for (const char *k : not_for_restart)
	    {
	      if (!request.isMember (k))
		{
		  continue;	/* request[k] on a missing key would add it (as null) */
		}
	      const Json::Value &v = request[k];
	      if (!v.isNull () && !(v.isArray () && v.empty ()) && !(v.isString () && v.asString ().empty ()))
		{
		  response["error"] = "usage";
		  return fail_resp (response, string ("invalid ") + k + " (not used by job restart)");
		}
	    }
	}
      return ha_job (request, response, job);
    }
  if (action == "rollback" || action == "cleanup")
    {
      return ha_job (request, response, "");
    }
  response["error"] = "usage";
  return fail_resp (response, "invalid action (check_ssh, plan, run, status, jobs, cancel, rollback, cleanup or force_unlock)");
}

/*
 * The general HA and database tasks (ha_start, ha_stop, startdb, saving cubrid.conf, ...) ask this before they run.
 * Refused while (a) this host's job lock is held (the same test the jobs use; a job that runs here, or stopped holding
 * the lock), or (b) this node's HA group lock has a line: a job of the group, run from this or another host. A node
 * cannot ask another host for its job's state, so a line an ended job left behind refuses too; ignore_uuid (the
 * caller asked that job's host and it holds nothing) passes that one line only, never (a).
 */
bool
ha_job_lock_refuses (const string &ignore_uuid, ha_job_lock_info *info)
{
  string root = jobs_root (), ll, gl, why;
  read_file (root + "/lock", &ll);
  if (lock_in_use (ll, "", &why))
    {
      std::istringstream in (ll);
      string w, u, a, lt;
      in >> w >> u >> a >> lt;
      std::map<string, string> job = valid_uuid (u) ? key_values (state_of (root + "/" + u, "job"))
	: std::map<string, string> ();
      char h[256] = "";
      gethostname (h, sizeof (h) - 1);
      info->owner = u;
      info->host = h;
      info->task = "ha_task";
      info->job = w == "starting" ? lt : job["job"];
      info->since = w == "starting" ? a : job["started_at"];
      info->local = true;
      info->why = why;
      return true;
    }
  read_file (root + "/group_lock", &gl);
  std::istringstream gs (gl);
  string gh, gu, gt, ge;
  gs >> gh >> gu >> gt >> ge;
  if (gu.empty () || gu == ignore_uuid)
    {
      return false;
    }
  info->owner = gu;
  info->host = gh;
  info->task = "ha_task";
  info->job = gt;
  info->since = ge;
  info->local = false;
  info->why = "this node's HA group lock has a line of job " + gu + " (ha_task " + gt + ", run from " + gh + ")";
  return true;
}

string
ha_job_lock_note (const ha_job_lock_info &info)
{
  string n = "refused: an HA job holds the HA group lock: " + info.why + ". Wait until that job ends, or roll it back if "
	     "it stopped without finishing. ";
  if (info.local)
    {
      return n + "If the job cannot be rolled back, remove its lock first with force_unlock (ha_task "
	     "action=force_unlock uuid=" + info.owner + " confirm=yes on this host, or Force unlock in the web manager); "
	     "then start HA and try again.";
    }
  return n + "If that job has ended and only its line is left on this node, remove the line with force_unlock of that "
	 "job on this node (ha_task action=force_unlock uuid=" + info.owner + " confirm=yes, or Force unlock in the "
	 "web manager), or empty $CUBRID/tmp/ha_add_nodes/group_lock here after making sure that job no longer runs; "
	 "then try again.";
}

/* the first line of a lock file, cleared under flock when its second word is uuid; true when it was */
static bool
clear_lock_line (const string &path, const string &uuid)
{
  int fd = open (path.c_str (), O_RDWR | O_CLOEXEC);
  if (fd < 0)
    {
      return false;
    }
  flock (fd, LOCK_EX);
  string content, w, u;
  read_file (path, &content);
  std::istringstream in (content);
  in >> w >> u;
  bool ours = u == uuid;
  if (ours)
    {
      ftruncate (fd, 0);
    }
  flock (fd, LOCK_UN);
  close (fd);
  return ours;
}

/*
 * action=force_unlock (both tasks; uuid, confirm=yes): the way out when a job keeps the HA lock and its rollback
 * cannot finish. It comes before HA is started by hand: while the lock is held the general HA tasks are refused
 * (ha_job_lock_refuses ()). Refused while the job's script runs. This host's lock line
 * of the job and its HA group lock line here are removed, and the job is marked force_unlocked (it holds nothing any
 * more; nothing of it is undone). No node is logged in to, so it works with a node down: the job's group lock lines
 * on the other nodes stay, and the next job of the group finds them, asks this host for the job's state
 * (force_unlocked, not held) and lists them as stale (stale_locks; confirm clear_stale_locks takes them over).
 */
static int
ha_force_unlock (Json::Value &request, Json::Value &response)
{
  string uuid = req_str (request, "uuid");
  if (!valid_uuid (uuid))
    {
      return fail_resp (response, "invalid uuid");
    }
  string root = jobs_root (), dir = root + "/" + uuid, data = state_of (dir, "job");
  if (data.empty ())
    {
      /* another node of the job (it ran from elsewhere): only this node's HA group lock line of it, which refuses
         the general HA tasks here (ha_job_lock_refuses ()) */
      string gl, gh, gu;
      read_file (root + "/group_lock", &gl);
      std::istringstream gs (gl);
      gs >> gh >> gu;
      if (gu != uuid)
	{
	  response["error"] = "no_such_job";
	  return fail_resp (response, "no such job: " + uuid);
	}
      if (req_str (request, "confirm") != "yes")
	{
	  response["error"] = "confirm_required";
	  response["lock_host"] = gh;
	  return fail_resp (response, "this node only has the HA group lock line of job " + uuid + " (run from " + gh
			    + "): make sure that job ended there and holds nothing (its status), then give confirm=yes");
	}
      bool glock = clear_lock_line (root + "/group_lock", uuid);
      response["uuid"] = uuid;
      response["job_status"] = "group_lock_line_removed";
      response["lock_host"] = gh;
      response["lock_removed"] = false;
      response["group_lock_removed"] = glock;
      return build_server_header (response, ERR_NO_ERROR, "none");
    }
  std::map<string, string> job = key_values (data);
  if (!job["pid_start"].empty () && proc_start ((pid_t) atoi (job["pid"].c_str ())) == job["pid_start"])
    {
      response["error"] = "job_running";
      return fail_resp (response, "the job is still running: " + uuid + " (cancel it and wait for its end first)");
    }
  /* row 389: a job that holds no HA lock here (a finished one) is not changed: there is nothing to remove */
  {
    string lc, gc, w1, u1, w2, u2;
    read_file (root + "/lock", &lc);
    read_file (root + "/group_lock", &gc);
    std::istringstream l1 (lc), l2 (gc);
    l1 >> w1 >> u1;
    l2 >> w2 >> u2;
    if (u1 != uuid && u2 != uuid && job["lock_held"] != "yes")
      {
	response["error"] = "not_held";
	return fail_resp (response, "job " + uuid + " holds no HA lock on this host (status " + job["status"]
			  + "): there is nothing to remove");
      }
  }
  /* M17: a rollback or cleanup of this job that is starting (its reservation line, under a minute old) */
  {
    string lc, w, lu, la;
    read_file (root + "/lock", &lc);
    std::istringstream ls (lc);
    ls >> w >> lu >> la;
    if (w == "starting" && lu == uuid && time (NULL) - atol (la.c_str ()) < 60)
      {
	response["error"] = "job_running";
	return fail_resp (response, "a rollback or cleanup of this job is starting: " + uuid + " (wait for it)");
      }
  }
  if (req_str (request, "confirm") != "yes")
    {
      response["error"] = "confirm_required";
      return fail_resp (response, "force_unlock lets other HA jobs start although this job may have left changes: "
			"check HA on every node by hand first, then give confirm=yes");
    }
  bool lock = clear_lock_line (root + "/lock", uuid), glock = clear_lock_line (root + "/group_lock", uuid);
  string prev = job["status"], out;
  std::istringstream in (data);
  string line;
  while (std::getline (in, line))
    {
      string k = line.substr (0, line.find ('='));
      if (k != "status" && k != "lock_held" && k != "group_down" && k != "phase" && k != "error_action")
	{
	  out += line + "\n";
	}
    }
  out += "status=force_unlocked\nphase=done\nlock_held=no\ngroup_down=no\nforce_unlocked_from=" + prev
    + "\nforce_unlocked_at=" + std::to_string ((long) time (NULL))
    + "\nerror_action=The HA lock of this job was removed by force_unlock; nothing of the job was undone by it. "
    "Its HA group lock lines on the other nodes ($CUBRID/tmp/ha_add_nodes/group_lock there) are taken over by the "
    "next job with confirm clear_stale_locks, or removed with force_unlock of this job on each of those nodes. Start HA "
    "by hand now where it should run\n";
  if (!write_file (dir + "/job", out, 0600))
    {
      return fail_resp (response, string ("cannot write the job file: ") + strerror (errno));
    }
  response["uuid"] = uuid;
  response["job_status"] = "force_unlocked";
  response["previous_status"] = prev;
  response["lock_removed"] = lock;
  response["group_lock_removed"] = glock;
  return build_server_header (response, ERR_NO_ERROR, "none");
}

/*
 * action=jobs (both tasks): the jobs of this host's manager that hold the HA lock (running, interrupted,
 * rollback_blocked, stopped with changes not undone or with the HA group stopped), so the screen can open one again
 * and roll it back; plus the HA group lock line on this host (a job of this or another node's manager) and the local
 * lock line.
 */
static int
ha_jobs (Json::Value &response)
{
  Json::Value list (Json::arrayValue);
  string root = jobs_root ();
  DIR *dp = opendir (root.c_str ());
  if (dp == NULL && errno != ENOENT)
    {
      /* not an empty list: the jobs (and the locks they hold) cannot be seen */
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
	  /* a job that cannot be read may hold the lock: not an empty list */
	  closedir (dp);
	  return fail_resp (response, jwhy);
	}
      std::map<string, string> job = key_values (jtext);
      string st = job["status"];
      if (st.empty ())
	{
	  continue;	/* a folder whose script has not written its first state yet (or no job folder) */
	}
      bool alive = proc_start ((pid_t) atoi (job["pid"].c_str ())) == job["pid_start"] && !job["pid_start"].empty ();
      if (st == "running" && !alive)
	{
	  st = ended_as (job);
	  /* marked as status marks it (same condition): the list shows the same message and end */
	  if (st == "interrupted" && proc_start ((pid_t) atoi (job["pid"].c_str ())) != job["pid_start"])
	    {
	      mark_interrupted (root + "/" + u, job);
	    }
	}
      bool holds = alive || job["lock_held"] == "yes" || st == "rollback_blocked"
	|| (st == "interrupted" && job["action"] != "plan" && job["action"] != "cleanup");
      if (!holds)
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
  string gl, ll, lwhy;
  if (!read_state (root + "/group_lock", &gl, &lwhy) || !read_state (root + "/lock", &ll, &lwhy))
    {
      return fail_resp (response, lwhy);
    }
  std::istringstream gs (gl);
  string gh, gu, gt, ge;
  gs >> gh >> gu >> gt >> ge;
  Json::Value g;
  if (!gu.empty ())
    {
      g["host"] = gh;
      g["uuid"] = gu;
      g["task"] = "ha_task";
      g["job"] = gt;
      g["since"] = atoi (ge.c_str ());
    }
  response["group_lock"] = g;
  response["lock"] = trim (ll);
  return build_server_header (response, ERR_NO_ERROR, "none");
}

static int
ha_job (Json::Value &request, Json::Value &response, const string &job_in)
{
  string action = req_str (request, "action");
  string job_kind = job_in;	/* add_nodes | restart; a rollback or cleanup takes the one of its job (below) */
  vector<node_in> news, olds;
  string bad, why;
  int script_fd = -1;
  string lock_prev;
  bool ok_new = read_nodes (request, "new_nodes", true, &news, &bad);
  bool ok_old = ok_new && read_nodes (request, "existing_nodes", false, &olds, &bad);
  vector<node_in> all;
  all.reserve (news.size () + olds.size ());	/* no growth while passwords are in it */
  all.insert (all.end (), news.begin (), news.end ());
  all.insert (all.end (), olds.begin (), olds.end ());
  auto give_up = [&] (const string &note)
  {
    wipe_nodes (news);
    wipe_nodes (olds);
    wipe_nodes (all);
    close_fd (&script_fd);
    return fail_resp (response, note);
  };
  /* a failure with a code: what the screen shows per cause */
  auto give_up_code = [&] (const string &code, const string &message)
  {
    response["error"] = code;
    response["message"] = message;
    response["error_action"] = action_of (code);
    return give_up (message);
  };
  if (!ok_new || !ok_old)
    {
      return give_up ("invalid or missing " + bad);
    }
  if (action != "plan" && action != "run" && action != "rollback" && action != "cleanup")
    {
      return give_up ("invalid action (plan, run, rollback or cleanup)");
    }
  /* rows 25, 29, 39: a yes/no key with any other value is refused, not taken as "no" (or as its default) */
  {
    const char *yes_no[] = { "confirm_master_restart", "confirm_other_db_restart",
      "confirm_new_node_db_restart", "confirm_full_restart", "restart_later", "confirm_old_records_removal",
      "clear_stale_locks", "take_over_lost_owner", "rollback_convert", "start_ha", "overwrite_changed",
      "confirm_abandon_unchecked"
    };
    for (const char *k : yes_no)
      {
	if (request.isMember (k))
	  {
	    string v = request[k].isString () ? request[k].asString () : string ("?");
	    if (v != "yes" && v != "no")
	      {
		return give_up (string ("invalid ") + k + " (yes or no)");
	      }
	  }
      }
  }
  if (!valid_path (cubrid_dir ()))
    {
      return give_up ("CUBRID is not set for the manager, or its path has characters this feature does not support");
    }
  /* the script of this build only; ha_task.sh stays open and is run through this descriptor (C4), so what
     was checked is what runs (the watch and the job; the node calls and askpass run the installed file, checked
     here and on each node) */
  string sc = check_script (script_path (), HA_TASK_SHA256, &script_fd, &why);
  if (!sc.empty ())
    {
      return give_up_code (sc, why);
    }
  /* U15: the job keeps its state, log and copies under $CUBRID/tmp/ha_add_nodes; with that disk (nearly) full its
     state would stop changing and a finished job would look interrupted. Refused before anything starts */
  {
    struct statvfs vs;
    mkdir_p (jobs_root ());
    if (statvfs (jobs_root ().c_str (), &vs) == 0)
      {
	unsigned long long room = (unsigned long long) vs.f_bavail * vs.f_frsize;
	if (room < JOB_DIR_MIN_ROOM)
	  {
	    return give_up_code ("job_dir_no_room", "only " + std::to_string (room / 1048576) + " MB free under "
				 + jobs_root () + " (at least " + std::to_string (JOB_DIR_MIN_ROOM / 1048576)
				 + " MB needed for the job's state and log)");
	  }
      }
  }
  for (size_t i = 0; i < all.size (); i++)
    {
      for (size_t k = i + 1; k < all.size (); k++)
	{
	  if (all[i].host == all[k].host)
	    {
	      return give_up ("invalid " + all[i].host + " (listed twice)");
	    }
	}
    }

  string uuid, dir, old_pid;
  vector<string> args;
  if (action == "plan" || action == "run")
    {
      if (job_kind == "add_nodes" && news.empty ())
	{
	  return give_up ("invalid or missing new_nodes (at least one)");
	}
      if (job_kind == "restart")
	{
	  if (olds.empty ())
	    {
	      return give_up ("invalid or missing existing_nodes (the other nodes of the HA group)");
	    }
	  args.insert (args.end (), { "--mode", "restart" });
	}
      uuid = new_uuid ();
      dir = jobs_root () + "/" + uuid;
      string mh = req_str (request, "master_host");
      if (!mh.empty ())
	{
	  if (!valid_name (mh))
	    {
	      return give_up ("invalid master_host");
	    }
	  args.insert (args.end (), { "--master-host", mh });
	}
      vector<string> dbs;
      const Json::Value &d = request["db_names"];
      if (d.isArray ())
	{
	  for (Json::UInt i = 0; i < d.size (); i++)
	    {
	      dbs.push_back (d[i].isString () ? d[i].asString () : "");
	    }
	}
      else if (d.isString ())
	{
	  for (const string &x : split (d.asString (), ','))
	    {
	      if (!trim (x).empty ())
		{
		  dbs.push_back (trim (x));
		}
	    }
	}
      for (const string &x : dbs)
	{
	  if (!valid_name (x))
	    {
	      return give_up ("invalid db_names");
	    }
	  args.insert (args.end (), { "--db", x });
	}
      if (!request["db_name"].isNull ())
	{
	  return give_up ("invalid db_name (not used: pass db_names)");
	}
      if (req_str (request, "confirm_master_restart") == "yes")
	{
	  args.push_back ("--confirm-master-restart");
	}
      if (req_str (request, "confirm_other_db_restart") == "yes")
	{
	  args.push_back ("--confirm-other-db-restart");
	}
      if (req_str (request, "confirm_new_node_db_restart") == "yes")
	{
	  args.push_back ("--confirm-new-node-db-restart");
	}
      /* adding to a running HA group with new host names: restart every node now (confirmed) or later */
      if (req_str (request, "confirm_full_restart") == "yes")
	{
	  args.push_back ("--confirm-full-restart");
	}
      if (req_str (request, "restart_later") == "yes")
	{
	  args.push_back ("--restart-later");
	}
      if (req_str (request, "confirm_old_records_removal") == "yes")
	{
	  args.push_back ("--confirm-old-records-removal");
	}
      string rvs = req_str (request, "repl_verify_sec");
      if (!rvs.empty ())
	{
	  if (rvs.size () > 5 || rvs.find_first_not_of ("0123456789") != string::npos || std::stoi (rvs) < 30)
	    {
	      return give_up ("invalid repl_verify_sec (30 or more seconds)");
	    }
	  args.insert (args.end (), { "--repl-verify-sec", rvs });
	}
      string shb = req_str (request, "service_heartbeat", "yes");
      if (shb != "yes" && shb != "no")
	{
	  return give_up ("invalid service_heartbeat (yes or no)");
	}
      args.insert (args.end (), { "--service-heartbeat", shb });
      /* on failure or cancel, undo what the job changed (not after master_start_stalled, nor on top of a command that
         may still run: the plan's auto_rollback says so) */
      /* the HA group lock of ended jobs left on nodes (the plan lists stale_locks): taken over when confirmed */
      /* row 33: a plan takes nothing over, so it is not given there */
      if (action == "run" && req_str (request, "clear_stale_locks") == "yes")
	{
	  args.push_back ("--clear-stale-locks");
	}
      string ar = req_str (request, "auto_rollback", "no");
      if (ar != "yes" && ar != "no")
	{
	  return give_up ("invalid auto_rollback (yes or no)");
	}
      if (ar == "yes")
	{
	  args.push_back ("--auto-rollback");
	}
      for (node_in &n : news)
	{
	  args.insert (args.end (), { "--new", n.role + ":" + n.host + ":" + n.port + ":" + n.user });
	}
      for (node_in &n : olds)
	{
	  args.insert (args.end (), { "--existing", n.host + ":" + n.port + ":" + n.user });
	}
      /* host names: cubrid_hosts (default: the job writes cubrid_hosts.conf on every node) or os_hosts */
      string names = req_str (request, "name_resolution", "cubrid_hosts");
      if (names != "cubrid_hosts" && names != "os_hosts")
	{
	  return give_up ("invalid name_resolution (cubrid_hosts or os_hosts)");
	}
      args.insert (args.end (), { "--name-resolution", names });
      for (const vector<node_in> *v : { &news, &olds })
	{
	  for (const node_in &n : *v)
	    {
	      if (!n.ip.empty ())
		{
		  args.insert (args.end (), { "--node-ip", n.host + "=" + n.ip });
		}
	    }
	}
      /* addresses of other names the nodes look up: [{name, ip}] */
      Json::Value &he = request["hosts_entries"];
      if (!he.isNull () && !he.isArray ())
	{
	  return give_up ("invalid hosts_entries (must be an array)");
	}
      for (Json::UInt i = 0; he.isArray () && i < he.size (); i++)
	{
	  string hn = he[i].isObject () ? req_str (he[i], "name") : "", hi = he[i].isObject () ? req_str (he[i], "ip") : "";
	  if (!valid_name (hn) || !valid_ipv4 (hi))
	    {
	      return give_up ("invalid hosts_entries[" + std::to_string (i) + "]");
	    }
	  args.insert (args.end (), { "--hosts-entry", hn + "=" + hi });
	}
      const char *paths[][2] = { { "repl_log_home", "--repl-log-home" }, { "backup_path", "--backup-path" },
	{ "remote_backup_path", "--remote-backup-path" }
      };
      for (auto &pk : paths)
	{
	  string v = req_str (request, pk[0]);
	  if (v.empty ())
	    {
	      continue;
	    }
	  if (!valid_path (v))
	    {
	      return give_up (string ("invalid ") + pk[0]);
	    }
	  args.insert (args.end (), { pk[1], v });
	}
      /* without ha_port_id the script takes the one of cubrid_ha.conf (a running HA group always does), else 59901 */
      string group = req_str (request, "ha_group", "cubrid"), port_id = req_str (request, "ha_port_id");
      if (!valid_name (group) || (!port_id.empty () && !valid_port (port_id)))
	{
	  return give_up ("invalid ha_group or ha_port_id");
	}
      args.insert (args.end (), { "--ha-group", group });
      if (!port_id.empty ())
	{
	  args.insert (args.end (), { "--ha-port-id", port_id });
	}
      if (req_str (request, "rollback_convert") == "yes")
	{
	  args.push_back ("--rollback-convert");
	}
      if (req_str (request, "start_ha", "yes") == "no")
	{
	  args.push_back ("--no-start-ha");
	}
      /* MB (MiB) per second for each backup sent; 0: no limit. Without it the script's default (16) applies */
      string limit = req_str (request, "transfer_limit_mb_per_sec");
      if (!limit.empty ())
	{
	  if (limit.size () > 5 || limit.find_first_not_of ("0123456789") != string::npos)
	    {
	      return give_up ("invalid transfer_limit_mb_per_sec");
	    }
	  args.insert (args.end (), { "--transfer-limit-mb", limit });
	}
    }
  else
    {
      /* rollback / cleanup act on an earlier job's folder with the arguments it was given */
      uuid = req_str (request, "uuid");
      if (!valid_uuid (uuid))
	{
	  return give_up ("invalid uuid");
	}
      dir = jobs_root () + "/" + uuid;
      string saved;
      if (!read_file (dir + "/args", &saved))
	{
	  response["error"] = "no_such_job";
	  return give_up ("no such job: " + uuid);
	}
      std::map<string, string> job = key_values (state_of (dir, "job"));
      old_pid = job["pid"];
      if (job["status"] == "running" && proc_start ((pid_t) atoi (job["pid"].c_str ())) == job["pid_start"])
	{
	  return give_up ("the job is still running: " + uuid);
	}
      if (job["status"] == "running" && !job["ending"].empty ())
	{
	  settle_ending (dir, job);	/* it had ended: a rollback or cleanup sees that end, not a killed job */
	}
      std::istringstream in (saved);
      string line;
      while (std::getline (in, line))
	{
	  if (!line.empty ())
	    {
	      args.push_back (line);
	    }
	}
      /* the job of that folder: its saved arguments (one per line) have --mode restart for a restart */
      job_kind = "add_nodes";
      for (size_t i = 0; i + 1 < args.size (); i++)
	{
	  if (args[i] == "--mode" && args[i + 1] == "restart")
	    {
	      job_kind = "restart";
	    }
	}
      /* rollback: put back the copies from before the job also over files changed after it (changed_after_job);
	 for this request only, never saved with the job's arguments */
      if (action == "rollback" && req_str (request, "overwrite_changed") == "yes")
	{
	  args.push_back ("--overwrite-changed");
	}
      /* rollback without nodes that are gone for good (confirmed by the user): their undo lines are left, listed as
         abandoned; no login is made to them */
      const Json::Value &ab = request["abandon_nodes"];
      if (!ab.isNull () && (action != "rollback" || !ab.isArray ()))
	{
	  return give_up ("invalid abandon_nodes (an array of node names, with action rollback)");
	}
      for (Json::UInt i = 0; ab.isArray () && i < ab.size (); i++)
	{
	  string h = ab[i].isString () ? ab[i].asString () : "";
	  bool known = false;
	  for (const string &a : args)
	    {
	      /* --new role:host:port:user / --existing host:port:user, saved one per line */
	      vector<string> f = split (a, ':');
	      known = known || (f.size () == 4 && f[1] == h) || (f.size () == 3 && f[0] == h);
	    }
	  if (!valid_name (h) || !known)
	    {
	      return give_up ("invalid abandon_nodes: " + h + " is not a node of job " + uuid);
	    }
	  /* a node that answers on the network is not gone: abandoning it would leave its heartbeat running with the
	     job's settings while the other nodes drop it from their lists. Its ssh port (the one of the job) and this
	     manager's port (the nodes are taken to use the same one) are tried once, 3 s each; a refused connection
	     also means the machine is up. A name that does not resolve here cannot be tried */
	  string addr = h, sport, answered;
	  for (const string &a : args)
	    {
	      vector<string> f = split (a, ':');
	      if (f.size () == 4 && f[1] == h)
		{
		  sport = f[2];
		}
	      else if (f.size () == 3 && f[0] == h)
		{
		  sport = f[1];
		}
	    }
	  for (const vector<node_in> *v : { &news, &olds, &all })
	    {
	      for (const node_in &n : *v)
		{
		  if (n.host == h && !n.ip.empty ())
		    {
		      addr = n.ip;
		    }
		}
	    }
	  bool unresolved = false;
	  for (const string &port : { sport, std::to_string (sco.iCMS_port) })
	    {
	      struct addrinfo hints, *ai = NULL;
	      memset (&hints, 0, sizeof (hints));
	      hints.ai_socktype = SOCK_STREAM;
	      if (!valid_port (port))
		{
		  continue;
		}
	      if (getaddrinfo (addr.c_str (), port.c_str (), &hints, &ai) != 0 || ai == NULL)
		{
		  unresolved = true;
		  continue;
		}
	      int r = tcp_probe (ai, 3000);
	      freeaddrinfo (ai);
	      if (r != 2)
		{
		  answered += (answered.empty () ? "" : ", ") + string ("port ") + port
			      + (r == 0 ? " accepts connections" : " refuses connections");
		}
	    }
	  /* row 315 (M48): a name that does not resolve here was not tried at all: only on the user's word */
	  if (answered.empty () && unresolved && req_str (request, "confirm_abandon_unchecked") != "yes")
	    {
	      return give_up_code ("abandon_node_unchecked", h + " does not resolve on this server, so it could not be tried "
				   "on the network; if it is gone for good, give confirm_abandon_unchecked=yes");
	    }
	  if (!answered.empty ())
	    {
	      return give_up_code ("abandon_node_alive", h + " answers on the network (" + addr + ": " + answered
				   + "), so it is not gone");
	    }
	  args.insert (args.end (), { "--abandon-node", h });
	  for (vector<node_in> *v : { &news, &olds, &all })
	    {
	      for (size_t k = 0; k < v->size (); )
		{
		  if ((*v)[k].host == h)
		    {
		      wipe ((*v)[k].pw);
		      v->erase (v->begin () + k);
		    }
		  else
		    {
		      k++;
		    }
		}
	    }
	}
      if (action == "cleanup")
	{
	  if (job["status"] != "success")
	    {
	      return give_up ("only a successful job's kept databases can be removed");
	    }
	  std::istringstream ks (job["kept"]);
	  string k;
	  while (ks >> k)
	    {
	      args.insert (args.end (), { "--keep", k });
	    }
	}
    }

  /* C2 could not use the job folder: the cause and what to do go to the screen like a failed step's */
  auto give_up_job_dir = [&] (const string &what, int os_error)
  {
    Json::Value f;
    f["no"] = 0;
    f["stage"] = "C2";
    f["step"] = "cms_jobdir";
    f["node"] = "";
    f["command"] = what;
    f["cause"] = "job_dir_unwritable";
    f["stderr"] = os_error != 0 ? strerror (os_error) : "";
    f["action"] = action_of ("job_dir_unwritable");
    response["failure"] = f;
    return give_up_code ("job_dir_unwritable", what + (os_error != 0 ? string (": ") + strerror (os_error) : string ("")));
  };
  int lr = lock_reserve (uuid, &why, &lock_prev, job_kind);
  if (lr > 0)
    {
      /* the job that holds this host's lock, so the screen can open it again (and roll it back) */
      string lc, w, lu;
      read_file (jobs_root () + "/lock", &lc);
      std::istringstream ls (lc);
      string le, lt;
      ls >> w >> lu >> le >> lt;
      if (valid_uuid (lu))
	{
	  std::map<string, string> hj = key_values (state_of (jobs_root () + "/" + lu, "job"));
	  string hst = hj["status"];
	  if (hst == "running" && proc_start ((pid_t) atoi (hj["pid"].c_str ())) != hj["pid_start"])
	    {
	      hst = ended_as (hj);
	    }
	  char hn[256] = "";
	  gethostname (hn, sizeof (hn) - 1);
	  Json::Value o;
	  o["host"] = hn;
	  o["uuid"] = lu;
	  /* row 42: a job that is starting has no job file yet: its job is on the lock line (empty when unknown) */
	  o["task"] = "ha_task";
	  o["job"] = w == "starting" ? (lt == "add_nodes" || lt == "restart" ? lt : string ("")) : hj["job"];
	  o["status"] = w == "starting" ? string ("starting") : hst;
	  response["lock_owner"] = o;
	}
      response["error"] = "busy";
      response["error_action"] = action_of ("busy");
      return give_up ("busy: " + why);
    }
  if (lr < 0)
    {
      return give_up_job_dir (why, 0);	/* the lock file of the job folder: why already says which and how */
    }
  if (action == "plan" || action == "run")
    {
      if (mkdir (dir.c_str (), 0700) != 0)
	{
	  int e = errno;
	  lock_release_if (uuid, lock_prev);
	  return give_up_job_dir ("cannot create " + dir, e);
	}
      string saved;
      for (const string &a : args)
	{
	  saved += a + "\n";
	}
      if (!write_file (dir + "/args", saved, 0600))
	{
	  int e = errno;
	  remove_job_dir (dir);
	  lock_release_if (uuid, lock_prev);
	  return give_up_job_dir ("cannot write " + dir + "/args", e);
	}
    }
  /* not kept in the job's arguments: a rollback does not inherit a run's confirmation. The manager's port is the one
     tried on the host of a lock holder that cannot be asked (owner_unreachable) */
  if ((action == "run" || action == "rollback") && req_str (request, "take_over_lost_owner") == "yes")
    {
      args.push_back ("--take-over-lost-owner");
    }
  args.insert (args.end (), { "--cms-port", std::to_string (sco.iCMS_port) });
  sweep_control_dirs ();
  if (action == "plan" && request["db_accounts"].isArray ())
    {
      /* primary key check with the screen's database logins: results only (no password) go to the job folder */
      string lines;
      Json::Value &acc = request["db_accounts"];
      /* the request waits for these checks: all of them stay within 120 seconds (each one within 30), so the answer
	 comes well before the HTTP server closes the connection (6 minutes); the accounts left are not checked */
      time_t pk_end = time (NULL) + 120;
      for (Json::UInt i = 0; i < acc.size (); i++)
	{
	  Json::Value &a = acc[i];
	  if (!a.isObject ())
	    {
	      LOG_WARN ("ha_task: db_accounts[%u] is not an object: not used", (unsigned) i);
	      continue;
	    }
	  lock_touch (uuid);	/* each check can take half a minute */
	  string db = req_str (a, "db"), user = req_str (a, "user"), pw;
	  if (a["password"].isString ())
	    {
	      pw = a["password"].asString ();
	      a["password"] = "";
	    }
	  if (!valid_name (db))
	    {
	      LOG_WARN ("ha_task: db_accounts[%u] has no valid db name: not used", (unsigned) i);
	      wipe (pw);
	      continue;
	    }
	  if (!valid_name (user) || pw.find ('\n') != string::npos)
	    {
	      /* the database row of the plan says why it was not checked */
	      lines += db + "\t" + "failed" + "\t" + (valid_name (user) ? "the password has a line break: not used" : "invalid user name: not used") + "\n";
	      wipe (pw);
	      continue;
	    }
	  long left = (long) (pk_end - time (NULL));
	  if (left < 1)
	    {
	      lines += db + "\t" + "failed" + "\t" + "not checked: the primary key checks of this request took over 120 seconds" + "\n";
	      wipe (pw);
	      continue;
	    }
	  string tables, msg, st = pk_check (db, user, pw, &tables, &msg, left < 30 ? (int) left : 30);
	  lines += db + "\t" + st + "\t" + (st == "failed" ? msg : tables) + "\n";
	}
      if (!write_file (dir + "/pk_check", lines, 0600))
	{
	  int e = errno;
	  remove_job_dir (dir);
	  lock_release_if (uuid, lock_prev);
	  return give_up_job_dir ("cannot write " + dir + "/pk_check", e);
	}
    }
  /* the dba passwords of a run (only to delete what an earlier node of the same name left): "<db> NUL <password> NUL"
     pairs, written once into a pipe that the script reads as its descriptor 5 when it starts. Never in an argument,
     the environment or a file; wiped here in every case */
  struct wiped_string
  {
    string v;
    ~wiped_string ()
    {
      wipe (v);
    }
  } dba_pw;
  if (action == "run" && request["dba_passwords"].isArray ())
    {
      dba_pw.v.reserve (32768);	/* no growth while passwords are in it (the old block is not wiped) */
      Json::Value &acc = request["dba_passwords"];
      for (Json::UInt i = 0; i < acc.size (); i++)
	{
	  Json::Value &a = acc[i];
	  if (!a.isObject ())
	    {
	      continue;
	    }
	  string db = req_str (a, "db"), pw;
	  if (a["password"].isString ())
	    {
	      pw = a["password"].asString ();
	      a["password"] = "";
	    }
	  if (valid_name (db) && pw.find ('\0') == string::npos && dba_pw.v.size () + db.size () + pw.size () < 32768)
	    {
	      dba_pw.v.append (db).push_back ('\0');
	      dba_pw.v.append (pw).push_back ('\0');
	    }
	  wipe (pw);
	}
    }
  bool fresh = action == "plan" || action == "run";
  if (!fresh)
    {
      end_old_masters (dir);	/* of the job's last run, when its watcher did not get to it */
    }
  /* C3: one login per node, the nodes side by side */
  login_set ls;
  string code, message;
  lock_touch (uuid);
  bool in = login_all (dir, all, &ls, &code, &message);
  wipe_nodes (news);
  wipe_nodes (olds);
  wipe_nodes (all);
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
    lock_release_if (uuid, lock_prev);
  };
  if (!in)
    {
      response["node_checks"] = node_checks_json (node_checks_text (ls.nodes));
      undo_start ();
      return give_up_code (code, message);
    }
  if (!lock_touch (uuid))
    {
      undo_start ();
      return give_up ("busy: another job took the lock while this one was logging in to the nodes");
    }
  if (!write_file (dir + "/node_checks", node_checks_text (ls.nodes), 0600))
    {
      /* the status would show no node checks: nothing starts */
      int e = errno;
      undo_start ();
      return give_up_job_dir ("cannot write " + dir + "/node_checks", e);
    }
  /* C4: the job runs as the child of the watch (ha_task.sh --watch), which logs out of every node when the job
     ends. Both run from the descriptor the file was checked through: the watch from 4, the job it starts from 3
     (the same file; 4 is there too so that the dba passwords' pipe stays 5). */
  vector<string> argv = { "/dev/fd/4", "--watch", "--ssh-config", ls.cfg, "--cp-dir", ls.ctl_dir, "--", action, "--job-dir", dir,
    "--ssh-config", ls.cfg, "--node-script-sha256", HA_TASK_SHA256
  };
  argv.insert (argv.end (), args.begin (), args.end ());
  int pw_pipe[2] = { -1, -1 };
  if (!dba_pw.v.empty () && pipe2 (pw_pipe, O_CLOEXEC) == 0)
    {
      /* the whole of it fits in the pipe (under 32 KiB): written and closed before the script starts */
      size_t off = 0;
      while (off < dba_pw.v.size ())
	{
	  ssize_t w = write (pw_pipe[1], dba_pw.v.data () + off, dba_pw.v.size () - off);
	  if (w <= 0)
	    {
	      break;
	    }
	  off += (size_t) w;
	}
      close_fd (&pw_pipe[1]);
      if (off == dba_pw.v.size ())
	{
	  argv.push_back ("--dba-passwords-fd5");
	}
      else
	{
	  close_fd (&pw_pipe[0]);
	}
    }
  wipe (dba_pw.v);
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
    if (!write_file (dir + "/job.tmp.request", out, 0600) || rename ((dir + "/job.tmp.request").c_str (), (dir + "/job").c_str ()) != 0)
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
	  std::map<string, string> now = key_values (state_of (dir, "job"));
	  started = !now["pid"].empty () && now["pid"] != old_pid;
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
      return fail_resp (response, spawned ? "the script ended before it wrote its first state"
			: string ("cannot start ") + script_path () + (exec_error != 0 ? string (": ") + strerror (exec_error) : string ("")));
    }
  LOG_INFO ("ha_task: %s %s job %s started", job_kind.c_str (), action.c_str (), uuid.c_str ());
  response["uuid"] = uuid;
  response["action"] = action;
  response["job"] = job_kind;
  response["job_status"] = "running";
  response["node_checks"] = node_checks_json (node_checks_text (ls.nodes));
  return build_server_header (response, ERR_NO_ERROR, "none");
}

/* status: uuid, offset -> the job, its steps, the plan and the log from offset */
static int
ha_status (Json::Value &request, Json::Value &response)
{
  string uuid = req_str (request, "uuid"), off_s = req_str (request, "offset", "0");
  if (!valid_uuid (uuid) || off_s.empty () || off_s.find_first_not_of ("0123456789") != string::npos)
    {
      return fail_resp (response, "invalid uuid or offset");
    }
  string dir = jobs_root () + "/" + uuid, jobdata;
  if (!read_file (dir + "/job", &jobdata))
    {
      /* the script may not have written its first state yet: as long as its watcher lives, or (before the
	 watcher is on record) while the folder is young */
      struct stat ds;
      if (stat (dir.c_str (), &ds) == 0)
	{
	  std::istringstream ws (state_of (dir, "watch_pid"));
	  string wpid, wstart;
	  ws >> wpid >> wstart;
	  bool alive = wstart.empty () ? time (NULL) - ds.st_mtime < 120 : proc_start ((pid_t) atoi (wpid.c_str ())) == wstart;
	  response["uuid"] = uuid;
	  response["steps"] = Json::Value (Json::arrayValue);
	  response["output"] = "";
	  response["next_offset"] = off_s;
	  if (!alive)
	    {
	      end_old_masters (dir);
	      response["job_status"] = "failure";
	      response["phase"] = "done";
	      response["error"] = "not_started";
	      response["message"] = "the script did not start, or ended before it wrote its first state";
	      response["error_action"] = "Start the job again; if it happens again, see the manager's log on this server.";
	      return build_server_header (response, ERR_NO_ERROR, "none");
	    }
	  response["job_status"] = "running";
	  response["phase"] = "start";
	  return build_server_header (response, ERR_NO_ERROR, "none");
	}
      response["error"] = "no_such_job";
      return fail_resp (response, "no such job: " + uuid);
    }
  std::map<string, string> job = key_values (jobdata);
  string status = job["status"];
  if (status == "running" && proc_start ((pid_t) atoi (job["pid"].c_str ())) != job["pid_start"]
      && !job["ending"].empty ())
    {
      status = job["ending"];	/* it died after deciding its end, before writing it (the locks were let go) */
      settle_ending (dir, job);
    }
  else if (status == "running" && proc_start ((pid_t) atoi (job["pid"].c_str ())) != job["pid_start"])
    {
      status = "interrupted";	/* the script is gone without finishing: `rollback` can undo what it did */
      /* the watcher marks the job file; when it is gone too (killed, a reboot), this does */
      mark_interrupted (dir, job);
    }
  /* the watcher does this when the script ends, unless it died itself. Not while the script still runs: it writes
     its end state before its last calls on the nodes (letting go of the locks) */
  if (status != "running" && (job["pid_start"].empty () || proc_start ((pid_t) atoi (job["pid"].c_str ())) != job["pid_start"]))
    {
      end_finished_masters (dir);
    }
  response["uuid"] = uuid;
  response["action"] = job["action"];
  response["job"] = job["job"];
  response["job_status"] = status;
  response["phase"] = status == "interrupted" ? "done" : job["phase"];
  response["case"] = atoi (job["case"].c_str ());
  response["error"] = job["error"];
  response["message"] = job["message"];
  response["error_action"] = job["error_action"].empty () ? action_of (job["error"]) : job["error_action"];
  response["detail"] = job["detail"];
  if (status == "rollback_blocked")
    {
      /* the command that may still run, and its node: the rollback is tried again after it ended there */
      response["blocked_node"] = job["blocked_node"];
      response["blocked_command"] = job["blocked_command"];
      /* connection_gone (the job cannot log in there again), no_answer, still_running, or check_failed (the check of
         what still runs failed there) */
      response["blocked_reason"] = job["blocked_reason"];
    }
  if (!job["rollback_failed_node"].empty ())
    {
      /* the undo that failed (or the HA check after the rollback), its node and what came back */
      response["rollback_failed_node"] = job["rollback_failed_node"];
      response["rollback_failed_command"] = job["rollback_failed_command"];
      response["rollback_failed_output"] = job["rollback_failed_output"];
    }
  response["started_at"] = atoi (job["started_at"].c_str ());
  response["ended_at"] = atoi (job["ended_at"].c_str ());
  if (!job["downtime_sec"].empty ())
    {
      response["downtime_sec"] = atoi (job["downtime_sec"].c_str ());
    }
  if (!job["full_downtime_sec"].empty ())
    {
      response["full_restart_downtime_sec"] = atoi (job["full_downtime_sec"].c_str ());
    }
  /* D21: what the running job waits for without a time limit (a cancel ends it): master_server, master_active,
     ha_start, start_command or promoted_active, its node and since when, and the boot of the databases there:
     boot_state none|starting|recovering|recovered|registered|unknown (no answer), recovery_percent and
     recovery_phase (REDO|UNDO, only when the server logs its recovery progress) */
  if (status == "running" && !job["waiting_for"].empty ())
    {
      response["waiting_for"] = job["waiting_for"];
      response["waiting_node"] = job["waiting_node"];
      long since = atol (job["waiting_since"].c_str ());
      response["waiting_sec"] = since > 0 && time (NULL) >= since ? (Json::Int) (time (NULL) - since) : 0;
      response["boot_state"] = job["boot_state"];
      if (!job["recovery_percent"].empty ())
	{
	  response["recovery_percent"] = atoi (job["recovery_percent"].c_str ());
	  response["recovery_phase"] = job["recovery_phase"];
	}
    }
  /* D21: a cancelled start leaves what it started booting ("<host>:<program>:<pid>[:<db>]", ";" between them;
     <host>:unknown when its end could not be checked): the next stop of that node ends it */
  response["left_starting"] = job["left_starting"];
  /* D21: a rollback stopped on a cancel (rollback_cancelled; the automatic one: auto_rollback_result): the step it
     stopped before or in and its node, the undo lines left ("<host> <undo> <args>", ";" between them) and what the
     starts it ended left running there (as left_starting) */
  if (!job["rollback_stopped_node"].empty () || !job["rollback_remaining"].empty ())
    {
      response["rollback_stopped_step"] = job["rollback_stopped_step"];
      response["rollback_stopped_node"] = job["rollback_stopped_node"];
      response["rollback_remaining"] = job["rollback_remaining"];
      response["rollback_left_starting"] = job["rollback_left_starting"];
    }
  Json::Value dbs (Json::arrayValue);
  std::istringstream ds (job["db_names"]);
  string x;
  while (ds >> x)
    {
      dbs.append (x);
    }
  response["db_names"] = dbs;
  Json::Value kept (Json::arrayValue);
  std::istringstream ks (job["kept"]);
  while (ks >> x)
    {
      kept.append (x);
    }
  response["kept_db_paths"] = kept;
  Json::Value unrestored (Json::arrayValue);
  for (const string &u : split (job["unrestored"], ';'))
    {
      std::istringstream us (u);
      string node, kind, path;
      us >> node >> kind;
      std::getline (us, path);
      if (!node.empty ())
	{
	  Json::Value e;
	  e["node"] = node;
	  e["kind"] = kind;
	  e["path"] = trim (path);
	  unrestored.append (e);
	}
    }
  response["unrestored"] = unrestored;
  /* a rollback without nodes gone for good: those nodes, and what was left undone on them */
  Json::Value abandoned (Json::arrayValue), abandoned_nodes (Json::arrayValue);
  for (const string &u : split (job["abandoned_actions"], ';'))
    {
      std::istringstream us (u);
      string node, kind, path;
      us >> node >> kind;
      std::getline (us, path);
      if (!node.empty ())
	{
	  Json::Value e;
	  e["node"] = node;
	  e["kind"] = kind;
	  e["path"] = trim (path);
	  abandoned.append (e);
	}
    }
  std::istringstream an (job["abandoned_nodes"]);
  for (string x; an >> x; )
    {
      abandoned_nodes.append (x);
    }
  response["abandoned"] = abandoned;
  response["abandoned_nodes"] = abandoned_nodes;

  /* what the preflight (S3) found, one entry per node and path */
  Json::Value pf (Json::arrayValue);
  std::istringstream ps (state_of (dir, "preflight_failures"));
  string pl;
  while (std::getline (ps, pl))
    {
      vector<string> f = split (pl, '\t');
      if (f.size () >= 4)
	{
	  Json::Value e;
	  e["node"] = f[0];
	  e["path"] = f[1];
	  e["reason"] = f[2];
	  e["detail"] = f[3];
	  pf.append (e);
	}
    }
  response["preflight_failures"] = pf;
  /* nodes whose cub_master still runs on the host names it read at its start (the job wrote new ones) */
  Json::Value rp (Json::arrayValue);
  std::istringstream rps (state_of (dir, "restart_pending"));
  while (std::getline (rps, pl))
    {
      vector<string> f = split (pl, '\t');
      if (f.size () >= 2 && !f[0].empty ())
	{
	  Json::Value e;
	  e["host"] = f[0];
	  Json::Value rs (Json::arrayValue);
	  for (const string &c : split (f[1], ','))
	    {
	      rs.append (c);
	    }
	  e["reasons"] = rs;
	  e["detail"] = f.size () >= 3 ? f[2] : "";
	  rp.append (e);
	}
    }
  response["restart_pending"] = rp;
  /* per node: the login (C3) and what the script found on it (S2) */
  response["node_checks"] = node_checks_json (state_of (dir, "node_checks"));
  /* per new node and database: did it replicate from the master (S19), with the applyinfo values it was judged on */
  Json::Value rc (Json::arrayValue);
  for (const string &rl : split (state_of (dir, "repl_checks"), '\n'))
    {
      vector<string> f = split (rl, '\t');
      if (f.size () < 9 || f[0].empty ())
	{
	  continue;
	}
      Json::Value e;
      e["node"] = f[0];
      e["db_name"] = f[1];
      e["replication_verified"] = f[2] == "yes";
      e["master_eof_lsa"] = f[3];
      e["copied_append_lsa"] = f[4];
      e["applied_final_lsa"] = f[5];
      e["copy_delay_pages"] = f[6];
      e["apply_delay_pages"] = f[7];
      e["message"] = f[8];
      e["target_lsa"] = f.size () > 9 ? f[9] : "";
      /* applied_lsa: the saved Final LSA reached the target; no_replication_records: the copied log has nothing to
         apply between the saved position and the target (an idle master) */
      e["basis"] = f.size () > 10 ? f[10] : "";
      rc.append (e);
    }
  response["replication_checks"] = rc;
  Json::Value lost (Json::arrayValue);
  std::istringstream los (job["lost_nodes"]);
  while (los >> x)
    {
      lost.append (x);
    }
  response["lost_nodes"] = lost;

  /* a failure in full, as the script recorded it: where, on which node, which command, what came back */
  if (!job["error"].empty () || !job["fail_step"].empty ())
    {
      Json::Value f;
      f["no"] = atoi (job["fail_no"].c_str ());
      f["stage"] = job["fail_stage"];
      f["step"] = job["fail_step"];
      f["node"] = job["fail_node"];
      f["command"] = job["fail_command"];
      f["cause"] = job["error"];
      f["stderr"] = job["fail_stderr"];
      f["action"] = job["error_action"].empty () ? action_of (job["error"]) : job["error_action"];
      response["failure"] = f;
    }
  response["undone"] = job["undone"];
  /* the job keeps the HA lock until it is rolled back (changes not undone, or the HA group stopped) */
  /* as the lock is judged (lock_reserve, job_state): a killed plan or cleanup changed nothing and holds nothing */
  response["lock_held"] = job["lock_held"] == "yes" || status == "rollback_blocked"
    || (status == "interrupted" && job["action"] != "plan" && job["action"] != "cleanup");
  response["group_down"] = job["group_down"] == "yes";
  if (!job["lock_owner_uuid"].empty ())
    {
      /* busy: the job that holds the HA group lock (open it to roll it back) */
      Json::Value o;
      o["host"] = job["lock_owner_host"];
      o["uuid"] = job["lock_owner_uuid"];
      o["task"] = "ha_task";
      o["job"] = job["lock_owner_job"];
      o["status"] = job["lock_owner_status"];
      response["lock_owner"] = o;
    }
  /* the automatic rollback: asked for (yes|no), and what it did (rolled_back, rollback_failed, rollback_blocked,
     rollback_cancelled, or not_run with the reason) */
  response["auto_rollback"] = job["auto_rollback"];
  response["auto_rollback_result"] = job["auto_rollback_result"];
  response["auto_rollback_note"] = job["auto_rollback_note"];
  /* a rollback that undid everything: rolled_back, or rolled_back_with_warnings (HA not checked on a node where it
     did not fully run when the job started, or not running on a node the job did not stop or restart) */
  /* what an earlier node of a name being added left on the nodes (the plan's old_records), what the run removed
     (old_records_removed: per node its folders, per node and database its deleted applied positions), and after a
     rollback old_records_restored "no": none of it is put back */
  Json::Value olds (Json::arrayValue), removed (Json::arrayValue);
  for (const string &r : split (job["old_records"], ';'))
    {
      vector<string> f = split (r, ':');
      if (f.size () == 8 && !f[0].empty ())
	{
	  Json::Value e;
	  e["node"] = f[0];
	  e["role"] = f[1];
	  e["db"] = f[2];
	  e["host"] = f[3];
	  e["folder"] = f[4];
	  e["folder_exists"] = f[5] == "1";
	  e["copied_log_path"] = f[6];
	  e["row"] = !f[6].empty ();
	  e["replication_running"] = f[7] != "0";
	  olds.append (e);
	}
    }
  for (const string &r : split (job["old_records_result"], ';'))
    {
      vector<string> f = split (r, ':');
      if (f.size () == 4 && !f[0].empty ())
	{
	  Json::Value e;
	  e["node"] = f[0];
	  e["kind"] = f[1];
	  e["db"] = f[2];
	  e["count"] = atoi (f[3].c_str ());
	  removed.append (e);
	}
    }
  response["old_records"] = olds;
  response["old_records_removed"] = removed;
  response["old_records_restored"] = job["old_records_restored"];
  /* what the job could not tidy up at its end: the HA group lock line on these nodes (the next job lists it as
     stale), and the backup files ("host:path;", remove by hand) */
  response["lock_release_failed"] = job["lock_release_failed"];
  response["backup_left"] = job["backup_left"];
  /* files the job changed that were changed again after it ("host:path ..."; a rollback refused them, or with
     overwrite_changed kept them first as changed_kept "host:<path>.changed.<tag> ...") */
  response["changed_files"] = job["changed_files"];
  response["changed_kept"] = job["changed_kept"];
  /* U12: nodes that started HA by themselves while a full restart had the group stopped ("host:state ...", stopped
     again before the old master started); U16: who does not see whom in heartbeat (nodes_not_seen); U07: the HA ports
     that did not get through between the nodes ("<from> -> <to> <proto> <port> (...); ..."), and a port test listener
     that could not be stopped */
  response["self_started"] = job["self_started"];
  /* M07: a cancel that came when only tidying was left (not taken); M03: nodes where what runs besides HA changed
     since the plan */
  response["cancel_ignored"] = job["cancel_ignored"];
  response["fr_changed"] = job["fr_changed"];
  response["sa_utilities"] = job["sa_utilities"];	/* M11: the stand-alone utilities that refused the job */
  /* master_start_stalled: the node that became master or to-be-master while the old master waited ("<host> <state>
     <time>"), the nodes started with it that were stopped, and those whose stop failed (their HA may still run) */
  response["stalled_takeover"] = job["stalled_takeover"];
  response["stalled_stopped_nodes"] = job["stalled_stopped_nodes"];
  response["stalled_unstopped"] = job["stalled_unstopped"];
  response["nodes_not_seen"] = job["nodes_not_seen"];
  response["port_blocked"] = job["port_blocked"];
  response["listener_left"] = job["listener_left"];
  /* row 325: a rollback was asked for over a minute ago, and its script never got to write (the job file is the one
     from before and no live script of it holds this host's lock) */
  if (job["rollback_not_started"].empty () && !job["rollback_requested_at"].empty () && job["action"] != "rollback"
      && time (NULL) - atol (job["rollback_requested_at"].c_str ()) > 60)
    {
      string lc, w, u, p, ps;
      read_file (jobs_root () + "/lock", &lc);
      std::istringstream ls (lc);
      ls >> w >> u >> p >> ps;
      bool alive = u == uuid && w == "running" && !ps.empty () && proc_start ((pid_t) atoi (p.c_str ())) == ps;
      if (!alive)
	{
	  job["rollback_not_started"] = "rollback_died_before_start";
	  job["rollback_not_started_message"] = "the rollback asked for at " + job["rollback_requested_at"]
						+ " ended before it wrote anything; the job is as it was: roll it back again";
	}
    }
  /* force_unlock: the state the job had before its lock was removed, and when */
  if (!job["rollback_not_started"].empty ())
    {
      response["rollback_not_started"] = job["rollback_not_started"];	/* the job is as it was: why the rollback did not start */
      response["rollback_not_started_message"] = job["rollback_not_started_message"];
      if (!job["rollback_lock_owner_uuid"].empty ())
	{
	  /* busy: the job that held the HA group lock and refused the rollback (lock_owner stays the job's own) */
	  Json::Value o;
	  o["host"] = job["rollback_lock_owner_host"];
	  o["uuid"] = job["rollback_lock_owner_uuid"];
	  o["task"] = "ha_task";
	  o["job"] = job["rollback_lock_owner_job"];
	  o["status"] = job["rollback_lock_owner_status"];
	  response["rollback_lock_owner"] = o;
	}
    }
  if (!job["force_unlocked_from"].empty ())
    {
      response["force_unlocked_from"] = job["force_unlocked_from"];
      response["force_unlocked_at"] = atoi (job["force_unlocked_at"].c_str ());
    }
  response["rollback_result"] = job["rollback_result"];
  response["rollback_warnings"] = job["rollback_warnings"];
  response["run_warnings"] = job["run_warnings"];	/* the run went on past something it took as done (an old master's
							   heartbeat start that ended with an error while it is active) */
  /* what the job has changed so far, in order (nothing is undone by itself) */
  Json::Value changes (Json::arrayValue);
  for (const string &cl : split (state_of (dir, "changes"), '\n'))
    {
      vector<string> f = split (cl, '\t');
      if (f.size () >= 4 && !f[0].empty ())
	{
	  Json::Value e;
	  e["node"] = f[0];
	  e["stage"] = f[1];
	  e["step"] = f[2];
	  e["kind"] = f[3];
	  e["path"] = f.size () > 4 ? f[4] : "";
	  e["detail"] = f.size () > 5 ? f[5] : "";
	  changes.append (e);
	}
    }
  response["changes"] = changes;
  /* what may still run on a node the job lost touch with */
  Json::Value maybe (Json::arrayValue);
  for (const string &ml : split (state_of (dir, "maybe_running"), '\n'))
    {
      vector<string> f = split (ml, '\t');
      if (f.size () >= 2 && !f[0].empty ())
	{
	  Json::Value e;
	  e["node"] = f[0];
	  e["what"] = f[1];
	  e["detail"] = f.size () > 2 ? f[2] : "";
	  maybe.append (e);
	}
    }
  response["remote_maybe_running"] = maybe;

  Json::Value steps (Json::arrayValue);
  std::istringstream ss (state_of (dir, "steps"));
  string line;
  int cur = 0, first_pending = 0;
  while (std::getline (ss, line))
    {
      vector<string> f = split (line, '\t');
      if (f.size () < 7)
	{
	  continue;
	}
      Json::Value s;
      s["no"] = atoi (f[0].c_str ());
      s["id"] = f[1];
      s["title"] = f[2];
      s["node"] = f[3];
      s["db"] = f[4];
      s["state"] = f[5];
      s["detail"] = f[6];
      s["stage"] = f.size () > 7 ? f[7] : "";
      if (f[5] == "running" || (cur == 0 && f[5] == "failed"))
	{
	  cur = (int) steps.size () + 1;
	}
      if (first_pending == 0 && f[5] == "pending")
	{
	  first_pending = (int) steps.size () + 1;
	}
      steps.append (s);
    }
  if (cur == 0 && (status == "running" || status == "interrupted") && !steps.empty ())
    {
      /* between two steps: the one that comes next (after the last one: the last one), as a killed job's message says */
      cur = first_pending > 0 ? first_pending : (int) steps.size ();
    }
  response["steps"] = steps;
  response["step_count"] = (int) steps.size ();
  response["step_no"] = cur;
  response["step"] = cur > 0 ? steps[cur - 1]["id"] : Json::Value ("");
  response["step_node"] = cur > 0 ? steps[cur - 1]["node"] : Json::Value ("");
  response["step_db"] = cur > 0 ? steps[cur - 1]["db"] : Json::Value ("");

  /* row 372: a plan or log that is there but cannot be read or parsed is said (plan_error, log_error), not left out */
  string plan;
  struct stat pst;
  bool plan_there = stat ((dir + "/plan").c_str (), &pst) == 0;
  response["plan_error"] = "";
  if (read_file (dir + "/plan", &plan))
    {
      Json::Value pv;
      Json::Reader r;
      if (r.parse (plan, pv))
	{
	  response["plan"] = pv;
	  response["nodes"] = pv["nodes"];
	}
      else
	{
	  response["plan_error"] = "the plan file cannot be parsed: " + r.getFormatedErrorMessages ().substr (0, 200);
	}
    }
  else if (plan_there)
    {
      response["plan_error"] = string ("the plan file cannot be read: ") + strerror (errno);
    }

  string log;
  struct stat lst;
  response["log_error"] = "";
  if (!read_file (dir + "/log", &log) && stat ((dir + "/log").c_str (), &lst) == 0)
    {
      response["log_error"] = string ("the log cannot be read: ") + strerror (errno);
    }
  unsigned long long offset = strtoull (off_s.c_str (), NULL, 10);
  if (offset > log.size ())
    {
      offset = log.size ();
    }
  response["output"] = log.substr ((size_t) offset);
  response["next_offset"] = std::to_string (log.size ());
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

