/*
 * Copyright 2008 Search Solution Corporation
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

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <errno.h>
#include <assert.h>
#include <signal.h>
#include <map>
#include <random>
#include <list>
#include <cctype>

#ifdef WINDOWS
#include <process.h>
#else
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/time.h>
#endif

#include "cm_server_interface.h"
#include "cm_server_extend_interface.h"
#include "cm_log.h"
#include "cm_mon_stat.h"
#include "cm_job_task.h"
#include "cm_cancel_child.h"
#include "cm_user.h"

using namespace std;

#ifndef MAX_PATH
#define MAX_PATH 256
#endif

typedef struct
{
  char cubrid[MAX_PATH];              /*cubrid home; CUBRID=/root/CUBRID */
  char cubrid_databases[MAX_PATH];    /*cubrid databases home,default $(cubrid home)/databases */
  char cubrid_err_log[MAX_PATH];      /*cubrid err log, use for save cmd log */
  // char cubrid_charset[MAX_PATH];
} cubrid_env_t;
mutex_t cm_mutex;
/*global cubrid env*/
cubrid_env_t cub_httpd_env;

/*
 * g_cms_start_time - wall-clock time this CMS process instance called
 *   cub_cm_init_env (). Exposed as server-information.start_time by
 *   ext_get_server_status () ("getserverstatus").
 */
static time_t g_cms_start_time = 0;

/*
 * g_cms_start_ms - the same process-start instant as g_cms_start_time,
 *   in milliseconds (via ut_get_msec_marker ()) rather than whole
 *   seconds. next_async_uuid () below needs millisecond resolution so
 *   two restarts within the same second still get different uuids.
 */
static INT64 g_cms_start_ms = 0;

/*
 * how many low bits of g_cms_uuid (below) and of next_async_uuid ()'s
 * result (further down, next to that function) are randomized/
 * sequential; the rest, in both, is the process-start millisecond
 * marker. Shared by both so they stay the same shape.
 */
#define ASYNC_UUID_SEQ_BITS 20

/*
 * g_cms_uuid - this CMS process instance's own identity, set once in
 *   cub_cm_init_env (). Exposed as the "uuid" field by both
 *   ext_get_server_info () ("getserverinfo") and
 *   ext_get_server_status () ("getserverstatus"), so a client can tell
 *   CMS restarted by noticing this single value changed - unlike
 *   start_time/pid, it needs no "check both together" caveat, since it
 *   does not depend on a reusable OS pid.
 *
 *   The low ASYNC_UUID_SEQ_BITS bits are drawn via
 *   draw_async_uuid_seq_bits () (just below), so two runs need the
 *   *same* g_cms_start_ms *and* the *same* draw to collide - the clock
 *   alone can no longer do it. (g_cms_start_ms still seeds the high
 *   bits, so an ordinary restart - clock moving forward, as it
 *   normally does - keeps g_cms_uuid trivially unique too, same as
 *   before.)
 *
 *   next_async_uuid () (further down) seeds its own per-run sequence
 *   with a SEPARATE call to draw_async_uuid_seq_bits () - not by
 *   reading g_cms_uuid's bits. Keeping the two draws independent means
 *   a job uuid coincides with g_cms_uuid only by the same low chance
 *   (roughly 1 in 2^ASYNC_UUID_SEQ_BITS, about 1 in 10^6) as any two
 *   unrelated draws here, never deterministically - in particular,
 *   never on a run's very first job. (An earlier version of this fix
 *   had next_async_uuid () seed directly from g_cms_uuid's own bits,
 *   which made a run's first job uuid always exactly equal to
 *   g_cms_uuid - not a coincidence at all, and not what the docs for
 *   "uuid" describe. See draw_async_uuid_seq_bits ()'s own comment for
 *   why this independence also matters beyond just correctness of that
 *   description.) A coincidental match, however it arises, carries no
 *   meaning either way, since the two are different JSON fields.
 *
 *   draw_async_uuid_seq_bits ()'s pid-based fallback, for hosts with
 *   no usable entropy source, is non-throwing; see its own comment.
 *   Only in that rare fallback case does the "doesn't depend on a
 *   reusable OS pid" property above not hold.
 */
static INT64 g_cms_uuid = 0;

/*
 * draw_async_uuid_seq_bits () - draw ASYNC_UUID_SEQ_BITS worth of
 *   randomness. Used, as two SEPARATE and independent draws, for
 *   g_cms_uuid's own low bits (in cub_cm_init_env ()) and for
 *   next_async_uuid ()'s per-run sequence seed (further down) - never
 *   to derive one of those values from the other.
 *
 *   A plain (non-thread_local) engine, seeded fresh on each call, is
 *   fine here: between them, the two call sites invoke this at most
 *   twice per process lifetime - cub_cm_init_env ()'s single-threaded
 *   startup, and next_async_uuid ()'s lazy first call under cm_mutex
 *   (see that function's own comment) - same style as
 *   array_init_random_value () in cm_text_encryption.cpp. label is
 *   folded into the pid-based fallback's log message only, to say
 *   which of the two callers hit that rare no-entropy-source path.
 */
static INT64
draw_async_uuid_seq_bits (const char *label)
{
  try
    {
      std::mt19937 engine ((std::random_device ()) ());
      std::uniform_int_distribution <INT64> dist (0, (INT64 (1) << ASYNC_UUID_SEQ_BITS) - 1);
      return dist (engine);
    }
  catch (exception &e)
    {
      char tmpbuf[DBMT_ERROR_MSG_SIZE];
      snprintf (tmpbuf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server : no usable random source for %s (%s); falling back to pid.\n",
		label, e.what ());
      ut_record_cubrid_utility_log_stderr (tmpbuf);
      return (INT64) getpid () & ((INT64 (1) << ASYNC_UUID_SEQ_BITS) - 1);
    }
}

/**
 * @brief initial monitoring stat information
 *
 * @return -1: error, 1: ok
 */
int
mon_stat_init (void)
{
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (sco.sMonStatDataPath, "%s/%s", sco.szCubrid, DBMT_MON_DATA_DIR);
#else
  sprintf (sco.sMonStatDataPath, "%s", CUBRID_MONDATADIR);
#endif

  if (access (sco.sMonStatDataPath, F_OK) < 0)
    {
      if (mkdir (sco.sMonStatDataPath, 0755) < 0)
	{
	  fprintf (stderr, "Error while creating monitoring data path(%s)\n",
		   sco.sMonStatDataPath);
	  return -1;
	}
    }

  if (!cm_mon_stat::get_instance ()->initial ())
    {
      fprintf (stderr, "Error while loading monitoring data information\n");
      return -1;
    }
  return 1;
}

void
cub_cm_init_env ()
{
  char conf_name[256];
  char tmpstrbuf[DBMT_ERROR_MSG_SIZE];
  char process_name[PATH_MAX];

  tmpstrbuf[0]= '\0';
  //  char *charset = NULL;
  snprintf (process_name, PATH_MAX, "%s", CMS_NAME);

  sys_config_init ();
  uReadEnvVariables (process_name);

  if (uReadSystemConfig () < 0)
    {
      snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE, "CUBRID Manager Server : Cannot find the configuration file[%s].\n",
		conf_get_dbmt_file (FID_DBMT_CONF, conf_name));
      ut_record_cubrid_utility_log_stderr (tmpstrbuf);
      exit (1);
    }
  make_default_env ();

  /* check system configuration */
  if (uCheckSystemConfig (process_name) < 0)
    {
      ut_record_cubrid_utility_log_stderr ("CUBRID Manager Server : Error while checking system configuration file.\n");
      exit (1);
    }

  if (mon_stat_init () < 0)
    {
      ut_record_cubrid_utility_log_stderr ("CUBRID Manager Server : Error while checking monitoring data.\n");
      exit (1);
    }

  memset (&cub_httpd_env, 0, sizeof (cubrid_env_t));
  PUT_ENV ("CUBRID_LANG", "en_US");

  snprintf (cub_httpd_env.cubrid_err_log, MAX_PATH,
	    "%s/cmclt.%d.err", sco.dbmt_tmp_dir, (int) getpid ());
  PUT_ENV ("CUBRID_ERROR_LOG", cub_httpd_env.cubrid_err_log);

  snprintf (cub_httpd_env.cubrid, MAX_PATH, "CUBRID=%s", sco.szCubrid);
  PUT_ENV ("CUBRID", sco.szCubrid);

  snprintf (cub_httpd_env.cubrid_databases, MAX_PATH, "CUBRID_DATABASES=%s",
	    sco.szCubrid_databases);
  PUT_ENV ("CUBRID_DATABASES", sco.szCubrid_databases);

  mutex_init (cm_mutex);
  g_cms_start_time = time (NULL);
  g_cms_start_ms = ut_get_msec_marker ();
  /* see g_cms_uuid's and draw_async_uuid_seq_bits ()'s declarations above */
  g_cms_uuid = (g_cms_start_ms << ASYNC_UUID_SEQ_BITS) | draw_async_uuid_seq_bits ("g_cms_uuid");
  return;
}

void
cub_cm_destory_env ()
{
  mutex_destory (cm_mutex);
}

int
ch_build_request (Json::Value &req, nvplist *cli_request)
{
  static atomic_counter_t i = 0;
  nv_add_nvp_int (cli_request, "_STAMP", (int) ATOMIC_FETCH_ADD1 (i));
  nv_add_nvp (cli_request, "_PROGNAME", CMS_NAME);

  return 1;
}

static int
is_no_token_cmd (int task_code)
{
  int no_token_cmd[] = { TS_LOGIN, TS_GET_CMS_ENV, -1 };
  int i;
  for (i = 0; no_token_cmd[i] != -1; i++)
    {
      if (task_code == no_token_cmd[i])
	{
	  return 1;
	}
    }

  return 0;
}

/*
inherit for cm_job, find the task function, and exec;
*/
int
ch_process_request (nvplist *req, nvplist *res)
{
  int task_code;
  int retval = ERR_NO_ERROR;
  char *dbname, *task;
  // char *charset = NULL;
  // static char charsetenv[PATH_MAX] = "";
  char dbid[32];
  char dbpasswd[80];
  T_TASK_FUNC task_func;
  char access_log_flag;
  char _dbmt_error[DBMT_ERROR_MSG_SIZE];
  int major_ver, minor_ver;

  int elapsed_msec = 0;
  struct timeval task_begin, task_end;
  char elapsed_time_str[20];

  memset (_dbmt_error, 0, sizeof (_dbmt_error));

  /* the checked task, see cub_cm_request_handler (); not the nvplist "task" */
  task = nv_get_val (req, "_TASK");
  dbname = nv_get_val (req, "dbname");
  //charset = nv_get_val (req, "charset");

  task_code = ut_get_task_info (task, &access_log_flag, &task_func, NULL);
  switch (task_code)
    {
    /* case TS_ANALYZECASLOG: */
    case TS_GET_DIAGDATA:
      nv_reset_nvp (res);
      nv_init (res, 5, NULL, "\n", ":DIAG_DEL:", "END__DIAGDATA\n");
      break;
    }

  /* insert task,status,note to the front of response */
  nv_add_nvp (res, "task", task);
  nv_add_nvp (res, "status", "none");
  nv_add_nvp (res, "note", "none");

  if (!is_no_token_cmd (task_code))
    {
      /*
       * If a database name is specified, decide the DB login for
       * this request:
       * (1) the request's own dbuser/dbpasswd, otherwise
       * (2) the DB login this session saved with dbmtuserlogin.
       * If neither is present, keep the empty string -
       * the engine is still handed _DBID/_DBPASSWD as
       * before, just empty, so its behavior does not change.
       */
      if (dbname)
	{
	  char *req_dbuser = nv_get_val (req, "dbuser");
	  char *req_dbpasswd = nv_get_val (req, "dbpasswd");

	  memset (dbid, 0, 32);
	  memset (dbpasswd, 0, 80);

	  if (req_dbuser != NULL && req_dbuser[0] != '\0')
	    {
	      strncpy (dbid, req_dbuser, 31);
	      if (req_dbpasswd != NULL)
		{
		  strncpy (dbpasswd, req_dbpasswd, 79);
		}
	    }
	  else
	    {
	      _ut_get_dbaccess (req, dbid, dbpasswd);
	    }

	  nv_add_nvp (req, "_DBID", dbid);
	  nv_add_nvp (req, "_DBPASSWD", dbpasswd);
	  nv_add_nvp (req, "_DBNAME", dbname);
	}
    }

  sprintf (_dbmt_error, "?");    /* prevent to have null string */
  if (task_code == TS_UNDEFINED)
    {
      if (task != NULL)
	{
	  strcpy (_dbmt_error, task);
	}
      retval = ERR_UNDEFINED_TASK;
    }
  else
    {
      if (access_log_flag)
	{
	  ut_access_log (req, NULL);
	}

      /* record the start time of running cub_manager */
      gettimeofday (&task_begin, NULL);

      retval = (*task_func) (req, res, _dbmt_error);

      /* record the end time of running cub_manager */
      gettimeofday (&task_end, NULL);

      /* caculate the running time of cub_manager. */
      _ut_timeval_diff (&task_begin, &task_end, &elapsed_msec);

      /* add cub_manager task running time to response. */
      snprintf (elapsed_time_str, sizeof (elapsed_time_str), "%d ms",
		elapsed_msec);
      nv_add_nvp (res, "__EXEC_TIME", elapsed_time_str);
    }

  uGenerateStatus (req, res, retval, _dbmt_error);

  return 0;
}

int
json_to_nv (Json::Value &root, const char *name, nvplist *nv)
{
  switch (root.type ())
    {
    case Json::arrayValue:
    {
      int size = root.size ();

      for (int index = 0; index < size; ++index)
	{
	  if (!strcmp (name, "line") || !strcmp (name, "confdata")
	      || !strcmp (name, "group"))
	    {
	      json_to_nv (root[index], name, nv);
	    }
	  else
	    {
	      nv_add_nvp (nv, "open", name);
	      json_to_nv (root[index], name, nv);
	      nv_add_nvp (nv, "close", name);
	    }
	}
    }
    break;
    case Json::objectValue:
    {
      Json::Value::Members members (root.getMemberNames ());
      for (Json::Value::Members::iterator it = members.begin ();
	   it != members.end (); ++it)
	{
	  json_to_nv (root[*it], (*it).c_str (), nv);
	}
    }
    break;
    case Json::intValue:
      nv_add_nvp_int (nv, name, root.asInt ());
      break;
    default:
      nv_add_nvp (nv, name, root.asString ().c_str ());
      break;
    }

  return 0;
}

#define IS_SPECIAL_KEY  (!strcmp(pname, "line") || !strcmp(pname, "confdata")   \
                                                || !strcmp(pname, "group") || !strcmp(pname, "classattribute")  \
                                                || !strcmp(pname, "attribute"))
/*
transform struct nvplist to json.
*/
int
nv_to_json (nvplist *ref, char *value, int &index, Json::Value &root)
{
  Json::Value array;
  Json::StyledWriter writer;
  char *pvalue, *pname;
  for (; index < ref->nvplist_size; ++index)
    {
      if (ref->nvpairs[index] == NULL
	  || dst_buffer (ref->nvpairs[index]->name) == NULL)
	{
	  continue;
	}
      pname = dst_buffer (ref->nvpairs[index]->name);
      pvalue = dst_buffer (ref->nvpairs[index]->value);
      if (!strcmp (pname, "open"))
	{
	  array.clear ();
	  nv_to_json (ref, pvalue, ++index, array);
	  if (!array.empty ())
	    {
	      root[pvalue].append (array);
	    }
	  else
	    {
	      root[pvalue] = array;
	    }
	}
      else if (!strcmp (pname, "close") && !strcmp (pvalue, value))
	{
	  break;
	}
      else if (IS_SPECIAL_KEY)
	{
	  root[pname].append ((pvalue == NULL) ? "" : pvalue);
	}
      else
	{
	  root[pname] = (pvalue == NULL) ? "" : pvalue;
	}
    }

  return 1;
}

void
dump_json (Json::Value &root)
{
  Json::StyledWriter writer;
  printf ("%s\n", writer.write (root).c_str ());
}

void
dump_nvplist (nvplist *root, char *dumpfile)
{
  nv_writeto (root, dumpfile);
}


int
cub_cm_extend_request (Json::Value &request, Json::Value &response)
{
  T_EXT_TASK_FUNC task_func = NULL;
  string task;
  try
    {
      task = request["task"].asString ();
      response["task"] = task;
      if (get_ext_task_info (task.c_str (), 0, &task_func, NULL))
	{
	  (*task_func) (request, response);
	  return 1;
	}
    }
  catch (exception &e)
    {
      response["status"] = STATUS_FAILURE;
      response["note"] = e.what ();
      return 1;
    }
  return 0;
}

/*
 * task names that a client may run with "async":"yes". these are the
 * handful of utility-wrapping tasks that are known to run long enough
 * (compactdb, backupdb, ...) that blocking the caller
 */
static const char *async_capable_tasks[] =
{
  "addvoldb",
  "backupdb",
  "broker_restart",
  "broker_start",
  "broker_stop",
  "checkdb",
  "compactdb",
  "copydb",
  "createdb",
  "deletedb",
  "ha_reload",
  "ha_start",
  "ha_stop",
  "loaddb",
  "lockdb",
  "optimizedb",
  "renamedb",
  "restoredb",
  "start_statdump",
  "startbroker",
  "startdb",
  "stop_statdump",
  "stopbroker",
  "stopdb",
  "unloaddb",
  NULL
};

/*
 * task names that may be cancelled while their utility runs. Each of them is
 * also in async_capable_tasks [] and runs its utility with
 * run_cancellable_task () (cm_job_task.cpp).
 */
static const char *cancellable_tasks[] =
{
  "backupdb",
  "copydb",
  "createdb",
  "loaddb",
  "restoredb",
  "unloaddb",
  NULL
};

/* for the tasks whose utility opens the database without its server */
#define CANCEL_GUIDE_RECOVERY \
  " If the database server was not running, the next start of the database recovers it first and may take longer " \
  "than usual."

/*
 * what is left when a task in cancellable_tasks [] is cancelled, and what the
 * user has to do about it. CMS itself does not delete or repair anything.
 */
static const struct
{
  const char *task_name;
  const char *after_start;      /* the utility was ended while it ran */
  const char *before_start;     /* the utility was not started */
} cancel_guides[] =
{
  {
    "backupdb",
    "The database is not changed. Delete the incomplete backup volumes (<database>_bk<level>v<number>) in the backup "
    "directory. If the database server was running, it ends the backup and deletes these volumes by itself shortly "
    "after the cancel, so delete only what is left after that; until then a new backup can fail with 'Backup is "
    "already running'. Older backups of the same or a higher level in that directory may have been deleted when this backup "
    "started, so check the list of backups and take a full backup if needed." CANCEL_GUIDE_RECOVERY,
    "The database and its backups are not changed."
  },
  {
    "copydb",
    "The source database is kept, even if 'move' was requested. Delete the files that this job created in the paths of "
    "the new database, such as the volumes, _vinf, _lgat and _lginf; the new database may not be in databases.txt, and "
    "then deletedb cannot delete them. If 'overwrite' was requested, the database to overwrite may be already deleted."
    CANCEL_GUIDE_RECOVERY,
    "No database is changed. Empty folders for the new database may have been created."
  },
  {
    "createdb",
    "The new database is not registered in cmdb.pass. If this job added it to databases.txt, delete it with "
    "'cubrid deletedb' and then check the folders for remaining files. If it is not in databases.txt, delete the files "
    "that this job created in the volume, log, additional volume and lob folders. Also delete the cubrid.conf that this "
    "job created in the volume folder.",
    "No database is created. The folders for the new database and a cubrid.conf in the volume folder may have been "
    "created."
  },
  {
    "loaddb",
    "The rows committed before the cancel stay in the database, and the rows after the last commit are rolled back at "
    "the next start of the database. Before loading again, delete the loaded rows or restore a backup taken before the "
    "load. The input files are kept, even if their deletion was requested." CANCEL_GUIDE_RECOVERY,
    "The database is not changed. The input files are kept, even if their deletion was requested."
  },
  {
    "restoredb",
    "The volumes are only partly restored, so do not start or use the database. Restore it again from the beginning "
    "with the same backup, and check the log folder for remaining *_tmp files. If 'recoverypath' was given, the path of "
    "the database in databases.txt is already changed to it.",
    "The volumes are not changed. If 'recoverypath' was given, the path of the database in databases.txt may be already "
    "changed to it."
  },
  {
    "unloaddb",
    "The database is not changed. Delete the incomplete output files (<prefix>_schema, <prefix>_objects, "
    "<prefix>_indexes, <prefix>_trigger and others) and the hash file in the target directory." CANCEL_GUIDE_RECOVERY,
    "The database is not changed."
  },
  {NULL, NULL, NULL}
};

class async_request
{
  public:
    INT64 uuid;
    Json::Value request;
    Json::Value response;
    int status;
    time_t created_at;
    time_t finished_at;
    std::vector <std::string> db_names;
    std::string requester_id;
    bool holds_async_slot;
    bool holds_timeout_fallback_slot;
    bool is_long_async_job;
    bool is_cancellable;                /* started with "async":"yes" and in cancellable_tasks [] */
    cancel_child_control cancel_control;        /* used only if is_cancellable */
    bool is_cancel_failure_logged;
#ifndef WINDOWS
    pthread_mutex_t *mutex;
    pthread_cond_t *cond;
#endif
};

static bool
is_async_capable_task (const string &task_name)
{
  for (int i = 0; async_capable_tasks[i] != NULL; i++)
    {
      if (task_name == async_capable_tasks[i])
	{
	  return true;
	}
    }

  return false;
}

/*
 * is_cancellable_task () - true if task_name is in cancellable_tasks []
 */
static bool
is_cancellable_task (const string &task_name)
{
  for (int i = 0; cancellable_tasks[i] != NULL; i++)
    {
      if (task_name == cancellable_tasks[i])
	{
	  return true;
	}
    }

  return false;
}

/*
 * set_cancelled_response () - make response say that the job was cancelled:
 *   "error" is "cancelled", and "note" tells what is left.
 *
 *   response(in/out): the response of the task
 *   task_name(in): a task in cancellable_tasks []
 *   is_started(in): true if its utility was started
 */
static void
set_cancelled_response (Json::Value &response, const string &task_name, bool is_started)
{
  string note = task_name + (is_started ? " was cancelled." : " was cancelled before it started.");

  for (int i = 0; cancel_guides[i].task_name != NULL; i++)
    {
      if (task_name == cancel_guides[i].task_name)
	{
	  note += " ";
	  note += is_started ? cancel_guides[i].after_start : cancel_guides[i].before_start;
	  break;
	}
    }

  response["task"] = task_name;
  response["status"] = STATUS_FAILURE;
  response["error"] = "cancelled";
  response["note"] = note;
}

/*
 * task names for which only one instance may run against a given
 * database at a time
 */
static const char *exclusive_db_tasks[] =
{
  "addvoldb",
  "backupdb",
  "checkdb",
  "compactdb",
  "copydb",
  "createdb",
  "deletedb",
  "loaddb",
  "optimizedb",
  "renamedb",
  "restoredb",
  "startdb",
  "stopdb",
  "unloaddb",
  NULL
};

static bool
is_exclusive_db_task (const string &task_name)
{
  for (int i = 0; exclusive_db_tasks[i] != NULL; i++)
    {
      if (task_name == exclusive_db_tasks[i])
	{
	  return true;
	}
    }

  return false;
}

static map <std::string, std::string> db_running_async;

/*
 * exclusive_dbnames_for_request () - the set of database names `task_name`
 *   must hold the per-db exclusivity lock on before it's allowed to run.
 *   locks both "srcdbname"/"destdbname" for copydb, and both "dbname"/
 *   "rename" for renamedb
 */
static vector <string>
exclusive_dbnames_for_request (const Json::Value &request, const string &task_name)
{
  vector <string> names;

  if (task_name == "copydb")
    {
      string src = request.get ("srcdbname", "").asString ();
      string dest = request.get ("destdbname", "").asString ();

      if (!src.empty ())
	{
	  names.push_back (src);
	}
      if (!dest.empty () && dest != src)
	{
	  names.push_back (dest);
	}
    }
  else if (task_name == "renamedb")
    {
      string src = request.get ("dbname", "").asString ();
      string dest = request.get ("rename", "").asString ();

      if (!src.empty ())
	{
	  names.push_back (src);
	}
      if (!dest.empty () && dest != src)
	{
	  names.push_back (dest);
	}
    }
  else
    {
      names.push_back (request.get ("dbname", "").asString ());
    }

  return names;
}

/*
 * join_dbnames () - comma-join a request's exclusive dbname(s), for
 *   logging/diagnostics only (copydb can carry two).
 */
static string
join_dbnames (const vector <string> &dbnames)
{
  string joined;

  for (size_t i = 0; i < dbnames.size (); i++)
    {
      if (!joined.empty ())
	{
	  joined += ",";
	}
      joined += dbnames[i];
    }

  return joined;
}

/* whether a job that has not finished can be cancelled now */
typedef enum
{
  CANCELLABLE_YES = 0,
  CANCELLABLE_NO_NOT_ASYNC,             /* a synchronous request that ran past http_timeout */
  CANCELLABLE_NO_TASK,                  /* not in cancellable_tasks [] */
  CANCELLABLE_NO_REQUESTED,             /* a cancel was already accepted */
  CANCELLABLE_NO_FINISHING              /* the utility ended, and the task does what follows it */
} CANCELLABLE_STATE;

/*
 * get_cancellable_state () - whether job can be cancelled now. gettaskstatus
 *   and canceltask both use this, so that they never disagree.
 *
 *   job(in): a job that has not finished. caller must hold cm_mutex.
 */
static CANCELLABLE_STATE
get_cancellable_state (const async_request &job)
{
  if (!job.is_cancellable)
    {
      return job.holds_async_slot ? CANCELLABLE_NO_TASK : CANCELLABLE_NO_NOT_ASYNC;
    }

  CANCEL_CHILD_STATUS cancel_status = job.cancel_control.get_status ();

  if (cancel_status.cancel_requested)
    {
      return CANCELLABLE_NO_REQUESTED;
    }
  return (cancel_status.phase == CANCEL_PHASE_FINISHING) ? CANCELLABLE_NO_FINISHING : CANCELLABLE_YES;
}

/*
 * get_not_cancellable_reason () - why a job cannot be cancelled, for the user
 *
 *   state(in): other than CANCELLABLE_YES
 */
static const char *
get_not_cancellable_reason (CANCELLABLE_STATE state)
{
  switch (state)
    {
    case CANCELLABLE_NO_NOT_ASYNC:
      return "only a job started with \"async\":\"yes\" can be cancelled";
    case CANCELLABLE_NO_TASK:
      return "this task does not support cancel";
    case CANCELLABLE_NO_REQUESTED:
      return "a cancel of this job was already requested";
    case CANCELLABLE_NO_FINISHING:
      return "the utility of this task has ended, and the work that follows it cannot be cancelled";
    default:
      return "none";
    }
}

/*
 * describe_job () - "job <uuid> (task '<task>', db '<dbname>')", for the log
 */
static string
describe_job (const async_request &job)
{
  char uuid[32];

  snprintf (uuid, sizeof (uuid), "%lld", (long long) job.uuid);
  return string ("job ") + uuid + " (task '" + job.request.get ("task", "unknown").asString () + "', db '"
	 + join_dbnames (job.db_names) + "')";
}

/*
 * describe_cancel_result () - how a job whose cancel was accepted ended, for
 *   the log
 */
static const char *
describe_cancel_result (CANCEL_CHILD_RESULT run_result, CANCEL_SIGNAL sent_signal)
{
  if (run_result == CANCEL_CHILD_WAIT_FAILED)
    {
      return "failed: the end of the utility cannot be known, and it may still be running";
    }
  if (run_result != CANCEL_CHILD_CANCELLED)
    {
      return "cancelled before the utility started";
    }

  switch (sent_signal)
    {
    case CANCEL_SIGNAL_TERM:
      return "cancelled, SIGTERM was sent";
    case CANCEL_SIGNAL_KILL:
#if defined (WINDOWS)
      return "cancelled, the processes were terminated";
#else
      return "cancelled, SIGTERM and then SIGKILL were sent";
#endif
    default:
      return "cancelled";
    }
}

/*
 * is_db_running_async () - pure query: is some async-capable task
 * currently running against dbname? caller must hold cm_mutex.
 */
static bool
is_db_running_async (const std::string &dbname)
{
  return !dbname.empty ()
	 && db_running_async.find (dbname) != db_running_async.end ();
}

static std::string
db_running_async_task (const std::string &dbname)
{
  map <std::string, std::string> ::iterator it = db_running_async.find (dbname);
  return (it != db_running_async.end ()) ? it->second : std::string ();
}

/*
 * db_running_async_start ()
 *  caller must hold cm_mutex.
 *
 *  copydb/renamedb pass two names here (src/dest); if registering the
 *  second one throws (std::bad_alloc from the map node allocation, or
 *  from copying the key/value strings themselves) after the first one
 *  already succeeded, roll back whatever this call itself registered
 *  before letting the exception propagate.
 *
 */
static bool
db_running_async_start (const vector <string> &dbnames, const string &task_name,
			string *busy_name = NULL, string *busy_task = NULL)
{
  for (size_t i = 0; i < dbnames.size (); i++)
    {
      if (is_db_running_async (dbnames[i]))
	{
	  if (busy_name != NULL)
	    {
	      *busy_name = dbnames[i];
	    }
	  if (busy_task != NULL)
	    {
	      *busy_task = db_running_async_task (dbnames[i]);
	    }
	  return false;
	}
    }

  size_t i = 0;
  try
    {
      for (i = 0; i < dbnames.size (); i++)
	{
	  if (!dbnames[i].empty ())
	    {
	      db_running_async[dbnames[i]] = task_name;
	    }
	}
    }
  catch (...)
    {
      /*
       * roll back names 0..i erase () on a key that was never
       * inserted is a harmless no-op.
       */
      for (size_t j = 0; j <= i && j < dbnames.size (); j++)
	{
	  if (!dbnames[j].empty ())
	    {
	      db_running_async.erase (dbnames[j]);
	    }
	}
      throw;
    }

  return true;
}

/*
 * db_running_async_done () - clear the running-task marker for every
 *   (non-empty) name in `dbnames`, if any. caller must hold cm_mutex.
 */
static void
db_running_async_done (const vector <string> &dbnames)
{
  for (size_t i = 0; i < dbnames.size (); i++)
    {
      if (!dbnames[i].empty ())
	{
	  db_running_async.erase (dbnames[i]);
	}
    }
}

static int
build_db_busy_response (Json::Value &response, const std::string &dbname,
			const std::string &running_task)
{
  string note = "database '" + dbname + "' is busy with another task";
  if (!running_task.empty ())
    {
      note += " ('" + running_task + "')";
    }
  response["job-status"] = "rejected";
  return build_server_header (response, ERR_WITH_MSG, note.c_str ());
}

static int num_running_async_tasks = 0;

/*
 * async_job_slot_try_acquire () - reserve one of the sco.iMaxNumAsyncTask
 *   slots for a new background job. caller must hold cm_mutex.
 */
static bool
async_job_slot_try_acquire (void)
{
  if (num_running_async_tasks >= sco.iMaxNumAsyncTask)
    {
      return false;
    }
  num_running_async_tasks++;
  return true;
}

/*
 * async_job_slot_release () - give back a slot reserved by
 *   async_job_slot_try_acquire (). caller must hold cm_mutex.
 */
static void
async_job_slot_release (void)
{
  if (num_running_async_tasks > 0)
    {
      num_running_async_tasks--;
    }
}

static int num_timeout_fallback_jobs = 0;

static bool timeout_fallback_warned = false;

/*
 * async_timeout_fallback_acquire () - count a synchronous ("async":"no")
 *   request that ran past sco.iHttpTimeout, we do not define another
 *   cm.conf parameter for this. We think we can use sco.iMaxNumAsyncTask
 *   as a threshold for this.
 */
static void
async_timeout_fallback_acquire (void)
{
  num_timeout_fallback_jobs++;

  if (num_timeout_fallback_jobs == sco.iMaxNumAsyncTask && !timeout_fallback_warned)
    {
      LOG_ERROR ("async_timeout_fallback_acquire : %d synchronous requests are "
		 "currently tracked as timeout fallbacks after exceeding "
		 "http_timeout (%d sec), reached max_num_async_task (%d); "
		 "this may mean http_timeout is set too low for the tasks "
		 "being run, or the server is degraded.",
		 num_timeout_fallback_jobs, sco.iHttpTimeout, sco.iMaxNumAsyncTask);
      timeout_fallback_warned = true;
    }
}

/*
 * async_timeout_fallback_release () - give back a count reserved by
 *   async_timeout_fallback_acquire (). caller must hold cm_mutex.
 */
static void
async_timeout_fallback_release (void)
{
  if (num_timeout_fallback_jobs > 0)
    {
      num_timeout_fallback_jobs--;
    }

  if (num_timeout_fallback_jobs == 0)
    {
      timeout_fallback_warned = false;
    }
}

/*
 * build_async_task_limit_response () - reply used when a client's
 *   "async":"yes" request is rejected because sco.iMaxNumAsyncTask
 *   background jobs are already running.
 */
static int
build_async_task_limit_response (Json::Value &response)
{
  char note[128];

  snprintf (note, sizeof (note),
	    "maximum number of concurrent async tasks (%d) reached; try again later",
	    sco.iMaxNumAsyncTask);
  response["job-status"] = "rejected";
  return build_server_header (response, ERR_WITH_MSG, note);
}

/*
 * cm_lock_guard - minimal RAII wrapper around cm_mutex.
 *
 *   Scoping the lock to the guard's lifetime instead means the destructor
 *   still runs (and unlocks) during stack unwinding, regardless of how the
 *   scope is exited: a normal fall-through, an early return, or an
 *   exception.
 *
 *   NOTE: this does not, by itself, make it safe to construct one while
 *   the current thread already holds cm_mutex - cm_mutex is a plain,
 *   non-recursive mutex, so that would still self-deadlock.
 */
class cm_lock_guard
{
  public:
    cm_lock_guard (void)
    {
      mutex_lock (cm_mutex);
    }

    ~cm_lock_guard (void)
    {
      mutex_unlock (cm_mutex);
    }

  private:
    cm_lock_guard (const cm_lock_guard &);
    cm_lock_guard &operator= (const cm_lock_guard &);
};

/*
 * async_job_state_guard - RAII guard for the exclusive-db "busy" marker
 *   (db_running_async) and/or the async job slot (num_running_async_tasks)
 *   reserved by cm_execute_request_async () before its worker thread
 *   (cm_async_request_handler ()) takes over responsibility for
 *   releasing them exactly once.
 *
 *   set_marker () stores a POINTER to the caller's `dbnames`, not a copy.
 */
class async_job_state_guard
{
  public:
    async_job_state_guard (void)
      : m_dbnames (NULL), m_has_marker (false), m_has_slot (false), m_armed (true)
    {
    }

    ~async_job_state_guard (void)
    {
      if (!m_armed || (!m_has_marker && !m_has_slot))
	{
	  /*
	   * nothing was ever actually acquired (either disarmed, or an
	   * exception unwound through here before set_marker ()/
	   * set_slot ())
	   */
	  return;
	}

      cm_lock_guard lg;
      if (m_has_marker)
	{
	  db_running_async_done (*m_dbnames);
	}
      if (m_has_slot)
	{
	  async_job_slot_release ();
	}
    }

    /* stores &dbnames, not a copy - see the class comment above */
    void set_marker (const vector <string> &dbnames)
    {
      m_dbnames = &dbnames;
      m_has_marker = true;
    }

    void set_slot (void)
    {
      m_has_slot = true;
    }

    void disarm (void)
    {
      m_armed = false;
    }

  private:
    const vector <string> *m_dbnames;
    bool m_has_marker;
    bool m_has_slot;
    bool m_armed;

    /* non-copyable: releasing the same marker/slot twice would be wrong */
    async_job_state_guard (const async_job_state_guard &);
    async_job_state_guard &operator= (const async_job_state_guard &);
};


/*
 * async_request_guard - RAII guard owning a heap-allocated async_request
 *   from the moment cm_execute_request_async () allocates it until
 *   ownership is handed off to the caller's own bookkeeping.
 */
class async_request_guard
{
  public:
    async_request_guard (void)
      : m_pstmt (new async_request), m_owns (true)
    {
#ifndef WINDOWS
      m_mutex_inited = false;
      m_cond_inited = false;
      m_pstmt->mutex = NULL;
      m_pstmt->cond = NULL;
      try
	{
	  m_pstmt->mutex = new pthread_mutex_t;
	  m_pstmt->cond = new pthread_cond_t;
	}
      catch (...)
	{
	  delete m_pstmt->mutex;
	  delete m_pstmt;
	  throw;
	}
#endif
    }

    ~async_request_guard (void)
    {
      if (m_owns)
	{
#ifndef WINDOWS
	  if (m_cond_inited)
	    {
	      pthread_cond_destroy (m_pstmt->cond);
	    }
	  if (m_mutex_inited)
	    {
	      pthread_mutex_destroy (m_pstmt->mutex);
	    }
	  delete m_pstmt->mutex;
	  delete m_pstmt->cond;
#endif
	  delete m_pstmt;
	}
    }

    async_request *get (void) const
    {
      return m_pstmt;
    }

#ifndef WINDOWS
    void set_mutex_inited (void)
    {
      m_mutex_inited = true;
    }

    void set_cond_inited (void)
    {
      m_cond_inited = true;
    }
#endif

    void disarm (void)
    {
      m_owns = false;
    }

  private:
    async_request *m_pstmt;
    bool m_owns;
#ifndef WINDOWS
    bool m_mutex_inited;
    bool m_cond_inited;
#endif

    async_request_guard (const async_request_guard &);
    async_request_guard &operator= (const async_request_guard &);
};

std::map < INT64, async_request * > request_map;

/*
 * reap_stale_async_jobs () - drop finished jobs that have been sitting in
 *   request_map for longer than sco.iAsyncJobTtlSec because the client
 *   never called gettaskstatus / job_status to collect the result.
 *   a job still in progress (status == 0) is never removed here.
 *
 *   caller must already hold cm_mutex.
 */
static void
reap_stale_async_jobs (void)
{
  time_t now = time (NULL);
  map < INT64, async_request * > ::iterator itor = request_map.begin ();

  while (itor != request_map.end ())
    {
      async_request *cur = itor->second;

      if (cur->status != 0 && (now - cur->finished_at) > sco.iAsyncJobTtlSec)
	{
	  itor = request_map.erase (itor);
#ifndef WINDOWS
	  pthread_mutex_destroy (cur->mutex);
	  pthread_cond_destroy (cur->cond);
	  delete cur->mutex;
	  delete cur->cond;
#endif
	  delete cur;
	  continue;
	}

      if (cur->status == 0 && !cur->is_long_async_job
	  && (now - cur->created_at) > sco.iAsyncLongJobSec)
	{
	  string task_name = cur->request.get ("task", "unknown").asString ();

	  LOG_ERROR ("reap_stale_async_jobs : job %lld (task '%s', db '%s') has been "
		     "running for %d sec, past async_long_job_sec (%d sec); "
		     "it is being left in request_map until it actually finishes.",
		     (long long) cur->uuid, task_name.c_str (), join_dbnames (cur->db_names).c_str (),
		     (int) (now - cur->created_at), sco.iAsyncLongJobSec);

	  /* log this only once per job, not on every reap_stale_async_jobs () call */
	  cur->is_long_async_job = true;
	}

      if (cur->status == 0 && cur->is_cancellable && !cur->is_cancel_failure_logged)
	{
	  int remaining_pid = cur->cancel_control.get_status ().remaining_pid;

	  if (remaining_pid != 0)
	    {
	      LOG_ERROR ("%s : cancel failed, process %d is still running after it was killed; waiting for its end.",
			 describe_job (*cur).c_str (), remaining_pid);
	      cur->is_cancel_failure_logged = true;
	    }
	}

      ++itor;
    }
}


#ifdef WINDOWS
DWORD WINAPI
cm_async_request_handler (LPVOID lpArg)
#else
void *
cm_async_request_handler (void *lpArg)
#endif
{
  int index = 0;
  nvplist *cli_request, *cli_response;
  async_request *async_param = (async_request *) lpArg;
  Json::Value &request = async_param->request;
  Json::Value &response = async_param->response;
  /* what it stays as if the task ends before it runs its utility */
  CANCEL_CHILD_RESULT run_result = CANCEL_CHILD_NOT_STARTED;

  cli_request = nv_create (5, NULL, "\n", ":", "\n");
  cli_response = nv_create (5, NULL, "\n", ":", "\n");
  if (async_param->is_cancellable)
    {
      set_thread_cancel_control (&async_param->cancel_control, &run_result);
    }
  try
    {
      json_to_nv (request, NULL, cli_request);
      ch_build_request (request, cli_request);
      ch_process_request (cli_request, cli_response);
      nv_to_json (cli_response, NULL, index, response);
    }
  catch (exception &e)
    {
      response["status"] = STATUS_FAILURE;
      response["note"] = e.what ();
    }
  catch (...)
    {
      LOG_ERROR ("cm_async_request_handler : unhandled non-standard exception "
		 "while processing an async task.");
      response["status"] = STATUS_FAILURE;
      response["note"] = "internal server error";
    }
  if (async_param->is_cancellable)
    {
      set_thread_cancel_control (NULL, NULL);
      /*
       * An accepted cancel decides the response, whatever the task made of
       * the end of its utility. The exception is CANCEL_CHILD_WAIT_FAILED:
       * the utility may still be running, so the failure is kept. A cancel
       * dropped because the utility had ended by itself is not one of them:
       * the response is that of the task.
       */
      if (!async_param->cancel_control.begin_finishing ())
	{
	  if (run_result != CANCEL_CHILD_WAIT_FAILED)
	    {
	      set_cancelled_response (response, request.get ("task", "").asString (),
				      run_result == CANCEL_CHILD_CANCELLED);
	    }
	  LOG_ERROR ("%s : %s.", describe_job (*async_param).c_str (),
		     describe_cancel_result (run_result, async_param->cancel_control.get_status ().sent_signal));
	}
      else if (async_param->cancel_control.get_status ().cancel_dropped)
	{
	  LOG_ERROR ("%s : not cancelled, the utility had already ended by itself.",
		     describe_job (*async_param).c_str ());
	}
    }

  nv_destroy (cli_request);
  nv_destroy (cli_response);

#ifndef WINDOWS
  pthread_mutex_lock (async_param->mutex);
#endif
  {
    /*
     * scoped so cm_lock_guard's destructor (mutex_unlock (cm_mutex))
     * fires only at the closing brace below - i.e. strictly after the
     * broadcast+unlock on the POSIX branch, preserving the invariant
     * documented there.
     */
    cm_lock_guard lg;
    async_param->finished_at = time (NULL);
    async_param->status = 1;

    db_running_async_done (async_param->db_names);

    if (async_param->holds_async_slot)
      {
	async_job_slot_release ();
      }
    if (async_param->holds_timeout_fallback_slot)
      {
	async_timeout_fallback_release ();
      }
#ifndef WINDOWS
    /*
     * NOTE: pthread_cond_broadcast () must happen while async_param->mutex
     * is still held, and pthread_mutex_unlock () must come strictly after
     * it - do not reorder these two calls.
     * cm_mutex must also stay held across this broadcast+unlock
     */
    pthread_cond_broadcast (async_param->cond);
    pthread_mutex_unlock (async_param->mutex);
#endif
  }

  return NULL;
}

/*
 * put_uuid () - write a job's uuid into a response as a JSON string.
 *   the vendored jsoncpp in this tree predates 64-bit JSON number
 *   support (Json::Value only has a 32-bit Int/UInt, no Int64/UInt64),
 *   so assigning an INT64 uuid straight into a Json::Value would
 *   silently truncate it once the uuid grows past 2^32. encoding it as
 *   a string sidesteps that and round-trips losslessly through
 *   parse_uuid (), which already accepts numeric strings.
 */
static void
put_uuid (Json::Value &response, INT64 uuid)
{
  char buf[32];
  snprintf (buf, sizeof (buf), "%lld", (long long) uuid);
  response["uuid"] = buf;
}

/*
 * next_async_uuid () - the next unique async-job uuid.
 *
 *   ASYNC_UUID_SEQ_BITS is defined above, next to g_cms_uuid, which
 *   needs it too.
 *
 *   The high bits are g_cms_start_ms - this process's start time in
 *   milliseconds, captured once in cub_cm_init_env (). The low
 *   ASYNC_UUID_SEQ_BITS bits are a per-run sequence, but - unlike
 *   before - not one that always starts at 0: it is lazily seeded, on
 *   this function's first call, with its own SEPARATE call to
 *   draw_async_uuid_seq_bits () - deliberately not by reading
 *   g_cms_uuid's bits; see that function's and g_cms_uuid's
 *   declarations above for why the two draws are kept independent
 *   rather than one seeding the other. Without some such
 *   randomization here, two restarts landing on the exact same
 *   g_cms_start_ms - a system clock set back to an exact earlier
 *   reading (a VM/container snapshot restore, a manual correction) -
 *   would replay the identical sequence of job uuids: the same
 *   collision g_cms_uuid itself is randomized to avoid, and one
 *   gettaskstatus's owner check does not catch either, since it only
 *   compares the requester's own _ID - a client legitimately starting
 *   a new job after the restart, under the same _ID, would be handed
 *   an uuid already tracked for a different, older job. After
 *   seeding, the sequence increments and is added (not OR-ed/masked
 *   in) exactly as before, so a run issuing more than
 *   ASYNC_UUID_SEQ_BITS worth of jobs still just carries up into the
 *   millisecond field instead of wrapping back to a value this run
 *   already handed out - now possibly sooner than before, if the seed
 *   itself starts close to that boundary, which is harmless for the
 *   same reason.
 *
 *   g_cms_start_ms is written once, during cub_cm_init_env ()'s
 *   single-threaded startup, before any request - and so any call to
 *   this function - can happen, so reading it here needs no lock of
 *   its own. seq itself is still protected by the caller's cm_mutex:
 *   this function does not lock internally, so calling it without the
 *   caller already holding cm_mutex would race on both the lazy
 *   seeding and seq++, and can hand out the same uuid twice. Both call
 *   sites (below) hold cm_lock_guard for exactly that reason.
 */
static INT64
next_async_uuid (void)
{
  static INT64 seq = -1;

  if (seq < 0)
    {
      seq = draw_async_uuid_seq_bits ("next_async_uuid ()");
    }

  return (g_cms_start_ms << ASYNC_UUID_SEQ_BITS) + seq++;
}

#ifdef WINDOWS
int
cm_execute_request_async (Json::Value &request, Json::Value &response,
			  unsigned long time_out = 600, bool no_wait = false)
{
  HANDLE hHandles;
  DWORD ThreadID;
  DWORD dwWaitResult;
  string task_name = request.get ("task", "").asString ();
  vector <string> dbnames = exclusive_dbnames_for_request (request, task_name);
  bool is_exclusive_task = is_exclusive_db_task (task_name);
  async_job_state_guard state_guard;

  if (is_exclusive_task)
    {
      string busy_name, busy_task;
      bool started;
      {
	cm_lock_guard lg;
	started = db_running_async_start (dbnames, task_name, &busy_name, &busy_task);
      }
      if (!started)
	{
	  return build_db_busy_response (response, busy_name, busy_task);
	}
      state_guard.set_marker (dbnames);
    }

  if (no_wait)
    {
      bool acquired;
      {
	cm_lock_guard lg;
	acquired = async_job_slot_try_acquire ();
      }
      if (!acquired)
	{
	  return build_async_task_limit_response (response);
	}
      state_guard.set_slot ();
    }

  async_request_guard pstmt_guard;
  async_request *pstmt = pstmt_guard.get ();

  pstmt->request = request;
  pstmt->status = 0;
  pstmt->created_at = time (NULL);
  pstmt->finished_at = 0;
  pstmt->db_names = is_exclusive_task ? dbnames : vector <string> ();
  pstmt->requester_id = request.get ("_ID", "").asString ();
  pstmt->holds_async_slot = no_wait;
  pstmt->holds_timeout_fallback_slot = false;
  pstmt->is_long_async_job = false;
  pstmt->is_cancellable = no_wait && is_cancellable_task (task_name);
  pstmt->is_cancel_failure_logged = false;
  {
    cm_lock_guard lg;
    pstmt->uuid = next_async_uuid ();
  }

  hHandles =
	  CreateThread (NULL, 0, cm_async_request_handler, pstmt, 0, &ThreadID);
  if (hHandles == NULL)
    {
      return build_server_header (response, ERR_WITH_MSG,
				  "failed to execute task");
    }

  /*
   * the worker thread now owns pstmt and is solely responsible for
   * releasing the marker/slot exactly once (see
   * cm_async_request_handler ()); both guards' jobs here are done.
   */
  pstmt_guard.disarm ();
  state_guard.disarm ();

  if (no_wait)
    {
      CloseHandle (hHandles);
      {
	cm_lock_guard lg;
	reap_stale_async_jobs ();
	request_map[pstmt->uuid] = pstmt;
      }

      put_uuid (response, pstmt->uuid);
      response["job-status"] = "running";
      return build_server_header (response, ERR_NO_ERROR, "none");
    }

  dwWaitResult = WaitForSingleObject (hHandles, time_out * 1000);    //  time-out interval

  if (dwWaitResult != WAIT_OBJECT_0)
    {
      CloseHandle (hHandles);
      {
	cm_lock_guard lg;
	reap_stale_async_jobs ();
	request_map[pstmt->uuid] = pstmt;
	/*
	 * the pstmt->status == 0: the job is still running past
	 * sco.iHttpTimeout and can't be cancelled, so track it as a
	 * timeout fallback job
	 */
	if (pstmt->status == 0)
	  {
	    async_timeout_fallback_acquire ();
	    pstmt->holds_timeout_fallback_slot = true;
	  }
      }
      put_uuid (response, pstmt->uuid);
      response["job-status"] = "running";
      return build_server_header (response, ERR_WITH_MSG, "timeout");
    }

  CloseHandle (hHandles);
  response = pstmt->response;
  delete (pstmt);
  return ERR_NO_ERROR;
}
#else
int
cm_execute_request_async (Json::Value &request, Json::Value &response,
			  unsigned long time_out = 600, bool no_wait = false)
{
  int err = 0;
  pthread_t async_thrd;
  timespec to;
  string task_name = request.get ("task", "").asString ();
  vector <string> dbnames = exclusive_dbnames_for_request (request, task_name);
  bool is_exclusive_task = is_exclusive_db_task (task_name);
  async_job_state_guard state_guard;

  if (is_exclusive_task)
    {
      string busy_name, busy_task;
      bool started;
      {
	cm_lock_guard lg;
	started = db_running_async_start (dbnames, task_name, &busy_name, &busy_task);
      }
      if (!started)
	{
	  return build_db_busy_response (response, busy_name, busy_task);
	}
      state_guard.set_marker (dbnames);
    }

  if (no_wait)
    {
      bool acquired;
      {
	cm_lock_guard lg;
	acquired = async_job_slot_try_acquire ();
      }
      if (!acquired)
	{
	  return build_async_task_limit_response (response);
	}
      state_guard.set_slot ();
    }

  async_request_guard pstmt_guard;
  async_request *pstmt = pstmt_guard.get ();

  err = pthread_mutex_init (pstmt->mutex, NULL);
  if (err != 0)
    {
      LOG_ERROR ("cm_execute_request_async : fail to set thread mutex.");
      return build_server_header (response, ERR_WITH_MSG,
				  "failed to run task.");
    }
  pstmt_guard.set_mutex_inited ();

  err = pthread_cond_init (pstmt->cond, NULL);
  if (err != 0)
    {
      LOG_ERROR ("cm_execute_request_async : fail to set thread condition.");
      return build_server_header (response, ERR_WITH_MSG,
				  "failed to run task.");
    }
  pstmt_guard.set_cond_inited ();

  pstmt->request = request;
  pstmt->status = 0;
  pstmt->created_at = time (NULL);
  pstmt->finished_at = 0;
  pstmt->db_names = is_exclusive_task ? dbnames : vector <string> ();
  pstmt->requester_id = request.get ("_ID", "").asString ();
  pstmt->holds_async_slot = no_wait;
  pstmt->holds_timeout_fallback_slot = false;
  pstmt->is_long_async_job = false;
  pstmt->is_cancellable = no_wait && is_cancellable_task (task_name);
  pstmt->is_cancel_failure_logged = false;

  {
    cm_lock_guard lg;
    pstmt->uuid = next_async_uuid ();
  }

  err = pthread_create (&async_thrd, NULL, cm_async_request_handler, pstmt);

  if (err != 0)
    {
      LOG_ERROR ("cm_execute_request_async : fail to create thread.");
      return build_server_header (response, ERR_WITH_MSG,
				  "failed to run task.");
    }

  /*
   * the thread is never pthread_join ()-ed (the no_wait and timeout
   * paths below return without waiting for it), so detach it up front;
   * otherwise it stays joinable forever and its resources are never
   * released.
   */
  pthread_detach (async_thrd);

  /*
   * the worker thread now owns pstmt (including pstmt->mutex/cond) and
   * is solely responsible for releasing the marker/slot exactly once;
   * both guards' jobs here are done.
   */
  pstmt_guard.disarm ();
  state_guard.disarm ();

  if (no_wait)
    {
      {
	cm_lock_guard lg;
	reap_stale_async_jobs ();
	request_map[pstmt->uuid] = pstmt;
      }

      put_uuid (response, pstmt->uuid);
      response["job-status"] = "running";
      return build_server_header (response, ERR_NO_ERROR, "none");
    }

  pthread_mutex_lock (pstmt->mutex);
  to.tv_sec = time (NULL) + time_out;
  to.tv_nsec = 0;
  err = 0;
  while (pstmt->status == 0 && err == 0)
    {
      err = pthread_cond_timedwait (pstmt->cond, pstmt->mutex, &to);
    }
  bool finished = (pstmt->status != 0);
  pthread_mutex_unlock (pstmt->mutex);
  if (!finished)
    {
      string task_name = request.get ("task", "unknown").asString();
      /* register the still-running job so gettaskstatus can
       * find it later. the original code returned here without ever
       */
      {
	cm_lock_guard lg;
	reap_stale_async_jobs ();
	request_map[pstmt->uuid] = pstmt;
	/*
	 * track this as a timeout fallback job
	 */
	if (pstmt->status == 0)
	  {
	    async_timeout_fallback_acquire ();
	    pstmt->holds_timeout_fallback_slot = true;
	  }
      }
      put_uuid (response, pstmt->uuid);
      response["job-status"] = "running";
      LOG_ERROR ("cm_execute_request_async : Timeout %ld secs: task '%s'. %s",
		 time_out, task_name.c_str(), join_dbnames (dbnames).c_str ());
      return build_server_header (response, ERR_WITH_MSG, "timeout");
    }

  /*
   * safe to destroy immediately: this point is only reached once
   * pstmt->status != 0, which the worker thread (cm_async_request_handler)
   * only sets while holding pstmt->mutex, and it broadcasts pstmt->cond
   * before releasing that same mutex (see the NOTE there). since this
   * waiter had to reacquire pstmt->mutex inside pthread_cond_timedwait ()
   * to observe that status and then unlocked it just above, the worker
   * has necessarily already finished both its broadcast and its unlock
   * by the time we get here - so there is no thread left touching
   * pstmt->mutex/cond for these destroys to race with.
   */
  pthread_mutex_destroy (pstmt->mutex);
  pthread_cond_destroy (pstmt->cond);
  delete pstmt->mutex;
  delete pstmt->cond;
  response = pstmt->response;
  delete (pstmt);
  return ERR_NO_ERROR;
}
#endif

static bool
parse_uuid (const Json::Value &v, INT64 &out)
{
  if (v.isInt ())
    {
      out = v.asInt ();
      return true;
    }

  if (v.isUInt ())
    {
      out = v.asUInt ();
      return true;
    }

  if (v.isString ())
    {
      const string s = v.asString ();
      if (s.empty ())
	{
	  return false;
	}

      /*
       * strtoull ()/_strtoui64 () accept a leading '-' and wrap it into
       * a huge unsigned value instead of failing
       */
      if (s[0] == '-')
	{
	  return false;
	}

      char *endptr = NULL;
      errno = 0;
      /* strtoull (not strtoul): on Windows "unsigned long" is only 32
       * bits, which would silently truncate a uuid here even though
       * uuid/out are a full 64-bit INT64. */
#if defined (WINDOWS)
      unsigned long long parsed = _strtoui64 (s.c_str (), &endptr, 10);
#else
      unsigned long long parsed = strtoull (s.c_str (), &endptr, 10);
#endif
      if (endptr == s.c_str () || *endptr != '\0' || errno == ERANGE
	  || parsed > (unsigned long long) INT64_MAX)
	{
	  return false;
	}

      out = (INT64) parsed;
      return true;
    }

  return false;
}

/*
 * set_running_response () - the gettaskstatus answer for a job that has not
 *   finished: whether it can be cancelled now, and if a cancel could not end
 *   it, "error" "cancel_failed" and the process that remains.
 *
 *   job(in): the job. caller must hold cm_mutex.
 */
static void
set_running_response (Json::Value &response, const async_request &job)
{
  CANCELLABLE_STATE state = get_cancellable_state (job);
  int remaining_pid = job.is_cancellable ? job.cancel_control.get_status ().remaining_pid : 0;

  put_uuid (response, job.uuid);
  response["job-status"] = "running";
  response["cancellable"] = (state == CANCELLABLE_YES) ? "yes" : "no";
  if (state != CANCELLABLE_YES)
    {
      response["cancellable-reason"] = get_not_cancellable_reason (state);
    }

  if (remaining_pid == 0)
    {
      build_server_header (response, ERR_NO_ERROR, "none");
      return;
    }

  /* the job goes on until the process ends; its database stays busy until then */
  response["error"] = "cancel_failed";
  response["remaining-pid"] = remaining_pid;
  build_server_header (response, ERR_WITH_MSG,
		       "The job was cancelled, but a process of its utility is still running after it was killed. "
		       "The job ends when the process ends.");
}

/*
 * cub_check_async_status () - handle a "gettaskstatus"
 *   poll for a job previously started with "async":"yes" (or one that
 *   fell back to async because it ran past sco.iHttpTimeout).
 *
 *   `response` is the final answer, whether the lookup succeeded or not.
 *   caller must hold cm_mutex.
 *
 *   The user who started the job and an administrator get its status. Anyone
 *   else gets "invalid uuid".
 *
 *   is_admin(in): as for cub_cancel_async_job ()
 */
static void
cub_check_async_status (const Json::Value &request, Json::Value &response, bool is_admin)
{
  INT64 uuid;
  map < INT64, async_request * > ::iterator itor;

  reap_stale_async_jobs ();

  if (!parse_uuid (request["uuid"], uuid))
    {
      build_server_header (response, ERR_WITH_MSG, "invalid uuid");
      return;
    }

  itor = request_map.find (uuid);
  if (itor == request_map.end ())
    {
      build_server_header (response, ERR_WITH_MSG, "uuid not found");
      return;
    }

  if (request.get ("_ID", "").asString () != itor->second->requester_id && !is_admin)
    {
      build_server_header (response, ERR_WITH_MSG, "invalid uuid");
      return;
    }

  if (itor->second->status == 0)
    {
      set_running_response (response, *itor->second);
      return;
    }

  /* NOTE: a finished job is intentionally left in request_map here,
   * not erased/deleted on this first successful poll - a client is
   * free to call gettaskstatus for the same uuid more than once (e.g.
   * a status-check retry, or more than one part of the client polling
   * independently) and should keep getting the same finished result
   * each time. the job is only ever reclaimed by reap_stale_async_jobs
   * (), once sco.iAsyncJobTtlSec seconds have passed since it was
   * finished (see cm.conf's "async_job_ttl_sec"). */
  response = itor->second->response;
  put_uuid (response, itor->second->uuid);
  response["job-status"] = (response["status"].isString () &&
			    response["status"].asString () == STATUS_SUCCESS) ? "success" : "error";
}

/*
 * refuse_cancel () - answer a canceltask that is refused, and log it
 *
 *   job(in): the job that uuid names, or NULL if there is none
 *   reason(in): the note of the response
 */
static void
refuse_cancel (const Json::Value &request, Json::Value &response, const async_request *job, const char *reason)
{
  string message = "cancel refused: " + string (reason);

  if (job != NULL)
    {
      message += ", " + describe_job (*job);
    }
  ext_ut_error_log (request, message.c_str ());
  build_server_header (response, ERR_WITH_MSG, reason);
}

/*
 * is_async_job_of_other_user () - true if "uuid" of the request names a job
 *   that another user started. caller must hold cm_mutex.
 */
static bool
is_async_job_of_other_user (const Json::Value &request)
{
  INT64 uuid;
  map < INT64, async_request * > ::const_iterator itor;

  if (!parse_uuid (request["uuid"], uuid))
    {
      return false;
    }
  itor = request_map.find (uuid);
  return itor != request_map.end () && request.get ("_ID", "").asString () != itor->second->requester_id;
}

/*
 * cub_cancel_async_job () - handle a "canceltask": ask for the job "uuid" to
 *   be cancelled. It does not wait for the job to end; gettaskstatus tells
 *   the result. `response` is the final answer. caller must hold cm_mutex.
 *
 *   The job can be cancelled by the user who started it and by an
 *   administrator. Anyone else gets "invalid uuid", as from gettaskstatus.
 *
 *   is_admin(in): the requester is an administrator. It is needed only for a
 *           job of another user (is_async_job_of_other_user ()), and the
 *           caller finds it before it takes cm_mutex: dbmt_user_has_auth ()
 *           can wait long for the lock of cmdb.pass.
 */
static void
cub_cancel_async_job (const Json::Value &request, Json::Value &response, bool is_admin)
{
  INT64 uuid;
  string requester_id;
  map < INT64, async_request * > ::iterator itor;
  CANCELLABLE_STATE state;

  response["task"] = "canceltask";
  reap_stale_async_jobs ();

  if (!parse_uuid (request["uuid"], uuid))
    {
      refuse_cancel (request, response, NULL, "invalid uuid");
      return;
    }

  itor = request_map.find (uuid);
  if (itor == request_map.end ())
    {
      refuse_cancel (request, response, NULL, "uuid not found");
      return;
    }

  async_request &job = *itor->second;

  requester_id = request.get ("_ID", "").asString ();
  if (requester_id != job.requester_id && !is_admin)
    {
      refuse_cancel (request, response, &job, "invalid uuid");
      return;
    }

  put_uuid (response, job.uuid);
  if (job.status != 0)
    {
      refuse_cancel (request, response, &job, "the job is already finished");
      return;
    }

  state = get_cancellable_state (job);
  /* the utility may have ended since then: only request_cancel () decides */
  if (state == CANCELLABLE_YES && job.cancel_control.request_cancel () != CANCEL_REQUEST_ACCEPTED)
    {
      state = get_cancellable_state (job);
    }
  if (state != CANCELLABLE_YES)
    {
      response["cancellable"] = "no";
      refuse_cancel (request, response, &job, get_not_cancellable_reason (state));
      return;
    }

  LOG_ERROR ("%s : cancel requested by '%s'.", describe_job (job).c_str (), requester_id.c_str ());
  build_server_header (response, ERR_NO_ERROR, "none");
}

/*
 * fill_server_identity () - fill in this CMS process's own identity
 */
static void
fill_server_identity (Json::Value &target)
{
  time_t now = time (NULL);
  char start_time_buf[64];
  struct tm start_tm = {};

  if (LOCALTIME_R (&g_cms_start_time, &start_tm) != NULL)
    {
      strftime (start_time_buf, sizeof (start_time_buf), "%Y-%m-%d %H:%M:%S %z", &start_tm);
    }
  else
    {
      start_time_buf[0] = '\0';
    }
  target["version"] = makestring (BUILD_NUMBER);
  target["start_time"] = start_time_buf;
  target["pid"] = (int) getpid ();
  target["uptime_sec"] = (int) (now - g_cms_start_time);
  /* g_cms_uuid is this CMS process instance's own identity - see its
   * declaration above. Encode it as a string for the same reason
   * put_uuid () does for job uuids (the vendored jsoncpp has no 64-bit
   * JSON number type). */
  put_uuid (target, g_cms_uuid);
}

/*
 * ext_get_server_info () - handle a "getserverinfo" query.
 */
int
ext_get_server_info (Json::Value &request, Json::Value &response)
{
  response["task"] = request["task"].asString ();
  fill_server_identity (response);
  return build_server_header (response, ERR_NO_ERROR, "none");
}

/*
 * ext_get_server_status () - handle a "getserverstatus" query: an
 *   admin-only, instant (no worker thread, no external process) health
 *   snapshot of the async-job subsystem, plus this CMS process's own
 *   identity (version/start_time/pid/uptime) and the engine version
 *   it's running against.
 */
int
ext_get_server_status (Json::Value &request, Json::Value &response)
{
  response["task"] = request["task"].asString ();
  response["CUBRID_engine_version"] = cubrid_version_build;

  {
    Json::Value server_info;
    fill_server_identity (server_info);
    response["server-information"] = server_info;
  }

  time_t now = time (NULL);

  reap_stale_async_jobs ();

  Json::Value conf;
  conf["cm_port"] = sco.iCMS_port;
  conf["async_job_ttl_sec"] = sco.iAsyncJobTtlSec;
  conf["async_long_job_sec"] = sco.iAsyncLongJobSec;
  conf["max_num_async_task"] = sco.iMaxNumAsyncTask;
  conf["http_timeout"] = sco.iHttpTimeout;
  response["cm-conf"] = conf;

  int total = 0, running = 0, finished_pending_ttl = 0, long_jobs = 0;
  int oldest_running_sec = 0;
  Json::Value long_job_list;

  for (map < INT64, async_request * >::iterator itor = request_map.begin ();
       itor != request_map.end (); ++itor)
    {
      async_request *cur = itor->second;

      total++;

      if (cur->status != 0)
	{
	  finished_pending_ttl++;
	  continue;
	}

      running++;

      int elapsed_sec = (int) (now - cur->created_at);
      if (elapsed_sec > oldest_running_sec)
	{
	  oldest_running_sec = elapsed_sec;
	}

      if (cur->is_long_async_job)
	{
	  long_jobs++;

	  Json::Value j;
	  put_uuid (j, cur->uuid);
	  j["task"] = cur->request.get ("task", "unknown").asString ();
	  j["db_name"] = join_dbnames (cur->db_names);
	  j["requester_id"] = cur->requester_id;
	  j["elapsed_sec"] = elapsed_sec;
	  long_job_list.append (j);
	}
    }

  Json::Value req_map_status;
  req_map_status["map_size"] = total;
  req_map_status["running"] = running;
  req_map_status["finished_pending_ttl"] = finished_pending_ttl;
  req_map_status["long_jobs"] = long_jobs;
  req_map_status["longest_task_running_sec"] = oldest_running_sec;
  req_map_status["long_job_list"] = long_job_list;
  response["request-map"] = req_map_status;

  Json::Value slot;
  slot["num_async_job_running"] = num_running_async_tasks;
  slot["max_async_job"] = sco.iMaxNumAsyncTask;
  slot["num_timeout_fallback_jobs"] = num_timeout_fallback_jobs;
  response["async-slot"] = slot;

  Json::Value db_busy;
  for (map <string, string>::iterator itor = db_running_async.begin ();
       itor != db_running_async.end (); ++itor)
    {
      Json::Value d;
      d["task"] = itor->second;
      d["db_name"] = itor->first;
      db_busy.append (d);
    }
  response["db-running-async"] = db_busy;

  Json::Value statdump_list;
  vector <T_STATDUMPD_INFO> statdumpd_info = get_statdump_daemon_list ();
  for (vector <T_STATDUMPD_INFO>::iterator itor = statdumpd_info.begin ();
       itor != statdumpd_info.end (); ++itor)
    {
      Json::Value s;
      s["db_name"] = itor->db_name;
      s["interval"] = itor->interval;
      s["pid"] = itor->pid;
      s["status"] = itor->status;
      s["started"] = itor->started;
      statdump_list.append (s);
    }
  response["statdump-daemon"] = statdump_list;

  return build_server_header (response, ERR_NO_ERROR, "none");
}

int
cub_cm_request_handler (Json::Value &request, Json::Value &response)
{
  bool want_async = false;
  bool dispatched = false;
  bool is_job_request = false;
  bool is_admin_needed = false;
  string task_name;

  if (!request["task"].isString ())
    {
      build_server_header (response, ERR_PARAM_MISSING, "Parameter(task) missing in the request.");
      return 1;
    }
  request["_TASK"] = request["task"].asString ();

  {
    /*
     * everything in this scope runs with cm_mutex held; cm_lock_guard's
     * destructor releases it on every exit path below
     */
    cm_lock_guard lg;

    if (ext_ut_validate_token (request, response) != ERR_NO_ERROR)
      {
	response["task"] = request["task"].asString();
	return 1;
      }

    if (!ext_ut_validate_auth (request))
      {
	/* every HTTP task is checked here; keep the refused attempt */
	ext_ut_error_log (request, "The user don't have authority to execute the task");
	response["status"] = STATUS_FAILURE;
	response["note"] = "The user don't have authority to execute the task: " + request["task"].asString();
	response["task"] = request["task"].asString();

	return 1;
      }

    task_name = request["task"].asString ();
    is_job_request = (task_name == "gettaskstatus" || task_name == "canceltask");

    if (is_job_request)
      {
	is_admin_needed = is_async_job_of_other_user (request);
      }

    /*
     * ext_get_server_status () reads request_map/db_running_async/the
     * async-slot counters directly, with no locking of its own
     */
    if (task_name == "getserverstatus")
      {
	dispatched = true;
	if (cub_cm_extend_request (request, response))
	  {
	    return 1;
	  }
      }
  }

  if (is_job_request)
    {
      /* reads cmdb.pass, so not with cm_mutex held: every other request would wait */
      bool is_admin = is_admin_needed && dbmt_user_has_auth (request["_ID"].asString ().c_str (), AU_ADMIN);
      cm_lock_guard lg;

      if (task_name == "gettaskstatus")
	{
	  cub_check_async_status (request, response, is_admin);
	}
      else
	{
	  cub_cancel_async_job (request, response, is_admin);
	}
      return 1;
    }

  if (!dispatched && cub_cm_extend_request (request, response))
    {
      return 1;
    }

  const Json::Value &async_val = request.get ("async", "no");
  want_async = async_val.isString ()
	       && uStringEqual (async_val.asString ().c_str (), "yes")
	       && is_async_capable_task (task_name);

  cm_execute_request_async (request, response, sco.iHttpTimeout, want_async);

  return 1;
}

