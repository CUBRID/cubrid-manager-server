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

#include "cm_log.h"

#include <string.h>
#include <string>
#include <cctype>

#ifdef WINDOWS
#include <Psapi.h>
#else
#include <sys/statvfs.h>
#include <dirent.h>
#include <sys/stat.h>
#endif

#include "cm_dep.h"
#include "cm_stat.h"
#include "cm_cmd_exec.h"
#include "cm_server_util.h"
#include "cm_log_name.h"
#include "cm_task_file.h"
#include "cm_text_encryption.h"
#include "cm_server_extend_interface.h"
#if defined (WINDOWS)
#include <winsock2.h>		/* gethostname (); it came with cm_mailer.h before */
#endif
#include "cm_mon_stat.h"
#include "cm_user.h"
#include "cm_session_ip.h"
#include "cm_smtp_client.h"

#include <fstream>
#include <sstream>
#include <set>
#include <utility>
#include <vector>

using namespace std;

#ifndef MAX_PATH
#define MAX_PATH   260
#endif

#if defined(WINDOWS)
#define snprintf _snprintf
#ifndef strncasecmp
#define strncasecmp _strnicmp
#endif
#endif

#define MIN_PASSWD_LENGTH 4

/* execautostart: the result of a broker that the user may not start */
#define AUTO_START_BROKER_NO_AUTH "skipped: starting a broker requires the BRK authority"


static T_EXTEND_TASK_INFO ext_task_info[] =
{
  {"getsysdiskinfo", 0, ext_get_sys_diskinfo, AU_ANY},
  {"getprocstat", 0, ext_get_proc_info, AU_ANY},
  {"setloglevel", 0, ext_set_log_level, AU_ADMIN},
  {"setautostart", 0, ext_set_auto_start, AU_DBC | AU_DBO | AU_JOB},
  {"getautostart", 0, ext_get_auto_start, AU_ANY},
  {"getautojobconf", 0, ext_get_autojob_conf, AU_DBC | AU_DBO | AU_JOB},
  {"setautojobconf", 0, ext_set_autojob_conf, AU_DBC | AU_DBO | AU_JOB},
  {"execautostart", 0, ext_exec_auto_start, AU_DBC | AU_DBO},
  {"getdberrorlog", 0, ext_get_db_err_log, AU_ANY},
  {"getbrokerlog", 0, ext_get_broker_start_log, AU_ANY},
#if !defined (NDEBUG)
  {"sendmail", 0, ext_send_mail, AU_DBC | AU_DBO | AU_MON},
#endif
  {"automail", 0, ext_exec_auto_mail, AU_DBC | AU_DBO | AU_JOB},
  {"readprivatedata", 0, ext_read_private_data, AU_DBC | AU_DBO | AU_BRK},
  {"writeprivatedata", 0, ext_write_private_data, AU_DBC | AU_DBO | AU_BRK},
  {"setautoexecquery", 0, ext_set_autoexec_query, AU_DBC | AU_DBO | AU_JOB},
  {"gethaapplyinfo", 0, ext_get_ha_apply_info, AU_ANY},
  {"adddbmtuser_new", 0, ext_add_dbmt_user_new, AU_ADMIN},
  {"updatedbmtuser_new", 0, ext_update_dbmt_user_new, AU_ADMIN},
  {"getdbmtuserinfo_new", 0, ext_get_dbmt_user_info_new, AU_DBC | AU_DBO},
  {"get_mon_interval", 0, ext_get_mon_interval, AU_ANY},
  {"set_mon_interval", 0, ext_set_mon_interval, AU_ADMIN},
  {"get_mon_statistic", 0, ext_get_mon_statistic, AU_ANY},
  {"getserverstatus", 0, ext_get_server_status, AU_ADMIN},
  {"getserverinfo", 0, ext_get_server_info, AU_ANY},
  {"force_logout", 0, ext_force_logout, AU_ADMIN},
  {NULL, 0, NULL, 0}
};

static int count_and_get_last_word (string str, char *word);
static int is_invalid_time (char *str);

int
build_server_header (Json::Value &response, const int status,
		     const char *note)
{
  response["status"] =
	  (status == ERR_NO_ERROR) ? STATUS_SUCCESS : STATUS_FAILURE;
  response["note"] = string (note);
  return status;
}

int
get_ext_task_info (const char *task, int access_flag,
		   T_EXT_TASK_FUNC *task_func, T_USER_AUTH *auth)
{
  int i;

  for (i = 0; ext_task_info[i].task_str != NULL; i++)
    {
      if (!strcmp (task, ext_task_info[i].task_str))
	{
	  if (access_flag < ext_task_info[i].access_level)
	    {
	      return 0;
	    }
	  if (task_func)
	    {
	      *task_func = ext_task_info[i].task_func;
	    }

	  if (auth)
	    {
	      *auth = ext_task_info[i].user_auth;
	    }

	  return 1;
	}
    }

  return 0;
}

string
ull_to_str (const unsigned long long num)
{
  char buf[MAX_PATH];
  snprintf (buf, MAX_PATH, "%llu", num);
  return string (buf);
}

#ifdef WINDOWS
int
ext_get_sys_diskinfo (Json::Value &request, Json::Value &response)
{
  int flag = 0;
  DWORD drives = GetLogicalDrives ();
  ULARGE_INTEGER total_size;
  ULARGE_INTEGER free_size;
  Json::Value drive;
  string drivename;

  while (drives)
    {
      if (drives & 1)
	{
	  drivename = 'A' + flag;
	  drivename += ":";
	  if (GetDriveType (drivename.c_str ()) == DRIVE_FIXED)
	    {
	      drive.clear ();
	      GetDiskFreeSpaceEx (drivename.c_str (), NULL, &total_size,
				  &free_size);
	      drive["name"] = drivename;
	      drive["total_size"] = ull_to_str (total_size.QuadPart);
	      drive["free_size"] = ull_to_str (free_size.QuadPart);

	      response["disk_info"].append (drive);
	    }
	}
      drives >>= 1;
      flag++;
    }

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}
#else
int
ext_get_sys_diskinfo (Json::Value &request, Json::Value &response)
{
  struct statvfs buf;
  int error;
  Json::Value drive;
  error = statvfs ("/", &buf);

  if (error < 0)
    {
      return build_server_header (response, ERR_WITH_MSG,
				  "get file system info error!");
    }

  drive["name"] = "/";
  drive["total_size"] = ull_to_str (buf.f_bsize * buf.f_blocks);
  drive["free_size"] = ull_to_str (buf.f_bsize * buf.f_bfree);

  response["disk_info"].append (drive);

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}
#endif

int
ext_get_proc_info (Json::Value &request, Json::Value &response)
{
  T_CMS_PROC_STAT stat;
  int pid;

  pid = request.get ("pid", getpid ()).asInt ();
  ut_get_proc_stat (&stat, pid);

  response["pid"] = stat.pid;
  response["cpu_kernel"] = (unsigned int) stat.cpu_kernel;
  response["cpu_user"] = (unsigned int) stat.cpu_user;
  response["mem_physical"] = (unsigned int) stat.mem_physical;
  response["mem_virtual"] = (unsigned int) stat.mem_virtual;

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

int
ext_set_log_level (Json::Value &request, Json::Value &response)
{
  unsigned int loglevel;

  loglevel = request.get ("log_level", CLog::xINFO).asUInt ();

  if (loglevel > CLog::xDEBUG)
    {
      return build_server_header (response, ERR_WITH_MSG, "invalid log level!");
    }
  CLog::GetInstance (loglevel)->setLogLevel (loglevel);
  response["log_level"] = loglevel;
  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

/*
 * load_json_from_file () - file_existed, when given, is set to whether
 *   filepath exists on disk
 */
bool load_json_from_file (string filepath, Json::Value &root, bool *file_existed = NULL)
{
  bool rtn = FALSE;
  Json::Reader reader;

  if (file_existed != NULL)
    {
      struct stat st;
      *file_existed = (stat (filepath.c_str(), &st) == 0);
    }

  ifstream ifs (filepath.c_str());
  if (!ifs.bad())
    {
      rtn = reader.parse (ifs, root);
      ifs.close();
    }
  return rtn;
}

/*
 * write_json_to_file () - atomically replace filepath with root's JSON
 *   serialization.
 *
 *   This is process-crash safe (no fsync ()): if this process dies while
 *   writing or before move_file ()'s rename () runs, filepath is left
 *   untouched, since we only ever replace it after the temp file write
 *   fully succeeds. It is NOT safe against a power loss or OS crash -
 *   without an fsync (), the filesystem can reorder or delay flushing the
 *   temp file's data blocks and the rename ()'s directory-entry update to
 *   disk (e.g. ext4 data=writeback), so an unclean shutdown around this
 *   call could leave filepath renamed into place but empty or truncated
 *   on the next boot. Should that happen to autojobs.conf, ext_set_auto_jobs ()'s
 *   corrupt-file-refusal would then keep refusing to overwrite it until an admin
 *   intervenes manually.
 */
bool write_json_to_file (string filepath, Json::Value &root)
{
  char tmp_path[PATH_MAX];

  /*
   * Write to a fresh temp file first, then move_file () it over filepath,
   * rather than truncating filepath in place.
   */
  if (gen_tempfile_path (tmp_path, sco.dbmt_tmp_dir, "DBMT_json", TS_EXT_SET_AUTO_JOBS, PATH_MAX) < 0)
    {
      LOG_ERROR ("write_json_to_file (): failed to generate a temp file path for '%s'", filepath.c_str());
      return FALSE;
    }

  {
    Json::StyledWriter writer;
    ofstream ofs (tmp_path);

    if (!ofs.is_open ())
      {
	LOG_ERROR ("write_json_to_file (): failed to open temp file '%s' for '%s'",
		   tmp_path, filepath.c_str());
	return FALSE;
      }

    ofs << writer.write (root) << endl;
    ofs.close ();

    /*
     * Check for a write/close-time failure
     */
    if (ofs.fail ())
      {
	LOG_ERROR ("write_json_to_file (): failed to write '%s' (temp file '%s')",
		   filepath.c_str(), tmp_path);
	unlink (tmp_path);
	return FALSE;
      }
  }

  if (move_file (tmp_path, const_cast<char *> (filepath.c_str())) < 0)
    {
      LOG_ERROR ("write_json_to_file (): move_file () of temp file '%s' to '%s' failed",
		 tmp_path, filepath.c_str());
      unlink (tmp_path);
      return FALSE;
    }

  return TRUE;
}

int ext_cub_broker_start (Json::Value &request, Json::Value &response)
{
  string task =  request["task"].asString();
  nvplist *cli_request, *cli_response;
  char _dbmt_error[DBMT_ERROR_MSG_SIZE];
  int ret = ERR_NO_ERROR;

  memset (_dbmt_error, 0, sizeof (_dbmt_error));

  cli_request = nv_create (5, NULL, "\n", ":", "\n");
  cli_response = nv_create (5, NULL, "\n", ":", "\n");

  nv_add_nvp (cli_request, "task", task.c_str());

  if (request["bname"] != Json::Value::null)
    {
      nv_add_nvp (cli_request, "bname", request["bname"].asString().c_str());
      ret = ts2_start_broker (cli_request, cli_response, _dbmt_error);
    }
  else
    {
      ret = ts2_start_unicas (cli_request, cli_response, _dbmt_error);
    }

  if (ret == ERR_NO_ERROR)
    {
      response["status"] = STATUS_SUCCESS;
      response["note"] = STATUS_NONE;
    }
  else
    {
      response["status"] = STATUS_FAILURE;
      response["note"] = _dbmt_error;
    }
  nv_destroy (cli_request);
  nv_destroy (cli_response);
  return 0;
}

bool ext_get_auto_jobs (const string jobkey, Json::Value &jobvalue, bool *file_existed)
{
  char conf_path[MAX_PATH];
  Json::Value   root_jobs;

  if (load_json_from_file ( conf_get_dbmt_file (FID_AUTO_JOBS_CONF, conf_path), root_jobs, file_existed) == FALSE)
    {
      LOG_DEBUG ("load json from %s error.", conf_path);
      return FALSE;
    }
  if (jobkey == "")
    {
      jobvalue = root_jobs;
    }
  else
    {
      jobvalue = root_jobs[jobkey];
    }
  return TRUE;
}

bool ext_set_auto_jobs (const string jobkey, Json::Value &jobvalue)
{
  char conf_path[MAX_PATH];
  Json::Value   root_jobs;
  bool file_existed = false;

  if (load_json_from_file ( conf_get_dbmt_file (FID_AUTO_JOBS_CONF, conf_path), root_jobs, &file_existed) == FALSE)
    {
      if (file_existed)
	{
	  LOG_ERROR ("%s exists but could not be parsed as JSON; refusing to overwrite it", conf_path);
	  return FALSE;
	}

      LOG_WARN ("%s is not exist!", conf_path);
    }
  root_jobs[jobkey] = jobvalue;
  return write_json_to_file (conf_path, root_jobs);
}


int
ext_get_auto_start (Json::Value &request, Json::Value &response)
{
  Json::Value   root_jobs;
  bool file_existed = false;

  /*
   * ext_get_auto_jobs ()/ext_set_auto_jobs () have no locking of their own.
   */
  file_resource_guard guard (*cm_auto_jobs_mutex (), FID_LOCK_AUTO_JOBS);
  if (!guard.ok ())
    {
      return build_server_header (response, ERR_WITH_MSG, "failed to lock autojobs.conf");
    }

  if (ext_get_auto_jobs (EXT_JOBS_AUTO_START, root_jobs, &file_existed) == FALSE)
    {
      /*
       * A missing autojobs.conf is the normal state before anything has
       * been saved yet - report an empty auto_start.
       */
      if (file_existed)
	{
	  LOG_ERROR ("autojobs.conf exists but could not be parsed as JSON; refusing to return auto_start");
	  return build_server_header (response, ERR_WITH_MSG, "autojobs.conf is corrupt");
	}

      response[EXT_JOBS_AUTO_START] = Json::Value::null;
      return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
    }
  response[EXT_JOBS_AUTO_START] = root_jobs;

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

int
ext_set_auto_start (Json::Value &request, Json::Value &response)
{
  Json::Value   root_jobs;
  JSON_FIND_V (request, EXT_JOBS_AUTO_START,
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(auto_start) missing in the request"));

  JSON_FIND_V (request, "service",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(service) missing in the request"));

  file_resource_guard guard (*cm_auto_jobs_mutex (), FID_LOCK_AUTO_JOBS);
  if (!guard.ok ())
    {
      return build_server_header (response, ERR_WITH_MSG, "failed to lock autojobs.conf");
    }

  {
    bool file_existed = false;

    if (ext_get_auto_jobs (EXT_JOBS_AUTO_START, root_jobs, &file_existed) == FALSE)
      {
	if (file_existed)
	  {
	    LOG_ERROR ("autojobs.conf exists but could not be parsed as JSON; refusing to update auto_start");
	    return build_server_header (response, ERR_WITH_MSG, "autojobs.conf is corrupt");
	  }

	LOG_WARN ("autojob configure file is not exist or error format!");
      }
  }

  root_jobs[request["service"].asString()] = request[EXT_JOBS_AUTO_START];

  if (ext_set_auto_jobs ( EXT_JOBS_AUTO_START, root_jobs) == FALSE)
    {
      LOG_WARN ("set auto_start jobs fail!");
      return build_server_header (response, ERR_WITH_MSG, "set auto_start jobs fail!");
    }

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

int
ext_get_autojob_conf (Json::Value &request, Json::Value &response)
{
  Json::Value root_jobs;
  string key = request.get ("service", "").asString();
  bool file_existed = false;

  file_resource_guard guard (*cm_auto_jobs_mutex (), FID_LOCK_AUTO_JOBS);
  if (!guard.ok ())
    {
      return build_server_header (response, ERR_WITH_MSG, "failed to lock autojobs.conf");
    }

  if (ext_get_auto_jobs (key, root_jobs, &file_existed) == FALSE)
    {
      if (file_existed)
	{
	  LOG_ERROR ("autojobs.conf exists but could not be parsed as JSON; refusing to return '%s'", key.c_str());
	  return build_server_header (response, ERR_WITH_MSG, "autojobs.conf is corrupt");
	}

      response["jobconf"] = Json::Value::null;
      return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
    }

  /*
   * The password is never returned. smtp_server of mail_config, which an
   * older autojobs.conf can still have, is not used (automail sends through
   * smtp_server of cm.conf), so it is not returned either.
   */
  if (key == EXT_JOBS_MAIL_CONF && root_jobs.isObject ())
    {
      root_jobs.removeMember ("password");
      root_jobs.removeMember ("smtp_server");
    }
  else if (key.empty () && root_jobs.isObject () && root_jobs.isMember (EXT_JOBS_MAIL_CONF)
	   && root_jobs[EXT_JOBS_MAIL_CONF].isObject ())
    {
      /* no service: the whole autojobs.conf, mail_config included */
      root_jobs[EXT_JOBS_MAIL_CONF].removeMember ("password");
      root_jobs[EXT_JOBS_MAIL_CONF].removeMember ("smtp_server");
    }

  response["jobconf"] = root_jobs;

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

/*
 * mail_conf_string () - a string member of a mail configuration; "" if it
 *   is missing or not a string.
 */
static string
mail_conf_string (const Json::Value &mail_conf, const char *key)
{
  if (!mail_conf.isObject () || !mail_conf.isMember (key) || !mail_conf[key].isString ())
    {
      return "";
    }
  return mail_conf[key].asString ();
}

/* what setautojobconf stores as the password of mail_config */
typedef enum
{
  MAIL_PASSWORD_STORE_NEW,	/* the password of the request, encrypted */
  MAIL_PASSWORD_KEEP_STORED,	/* the stored one, as it is */
  MAIL_PASSWORD_STORE_EMPTY,	/* "": no password */
  MAIL_PASSWORD_REQUIRED	/* none: the request is refused */
} T_MAIL_PASSWORD_DECISION;

/*
 * decide_mail_password_to_store () - which password setautojobconf stores
 *   with a new mail_config.
 *
 *   getautojobconf does not return the password, so a client saving the
 *   rest of mail_config has none to send back: a missing or empty password
 *   keeps the stored one. That holds only while username stays the same.
 *   With another username the stored password would be tried for that
 *   account on the SMTP server, and the automail answer would tell whether
 *   it fits; so it is kept only when there is none to keep, and otherwise a
 *   password is required. An empty username means no authentication, so
 *   nothing is kept.
 *
 *   return: T_MAIL_PASSWORD_DECISION
 *   jobconf (in): mail_config of the request; username, if any, is a string
 *   stored (in): mail_config in autojobs.conf; null if there is none
 */
static T_MAIL_PASSWORD_DECISION
decide_mail_password_to_store (const Json::Value &jobconf, const Json::Value &stored)
{
  string username, stored_username, stored_password;

  if (jobconf.isMember ("password") && jobconf["password"].isString ()
      && !jobconf["password"].asString ().empty ())
    {
      return MAIL_PASSWORD_STORE_NEW;
    }

  username = mail_conf_string (jobconf, "username");
  stored_username = mail_conf_string (stored, "username");
  stored_password = mail_conf_string (stored, "password");

  if (username.empty () || stored_password.empty ())
    {
      return MAIL_PASSWORD_STORE_EMPTY;
    }
  if (username == stored_username)
    {
      return MAIL_PASSWORD_KEEP_STORED;
    }
  return MAIL_PASSWORD_REQUIRED;
}

int
ext_set_autojob_conf (Json::Value &request, Json::Value &response)
{
  Json::Value   root_jobs;
  string keyvalue, password;
  char encrypted[PASSWD_ENC_LENGTH];

  JSON_FIND_V (request, "service",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(service) missing in the request"));

  keyvalue = request["service"].asString();
  if (keyvalue == EXT_JOBS_MAIL_CONF && request["jobconf"].type() != Json::objectValue)
    {
      return build_server_header (response, ERR_WITH_MSG, "error mail_config format!");
    }

  /*
   * automail connects only to smtp_server of cm.conf, which only an admin
   * can set. smtp_server of mail_config is not stored: whoever may save
   * mail_config could otherwise point automail, with the saved password,
   * at a host of their own.
   */
  if (keyvalue == EXT_JOBS_MAIL_CONF && request["jobconf"].isMember ("smtp_server"))
    {
      request["jobconf"].removeMember ("smtp_server");
    }

  /* decide_mail_password_to_store () compares it with the stored one */
  if (keyvalue == EXT_JOBS_MAIL_CONF && request["jobconf"].isMember ("username")
      && !request["jobconf"]["username"].isString ())
    {
      return build_server_header (response, ERR_WITH_MSG, "username of mail_config must be a string");
    }

  /*
   * ext_set_auto_jobs () does its own internal read-modify-write of
   * autojobs.conf (load, set this one key, write the whole file back);
   * see the comment in ext_get_auto_start () above for why that needs
   * to be guarded here rather than inside ext_set_auto_jobs () itself.
   */
  file_resource_guard guard (*cm_auto_jobs_mutex (), FID_LOCK_AUTO_JOBS);
  if (!guard.ok ())
    {
      return build_server_header (response, ERR_WITH_MSG, "failed to lock autojobs.conf");
    }

  {
    /*
     * ext_set_auto_jobs () below does its own internal file_existed check
     * and silently folds a corrupt-file refusal into the same FALSE it
     * returns for every other failure, so its caller can't tell "autojobs.conf
     * is corrupt" apart from a generic write failure.
     */
    bool file_existed = false;

    if (ext_get_auto_jobs (keyvalue, root_jobs, &file_existed) == FALSE && file_existed)
      {
	LOG_ERROR ("autojobs.conf exists but could not be parsed as JSON; refusing to update '%s'", keyvalue.c_str());
	return build_server_header (response, ERR_WITH_MSG, "autojobs.conf is corrupt");
      }
  }

  if (keyvalue == EXT_JOBS_MAIL_CONF)
    {
      Json::Value &jobconf = request["jobconf"];

      /* root_jobs: the stored mail_config, read above under the same lock */
      switch (decide_mail_password_to_store (jobconf, root_jobs))
	{
	case MAIL_PASSWORD_STORE_NEW:
	  password = jobconf["password"].asString ();
	  uEncrypt (PASSWD_LENGTH, password.c_str (), encrypted);
	  jobconf["password"] = encrypted;
	  break;
	case MAIL_PASSWORD_KEEP_STORED:
	  jobconf["password"] = mail_conf_string (root_jobs, "password");
	  break;
	case MAIL_PASSWORD_REQUIRED:
	  return build_server_header (response, ERR_WITH_MSG, "password must be provided when changing username");
	case MAIL_PASSWORD_STORE_EMPTY:
	default:
	  jobconf["password"] = "";
	  break;
	}
    }

  if (ext_set_auto_jobs ( keyvalue, request["jobconf"]) == FALSE)
    {
      LOG_WARN ("set %s fail!", keyvalue.c_str());
      return build_server_header (response, ERR_WITH_MSG, "set autojob conf fail!");
    }

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

int ext_get_active_dbs (Json::Value &activedbs)
{
  T_SERVER_STATUS_RESULT *cmd_res;
  int i;
  cmd_res = cmd_cms_server_status ();
  if (cmd_res == NULL)
    {
      return 1;
    }
  T_SERVER_STATUS_INFO *info = (T_SERVER_STATUS_INFO *) cmd_res->result;
  for (i = 0; i < cmd_res->num_result; i++)
    {
      activedbs .append (info[i].db_name);
    }
  cmd_cms_result_free (cmd_res);
  return 0;
}

int ext_get_active_brokers (Json::Value &activebrokers)
{
  T_CM_BROKER_INFO_ALL uc_info;
  T_CM_BROKER_CONF uc_conf;
  T_CM_ERROR error;
  Json::Value  broker;
  int i;

  if (cm_get_broker_conf (&uc_conf, NULL, &error) < 0)
    {
      return 1;
    }
  if (cm_get_broker_info (&uc_info, &error) < 0)
    {
      activebrokers["brokerstatus"] = "OFF";
    }
  else
    {
      for (i = 0; i < uc_info.num_info; i++)
	{
	  broker["name"] = uc_info.br_info[i].name;
	  broker["state"] = uc_info.br_info[i].status;
	  activebrokers["brokers"].append (broker);
	}
      activebrokers["brokerstatus"] = "ON";
      cm_broker_info_free (&uc_info);
    }

  cm_broker_conf_free (&uc_conf);
  return 0;
}


static void
ext_autojobs_log (const char *service, const char *serv_name, const char *errmsg)
{
  time_t tt;
  struct tm tm_buf = {};
  tm *t;
  FILE *outfile;
  char logfile[MAX_PATH];
  char strbuf[MAX_PATH] = "unknown";

  tt = time (&tt);

  snprintf (logfile, MAX_PATH, "%s/%s/autojobs.log", sco.szCubrid, DBMT_LOG_DIR);

  outfile = fopen (logfile, "a");
  if (outfile == NULL)
    {
      return;
    }
  t = LOCALTIME_R (&tt, &tm_buf);
  if (t)
    {
      strftime ( strbuf, MAX_PATH, "%Y%m%d_%H:%M:%S", t);
    }
  fprintf (outfile, "%s %s %s : %s\n",strbuf, service, serv_name, errmsg);
  fclose (outfile);
}


int ext_exec_dbs_auto_start (const Json::Value &autodbs,  Json::Value &response)
{
  unsigned int i, j, found;
  char err_buf[ERR_MSG_SIZE];
  Json::Value activedbs;
  string dbname;

  if (autodbs == Json::Value::null)
    {
      return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
    }

  if (ext_get_active_dbs (activedbs))
    {
      LOG_ERROR ("get active db list failed!");
      return build_server_header (response, ERR_WITH_MSG, "get active db list failed!");
    }

  for (i = 0; i < autodbs.size(); i++)
    {
      found = 0;
      dbname = autodbs[i].asString();
      for (j = 0; j < activedbs.size(); j++)
	{
	  if (activedbs[j].asString() == dbname)
	    {
	      found = 1;
	      break;
	    }
	}

      if (found == 0)
	{
	  if (cmd_start_server ((char *)dbname.c_str(), err_buf, sizeof (err_buf)) < 0)
	    {
	      ext_autojobs_log ("databases", dbname.c_str(), err_buf);
	      response[EXT_JOBS_AUTO_START]["databases"][dbname] = err_buf;
	    }
	  else
	    {
	      ext_autojobs_log ("databases", dbname.c_str(), STATUS_SUCCESS);
	      response[EXT_JOBS_AUTO_START]["databases"][dbname] = STATUS_SUCCESS;
	    }
	}
    }

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

int ext_exec_brokers_auto_start (const Json::Value &autobrokers,  Json::Value &response)
{
  unsigned int i,t;
  Json::Value activebrokers, request;
  string bname;

  if (autobrokers == Json::Value::null || autobrokers.size() == 0)
    {
      return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
    }

  if (ext_get_active_brokers (activebrokers))
    {
      LOG_ERROR ("get active db list failed!");
      return build_server_header (response, ERR_WITH_MSG, "get active db list failed!");
    }

  if (activebrokers["brokerstatus"].asString() == "OFF")
    {
      request["task"] = "startbroker";
      ext_cub_broker_start (request, response);

      if (response["status"] != "success")
	{
	  ext_autojobs_log ("brokers", "unicas", response["note"].asString().c_str());
	  response[EXT_JOBS_AUTO_START]["brokers"]["@unicas"] = response["note"].asString();
	}
      else
	{
	  ext_autojobs_log ("brokers", "unicas", STATUS_SUCCESS);
	  response[EXT_JOBS_AUTO_START]["brokers"]["@unicas"] = STATUS_SUCCESS;
	}
    }

  for (t = 0; t < autobrokers.size(); t++)
    {
      for (i = 0; i < activebrokers["brokers"].size(); i++)
	{
	  bname = activebrokers["brokers"][i]["name"].asString();
	  if (bname == autobrokers[t].asString() &&
	      activebrokers["brokers"][i]["state"].asString() == "OFF")
	    {
	      request["task"] = "broker_start";
	      request["bname"] = bname;
	      ext_cub_broker_start (request, response);

	      if (response["status"] != "success")
		{
		  ext_autojobs_log ("brokers", bname.c_str(), response["note"].asString().c_str());
		  response[EXT_JOBS_AUTO_START]["brokers"][bname] = response["note"].asString();
		}
	      else
		{
		  ext_autojobs_log ("brokers", bname.c_str(), STATUS_SUCCESS);
		  response[EXT_JOBS_AUTO_START]["brokers"][bname] = STATUS_SUCCESS;
		}
	    }
	}
    }
  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

/*
 * report_skipped_brokers_auto_start () - write to the response and autojobs.log
 *   that the brokers of auto_start were not started, because the user has no
 *   AU_BRK. Nothing is written when no broker is registered.
 */
static void
report_skipped_brokers_auto_start (const Json::Value &autobrokers, Json::Value &response)
{
  if (!autobrokers.isArray ())
    {
      return;
    }

  for (unsigned int i = 0; i < autobrokers.size (); i++)
    {
      if (!autobrokers[i].isString ())
	{
	  continue;
	}

      const string bname = autobrokers[i].asString ();
      ext_autojobs_log ("brokers", bname.c_str (), AUTO_START_BROKER_NO_AUTH);
      response[EXT_JOBS_AUTO_START]["brokers"][bname] = AUTO_START_BROKER_NO_AUTH;
    }
}

string format_time (string str_time)
{
  string::iterator itor;
  itor = str_time.begin();
  while ( itor != str_time.end())
    {
      if (*itor == ' ' || *itor == '/' || *itor == ':')
	{
	  itor = str_time.erase (itor);
	}
      else
	{
	  itor++;
	}
    }
  return str_time;
}

/*
 * build_report_log () - the HTML body of the mail report of automail.
 *
 *   Every value put into the body is HTML escaped (smtp_html_escape ()):
 *   the log lines and the log file name come from the logs, and
 *   start_time (prev_exec) and url_prefix from mail_report, which
 *   setautojobconf stores as it is sent. url_prefix is a link only when it
 *   is an http or https URL (smtp_is_http_url ()); otherwise the link is
 *   left out, and that is logged.
 *
 *   return: the body
 *   report (in): start_time, end_time, url_prefix, dbname, log_type, and
 *                the logs in "db" or "broker"
 */
string build_report_log (Json::Value &report)
{
  unsigned int i, j;
  int log_type;
  string report_log, url_prefix, db_name, tmp_str;
  string start_time, end_time;
  Json::Value logdata;

  start_time = report.get ("start_time", "").asString();
  end_time = report.get ("end_time", "").asString();
  url_prefix = report.get ("url_prefix", "").asString();
  db_name= report.get ("dbname", "").asString();
  log_type= report.get ("log_type", 0).asInt();

  report_log = "<br>Hi, This is timed log report.";
  report_log += "<br>";
  report_log += "<br>start time : " + smtp_html_escape (start_time);
  report_log += "<br> end time : " + smtp_html_escape (end_time);
  report_log += "<br>";
  switch (log_type)
    {
    case 0:
      logdata = report["db"];
      if (logdata != Json::Value::null)
	{
	  if (logdata["result"] != Json::Value::null)
	    {
	      report_log += "<table><tr><th>Databases Log Message</th></tr>";
	      for (i = 0; i < logdata["result"].size(); i++)
		{
		  //report_log += "<td>" + logdata["result"][i]["file"].asString() + "</td>";
		  tmp_str = "<tr><td>";
		  for (j = 0; j < logdata["result"][i]["logs"].size(); j++)
		    {
		      tmp_str += "<br>" + smtp_html_escape (logdata["result"][i]["logs"][j].asString());
		      if (tmp_str.size() > 256)
			{
			  tmp_str += "<br>more logs in " + smtp_html_escape (logdata["result"][i]["file"].asString());
			  break;
			}
		    }
		  report_log += tmp_str + "</td></tr>";
		  if (report_log.size() > 1024)
		    {
		      report_log += "<tr><td>......</td></tr>";
		      break;
		    }
		}
	      report_log += "</table>";
	    }
	  else
	    {
	      report_log += "<br>*** No record ***";
	    }
	}
      else
	{
	  report_log += "<br>*** No record ***";
	}
      break;
    case 1:
      logdata = report["broker"];
      report_log += "<br>Log type : Broker start/stop log";
      if (logdata != Json::Value::null)
	{
	  if (logdata["log"] != Json::Value::null)
	    {
	      report_log += "<table><tr bgcolor=rgb(227,227,227)><th>Broker Log Description</th></tr>";
	      for (i = 0; i < logdata["log"].size(); i++)
		{
		  report_log += "<tr><td>" + smtp_html_escape (logdata["log"][i].asString()) + "</td></tr>";
		}
	      report_log += "</table>";
	    }
	  else
	    {
	      report_log += "<br>*** No record ***";
	    }
	}
      else
	{
	  report_log += "<br>*** No record ***";
	}
      break;
    default:
      break;
    }
  if (smtp_is_http_url (url_prefix))
    {
      report_log += "<br>See More Detail Log: <a href=\"" + smtp_html_escape (url_prefix) + "\">CUBRID Web Manager</a>";
    }
  else if (!url_prefix.empty ())
    {
      LOG_WARN ("automail: url_prefix of the mail report of %s is not an http or https URL (%s); the link is left out",
		smtp_printable (db_name).c_str (), smtp_printable (url_prefix).c_str ());
    }
  return report_log;
}

int update_next_report_time (Json::Value &mailreport)
{
  return 0;
}

/*
 * mail_report_compute_next_exec () - shared by the per-entry send loop and
 *   the save-time merge below, so a period_type that changed concurrently
 *   (see the merge) is turned into a next_exec the same way either place.
 */
static void
mail_report_compute_next_exec (unsigned int period_type, time_t cur_time, char *next_exec_time)
{
  time_t next_time;

  switch (period_type)
    {
    case 0: /* daily */
      next_time = cur_time + 24 * 60 * 60;
      break;
    case 1: /* weekly */
      next_time = cur_time + 7 * 24 * 60 * 60;
      break;
    default: /* monthly */
      next_time = cur_time + 30 * 24 * 60 * 60;
      break;
    }
  time_to_str (next_time, "%4d/%02d/%02d %02d:%02d:%02d", next_exec_time, TIME_STR_FMT_DATE_TIME);
}

/* smtp_server of cm.conf, set by ext_load_smtp_server_conf (); empty host: not set or invalid */
static string smtp_server_host;
static unsigned short smtp_server_port = 0;

/*
 * ext_load_smtp_server_conf () - check smtp_server of cm.conf, the SMTP
 *   server of automail (and of sendmail in debug builds), once at startup.
 *
 *   A value that is not host[:port] or [IPv6 address][:port] with a port
 *   from 1 to 65535 is logged and taken as not set: automail and sendmail
 *   then fail without connecting, and CMS still starts.
 */
void
ext_load_smtp_server_conf (void)
{
  T_SMTP_ADDRESS_PARSE result;
  string host;
  unsigned short port = 0;

  smtp_server_host.clear ();
  smtp_server_port = 0;

  result = smtp_parse_server_address (sco.szSmtpServer, host, port);
  if (result == SMTP_ADDRESS_EMPTY)
    {
      return;
    }
  if (result != SMTP_ADDRESS_OK)
    {
      LOG_ERROR ("invalid smtp_server in cm.conf (%s): %s; it is taken as not set, so no mail is sent",
		 smtp_printable (sco.szSmtpServer).c_str (), smtp_address_parse_name (result));
      return;
    }

  smtp_server_host = host;
  smtp_server_port = port;
  LOG_INFO ("smtp_server of cm.conf: %s, port %u", smtp_server_host.c_str (), (unsigned int) smtp_server_port);
}

/*
 * ext_get_smtp_server_conf () - the SMTP server of automail and sendmail,
 *   from smtp_server of cm.conf.
 *
 *   return: true if smtp_server is set and valid; false otherwise, with host
 *           and port unchanged
 *   host(out): host name or IP address (an IPv6 address without [])
 *   port(out): port
 */
bool
ext_get_smtp_server_conf (string &host, unsigned short &port)
{
  if (smtp_server_host.empty ())
    {
      return false;
    }
  host = smtp_server_host;
  port = smtp_server_port;
  return true;
}

/*
 * send_mail_by_conf () - send one mail through an SMTP server with the
 *   sender and account of a mail configuration: a sendmail request, or
 *   mail_config of autojobs.conf for the automatic mail report.
 *
 *   Authentication is used only when username is not empty. authtype is 1
 *   (AUTH LOGIN) or 2 (AUTH PLAIN, the default).
 *
 *   return: the result of smtp_send_mail (); SMTP_SEND_INVALID_ARGUMENT,
 *           without connecting, if the host or sender is missing or a value
 *           is invalid
 *   host(in): host name or IP address of the SMTP server
 *   port(in): its port
 *   mail_conf(in): sender, username, password, authtype
 *   receiver(in): the receiver
 *   subject(in): the subject
 *   body(in): the body
 *   body_type(in): SMTP_BODY_TEXT or SMTP_BODY_HTML
 *   detail(out): what ended the session, for the log only: it can hold the
 *                reply of the SMTP server, never the password
 */
static T_SMTP_SEND_RESULT
send_mail_by_conf (const string &host, unsigned short port, const Json::Value &mail_conf, const string &receiver,
		   const string &subject, const string &body, T_SMTP_BODY_TYPE body_type, string &detail)
{
  T_SMTP_SERVER server;
  T_SMTP_MAIL mail;
  int auth_type = SMTP_AUTH_PLAIN;

  if (mail_conf.isObject () && mail_conf.isMember ("authtype") && mail_conf["authtype"].isInt ())
    {
      auth_type = mail_conf["authtype"].asInt ();
    }
  if (auth_type != SMTP_AUTH_LOGIN && auth_type != SMTP_AUTH_PLAIN)
    {
      detail = "invalid authtype";
      return SMTP_SEND_INVALID_ARGUMENT;
    }

  server.host = host;
  server.port = port;
  server.timeout_ms = SMTP_DEFAULT_TIMEOUT_MS;
  server.username = mail_conf_string (mail_conf, "username");
  server.password = mail_conf_string (mail_conf, "password");
  server.auth = (T_SMTP_AUTH) auth_type;

  mail.sender = mail_conf_string (mail_conf, "sender");
  mail.receiver = receiver;
  mail.subject = subject;
  mail.body = body;
  mail.body_type = body_type;

  return smtp_send_mail (server, mail, detail);
}

/*
 * log_ignored_mail_config_server () - log, once per cub_manager process,
 *   that smtp_server of mail_config is ignored, when autojobs.conf still
 *   has one (setautojobconf of an older version stored it).
 *
 *   Called only from ext_exec_mail_report (), whose runs auto_mail_mutex ()
 *   serializes, so the flag needs no lock of its own.
 *
 *   mail_conf (in): mail_config of autojobs.conf
 */
static void
log_ignored_mail_config_server (const Json::Value &mail_conf)
{
  static bool logged = false;
  string smtp_server;

  if (logged)
    {
      return;
    }
  smtp_server = mail_conf_string (mail_conf, "smtp_server");
  if (smtp_server.empty ())
    {
      return;
    }
  LOG_WARN ("automail: smtp_server of mail_config in autojobs.conf (%s) is ignored; "
	    "the SMTP server is smtp_server of cm.conf", smtp_printable (smtp_server).c_str ());
  logged = true;
}

int ext_exec_mail_report (Json::Value &mailreport,  Json::Value &response)
{
  unsigned int i, period_type, save_flag = 0;
  Json::Value log_request, log_response, mail_conf;
  /*
   * Content (not index) of every entry actually sent this round, plus
   * its new next_exec/prev_exec
   */
  Json::Value sent_updates (Json::arrayValue);
  time_t cur_time;
  char format_time[PATH_MAX], next_exec_time[PATH_MAX];
  string next_exec, prev_exec, mailhead, mailbody, userpasswd, receiver, detail;
  string smtp_host;
  unsigned short smtp_port = SMTP_DEFAULT_PORT;
  bool smtp_server_set;
  char decrypted[PASSWD_LENGTH + 1];
  T_SMTP_SEND_RESULT send_result;

  if (mailreport == Json::Value::null || mailreport.size() == 0)
    {
      return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
    }

  {
    file_resource_guard guard (*cm_auto_jobs_mutex (), FID_LOCK_AUTO_JOBS);
    if (!guard.ok ())
      {
	return build_server_header (response, ERR_WITH_MSG, "failed to lock autojobs.conf");
      }

    if (ext_get_auto_jobs (EXT_JOBS_MAIL_CONF, mail_conf) == FALSE)
      {
	LOG_ERROR ("get mail config failed!");
	return build_server_header (response, ERR_WITH_MSG, "get mail config failed!");
      }
  }

  if (mail_conf == Json::Value::null || mail_conf["onoff"].asInt() == 0)
    {
      return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
    }

  userpasswd = mail_conf.get ("password", "").asString();
  uDecrypt (PASSWD_LENGTH, userpasswd.c_str(), decrypted);
  mail_conf["password"] = decrypted;

  /*
   * The SMTP server is smtp_server of cm.conf only. Without it every mail of
   * this run fails without connecting, and each is logged with the reason;
   * smtp_server of mail_config, which an older autojobs.conf can still
   * have, is never used.
   */
  log_ignored_mail_config_server (mail_conf);
  smtp_server_set = ext_get_smtp_server_conf (smtp_host, smtp_port);

  cur_time = time (NULL);
  time_to_str (cur_time, "%4d/%02d/%02d %02d:%02d:%02d", format_time, TIME_STR_FMT_DATE_TIME);
  for (i = 0; i < mailreport.size(); i++)
    {
      if (mailreport[i]["receiver"] == Json::Value::null)
	{
	  continue;
	}
      if (mailreport[i]["dbname"]  == Json::Value::null)
	{
	  continue;
	}
      if (mailreport[i]["url_prefix"]  == Json::Value::null)
	{
	  continue;
	}

      next_exec = "";
      prev_exec = "";
      mailbody = "";
      if (mailreport[i]["prev_exec"] != Json::Value::null)
	{
	  prev_exec = mailreport[i]["prev_exec"].asString();
	}
      if (mailreport[i]["next_exec"] != Json::Value::null)
	{
	  next_exec = mailreport[i]["next_exec"].asString();
	}
      if ( strcmp (format_time, next_exec.c_str()) < 0)
	{
	  continue;
	}

      log_request["dbname"] = mailreport[i]["dbname"].asString();
      log_request["start_time"] = prev_exec;
      log_request["end_time"] = format_time;

      mailhead = "Log Report for CUBRID";

      log_response["dbname"] = mailreport[i]["dbname"].asString();
      log_response["url_prefix"] = mailreport[i]["url_prefix"].asString();
      log_response["start_time"] = prev_exec;
      log_response["end_time"] = format_time;
      log_response["log_type"] = mailreport[i].get ("log_type", 0).asInt();

      ext_get_db_err_log (log_request, log_response["db"]);
      ext_get_broker_start_log (log_request, log_response["broker"]);
      mailbody += build_report_log (log_response);

      receiver = mailreport[i]["receiver"].isString () ? mailreport[i]["receiver"].asString () : "";
      if (smtp_server_set)
	{
	  send_result = send_mail_by_conf (smtp_host, smtp_port, mail_conf, receiver, mailhead, mailbody,
					   SMTP_BODY_HTML, detail);
	}
      else
	{
	  send_result = SMTP_SEND_INVALID_ARGUMENT;
	  detail = "smtp_server of cm.conf is not set or is invalid";
	}
      if (send_result != SMTP_SEND_OK)
	{
	  LOG_ERROR ("automail: the mail report of %s to %s was not sent: %s: %s",
		     smtp_printable (mailreport[i]["dbname"].asString ()).c_str (), smtp_printable (receiver).c_str (),
		     smtp_send_result_name (send_result), detail.c_str ());
	}

      /* the result only: the reply of the SMTP server stays in the log */
      {
	Json::Value sent;
	sent["receiver"] = receiver;
	sent["message"] = (send_result == SMTP_SEND_OK) ? "Mail sent." : "Failed to send mail.";
	response["response"].append (sent);
      }

      period_type = mailreport[i].get ("period_type", 2).asInt();
      mail_report_compute_next_exec (period_type, cur_time, next_exec_time);
      mailreport[i]["next_exec"] = next_exec_time;
      mailreport[i]["prev_exec"] = format_time;
      save_flag = 1;

      {
	Json::Value upd;
	upd["dbname"] = mailreport[i]["dbname"];
	upd["receiver"] = mailreport[i]["receiver"];
	upd["url_prefix"] = mailreport[i]["url_prefix"];
	upd["period_type"] = (int) period_type;
	upd["next_exec"] = next_exec_time;
	upd["prev_exec"] = format_time;
	sent_updates.append (upd);
      }
    }

  if (save_flag)
    {
      /*
       * Guarded only for this write, reacquired fresh here rather than
       * held since the read above
       */
      file_resource_guard guard (*cm_auto_jobs_mutex (), FID_LOCK_AUTO_JOBS);
      if (guard.ok ())
	{
	  /*
	   * a concurrent setautojobconf may have changed mail_report on disk
	   * in the meantime. Re-read it fresh here
	   */
	  Json::Value current;
	  bool report_existed = false;

	  if (ext_get_auto_jobs (EXT_JOBS_MAIL_REPORT, current, &report_existed) == FALSE)
	    {
	      if (report_existed)
		{
		  LOG_ERROR ("failed to save mail_report to autojobs.conf after sending mail: "
			     "autojobs.conf is corrupt");
		  return build_server_header (response, ERR_NO_ERROR,
					      "mail send attempted but schedule not saved; "
					      "the same report may be resent next time");
		}

	      /* autojobs.conf missing is normal; fall back to our own copy. */
	      current = mailreport;
	    }
	  else if (current == Json::Value::null || !current.isArray ())
	    {
	      LOG_WARN ("mail_report changed to a non-array value on disk while mail was "
			"being sent (likely a concurrent setautojobconf); not saving the "
			"updated next_exec/prev_exec to avoid overwriting that change");
	      /*
	       * unlike the autojobs.conf-corrupt case above, mail_report
	       * itself is gone/replaced here, so there is no on-disk
	       * array left for the next run to find this entry in and resend
	       */
	      return build_server_header (response, ERR_NO_ERROR,
					  "mail send attempted; schedule not saved because "
					  "mail_report was changed concurrently");
	    }

	  /*
	   * dbname/receiver/url_prefix is not guaranteed unique (nothing
	   * validates that on setautojobconf), so a current[] entry that
	   * has already been claimed by an earlier sent_updates[] match
	   * must not be matched again, or a duplicate entry's update is
	   * silently dropped while the first duplicate absorbs both.
	   */
	  Json::Value consumed (Json::arrayValue);
	  for (unsigned int j = 0; j < current.size (); j++)
	    {
	      consumed[j] = false;
	    }

	  for (unsigned int u = 0; u < sent_updates.size (); u++)
	    {
	      for (unsigned int j = 0; j < current.size (); j++)
		{
		  if (!consumed[j].asBool () &&
		      current[j].get ("dbname", Json::Value::null) == sent_updates[u]["dbname"] &&
		      current[j].get ("receiver", Json::Value::null) == sent_updates[u]["receiver"] &&
		      current[j].get ("url_prefix", Json::Value::null) == sent_updates[u]["url_prefix"])
		    {
		      int sent_period_type = sent_updates[u].get ("period_type", 2).asInt ();
		      int cur_period_type = current[j].get ("period_type", 2).asInt ();

		      if (cur_period_type != sent_period_type)
			{
			  char recomputed_next_exec[PATH_MAX];

			  mail_report_compute_next_exec ((unsigned int) cur_period_type, cur_time,
							 recomputed_next_exec);
			  current[j]["next_exec"] = recomputed_next_exec;
			}
		      else
			{
			  current[j]["next_exec"] = sent_updates[u]["next_exec"];
			}
		      current[j]["prev_exec"] = sent_updates[u]["prev_exec"];
		      consumed[j] = true;
		      break;
		    }
		}
	    }

	  if (ext_set_auto_jobs ("mail_report", current) == FALSE)
	    {
	      LOG_ERROR ("failed to save mail_report to autojobs.conf after sending mail");
	      return build_server_header (response, ERR_NO_ERROR,
					  "mail send attempted but schedule not saved; "
					  "the same report may be resent next time");
	    }
	}
      else
	{
	  LOG_ERROR ("failed to lock autojobs.conf while saving mail_report");
	  return build_server_header (response, ERR_NO_ERROR,
				      "mail send attempted but schedule not saved; "
				      "the same report may be resent next time");
	}
    }

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

/*
 * auto_mail_mutex () - serializes the automail runs.
 *
 *   Tasks run outside cm_mutex, and ext_exec_auto_mail () releases the
 *   autojobs.conf lock right after reading the schedule, so two automail
 *   requests at the same time would both see the same next_exec and both
 *   send the report.
 *
 *   It is only ever taken with mutex_trylock (): a run can take as long as
 *   the SMTP server makes it, and the requests run on the HTTP worker
 *   threads, so a request that finds a run in progress returns at once
 *   instead of waiting (that run sends whatever is due).
 */
static mutex_t *
auto_mail_mutex (void)
{
  struct holder
  {
    mutex_t m;
    holder (void)
    {
      mutex_init (m);
    }
    ~holder (void)
    {
      /* deliberately empty */
    }
  };
  static holder h;

  return &h.m;
}

int ext_exec_auto_mail (Json::Value &request,  Json::Value &response)
{
  Json::Value mail_report;

  /* held for the whole run, on every exit path, when it could be taken */
  mutex_scope run_lock (*auto_mail_mutex (), mutex_scope::try_lock);

  if (!run_lock.owns_lock ())
    {
      LOG_INFO ("automail is already running; this request is skipped");
      return build_server_header (response, ERR_NO_ERROR, "automail is already running");
    }

  /*
   * Only this one read takes the autojobs.conf lock. It used to hold that
   * lock for the whole call, including ext_exec_mail_report ()'s
   * log-scanning and send_mail_by_conf () SMTP send below;
   * run_lock above keeps two automail runs from sending the same report
   */
  {
    file_resource_guard guard (*cm_auto_jobs_mutex (), FID_LOCK_AUTO_JOBS);
    if (!guard.ok ())
      {
	return build_server_header (response, ERR_WITH_MSG, "failed to lock autojobs.conf");
      }

    if (ext_get_auto_jobs (EXT_JOBS_MAIL_REPORT, mail_report) == FALSE)
      {
	LOG_WARN ("get mail report config failed!");
	return build_server_header (response, ERR_WITH_MSG, "get mail report config failed!");
      }
  }

  return ext_exec_mail_report (mail_report, response);
}

int ext_exec_auto_start (Json::Value &request, Json::Value &response)
{
  Json::Value autojobs;
  string dbname;

  {
    /*
     * only the read itself needs to be atomic with respect to a
     * concurrent writer (see ext_get_auto_start () above); the
     * ext_exec_*_auto_start () calls below don't touch autojobs.conf,
     * so the guard is released before them rather than held across
     * however long starting brokers/databases takes.
     */
    file_resource_guard guard (*cm_auto_jobs_mutex (), FID_LOCK_AUTO_JOBS);
    if (!guard.ok ())
      {
	return build_server_header (response, ERR_WITH_MSG, "failed to lock autojobs.conf");
      }

    if (ext_get_auto_jobs (EXT_JOBS_AUTO_START, autojobs) == FALSE)
      {
	LOG_DEBUG ("get auto start jobs failed.");
	return build_server_header (response, ERR_WITH_MSG, "get auto start jobs failed.");
      }
  }

  if (autojobs == Json::Value::null)
    {
      return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
    }

  /* the task needs DBC or DBO, but only a user with BRK may start a broker */
  if (dbmt_user_has_auth (request["_ID"].asString ().c_str (), AU_BRK))
    {
      ext_exec_brokers_auto_start (autojobs["brokers"], response);
    }
  else
    {
      report_skipped_brokers_auto_start (autojobs["brokers"], response);
    }
  ext_exec_dbs_auto_start (autojobs["databases"], response);

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

int ext_exec_auto_jobs (Json::Value &request, Json::Value &response)
{
  ext_exec_auto_start (request, response);
  // Fix for TOOLS-3452
  // Delivery this fuctionality next version Aug/3/2013
  //ext_exec_auto_mail(request, response);
  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}


int ext_get_db_err_log (Json::Value &request, Json::Value &response)
{
  string start_d, end_d;
  string dbname;
  char log_dir[PATH_MAX],  find_file[PATH_MAX], format_time[PATH_MAX];
  char buf[COMPOSED_PATH_MAX], logbuf[1024];	/* buf: <log dir>/<file name>, as getloginfo */
  char err_log_path[PATH_MAX];
  bool has_err_log_path;
#if defined(WINDOWS)
  WIN32_FIND_DATA data;
  HANDLE handle;
  int found;
#else
  DIR *dirp = NULL;
  struct dirent *dp = NULL;
#endif
  struct stat statbuf;
  char *fname;
  int logsize = 0;
  Json::Value logitem;
  FILE *fd;
  JSON_FIND_V (request, "dbname",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbname) missing in the request"));

  dbname = request["dbname"].asString();
  if (request["start_time"] != Json::Value::null)
    {
      start_d = request["start_time"].asString();
    }
  if (request["end_time"] != Json::Value::null)
    {
      end_d = request["end_time"].asString();
    }
  response["start_time"] = start_d;
  response["end_time"] = end_d;
  response["dbname"] = dbname;

  if (uRetrieveDBDirectory (dbname.c_str(), log_dir) != ERR_NO_ERROR)
    {
      return build_server_header (response, ERR_DBDIRNAME_NULL, "Can not find the directory!");
    }

  /* error_log of cubrid.conf, e.g. server/<dbname>.err: a log of the database whatever its name */
  has_err_log_path = (ts_get_db_err_log_path (dbname.c_str (), err_log_path, sizeof (err_log_path))
		      == DB_ERR_LOG_PATH_RESOLVED);
  /* looked up once here, not for each file of the directory */
  const ut_file_entry err_log_file (has_err_log_path ? err_log_path : "");
  const std::string server_log_dir = std::string (sco.szCubrid) + "/" + CUBRID_ERROR_LOG_DIR;

  /*
   * Read the log file path (st from stat ()) into response, unless its time
   * is out of start_d - end_d. false once the logs overflow.
   */
  auto read_log = [&] (const char *path, const struct stat &st) -> bool
  {
    time_to_str (st.st_mtime, "%4d/%02d/%02d %02d:%02d:%02d", format_time, TIME_STR_FMT_DATE_TIME);
    if ((!start_d.empty () && strcmp (start_d.c_str (), format_time) > 0)
	|| (!end_d.empty () && strcmp (end_d.c_str (), format_time) < 0))
      {
	return true;
      }
    if ((fd = fopen (path, "r")) == NULL)
      {
	return true;
      }
    logitem.clear ();
    logitem["file"] = path;
    while (fgets (logbuf, sizeof (logbuf), fd) != NULL)
      {
	ut_trim (logbuf);
	logitem["logs"].append (logbuf);
	logsize++;
	if (logsize > 2000)
	  {
	    break;
	  }
      }
    fclose (fd);
    response["result"].append (logitem);
    if (logsize > 2000)
      {
	response["overflow"] = 1;
	return false;
      }
    return true;
  };
  bool overflow = false;
#if !defined(WINDOWS)
  /*
   * A file is read once. The server keeps <db>_latest.err, a symbolic link
   * to the log it writes, in the directory of that log
   * (er_file_create_link_to_current_log_file ()), so the log would come
   * twice: as itself and through the link. The links are read after the
   * files, and only one that leads to a file not read yet, e.g. the
   * error_log a running server opened before cubrid.conf was changed.
   */
  std::set<std::pair<dev_t, ino_t>> read_files;
  std::vector<std::string> links;
  struct stat lstatbuf;
#endif

  snprintf (find_file, PATH_MAX - 1, "%s/%s", sco.szCubrid, CUBRID_ERROR_LOG_DIR);
#if defined(WINDOWS)
  snprintf (&find_file[strlen (find_file)], PATH_MAX - strlen (find_file) - 1, "/*");
  if ((handle = FindFirstFile (find_file, &data)) == INVALID_HANDLE_VALUE)
#else
  if ((dirp = opendir (find_file)) == NULL)
#endif
    {
      return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
    }
#if defined(WINDOWS)
  for (found = 1; found; found = FindNextFile (handle, &data))
#else
  while ((dp = readdir (dirp)) != NULL)
#endif
    {
#if defined(WINDOWS)
      fname = data.cFileName;
#else
      fname = dp->d_name;
#endif
      if (!ut_is_db_server_err_log (fname, dbname.c_str ())
	  && ! (has_err_log_path && err_log_file.is (server_log_dir, fname)))
	{
	  continue;
	}
      if (snprintf (buf, sizeof (buf), "%s/%s", server_log_dir.c_str (), fname) >= (int) sizeof (buf))
	{
	  /* a cut path names another file, or none */
	  continue;
	}
      if (stat (buf, &statbuf) != 0 || !ut_is_regular_file_mode (statbuf.st_mode))
	{
	  continue;
	}
#if !defined(WINDOWS)
      if (lstat (buf, &lstatbuf) == 0 && S_ISLNK (lstatbuf.st_mode))
	{
	  links.push_back (buf);
	  continue;
	}
      read_files.insert (std::make_pair (statbuf.st_dev, statbuf.st_ino));
#endif
      if (!read_log (buf, statbuf))
	{
	  overflow = true;
	  break;
	}
    }
#if defined(WINDOWS)
  FindClose (handle);
  (void) overflow;		/* no <db>_latest.err link on Windows */
#else
  closedir (dirp);

  for (std::vector<std::string>::size_type i = 0; i < links.size () && !overflow; i++)
    {
      if (stat (links[i].c_str (), &statbuf) == 0 && ut_is_regular_file_mode (statbuf.st_mode)
	  && read_files.insert (std::make_pair (statbuf.st_dev, statbuf.st_ino)).second)
	{
	  overflow = !read_log (links[i].c_str (), statbuf);
	}
    }
#endif

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}


int ext_get_broker_start_log (Json::Value &request, Json::Value &response)
{
  char log_file[PATH_MAX];
  char logbuf[1024];
  FILE *fd;
  string start_d, end_d;
  char *tok[2];
  string format_time, strlog;
  int logsize = 0;

  snprintf (log_file, PATH_MAX - 1, "%s/%s/cubrid_broker.log", sco.szCubrid, CUBRID_BROKER_LOG_DIR);
  fd = fopen (log_file, "r");
  if (fd == NULL)
    {
      return build_server_header (response, ERR_WITH_MSG, "Can't find cubrid_broker.log");
    }

  if (request["start_time"] != Json::Value::null)
    {
      start_d = request["start_time"].asString();
    }
  if (request["end_time"] != Json::Value::null)
    {
      end_d = request["end_time"].asString();
    }
  response["start_time"] = start_d;
  response["end_time"] = end_d;
  response["file"] = log_file;

  while (fgets (logbuf, sizeof (logbuf), fd) != NULL)
    {
      ut_trim (logbuf);
      strlog = logbuf;
      if (string_tokenize (logbuf, tok, 2) < 0)
	{
	  continue;
	}
      format_time = string (tok[0]) + " " + string (tok[1]);
      if (!start_d.empty() && strcmp (start_d.c_str(), format_time.c_str()) > 0)
	{
	  continue;
	}
      if (!end_d.empty() && strcmp (end_d.c_str(), format_time.c_str()) < 0)
	{
	  continue;
	}
      response["log"].append (strlog);
      logsize++;
      if (logsize > 2000)
	{
	  response["overflow"] = 1;
	  break;
	}
    }
  fclose (fd);
  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

#if !defined (NDEBUG)
/*
 * ext_send_mail () - the sendmail task, debug builds only: send one mail
 *   through the SMTP server of smtp_server in cm.conf.
 *
 *   Release builds do not offer it: a request that sends a mail of its own
 *   to any receiver through the SMTP server of CMS can be used to send mail
 *   in the name of others, through a relay that trusts the CMS host.
 *
 *   smtp_server of the request is ignored. username and password may be
 *   left out for a server without authentication.
 *
 *   The response says only whether the mail was sent: the reply of the SMTP
 *   server and the kind of error (refused, timed out, name not resolved)
 *   would tell the requester about hosts it cannot reach itself, so they go
 *   to the CMS log only. The one other message is for smtp_server not set,
 *   which is the state of this server, not of another host.
 */
int ext_send_mail (Json::Value &request, Json::Value &response)
{
  string receiver, host, detail;
  unsigned short port = 0;
  T_SMTP_SEND_RESULT send_result;
  T_SMTP_BODY_TYPE body_type = SMTP_BODY_TEXT;

  JSON_FIND_V (request, "sender",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(sender) missing in the request"));
  JSON_FIND_V (request, "receiver",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(receiver) missing in the request"));

  if (!ext_get_smtp_server_conf (host, port))
    {
      return build_server_header (response, ERR_WITH_MSG, "smtp_server is not configured in cm.conf.");
    }

  if (request.isMember ("body_type") && request["body_type"].isInt () && request["body_type"].asInt () == 1)
    {
      body_type = SMTP_BODY_HTML;
    }
  receiver = mail_conf_string (request, "receiver");
  send_result = send_mail_by_conf (host, port, request, receiver, mail_conf_string (request, "msg_header"),
				   mail_conf_string (request, "msg_body"), body_type, detail);
  if (send_result != SMTP_SEND_OK)
    {
      LOG_ERROR ("sendmail: the mail to %s was not sent: %s: %s", smtp_printable (receiver).c_str (),
		 smtp_send_result_name (send_result), detail.c_str ());
      return build_server_header (response, ERR_WITH_MSG, "Failed to send mail.");
    }

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}
#endif

int ext_write_private_data (Json::Value &request, Json::Value &response)
{
  FILE *outfile;
  unsigned int i;
  string confname;
  Json::Value confdata;
  char conf_path[PATH_MAX];
  char _dbmt_error[DBMT_ERROR_MSG_SIZE];

  JSON_FIND_V (request, "confname",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(confname) missing in the request"));

  confname= request["confname"].asString();
  snprintf (conf_path, PATH_MAX, "%s/%s/%s", sco.szCubrid, DBMT_LOG_DIR, confname.c_str());

  if (!is_authorized_filename (conf_path, FOR_WRITE, _dbmt_error))
    {
      return build_server_header (response, ERR_WITH_MSG, _dbmt_error);
    }

  /* an executable file is refused and left as it is. */
  switch (ut_open_for_content_write (conf_path, &outfile, _dbmt_error, DBMT_ERROR_MSG_SIZE))
    {
    case CONTENT_WRITE_OK:
      break;
    case CONTENT_WRITE_EXECUTABLE:
      return build_server_header (response, ERR_WITH_MSG, _dbmt_error);
    default:
      return build_server_header (response, ERR_FILE_OPEN_FAIL, string ("open " + string (conf_path) + " failed!").c_str());
    }
  confdata = request["confdata"];
  for (i = 0; i < confdata.size(); i++)
    {
      fprintf (outfile, "%s\n", confdata[i].asString().c_str());
    }
  fclose (outfile);

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

int ext_read_private_data (Json::Value &request, Json::Value &response)
{
  FILE *infile;
  string confname;
  char conf_path[PATH_MAX], strbuf[1024 * 200];
  char _dbmt_error[DBMT_ERROR_MSG_SIZE];

  JSON_FIND_V (request, "confname",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(confname) missing in the request"));

  confname= request["confname"].asString();

  snprintf (conf_path, PATH_MAX, "%s/%s/%s", sco.szCubrid, DBMT_LOG_DIR, confname.c_str());

  if (!is_authorized_filename (conf_path, FOR_READ, _dbmt_error))
    {
      return build_server_header (response, ERR_FILE_OPEN_FAIL, _dbmt_error);
    }

  infile = fopen (conf_path, "r");
  if (infile == NULL)
    {
      return build_server_header (response, ERR_FILE_OPEN_FAIL, string ("open " + confname + " failed!").c_str());
    }
  while (fgets (strbuf, sizeof (strbuf), infile) != NULL)
    {
      uRemoveCRLF (strbuf);
      response["confdata"].append (strbuf);
    }
  fclose (infile);

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

/*
 * temp_file_remover - removes a temporary file when it goes out of scope
 *
 *   path is the buffer that holds the path of the temporary file; it is
 *   read when the remover goes out of scope, so the path may be made after
 *   the remover. An empty path removes nothing.
 *
 *   Declare the remover before the stream that writes the file, so that the
 *   stream is closed before the file is removed (Windows does not remove an
 *   open file).
 *
 *   keep () leaves the file: call it when the file has to stay, e.g. it
 *   could not be moved over the file it replaces.
 */
class temp_file_remover
{
  public:
    explicit temp_file_remover (const char *path)
      : m_path (path), m_keep (false)
    {
    }

    ~temp_file_remover ()
    {
      if (!m_keep && m_path[0] != '\0')
	{
	  unlink (m_path);
	}
    }

    void keep ()
    {
      m_keep = true;
    }

    temp_file_remover (const temp_file_remover &) = delete;
    temp_file_remover &operator= (const temp_file_remover &) = delete;

  private:
    const char *m_path;
    bool m_keep;
};

/*
 * The longest dbname, query_id and username of an auto-query:
 * aj_load_execquery_conf () copies them into 64-byte buffers with
 * snprintf (buf, sizeof (buf) - 1, ...), which keeps at most 62 bytes.
 */
#define AUTOEXECQUERY_WORD_MAX_LEN 62

typedef enum
{
  AUTOEXECQUERY_FIELD_OK = 0,
  AUTOEXECQUERY_FIELD_EMPTY,
  AUTOEXECQUERY_FIELD_TOO_LONG,
  AUTOEXECQUERY_FIELD_SPACE,
  AUTOEXECQUERY_FIELD_CONTROL_CHAR,
  AUTOEXECQUERY_FIELD_COMMENT_MARK
} AUTOEXECQUERY_FIELD_CHECK;

/*
 * is_autoexecquery_control_char () - whether c ends or breaks a line of
 *   autoexecquery.conf: CR, LF and the other control characters, but tab
 */
static bool
is_autoexecquery_control_char (unsigned char c)
{
  return (c < 0x20 && c != '\t') || c == 0x7F;
}

/*
 * check_autoexecquery_word () - check a field of autoexecquery.conf that
 *   is one word: dbname, query_id or username
 *   return: AUTOEXECQUERY_FIELD_OK, or why the value cannot be written
 *   value (in): the value of the request
 *
 *   autoexecquery.conf separates the fields with spaces, and a line that
 *   starts with '#' is a comment, so a word must not hold a space, a tab
 *   or a control character, and must not start with '#'.
 */
static AUTOEXECQUERY_FIELD_CHECK
check_autoexecquery_word (const string &value)
{
  if (value.empty ())
    {
      return AUTOEXECQUERY_FIELD_EMPTY;
    }
  if (value.length () > AUTOEXECQUERY_WORD_MAX_LEN)
    {
      return AUTOEXECQUERY_FIELD_TOO_LONG;
    }
  if (value[0] == '#')
    {
      return AUTOEXECQUERY_FIELD_COMMENT_MARK;
    }
  for (size_t i = 0; i < value.length (); i++)
    {
      unsigned char c = (unsigned char) value[i];

      if (c == ' ' || c == '\t')
	{
	  return AUTOEXECQUERY_FIELD_SPACE;
	}
      if (is_autoexecquery_control_char (c))
	{
	  return AUTOEXECQUERY_FIELD_CONTROL_CHAR;
	}
    }

  return AUTOEXECQUERY_FIELD_OK;
}

/*
 * check_autoexecquery_text () - check a field of autoexecquery.conf that
 *   may hold spaces: detail or query_string
 *   return: AUTOEXECQUERY_FIELD_OK, or why the value cannot be written
 *   value (in): the value of the request
 *
 *   Spaces and tabs are allowed; CR, LF and the other control characters
 *   would end the line or break it, so they are not. A value of only
 *   spaces is empty, as aj_load_execquery_conf () skips such a line.
 */
static AUTOEXECQUERY_FIELD_CHECK
check_autoexecquery_text (const string &value)
{
  if (value.find_first_not_of (" \t") == string::npos)
    {
      return AUTOEXECQUERY_FIELD_EMPTY;
    }
  for (size_t i = 0; i < value.length (); i++)
    {
      if (is_autoexecquery_control_char ((unsigned char) value[i]))
	{
	  return AUTOEXECQUERY_FIELD_CONTROL_CHAR;
	}
    }

  return AUTOEXECQUERY_FIELD_OK;
}

/*
 * format_autoexecquery_field_error () - the error message of a field that
 *   check_autoexecquery_word () or check_autoexecquery_text () refused
 *   return: the message. It does not hold the value, which may be long or
 *           hold control characters.
 *   name (in): the key of the field in the request
 *   result (in): the result of the check
 */
static string
format_autoexecquery_field_error (const char *name, AUTOEXECQUERY_FIELD_CHECK result)
{
  string msg = string ("Invalid ") + name + ": ";

  switch (result)
    {
    case AUTOEXECQUERY_FIELD_EMPTY:
      msg += "empty";
      break;
    case AUTOEXECQUERY_FIELD_TOO_LONG:
      msg += "longer than " + to_string (AUTOEXECQUERY_WORD_MAX_LEN) + " bytes";
      break;
    case AUTOEXECQUERY_FIELD_SPACE:
      msg += "contains a space or a tab";
      break;
    case AUTOEXECQUERY_FIELD_CONTROL_CHAR:
      msg += "contains a line break or a control character";
      break;
    case AUTOEXECQUERY_FIELD_COMMENT_MARK:
      msg += "starts with '#'";
      break;
    default:
      msg += "unknown error";
      break;
    }

  return msg;
}

/*
 * is_autoexecquery_period () - whether period is one that
 *   aj_load_execquery_conf () knows: ONE, DAY, WEEK or MONTH
 */
static bool
is_autoexecquery_period (const string &period)
{
  return period == "ONE" || period == "DAY" || period == "WEEK" || period == "MONTH";
}

/*
 * is_autoexecquery_date_token () - whether one date of the date field of
 *   detail is one that aj_execquery_get_exec_time () reads for period
 *   return: true if it is
 *   period (in): ONE, DAY, WEEK or MONTH, already checked
 *   token (in): one date, without a comma
 *
 *   ONE: YYYY/MM/DD of a date that exists. DAY: EVERYDAY. WEEK: SUN, MON, TUE, WED, THU, FRI or
 *   SAT. MONTH: a day of the month, 1 to 31.
 */
static bool
is_autoexecquery_date_token (const string &period, const string &token)
{
  static const char *const week_days[] = {"SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"};

  if (period == "ONE")
    {
      int year, month, day;

      /* YYYY/MM/DD exactly, as the documents say */
      if (token.length () != 10 || token[4] != '/' || token[7] != '/'
	  || token.find_first_not_of ("0123456789", 0) != 4
	  || token.find_first_not_of ("0123456789", 5) != 7
	  || token.find_first_not_of ("0123456789", 8) != string::npos
	  || sscanf (token.c_str (), "%d/%d/%d", &year, &month, &day) != 3)
	{
	  return false;
	}
      return is_valid_calendar_date (year, month, day);
    }
  if (period == "DAY")
    {
      return token == "EVERYDAY";
    }
  if (period == "WEEK")
    {
      for (const char *week_day : week_days)
	{
	  if (token == week_day)
	    {
	      return true;
	    }
	}
      return false;
    }
  if (period == "MONTH")
    {
      if (token.empty () || token.length () > 2 || token.find_first_not_of ("0123456789") != string::npos)
	{
	  return false;
	}
      int day = atoi (token.c_str ());
      return day >= 1 && day <= 31;
    }

  return false;
}

/*
 * is_autoexecquery_date () - whether the date field of detail (the word
 *   before the time) is a comma-separated list of dates of period
 *   return: true if it is
 *   period (in): ONE, DAY, WEEK or MONTH, already checked
 *   date (in): the date field
 *
 *   aj_load_execquery_conf () splits the field at commas, and
 *   aj_execquery_get_exec_time () does not check a date it cannot read: a
 *   field of no date (e.g. ",") was left as garbage, and a date it cannot
 *   read is taken as today, so that the query runs on a schedule no one
 *   set. An empty item (e.g. "MON,,WED") is refused as well.
 */
static bool
is_autoexecquery_date (const string &period, const string &date)
{
  size_t start = 0;

  while (true)
    {
      size_t comma = date.find (',', start);
      string token = date.substr (start, comma == string::npos ? string::npos : comma - start);

      if (!is_autoexecquery_date_token (period, token))
	{
	  return false;
	}
      if (comma == string::npos)
	{
	  return true;
	}
      start = comma + 1;
    }
}

/*
 * _find_dba_password () - find the stored password of an auto-query entry
 *   return: ERR_NO_ERROR when found, ERR_FILE_OPEN_FAIL when
 *           autoexecquery.conf cannot be opened, ERR_WITH_MSG when no
 *           entry matches
 *   dbname (in): database name
 *   query_id (in): auto-query id
 *   db_user (in): DB user the query runs as
 *   owner (in): CMS user that owns the entry (_ID of the session)
 *   userpass (out): the encrypted password, PASSWD_ENC_LENGTH bytes
 *   _dbmt_error (out): error message
 *
 *   The password is reused only from the entry whose dbname, query_id,
 *   DB user and owner are all the same as the request, so that a CMS user
 *   cannot copy a password that another CMS user stored, or the password
 *   of another DB user, into an entry of their own.
 */
static int _find_dba_password (const string &dbname, const string &query_id, const string &db_user,
			       const string &owner, char *userpass, char *_dbmt_error)
{
  char autoexecquery_conf_file[PATH_MAX];
  ifstream conf_file;
  char line_buf[MAX_JOB_CONFIG_FILE_LINE_LENGTH];
  bool is_find = false;

  autoexecquery_conf_file[0] = '\0';
  line_buf[0] = '\0';

  conf_get_dbmt_file (FID_AUTO_EXECQUERY_CONF, autoexecquery_conf_file);
  conf_file.open (autoexecquery_conf_file, ios::in);
  if (!conf_file.good())
    {
      strncpy (_dbmt_error, autoexecquery_conf_file, DBMT_ERROR_MSG_SIZE);
      return ERR_FILE_OPEN_FAIL;
    }

  strncpy (userpass, "", PASSWD_ENC_LENGTH);

  while (conf_file.getline (line_buf, sizeof (line_buf)))
    {
      istringstream stream_buf (line_buf);
      string tmp_dbname;
      string tmp_queryid;
      string tmp_id;
      string tmp_password;
      string tmp_owner;

      stream_buf >> tmp_dbname >> tmp_queryid >> tmp_id >> tmp_password >> tmp_owner;

      if (tmp_dbname == dbname && tmp_queryid == query_id && tmp_id == db_user && tmp_owner == owner)
	{
	  strncpy (userpass, tmp_password.c_str(), PASSWD_ENC_LENGTH - 1);
	  userpass[PASSWD_ENC_LENGTH - 1] = '\0';
	  is_find = true;
	  break;
	}
    }
  conf_file.close();

  if (!is_find)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s",
		"No stored password of the same dbname, query_id, username and owner to reuse. "
		"Enter the password of the query.");
      return ERR_WITH_MSG;
    }

  return ERR_NO_ERROR;
}

int ext_set_autoexec_query (Json::Value &request, Json::Value &response)
{
  char autoexecquery_conf_file[PATH_MAX];
  char tmp_conf_file[PATH_MAX] = "";
  char userpass[PASSWD_ENC_LENGTH];
  char line_buf[MAX_JOB_CONFIG_FILE_LINE_LENGTH];
  char _dbmt_error[DBMT_ERROR_MSG_SIZE];
  unsigned int index = 0;  // for json operator [](UInt).
  int ret_val = 0;
  Json::Value planlist;
  Json::Value queryplan;
  string sql_script;
  string conf_item[AUTOEXECQUERY_CONF_ENTRY_NUM];
  /* removes tmp_conf_file on every return and exception; before tmp_file, see temp_file_remover */
  temp_file_remover tmp_conf_remover (tmp_conf_file);
  fstream conf_file;
  ofstream tmp_file;
  char detail2[TOKEN_LENGTH];
  AUTOEXECQUERY_FIELD_CHECK field_check;
  string conf_line;
  static const char *const plan_keys[] = {"query_id", "username", "userpass", "period", "detail", "query_string"};


  autoexecquery_conf_file[0] = '\0';
  userpass[0] = '\0';
  line_buf[0] = '\0';
  _dbmt_error[0] = '\0';

  JSON_FIND_V (request, "dbname",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbname) missing in the request"));
  JSON_FIND_V (request, "token",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(token) missing in the request"));
  JSON_FIND_V (request, "planlist",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(planlist) missing in the request"));
  if (!request["dbname"].isString ())
    {
      return build_server_header (response, ERR_WITH_MSG, "Parameter(dbname) must be a string");
    }
  if (!request["planlist"].isArray ())
    {
      return build_server_header (response, ERR_WITH_MSG, "Parameter(planlist) must be an array");
    }
  planlist = request["planlist"];

  /*
   * jsoncpp checks the type of an element with assert (), which ends the
   * process instead of throwing, so check it before reading a key of it.
   * isObject () is true for null too: an empty planlist keeps its error
   * of JSON_FIND_V below.
   */
  if (!planlist[index].isObject ())
    {
      return build_server_header (response, ERR_WITH_MSG, "An element of planlist must be an object");
    }
  JSON_FIND_V (planlist[index], "queryplan",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(planquery) missing in the request"));
  if (!planlist[index]["queryplan"].isArray ())
    {
      return build_server_header (response, ERR_WITH_MSG, "Parameter(queryplan) must be an array");
    }
  queryplan = planlist[index]["queryplan"];

  // dbname
  conf_item[0] = request["dbname"].asString();
  if ((field_check = check_autoexecquery_word (conf_item[0])) != AUTOEXECQUERY_FIELD_OK)
    {
      return build_server_header (response, ERR_WITH_MSG,
				  format_autoexecquery_field_error ("dbname", field_check).c_str ());
    }

  /*
   * autoexecquery.conf is also rewritten by auto_conf_execquery_delete ()/
   * auto_conf_execquery_rename ()/auto_conf_execquery_update_dbuser (),
   * which take cm_auto_conf_mutex ().
   */
  file_resource_guard guard (*cm_auto_conf_mutex (), FID_LOCK_AUTO_CONF);
  if (!guard.ok ())
    {
      return build_server_header (response, ERR_WITH_MSG, "internal lock error");
    }

  conf_get_dbmt_file (FID_AUTO_EXECQUERY_CONF, autoexecquery_conf_file);
  if (access (autoexecquery_conf_file, F_OK) == 0)
    {
      conf_file.open (autoexecquery_conf_file, ios::in);
    }
  else
    {
      conf_file.open (autoexecquery_conf_file, ios::in | ios::out);
    }
  if (!conf_file.good())
    {
      char tmp[DBMT_ERROR_MSG_SIZE];
      snprintf (tmp, DBMT_ERROR_MSG_SIZE-1, "File(%s) open error", autoexecquery_conf_file);
      return build_server_header (response, ERR_FILE_OPEN_FAIL, tmp);
    }

  // open a temp file for new auto query config.
  gen_tempfile_path (tmp_conf_file, sco.dbmt_tmp_dir, "DBMT_task", TS_EXT_SET_AUTO_EXEC_QRY, PATH_MAX);
  tmp_file.open (tmp_conf_file, ios::out);
  if (!tmp_file.good())
    {
      return build_server_header (response, ERR_FILE_OPEN_FAIL, "Temporal file open error.");
    }

  /* The manager id was set from the session by ext_ut_validate_token (); the
   * opaque token no longer encodes it. */
  conf_item[4] = request["_ID"].asString();

  while (conf_file.getline (line_buf, sizeof (line_buf)))
    {
      istringstream stream_buf (line_buf);
      string ignored_info, db_name, db_uid;

      stream_buf >> db_name >> ignored_info >> ignored_info >> ignored_info >>  db_uid;

      if (db_name != conf_item[0] || db_uid != conf_item[4])
	{
	  tmp_file << line_buf << endl;
	}

    }
  if (!conf_file.eof () || conf_file.bad ())
    {
      /*
       * a line longer than line_buf (written before this check existed, or
       * edited by hand) or a read error stopped the loop: the temp file has
       * only the lines before it, so it must not replace the conf file
       */
      LOG_ERROR ("setautoexecquery: %s has a line that is too long or cannot be read; it is not changed",
		 autoexecquery_conf_file);
      return build_server_header (response, ERR_WITH_MSG,
				  "autoexecquery.conf has a line that is too long or cannot be read; it is not changed");
    }
  conf_file.close();
  tmp_file.close();
  if (tmp_file.fail())
    {
      return build_server_header (response, ERR_WITH_MSG, "Temporal file write error.");
    }

  for (index = 0; index < queryplan.size(); ++index)
    {
      if (!queryplan[index].isObject ())
	{
	  return build_server_header (response, ERR_WITH_MSG, "An element of queryplan must be an object");
	}

      JSON_FIND_V (queryplan[index], "username",
		   build_server_header (response, ERR_PARAM_MISSING, "Parameter(username) missing in the request"));
      JSON_FIND_V (queryplan[index], "userpass",
		   build_server_header (response, ERR_PARAM_MISSING, "Parameter(userpass) missing in the request"));
      JSON_FIND_V (queryplan[index], "period",
		   build_server_header (response, ERR_PARAM_MISSING, "Parameter(period) missing in the request"));
      JSON_FIND_V (queryplan[index], "detail",
		   build_server_header (response, ERR_PARAM_MISSING, "Parameter(detail) missing in the request"));
      JSON_FIND_V (queryplan[index], "query_string",
		   build_server_header (response, ERR_PARAM_MISSING, "Parameter(query_string) missing in the request"));
      JSON_FIND_V (queryplan[index], "query_id",
		   build_server_header (response, ERR_PARAM_MISSING, "Parameter(query_id) missing in the request"));

      for (size_t i = 0; i < sizeof (plan_keys) / sizeof (plan_keys[0]); i++)
	{
	  if (!queryplan[index][plan_keys[i]].isString ())
	    {
	      string msg = string ("Parameter(") + plan_keys[i] + ") must be a string";

	      return build_server_header (response, ERR_WITH_MSG, msg.c_str ());
	    }
	}

      tmp_file.open (tmp_conf_file, ios::out | ios::app);
      if (!tmp_file.good())
	{
	  return build_server_header (response, ERR_FILE_OPEN_FAIL, "Temporal file open error.");
	}


      // query_id
      conf_item[1] = queryplan[index]["query_id"].asString();

      if ((field_check = check_autoexecquery_word (conf_item[1])) != AUTOEXECQUERY_FIELD_OK)
	{
	  return build_server_header (response, ERR_WITH_MSG,
				      format_autoexecquery_field_error ("query_id", field_check).c_str ());
	}

      // the name of dba
      conf_item[2] = queryplan[index]["username"].asString();
      if ((field_check = check_autoexecquery_word (conf_item[2])) != AUTOEXECQUERY_FIELD_OK)
	{
	  return build_server_header (response, ERR_WITH_MSG,
				      format_autoexecquery_field_error ("username", field_check).c_str ());
	}

      // get password after encrpition.
      // if password equals to "none" or "<<AUTO_QUERY_EMPTY_PASSWD>>",
      // that means this query plan just use empty password.
      // if password equals to "unknown" or "<<AUTO_QUERY_PASSWD_NO_CHANGES>>",
      // that means this query plan just use previous password.
      // for more details, see tools-3464.
      if (queryplan[index]["userpass"].asString() == "none" ||
	  queryplan[index]["userpass"].asString() == "<<AUTO_QUERY_EMPTY_PASSWD>>")
	{
	  uEncrypt (PASSWD_LENGTH, "", userpass);
	}
      else if (queryplan[index]["userpass"].asString() == "unknown" ||
	       queryplan[index]["userpass"].asString() == "<<AUTO_QUERY_PASSWD_NO_CHANGES>>")
	{
	  if ((ret_val = _find_dba_password (conf_item[0], conf_item[1], conf_item[2], conf_item[4], userpass,
					     _dbmt_error)) != ERR_NO_ERROR)
	    {
	      return build_server_header (response, ret_val, _dbmt_error);
	    }
	}
      else
	{
	  uEncrypt (PASSWD_LENGTH, queryplan[index]["userpass"].asString().c_str(), userpass);
	}
      conf_item[3] = userpass;

      // period
      conf_item[5] = queryplan[index]["period"].asString();
      if (!is_autoexecquery_period (conf_item[5]))
	{
	  return build_server_header (response, ERR_WITH_MSG, "Invalid period: must be ONE, DAY, WEEK or MONTH");
	}

      // details of period
      conf_item[6] = queryplan[index]["detail"].asString();
      if ((field_check = check_autoexecquery_text (conf_item[6])) != AUTOEXECQUERY_FIELD_OK)
	{
	  return build_server_header (response, ERR_WITH_MSG,
				      format_autoexecquery_field_error ("detail", field_check).c_str ());
	}

      if (count_and_get_last_word (conf_item[6], detail2) != 2)
	{
	  char tmp[DBMT_ERROR_MSG_SIZE];
	  snprintf (tmp, DBMT_ERROR_MSG_SIZE-1, "Invalid time format in detail: %s", conf_item[6].c_str());
	  tmp_file.close();
	  return build_server_header (response, ERR_WITH_MSG, tmp);
	}

      {
	string date;

	istringstream (conf_item[6]) >> date;
	if (!is_autoexecquery_date (conf_item[5], date))
	  {
	    return build_server_header (response, ERR_WITH_MSG,
					("Invalid date in detail for period " + conf_item[5]
					 + ": must be YYYY/MM/DD for ONE, EVERYDAY for DAY, SUN to SAT for WEEK"
					 " or 1 to 31 for MONTH, separated by commas").c_str ());
	  }
      }

      if (detail2[0] == 'i')
	{
	  char tmp[DBMT_ERROR_MSG_SIZE];

	  if (!is_positive_number (&detail2[1]))
	    {
	      snprintf (tmp, DBMT_ERROR_MSG_SIZE-1, "Invalid interval: %s", detail2);
	      tmp_file.close();
	      return build_server_header (response, ERR_WITH_MSG, tmp);
	    }
	}
      else
	{
	  char tmp[DBMT_ERROR_MSG_SIZE];

	  if (is_invalid_time (detail2))
	    {
	      snprintf (tmp, DBMT_ERROR_MSG_SIZE-1, "Invalid time spec: %s", detail2);
	      tmp_file.close();
	      return build_server_header (response, ERR_WITH_MSG, tmp);
	    }
	}

      // get sql script, checking its length
      sql_script = queryplan[index]["query_string"].asString();
      if (sql_script.length() == 0 || sql_script.length() > MAX_AUTOQUERY_SCRIPT_SIZE)
	{
	  char tmp[DBMT_ERROR_MSG_SIZE];
	  snprintf (tmp, DBMT_ERROR_MSG_SIZE-1, "Query script too long. MAX_AUTOQUERY_SCRIPT_SIZE:%d.",
		    MAX_AUTOQUERY_SCRIPT_SIZE);
	  tmp_file.close();

	  return build_server_header (response, ERR_WITH_MSG, tmp);
	}
      if ((field_check = check_autoexecquery_text (sql_script)) != AUTOEXECQUERY_FIELD_OK)
	{
	  return build_server_header (response, ERR_WITH_MSG,
				      format_autoexecquery_field_error ("query_string", field_check).c_str ());
	}
      conf_item[7] = sql_script;

      conf_line.clear ();
      for (int i = 0; i < 7; ++i)
	{
	  conf_line += conf_item[i] + ' ';
	}
      conf_line += conf_item[7];

      /*
       * the readers of autoexecquery.conf read a line into a buffer of
       * MAX_JOB_CONFIG_FILE_LINE_LENGTH bytes: fgets () of
       * aj_load_execquery_conf () would take the rest of a longer line as
       * another entry, and getline () above would stop at it
       */
      if (conf_line.length () + 1 >= MAX_JOB_CONFIG_FILE_LINE_LENGTH)
	{
	  return build_server_header (response, ERR_WITH_MSG, "The query is too long for a line of autoexecquery.conf");
	}

      tmp_file << conf_line << endl;

      tmp_file.close();
      if (tmp_file.fail())
	{
	  return build_server_header (response, ERR_WITH_MSG, "Temporal file write error.");
	}

    }

  if (move_file (tmp_conf_file, autoexecquery_conf_file) < 0)
    {
      char tmp[DBMT_ERROR_MSG_SIZE];

      /*
       * keep tmp_conf_file: across filesystems move_file () falls back to
       * file_copy (), which truncates autoexecquery.conf first and removes it
       * on a failed write, so the temp file may be the only complete copy
       */
      tmp_conf_remover.keep ();
      /* the precisions keep the message within DBMT_ERROR_MSG_SIZE (-Wformat-truncation) */
      snprintf (tmp, sizeof (tmp), "cannot replace %.2400s; the new content is kept in %.2400s",
		autoexecquery_conf_file, tmp_conf_file);
      return build_server_header (response, ERR_WITH_MSG, tmp);
    }

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);

}

static int _read_apply_info_cmd_output (const string &stdout_file, const string &stderr_file, string (& str_result)[8])
{
  ifstream in_file;
  string line_buf;
  unsigned found;

  in_file.open (stderr_file.c_str(), ios::in);

  if (getline (in_file, line_buf))
    {
      in_file.close();
      return ERR_GENERAL_ERROR;
    }

  in_file.close();

  in_file.open (stdout_file.c_str(), ios::in);

  int i = 0;
  int j = 4;
  while (getline (in_file, line_buf))
    {
      if (line_buf.find ("Delay in Applying Copied Log") != string::npos)
	{
	  i = 2;
	  continue;
	}

      if (line_buf.find ("Delayed log page count") != string::npos)
	{
	  found = (unsigned int) line_buf.find (":");

	  str_result[i++] = line_buf.substr (found+2);
	  continue;
	}

      if (line_buf.find ("Estimated Delay") != string::npos)
	{

	  unsigned int tmp_pos = (unsigned int) line_buf.find ("second(s)");
	  found = (unsigned int) line_buf.find (":");

	  str_result[i++] = line_buf.substr (found+2, tmp_pos-found-3);
	  if (str_result[i-1] == "-")
	    {
	      str_result[i-1] = "";
	    }
	  continue;
	}

      if (line_buf.find ("*** Active") != string::npos)
	{
	  j = 6;
	  continue;
	}

      if (line_buf.find ("EOF LSA") != string::npos)
	{
	  found = (unsigned int) line_buf.find (":");
	  str_result[j] = line_buf.substr (found+2);
	  found = (unsigned int) str_result [j].find (" ");
	  str_result [j++].erase (found);

	  found = (unsigned int) line_buf.find ("|");
	  str_result[j++] = line_buf.substr (found+2);
	}
    }

  return ERR_NO_ERROR;
}

int ext_get_ha_apply_info (Json::Value &request, Json::Value &response)
{

  string opt_applyinfo = "applyinfo";
  string opt_L = "-L";
  string opt_r = "-r";
  string opt_a = "-a";
  string copy_log_path;
  string remote_host_name;
  string dbname;
  string str_result[8];

  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[9];
  char stdout_log_file[PATH_MAX];
  char stderr_log_file[PATH_MAX];
  char _dbmt_error[DBMT_ERROR_MSG_SIZE];

  int retval;
  int exit_status = 0;

  Json::Value copied_active_eof_lsa, active_eof_lsa;

  JSON_FIND_V (request, "copylogpath",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(copylogpath) missing in the request"));
  JSON_FIND_V (request, "remotehostname",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(remotehostname) missing in the request"));
  JSON_FIND_V (request, "dbname",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(remotehostname) missing in the request"));

  gen_tempfile_path (stdout_log_file, sco.dbmt_tmp_dir, "cmhastop_out", TS_HA_STOP, PATH_MAX);
  gen_tempfile_path (stderr_log_file, sco.dbmt_tmp_dir, "cmhastop_err", TS_HA_STOP, PATH_MAX);

  copy_log_path = request["copylogpath"].asString();
  if (!is_authorized_filename (copy_log_path.c_str (), FOR_READ, _dbmt_error))
    {
      return build_server_header (response, ERR_FILE_OPEN_FAIL, _dbmt_error);
    }

  remote_host_name = request["remotehostname"].asString();
  dbname = request["dbname"].asString();

  cubrid_cmd_name (cmd_name);

  argv[0] = cmd_name;
  argv[1] = opt_applyinfo.c_str();
  argv[2] = opt_L.c_str();
  argv[3] = copy_log_path.c_str();
  argv[4] = opt_r.c_str();
  argv[5] = remote_host_name.c_str();
  argv[6] = opt_a.c_str();
  argv[7] = dbname.c_str();
  argv[8] = NULL;

  /*
   * applyinfo did not run: its output files are missing and would be read
   * as an empty result. On Windows this is also how a command line longer
   * than CreateProcess () takes is refused (CBRD-29004).
   */
  if (run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, &exit_status) < 0)
    {
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return build_server_header (response, ERR_SYSTEM_CALL, "cannot run cubrid applyinfo");
    }

  if ((retval=_read_apply_info_cmd_output (stdout_log_file, stderr_log_file, str_result)) != ERR_NO_ERROR)
    {
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return build_server_header (response, retval, "Invalid options or command format!");
    }

  /*
   * On Linux a child whose execv () fails exits with 127 and writes nothing,
   * which reads as an empty result above; any other unsuccessful exit
   * without a message is not a result either.
   */
  if (!ut_child_exited_ok (exit_status))
    {
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return build_server_header (response, ERR_SYSTEM_CALL, "cubrid applyinfo did not complete");
    }

  response["copyinglog_count"] = str_result[0];
  response["copyinglog_estimated_time"] = str_result[1];
  response["applyinglog_count"] = str_result[2];
  response["applyinglog_estimated_time"] = str_result[3];

  copied_active_eof_lsa.clear ();
  active_eof_lsa.clear ();

  copied_active_eof_lsa ["pageid"] = str_result[4];
  copied_active_eof_lsa ["offset"] = str_result[5];
  active_eof_lsa ["pageid"] = str_result[6];
  active_eof_lsa ["offset"] = str_result[7];

  response["copied_active_eof_lsa"] = copied_active_eof_lsa;
  response["active_eof_lsa"] = active_eof_lsa;

  unlink (stdout_log_file);
  unlink (stderr_log_file);

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

int ext_add_dbmt_user_new (Json::Value &request, Json::Value &response)
{
  T_DBMT_USER dbmt_user;
  T_DBMT_USER_AUTHINFO *authinfo = NULL;
  T_DBMT_USER_DBINFO *dbinfo = NULL;

  char dbmt_error[DBMT_ERROR_MSG_SIZE];
  char dbmt_password[PASSWD_ENC_LENGTH];
  char str_auth[12]; // the length of number 2^32

  T_USER_AUTH  auth = 0;
  int num_authinfo = 0;
  int num_dbmt_user = 0;
  int num_dbinfo = 0;
  int retval;
  T_AUTO_CONF_DELETE_RESULT delete_result;

  string user_id, password;

  Json::Value authoritylist;
  Json::Value dbauthlist;


  JSON_FIND_V (request, "targetid",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(targetid) missing in the request"));
  JSON_FIND_V (request, "password",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(password) missing in the request"));

  user_id = request["targetid"].asString();
  password = request["password"].asString();

  if (0 != IsValidUserName (user_id.c_str()))
    {
      return build_server_header (response, ERR_WITH_MSG,
				  "Invalid user name! User name should begin with a letter, and can only contain letters, digits or underscore. The length should be between 4 and 32.");
    }

  if (password.length() > PASSWD_LENGTH || password.length() < MIN_PASSWD_LENGTH)
    {
      return build_server_header (response, ERR_WITH_MSG, "Invalid password! The length should be between 4 and 32.");
    }

  {
    file_resource_guard guard (*cm_cmdb_pass_mutex (), FID_LOCK_DBMT_PASS);

    if (!guard.ok ())
      {
	return build_server_header (response, ERR_WITH_MSG, "internal lock error");
      }

    if ((retval = dbmt_user_read_locked (&dbmt_user, dbmt_error)) != ERR_NO_ERROR)
      {
	return build_server_header (response, retval, dbmt_error);
      }

    uEncrypt (PASSWD_LENGTH, password.c_str(), dbmt_password);

    num_dbmt_user = dbmt_user.num_dbmt_user;
    for (int i = 0; i < dbmt_user.num_dbmt_user; ++i)
      {
	if (strcmp (dbmt_user.user_info[i].user_name, user_id.c_str()) == 0)
	  {
	    dbmt_user_free (&dbmt_user);
	    sprintf (dbmt_error, "CUBRID Manager user(%s) already exist.", user_id.c_str());
	    return build_server_header (response, ERR_DBMTUSER_EXIST, dbmt_error);
	  }
      }

    // set user authority info
    if (Json::Value::null == request["authoritylist"])
      {
	dbmt_user_free (&dbmt_user);
	return build_server_header (response, ERR_PARAM_MISSING, "Parameter(authoritylist) missing in the request");
      }
    authoritylist = request["authoritylist"];
    Json::Value json_value = authoritylist;

    if (json_value["admin"] != Json::Value::null)
      {
	if (json_value["admin"].asString() != "yes")
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_WITH_MSG, "The value of 'admin' should be 'yes'!");
	  }
	auth |= AU_ADMIN;

	authinfo = (T_DBMT_USER_AUTHINFO *) increase_capacity (authinfo, sizeof (T_DBMT_USER_AUTHINFO), num_authinfo,
		   num_authinfo + 2);
	if (authinfo == NULL)
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_MEM_ALLOC, "Memory Allocation error.");
	  }

	dbmt_user_set_authinfo (& (authinfo[1]), "admin", "yes");
	num_authinfo += 2;
      }
    else
      {
	if (Json::Value::null == json_value["dbc"])
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbc or admin) missing in the authoritylist");
	  }
	if (Json::Value::null == json_value["dbo"])
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbo or admin) missing in the authoritylist");
	  }
	if (Json::Value::null == json_value["brk"])
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_PARAM_MISSING, "Parameter(brk or admin) missing in the authoritylist");
	  }
	if (Json::Value::null == json_value["mon"])
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_PARAM_MISSING, "Parameter(mon or admin) missing in the authoritylist");
	  }
	if (Json::Value::null == json_value["job"])
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_PARAM_MISSING, "Parameter(job or admin) missing in the authoritylist");
	  }
	if (Json::Value::null == json_value["var"])
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_PARAM_MISSING, "Parameter(var or admin) missing in the authoritylist");
	  }

	if (json_value["dbc"].asString() == "yes")
	  {
	    auth |= AU_DBC;
	  }
	else if (json_value["dbc"].asString() != "no")
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_WITH_MSG, "invalid value in 'dbc', it can only accept either 'yes' or 'no'.");
	  }

	if (json_value["dbo"].asString() == "yes")
	  {
	    auth |= AU_DBO;
	  }
	else if (json_value["dbo"].asString() != "no")
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_WITH_MSG, "invalid value in 'dbo', it can only accept either 'yes' or 'no'.");
	  }

	if (json_value["brk"].asString() == "yes")
	  {
	    auth |= AU_BRK;
	  }
	else if (json_value["brk"].asString() != "no")
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_WITH_MSG, "invalid value in 'brk', it can only accept either 'yes' or 'no'.");
	  }

	if (json_value["mon"].asString() == "yes")
	  {
	    auth |= AU_MON;
	  }
	else if (json_value["mon"].asString() != "no")
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_WITH_MSG, "invalid value in 'mon', it can only accept either 'yes' or 'no'.");
	  }

	if (json_value["job"].asString() == "yes")
	  {
	    auth |= AU_JOB;
	  }
	else if (json_value["job"].asString() != "no")
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_WITH_MSG, "invalid value in 'job', it can only accept either 'yes' or 'no'.");
	  }

	if (json_value["var"].asString() == "yes")
	  {
	    auth |= AU_VAR;
	  }
	else if (json_value["var"].asString() != "no")
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_WITH_MSG, "invalid value in 'var', it can only accept either 'yes' or 'no'.");
	  }

	// all authorites are set as 'no'
	if (auth == 0)
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_WITH_MSG, "It can't be allowed to set all authorities as \"no\".");
	  }

	authinfo = (T_DBMT_USER_AUTHINFO *) increase_capacity (authinfo, sizeof (T_DBMT_USER_AUTHINFO), num_authinfo,
		   num_authinfo + 7);
	if (authinfo == NULL)
	  {
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_MEM_ALLOC, "Memory Allocation error.");
	  }
	num_authinfo += 7;

	// maybe only for debug
	dbmt_user_set_authinfo (& (authinfo[1]), "dbc", ((AU_DBC & auth)? "yes" : "no"));
	dbmt_user_set_authinfo (& (authinfo[2]), "dbo", ((AU_DBO & auth)? "yes" : "no"));
	dbmt_user_set_authinfo (& (authinfo[3]), "brk", ((AU_BRK & auth)? "yes" : "no"));
	dbmt_user_set_authinfo (& (authinfo[4]), "mon", ((AU_MON & auth)? "yes" : "no"));
	dbmt_user_set_authinfo (& (authinfo[5]), "job", ((AU_JOB & auth)? "yes" : "no"));
	dbmt_user_set_authinfo (& (authinfo[6]), "var", ((AU_VAR & auth)? "yes" : "no"));
      }

    sprintf (str_auth, "%u", auth);
    dbmt_user_set_authinfo (& (authinfo[0]), "user_auth", str_auth);

    LOG_DEBUG ("set user authority info successfully.");

    // set db authority info
    if (Json::Value::null == request["dbauth"])
      {
	FREE_MEM (authinfo);
	dbmt_user_free (&dbmt_user);
	return build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbauth) missing in the request");
      }

    dbauthlist = request["dbauth"];

    for (unsigned int i = 0; i < dbauthlist.size(); ++i)
      {
	string dbname, dbid, dbpassword, broker_address;

	if (Json::Value::null == dbauthlist[i]["dbname"])
	  {
	    FREE_MEM (authinfo);
	    FREE_MEM (dbinfo);
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbname) missing in the authoritylist");
	  }
	if (Json::Value::null == dbauthlist[i]["dbid"])
	  {
	    FREE_MEM (authinfo);
	    FREE_MEM (dbinfo);
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbid) missing in the authoritylist");
	  }
	if (Json::Value::null == dbauthlist[i]["dbpassword"])
	  {
	    FREE_MEM (authinfo);
	    FREE_MEM (dbinfo);
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbpassword) missing in the authoritylist");
	  }
	if (Json::Value::null == dbauthlist[i]["dbbrokeraddress"])
	  {
	    FREE_MEM (authinfo);
	    FREE_MEM (dbinfo);
	    dbmt_user_free (&dbmt_user);
	    return build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbbrokeraddress) missing in the authoritylist");
	  }

	dbname = dbauthlist[i]["dbname"].asString();
	dbid = dbauthlist[i]["dbid"].asString();
	dbpassword = dbauthlist[i]["dbpassword"].asString();
	broker_address = dbauthlist[i]["dbbrokeraddress"].asString();

	dbinfo = (T_DBMT_USER_DBINFO *) increase_capacity (dbinfo, sizeof (T_DBMT_USER_DBINFO),
		 num_dbinfo, num_dbinfo + 1);
	if (dbinfo == NULL)
	  {
	    FREE_MEM (authinfo);
	    dbmt_user_free (&dbmt_user);

	    return build_server_header (response, ERR_MEM_ALLOC, "Memory Allocation error.");
	  }
	num_dbinfo++;

	dbmt_user_set_dbinfo (& (dbinfo[num_dbinfo-1]), dbname.c_str(), "admin", dbid.c_str(), broker_address.c_str());
      }

    LOG_DEBUG ("set db authority info successfully.");

    // store user authority info & db authority info into dbmt_user
    {
      size_t new_size = sizeof (T_DBMT_USER_INFO) * (num_dbmt_user + 1);
      T_DBMT_USER_INFO *tmp = (T_DBMT_USER_INFO *)
			      (dbmt_user.user_info == NULL ? malloc (new_size) : realloc (dbmt_user.user_info, new_size));

      if (tmp == NULL)
	{
	  FREE_MEM (authinfo);
	  FREE_MEM (dbinfo);
	  dbmt_user_free (&dbmt_user);
	  return build_server_header (response, ERR_MEM_ALLOC, "Memory Allocation error.") ;
	}
      memset (tmp + num_dbmt_user, 0, sizeof (T_DBMT_USER_INFO));
      dbmt_user.user_info = tmp;
    }

    num_dbmt_user++;
    dbmt_user_set_userinfo (& (dbmt_user.user_info[num_dbmt_user-1]), user_id.c_str(), dbmt_password, num_authinfo,
			    authinfo, num_dbinfo, dbinfo);
    dbmt_user.num_dbmt_user = num_dbmt_user;


    LOG_DEBUG ("store to dbmt_user successfully.");

    if ((retval = dbmt_user_write_auth_locked (&dbmt_user, dbmt_error)) != ERR_NO_ERROR)
      {
	dbmt_user_free (&dbmt_user);

	return build_server_header (response, retval, dbmt_error);
      }
    if ((retval = dbmt_user_write_pass_locked (&dbmt_user, dbmt_error)) != ERR_NO_ERROR)
      {
	dbmt_user_free (&dbmt_user);

	return build_server_header (response, retval, dbmt_error);
      }
  }

  /*
   * A deleted user of the same id may have left auto execution queries,
   * e.g. one deleted before deletedbmtuser and cm_admin deluser deleted
   * them: this user must not reuse their stored passwords. After the block
   * of cmdb.pass, so that the two locks are not held at once
   */
  delete_result = auto_conf_execquery_delete_by_owner (user_id.c_str ());

  if ((retval = ext_ut_add_dblist_to_response (response)) != ERR_NO_ERROR)
    {
      dbmt_user_free (&dbmt_user);

      return build_server_header (response, retval, "database.txt open error");
    }

  if ((retval = ext_ut_add_userlist_to_response (response, dbmt_user)) != ERR_NO_ERROR)
    {
      dbmt_user_free (&dbmt_user);

      return build_server_header (response, retval, "add userlist to response error!");
    }

  dbmt_user_free (&dbmt_user);

  if (delete_result != AUTO_CONF_DELETE_OK)
    {
      snprintf (dbmt_error, DBMT_ERROR_MSG_SIZE,
		"WARNING: CMS user '%s' was created, but deleting the auto execution queries that a "
		"deleted user of the same id left in autoexecquery.conf failed (lock timeout or file "
		"I/O error); delete them by hand, or this user can reuse their stored passwords",
		user_id.c_str ());
      LOG_ERROR ("%s", dbmt_error);
      return build_server_header (response, ERR_NO_ERROR, dbmt_error);
    }

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

int ext_update_dbmt_user_new (Json::Value &request, Json::Value &response)
{

  T_DBMT_USER_AUTHINFO *authinfo = NULL;
  T_DBMT_USER_DBINFO *dbinfo = NULL;
  T_DBMT_USER dbmt_user;

  T_USER_AUTH auth = 0;

  char dbmt_error[DBMT_ERROR_MSG_SIZE];

  string user_id;

  Json::Value json_value;
  Json::Value dbauthlist;

  int num_authinfo = 0;
  int num_dbinfo = 0;
  int pos = 0;
  int retval;


  char str_auth[12]; // the length of number 2^32

  JSON_FIND_V (request, "targetid",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(targetid) missing in the request."));

  user_id = request["targetid"].asString();

  if ((json_value = request["authoritylist"]) != Json::Value::null)
    {

      if (json_value["admin"] != Json::Value::null)
	{
	  if (json_value["admin"].asString() != "yes")
	    {
	      return build_server_header (response, ERR_WITH_MSG, "The value of 'admin' should be 'yes'!");
	    }

	  auth |= AU_ADMIN;

	  authinfo = (T_DBMT_USER_AUTHINFO *) increase_capacity (authinfo, sizeof (T_DBMT_USER_AUTHINFO), num_authinfo,
		     num_authinfo + 2);
	  if (authinfo == NULL)
	    {
	      return build_server_header (response, ERR_MEM_ALLOC, "Memory Allocation error.");
	    }

	  dbmt_user_set_authinfo (& (authinfo[1]), "admin", "yes");
	  num_authinfo += 2;
	}
      else
	{
	  JSON_FIND_V (json_value, "dbc", build_server_header (response, ERR_PARAM_MISSING,
		       "Parameter(dbc or admin) missing in the authoritylist"));
	  JSON_FIND_V (json_value, "dbo", build_server_header (response, ERR_PARAM_MISSING,
		       "Parameter(dbo or admin) missing in the authoritylist"));
	  JSON_FIND_V (json_value, "brk", build_server_header (response, ERR_PARAM_MISSING,
		       "Parameter(brk or admin) missing in the authoritylist"));
	  JSON_FIND_V (json_value, "mon", build_server_header (response, ERR_PARAM_MISSING,
		       "Parameter(mon or admin) missing in the authoritylist"));
	  JSON_FIND_V (json_value, "job", build_server_header (response, ERR_PARAM_MISSING,
		       "Parameter(job or admin) missing in the authoritylist"));
	  JSON_FIND_V (json_value, "var", build_server_header (response, ERR_PARAM_MISSING,
		       "Parameter(var or admin) missing in the authoritylist"));


	  if (json_value["dbc"].asString() == "yes")
	    {
	      auth |= AU_DBC;
	    }
	  else if (json_value["dbc"].asString() != "no")
	    {
	      return build_server_header (response, ERR_WITH_MSG, "invalid value in 'dbc', it can only accept either 'yes' or 'no'.");
	    }

	  if (json_value["dbo"].asString() == "yes")
	    {
	      auth |= AU_DBO;
	    }
	  else if (json_value["dbo"].asString() != "no")
	    {
	      return build_server_header (response, ERR_WITH_MSG, "invalid value in 'dbo', it can only accept either 'yes' or 'no'.");
	    }

	  if (json_value["brk"].asString() == "yes")
	    {
	      auth |= AU_BRK;
	    }
	  else if (json_value["brk"].asString() != "no")
	    {
	      return build_server_header (response, ERR_WITH_MSG, "invalid value in 'brk', it can only accept either 'yes' or 'no'.");
	    }

	  if (json_value["mon"].asString() == "yes")
	    {
	      auth |= AU_MON;
	    }
	  else if (json_value["mon"].asString() != "no")
	    {
	      return build_server_header (response, ERR_WITH_MSG, "invalid value in 'mon', it can only accept either 'yes' or 'no'.");
	    }

	  if (json_value["job"].asString() == "yes")
	    {
	      auth |= AU_JOB;
	    }
	  else if (json_value["job"].asString() != "no")
	    {
	      return build_server_header (response, ERR_WITH_MSG, "invalid value in 'job', it can only accept either 'yes' or 'no'.");
	    }

	  if (json_value["var"].asString() == "yes")
	    {
	      auth |= AU_VAR;
	    }
	  else if (json_value["var"].asString() != "no")
	    {
	      return build_server_header (response, ERR_WITH_MSG, "invalid value in 'var', it can only accept either 'yes' or 'no'.");
	    }

	  // all authorites are set as 'no'
	  if (auth == 0)
	    {
	      return build_server_header (response, ERR_WITH_MSG, "It can't be allowed to set all authorities as \"no\".");
	    }

	  authinfo = (T_DBMT_USER_AUTHINFO *) increase_capacity (authinfo, sizeof (T_DBMT_USER_AUTHINFO), num_authinfo,
		     num_authinfo + 7);
	  if (authinfo == NULL)
	    {
	      return build_server_header (response, ERR_MEM_ALLOC, "Memory Allocation error.");
	    }
	  num_authinfo += 7;

	  // maybe only for debug
	  dbmt_user_set_authinfo (& (authinfo[1]), "dbc", ((AU_DBC & auth)? "yes" : "no"));
	  dbmt_user_set_authinfo (& (authinfo[2]), "dbo", ((AU_DBO & auth)? "yes" : "no"));
	  dbmt_user_set_authinfo (& (authinfo[3]), "brk", ((AU_BRK & auth)? "yes" : "no"));
	  dbmt_user_set_authinfo (& (authinfo[4]), "mon", ((AU_MON & auth)? "yes" : "no"));
	  dbmt_user_set_authinfo (& (authinfo[5]), "job", ((AU_JOB & auth)? "yes" : "no"));
	  dbmt_user_set_authinfo (& (authinfo[6]), "var", ((AU_VAR & auth)? "yes" : "no"));

	}

      sprintf (str_auth, "%u", auth);
      dbmt_user_set_authinfo (& (authinfo[0]), "user_auth", str_auth);

    }

  // set db authority info
  //JSON_FIND_V(request, "dbauth", build_server_header(response, ERR_PARAM_MISSING, "Parameter(dbauth) missing in the request"));

  if ((dbauthlist = request["dbauth"]) != Json::Value::null)
    {

      for (unsigned int i = 0; i < dbauthlist.size(); ++i)
	{

	  string dbname, dbid, dbpassword, broker_address;

	  if (Json::Value::null == dbauthlist[i]["dbname"])
	    {
	      FREE_MEM (authinfo);
	      FREE_MEM (dbinfo);
	      return build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbname) missing in the authoritylist");
	    }
	  if (Json::Value::null == dbauthlist[i]["dbid"])
	    {
	      FREE_MEM (authinfo);
	      FREE_MEM (dbinfo);
	      return build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbid) missing in the authoritylist");
	    }
	  if (Json::Value::null == dbauthlist[i]["dbpassword"])
	    {
	      FREE_MEM (authinfo);
	      FREE_MEM (dbinfo);
	      return build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbpassword) missing in the authoritylist");
	    }
	  if (Json::Value::null == dbauthlist[i]["dbbrokeraddress"])
	    {
	      FREE_MEM (authinfo);
	      FREE_MEM (dbinfo);
	      return build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbbrokeraddress) missing in the authoritylist");
	    }

	  dbname = dbauthlist[i]["dbname"].asString();
	  dbid = dbauthlist[i]["dbid"].asString();
	  dbpassword = dbauthlist[i]["dbpassword"].asString();
	  broker_address = dbauthlist[i]["dbbrokeraddress"].asString();

	  dbinfo = (T_DBMT_USER_DBINFO *) increase_capacity (dbinfo, sizeof (T_DBMT_USER_DBINFO),
		   num_dbinfo, num_dbinfo + 1);
	  if (dbinfo == NULL)
	    {
	      FREE_MEM (authinfo);

	      return build_server_header (response, ERR_MEM_ALLOC, "Memory Allocation error.");
	    }
	  num_dbinfo++;

	  dbmt_user_set_dbinfo (& (dbinfo[num_dbinfo-1]), dbname.c_str(), "admin", dbid.c_str(), broker_address.c_str());

	}
    }

  {
    file_resource_guard user_write_guard (*cm_cmdb_pass_mutex (), FID_LOCK_DBMT_PASS);

    if (!user_write_guard.ok ())
      {
	FREE_MEM (authinfo);
	FREE_MEM (dbinfo);
	return build_server_header (response, ERR_WITH_MSG, "internal lock error");
      }

    if ((retval = dbmt_user_read_locked (&dbmt_user, dbmt_error)) != ERR_NO_ERROR)
      {
	FREE_MEM (authinfo);
	FREE_MEM (dbinfo);
	return build_server_header (response, retval, dbmt_error);
      }

    pos = -1;
    for (int i = 0;  i < dbmt_user.num_dbmt_user; ++i)
      {
	if (!strcmp (dbmt_user.user_info[i].user_name, user_id.c_str()))
	  {
	    pos = i;
	    break;
	  }
      }

    if (pos < 0)
      {
	FREE_MEM (authinfo);
	FREE_MEM (dbinfo);
	dbmt_user_free (&dbmt_user);

	return build_server_header (response, ERR_GENERAL_ERROR, "the user doesn't exist!");
      }

    if (authinfo != NULL)
      {
	free (dbmt_user.user_info[pos].authinfo);
	dbmt_user.user_info[pos].authinfo = authinfo;
	dbmt_user.user_info[pos].num_authinfo = num_authinfo;

      }

    if (dbinfo != NULL)
      {
	if (dbmt_user.user_info[pos].dbinfo == NULL)
	  {
	    dbmt_user.user_info[pos].dbinfo = dbinfo;
	    dbmt_user.user_info[pos].num_dbinfo = num_dbinfo;
	    dbinfo = NULL;
	  }
	else
	  {
	    T_DBMT_USER_INFO *current_user = dbmt_user.user_info+pos;
	    for (int i = 0; i < num_dbinfo; ++i )
	      {
		int tmp_pos = -1;
		for (int j = 0; j < current_user->num_dbinfo; ++j)
		  {
		    if (!strcmp (current_user->dbinfo[j].dbname, dbinfo[i].dbname))
		      {
			tmp_pos = j;
		      }
		  }

		if (tmp_pos < 0)
		  {
		    current_user->dbinfo = (T_DBMT_USER_DBINFO *)increase_capacity (current_user->dbinfo,
					   sizeof (T_DBMT_USER_DBINFO),
					   current_user->num_dbinfo,
					   current_user->num_dbinfo+1);

		    if (current_user->dbinfo == NULL)
		      {
			FREE_MEM (dbinfo);
			dbmt_user_free (&dbmt_user);

			return build_server_header (response, ERR_MEM_ALLOC, "Memory allocation error.");
		      }
		    tmp_pos = current_user->num_dbinfo;
		    current_user->num_dbinfo++;
		  }

		dbmt_user_set_dbinfo (& (current_user->dbinfo[tmp_pos]),
				      dbinfo[i].dbname,
				      dbinfo[i].auth,
				      dbinfo[i].uid,
				      dbinfo[i].broker_address);
	      }
	  }
      }

    if ((retval = dbmt_user_write_auth_locked (&dbmt_user, dbmt_error)) != ERR_NO_ERROR)
      {
	FREE_MEM (dbinfo);
	dbmt_user_free (&dbmt_user);

	return build_server_header (response, retval, dbmt_error);
      }
  }


  if ((retval = ext_ut_add_dblist_to_response (response)) != ERR_NO_ERROR)
    {
      FREE_MEM (dbinfo);
      dbmt_user_free (&dbmt_user);

      return build_server_header (response, retval, "database.txt open error");
    }

  if ((retval = ext_ut_add_userlist_to_response (response, dbmt_user)) != ERR_NO_ERROR)
    {
      FREE_MEM (dbinfo);
      dbmt_user_free (&dbmt_user);

      return build_server_header (response, retval, "add userlist to response error!");
    }


  FREE_MEM (dbinfo);
  dbmt_user_free (&dbmt_user);

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

int ext_get_dbmt_user_info_new (Json::Value &request, Json::Value &response)
{

  T_DBMT_USER dbmt_user;
  char dbmt_error[DBMT_ERROR_MSG_SIZE];
  int retval;

  /* on failure dbmt_user_read () has already freed what it read */
  if ((retval = dbmt_user_read (&dbmt_user, dbmt_error)) != ERR_NO_ERROR)
    {
      return build_server_header (response, retval, dbmt_error);
    }


  if ((retval = ext_ut_add_dblist_to_response (response)) != ERR_NO_ERROR)
    {
      dbmt_user_free (&dbmt_user);
      return build_server_header (response, retval, "database.txt open error");
    }

  if ((retval = ext_ut_add_userlist_to_response (response, dbmt_user)) != ERR_NO_ERROR)
    {
      dbmt_user_free (&dbmt_user);
      return build_server_header (response, retval, "add userlist to response error!");
    }

  dbmt_user_free (&dbmt_user);
  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

/*
 * force_logout_log_target () - "target=<id>" for a force_logout log line.
 *
 *   On a failure targetid is what the client sent, so a missing or empty one
 *   is "-", one that is not a string is "<non-string>", a space, a control
 *   character or '%' becomes '_', and only the first 64 characters are kept.
 */
static string
force_logout_log_target (const Json::Value &target)
{
  const size_t max_len = 64;
  string id;

  if (target.isNull ())
    {
      return "target=-";
    }
  if (!target.isString ())
    {
      return "target=<non-string>";
    }
  id = target.asString ();
  if (id.empty ())
    {
      return "target=-";
    }
  if (id.size () > max_len)
    {
      id.resize (max_len);
    }
  for (size_t i = 0; i < id.size (); ++i)
    {
      unsigned char c = (unsigned char) id[i];
      if (!isgraph (c) || c == '%')
	{
	  id[i] = '_';
	}
    }
  return "target=" + id;
}

/*
 * force_logout: close every session of a CMS user without deleting it.
 * ADMIN only, see ext_task_info[].
 *
 * The user, its password and its authority are not changed, so the user can
 * log in again at once. The DB logins of the closed sessions are wiped with
 * them. The target may be the requester itself: the current request still
 * completes, because its token was already validated, and the next request
 * with that token is refused (ERR_INVALID_TOKEN).
 *
 * A success is logged as access_log and a failure as access_err, both with
 * the target. A refusal for authority is logged by cub_cm_request_handler ().
 */
int ext_force_logout (Json::Value &request, Json::Value &response)
{
  T_DBMT_USER dbmt_user;
  char dbmt_error[DBMT_ERROR_MSG_SIZE];
  string target_id;
  string log_msg;
  char count_str[16];
  bool found = false;
  int closed_sessions;
  int retval;

  /* only the top-level targetid, never one inside a nested object */
  const Json::Value &target = request["targetid"];
  const string log_target = force_logout_log_target (target);

  if (target.isNull () || (target.isString () && target.asString ().empty ()))
    {
      const char *note = "Parameter(targetid) missing in the request.";
      log_msg = log_target + " " + note;
      ext_ut_error_log (request, log_msg.c_str ());
      return build_server_header (response, ERR_PARAM_MISSING, note);
    }
  if (!target.isString ())
    {
      const char *note = "Parameter(targetid) must be a string.";
      log_msg = log_target + " " + note;
      ext_ut_error_log (request, log_msg.c_str ());
      return build_server_header (response, ERR_WITH_MSG, note);
    }
  target_id = target.asString ();

  /*
   * the target must be a user in cm.pass. On failure dbmt_user_read () has
   * already freed what it read, so there is nothing to free here.
   */
  if ((retval = dbmt_user_read (&dbmt_user, dbmt_error)) != ERR_NO_ERROR)
    {
      log_msg = log_target + " " + dbmt_error;
      ext_ut_error_log (request, log_msg.c_str ());
      return build_server_header (response, retval, dbmt_error);
    }
  for (int i = 0; i < dbmt_user.num_dbmt_user; ++i)
    {
      if (strcmp (dbmt_user.user_info[i].user_name, target_id.c_str ()) == 0)
	{
	  found = true;
	  break;
	}
    }
  dbmt_user_free (&dbmt_user);

  if (!found)
    {
      string note = "The user does not exist: " + target_id;
      /* the note carries the raw id; the log carries log_target instead */
      log_msg = log_target + " The user does not exist";
      ext_ut_error_log (request, log_msg.c_str ());
      return build_server_header (response, ERR_WITH_MSG, note.c_str ());
    }

  closed_sessions = dbmt_user_delete_all_sessions_of_user (target_id.c_str ());

  snprintf (count_str, sizeof (count_str), "%d", closed_sessions);
  log_msg = log_target + " closed_sessions=" + count_str;
  ext_ut_access_log (request, log_msg.c_str ());

  response["targetid"] = target_id;
  response["closed_sessions"] = closed_sessions;

  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

// utility fucntions.
//
// -ext_ut_validate_userid
// -ext_ut_add_dblist_to_response
// -ext_ut_add_userlist_to_response
// -ext_ut_validate_token
// -ext_ut_generate_token

int ext_ut_add_dblist_to_response (Json::Value &response, bool is_add_dbpath)
{

  char dbtxt_file[PATH_MAX];
  char hostname[128];
  ifstream in_file;
  string line_buf;
  Json::Value dblist;
  Json::Value dbs;

  snprintf (dbtxt_file, PATH_MAX-1, "%s/%s", sco.szCubrid_databases, CUBRID_DATABASE_TXT);
  if (access (dbtxt_file, F_OK) == 0)
    {
      in_file.open (dbtxt_file, ios::in);
    }
  else
    {
      return ERR_DATABASETXT_OPEN;
    }
  if (!in_file.good())
    {
      return ERR_DATABASETXT_OPEN;
    }

  memset (hostname, 0, sizeof (hostname));
  gethostname (hostname, sizeof (hostname));

  string str_hostname = hostname;

  while (getline (in_file, line_buf))
    {
      istringstream in_str (line_buf);
      istringstream in_hname;
      string dbname, dbpath, hname_list, hname[2];
      Json::Value db;

      in_str >> dbname >> dbpath >> hname_list;
      in_hname.str (hname_list);

      int i = 0;
      while (getline (in_hname, hname[i], ':'))
	{
	  if (hname[i] == "127.0.0.1" || hname[i] == str_hostname || hname[i] == "localhost")
	    {
	      db["dbname"] = dbname;
	      if (is_add_dbpath)
		{
		  db["dbdir"] = dbpath;
		}
	      dbs.append (db);
	      break;
	    }
	  i++;
	}
    }

  dblist["dbs"] = dbs;
  response["dblist"].append (dblist);

  return ERR_NO_ERROR;
}

int ext_ut_add_userlist_to_response (Json::Value &response, const T_DBMT_USER &dbmt_user)
{
  Json::Value userlist;

  for (int i = 0; i < dbmt_user.num_dbmt_user; ++i)
    {
      Json::Value user;
      Json::Value authority_list;
      Json::Value dbauth;
      Json::Value json_value;
      string user_auth;

      if (dbmt_user.user_info[i].user_name[0] == '\0')
	{
	  continue;
	}

      /* never a password, plain or the stored encrypted form */
      user[ENCRYPT_ARG ("id")] = dbmt_user.user_info[i].user_name;

      json_value.clear();

      // add user authority info
      for (int j = 0; j < dbmt_user.user_info[i].num_authinfo; ++j)
	{
	  if (dbmt_user.user_info[i].authinfo[j].domain[0] == '\0')
	    {
	      continue;
	    }

	  if (!strcmp (dbmt_user.user_info[i].authinfo[j].domain, "dbo"))
	    {
	      json_value["dbo"] = dbmt_user.user_info[i].authinfo[j].auth;
	      continue;
	    }

	  if (!strcmp (dbmt_user.user_info[i].authinfo[j].domain, "dbc"))
	    {
	      json_value["dbc"] = dbmt_user.user_info[i].authinfo[j].auth;
	      continue;
	    }

	  if (!strcmp (dbmt_user.user_info[i].authinfo[j].domain, "brk"))
	    {
	      json_value["brk"] = dbmt_user.user_info[i].authinfo[j].auth;
	      continue;
	    }

	  if (!strcmp (dbmt_user.user_info[i].authinfo[j].domain, "mon"))
	    {
	      json_value["mon"] = dbmt_user.user_info[i].authinfo[j].auth;
	      continue;
	    }

	  if (!strcmp (dbmt_user.user_info[i].authinfo[j].domain, "job"))
	    {
	      json_value["job"] = dbmt_user.user_info[i].authinfo[j].auth;
	      continue;
	    }

	  if (!strcmp (dbmt_user.user_info[i].authinfo[j].domain, "var"))
	    {
	      json_value["var"] = dbmt_user.user_info[i].authinfo[j].auth;
	      continue;
	    }

	  if (!strcmp (dbmt_user.user_info[i].authinfo[j].domain, "all"))
	    {
	      json_value["all"] = dbmt_user.user_info[i].authinfo[j].auth;
	      continue;
	    }

	  if (!strcmp (dbmt_user.user_info[i].authinfo[j].domain, "user_auth"))
	    {
	      user_auth = dbmt_user.user_info[i].authinfo[j].auth;
	      continue;
	    }
	}

      authority_list.append (json_value);

      /* test the AU_ADMIN bit, not the whole value */
      if (!strcasecmp (dbmt_user.user_info[i].user_name, "admin") ||
	  (!user_auth.empty () && (strtoul (user_auth.c_str (), NULL, 10) & AU_ADMIN)))
	{
	  user["user_auth"] = "admin";
	}
      else
	{
	  user["user_auth"] = user_auth;
	}
      user["authority_list"] = authority_list;

      json_value.clear();
      // add user db info
      for (int j = 0; j < dbmt_user.user_info[i].num_dbinfo; ++j)
	{
	  json_value[ENCRYPT_ARG ("dbid")] = dbmt_user.user_info[i].dbinfo[j].uid;
	  json_value["dbname"] = dbmt_user.user_info[i].dbinfo[j].dbname;
	  json_value["dbbrokeraddress"] = dbmt_user.user_info[i].dbinfo[j].broker_address;

	  dbauth["auth_info"].append (json_value);
	}

      user["dbauth"].append (dbauth);
      userlist["user"].append (user);
    }
  response["userlist"].append (userlist);

  return ERR_NO_ERROR;
}

/*
 * check_session_ip () - check a request's IP address against the IP address
 *   its session logged in from, as session_ip_check of cm.conf says
 *   (sco.session_ip_check).
 *
 *   The comparison and the decision for each mode are in cm_session_ip.cpp
 *   (ut_session_ip_compare (), ut_session_ip_action ()), where they are unit
 *   tested; this function logs and deletes the session.
 *
 *   A warning is logged for an unknown address and for another address, with
 *   the user, both addresses, the task and what was done; never the token.
 *   When the request is processed, it is logged only when its address is not
 *   among the last SESSION_IP_WARNED_MAX addresses warned about in the
 *   session.
 *   When the request is rejected (enforce, another address), the session is
 *   deleted with its DB logins, so the leaked token cannot be used again; the
 *   caller rejects the request as an invalid token, the same as an expired
 *   one, so the client learns nothing about the token.
 *
 *   Called after the token and its expiry are checked, for a JSON request
 *   and (debug builds) for /upload.
 *
 *   return: true to go on with the request, false to reject it
 *   token_info(in): the session the token maps to
 *   token(in): the token, to delete the session
 *   request_ip(in): address the request came from (NULL if unknown)
 *   task(in): task name, for the log
 */
static bool
check_session_ip (const T_USER_TOKEN_INFO *token_info, const char *token,
		  const char *request_ip, const char *task)
{
  char login_ip[DBMT_USER_IP_LEN];
  char req_ip[DBMT_USER_IP_LEN];
  T_SESSION_IP_MATCH match;
  T_SESSION_IP_ACTION action;

  if (sco.session_ip_check == SESSION_IP_CHECK_OFF)
    {
      return true;
    }

  match = ut_session_ip_compare (token_info->user_ip, request_ip, login_ip, req_ip,
				 sizeof (login_ip));
  action = ut_session_ip_action (sco.session_ip_check, match);

  /*
   * A request that is processed is logged only when its address is not
   * among the addresses warned about recently in the session
   * (dbmt_user_session_ip_should_warn ()), so that a client sharing its
   * token or a proxy pool does not fill the error log; a rejection is always
   * logged.
   */
  if (match == SESSION_IP_UNKNOWN)
    {
      if (dbmt_user_session_ip_should_warn (token, request_ip))
	{
	  LOG_WARN ("session IP check: unknown address, not compared "
		    "(user: %s, login IP: %s, request IP: %s, task: %s); "
		    "logged once per address (last %d addresses) in this session",
		    token_info->user_id, token_info->user_ip,
		    (request_ip != NULL) ? request_ip : "-", task, (int) SESSION_IP_WARNED_MAX);
	}
    }
  else if (match == SESSION_IP_DIFFERENT)
    {
      if (action == SESSION_IP_REJECT)
	{
	  LOG_WARN ("session IP check: request from another IP "
		    "(user: %s, login IP: %s, request IP: %s, task: %s): rejected, session deleted",
		    token_info->user_id, login_ip, req_ip, task);
	}
      else if (dbmt_user_session_ip_should_warn (token, req_ip))
	{
	  LOG_WARN ("session IP check: request from another IP "
		    "(user: %s, login IP: %s, request IP: %s, task: %s): processed; "
		    "logged once per address (last %d addresses) in this session",
		    token_info->user_id, login_ip, req_ip, task, (int) SESSION_IP_WARNED_MAX);
	}
    }

  if (action == SESSION_IP_REJECT)
    {
      dbmt_user_delete_token_info_by_token (token);
      return false;
    }

  return true;
}

#if !defined (NDEBUG)
/*
 * ext_ut_validate_token () - validate the token of a /upload request (the
 *   cookie), which only debug builds serve (cub_post_request_handler ()).
 *   The same checks as for a JSON request, including check_session_ip ().
 *
 *   return: true if the request may go on
 *   token(in): token from the cookie
 *   request_ip(in): address the request came from (NULL if unknown)
 */
bool ext_ut_validate_token (const char *token, const char *request_ip)
{
  T_USER_TOKEN_INFO token_info;
  time_t now_time = time (0);
  time_t active_time;

  if (strlen (token) >= TOKEN_ENC_LENGTH)
    {
      return false;
    }

  /* The token is opaque: it is valid iff it maps to a live session. */
  if (!dbmt_user_search_token_info_by_token (token, &token_info))
    {
      return false;
    }

  active_time = (time_t) sco.iTokenActiveTime;

  if (now_time - token_info.login_time > active_time)
    {
      /* expired: drop the session and its DB logins now */
      dbmt_user_delete_token_info_by_token (token);
      return false;
    }

  /* before the session is touched, as for a JSON request */
  if (!check_session_ip (&token_info, token, request_ip, "/upload"))
    {
      return false;
    }

  if (!dbmt_user_touch_token_login_time_by_token (token, now_time))
    {
      return false;
    }

  return true;
}
#endif

int ext_ut_validate_token (Json::Value &request, Json::Value &response)
{

  T_USER_TOKEN_INFO token_info;
  string task;
  string token;
  const char *request_ip = NULL;
  time_t now_time = time (0);
  time_t active_time;

  if (request["task"].asString() == "login" || request["task"].asString() == "getcmsenv")
    {
      return build_server_header (response, ERR_NO_ERROR, "none");
    }


  if (request["task"] == Json::Value::null)
    {
      return build_server_header (response, ERR_PARAM_MISSING, "Parameter(task) missing in the request.");
    }

  if (request["token"] == Json::Value::null)
    {
      return build_server_header (response, ERR_PARAM_MISSING, "Parameter(token) missing in the request.");
    }

  if (request["task"].asString() == "")
    {
      return build_server_header (response, ERR_WITH_MSG, "Task can't be null.");
    }

  if (request["token"].asString() == "")
    {
      return build_server_header (response, ERR_INVALID_TOKEN, "Request is rejected due to invalid token. Please reconnect.");
    }

  task = request["task"].asString();
  token = request["token"].asString();

  if (token.length() >= TOKEN_ENC_LENGTH)
    {
      return build_server_header (response, ERR_INVALID_TOKEN, "Request is rejected due to invalid token. Please reconnect.");
    }

  /* The token is opaque: it is valid iff it maps to a live session. */
  if (!dbmt_user_search_token_info_by_token (token.c_str(), &token_info))
    {
      return build_server_header (response, ERR_INVALID_TOKEN, "Request is rejected due to invalid token. Please reconnect.");
    }

  active_time = (time_t) sco.iTokenActiveTime;

  if (now_time-token_info.login_time > active_time)
    {
      /* expired: drop the session and its DB logins now */
      dbmt_user_delete_token_info_by_token (token.c_str ());
      return build_server_header (response, ERR_INVALID_TOKEN, "Request is rejected due to invalid token. Please reconnect.");
    }

  /*
   * _CLIENTIP is the address of this request's connection, normalized
   * (cub_add_private_param ()). Checked before the session is touched, so a
   * rejected request does not extend it.
   */
  if (request.isMember ("_CLIENTIP") && request["_CLIENTIP"].isString ())
    {
      request_ip = request["_CLIENTIP"].asCString ();
    }
  if (!check_session_ip (&token_info, token.c_str (), request_ip, task.c_str ()))
    {
      return build_server_header (response, ERR_INVALID_TOKEN, "Request is rejected due to invalid token. Please reconnect.");
    }

  /* the request is accepted: update the session's last access time */
  if (!dbmt_user_touch_token_login_time_by_token (token.c_str(), now_time))
    {
      return build_server_header (response, ERR_INVALID_TOKEN, "Request is rejected due to invalid token. Please reconnect.");
    }

  /*
   * Put the caller's identity and session into the request as internal keys.
   * This is their only source: cub_strip_internal_keys () has removed every
   * '_' key the client sent, at any level.
   *   _IP, _PORT, _ID  from the session the token maps to (the token itself
   *                    carries no information)
   *   _TOKEN           the token validated here. Code that looks up this
   *                    session later (_ut_get_dbaccess, dbmtuserlogin,
   *                    createdb, logout) must use _TOKEN, never "token" from
   *                    the nvplist: json_to_nv () flattens nested objects,
   *                    so a "token" inside one can come first.
   */
  request["_IP"] = token_info.user_ip;
  request["_PORT"] = token_info.user_port;
  request["_ID"] = token_info.user_id;
  request["_TOKEN"] = token;

  return build_server_header (response, ERR_NO_ERROR, "none");
}

/*
 * ext_ut_validate_auth () - check that the caller (_ID, set from the session)
 *   may run the requested task.
 *
 *   The user's authority comes from dbmt_user_effective_auth (): the
 *   user_auth entry if it exists (even 0), otherwise bits computed from the
 *   legacy unicas/dbcreate/statusmonitorauth entries plus AU_DBO | AU_JOB.
 *   There is no "give everything" fallback any more.
 *
 *   The user must still exist in cmdb.pass. AU_ADMIN may run every task.
 *   A task whose required authority is AU_ANY needs only an authenticated
 *   user; any other task needs at least one of its required bits.
 */
bool ext_ut_validate_auth (Json::Value &request)
{
  T_USER_AUTH auth_task = AU_ANY;
  T_USER_AUTH auth_user = 0;
  T_DBMT_USER dbmt_user;

  string task;
  string user_id;

  char dbmt_error[DBMT_ERROR_MSG_SIZE];

  if (request["task"].asString() == "login" || request["task"].asString() == "getcmsenv")
    {
      return true;
    }

  if (request["task"] == Json::Value::null || request["_ID"] == Json::Value::null)
    {
      return false;
    }

  task = request["task"].asString();
  user_id = request["_ID"].asString();

  if (ut_get_task_info (task.c_str(), NULL, NULL, &auth_task) == 0 &&
      get_ext_task_info (task.c_str(), 0, NULL, &auth_task) == 0)
    {
      // As the task doesn't exist, this failure will be checked in next step.
      return true;
    }

  if (dbmt_user_read (&dbmt_user, dbmt_error) != ERR_NO_ERROR)
    {
      return false;
    }

  bool matches = false;
  for (int index = 0; index < dbmt_user.num_dbmt_user; ++index)
    {
      if (strcmp (dbmt_user.user_info[index].user_name, user_id.c_str()) == 0)
	{
	  auth_user = dbmt_user_effective_auth (&dbmt_user.user_info[index]);
	  matches = true;
	  break;
	}
    }

  dbmt_user_free (&dbmt_user);

  // the user doesn't exist
  if (!matches)
    {
      return false;
    }

  if (auth_user & AU_ADMIN)
    {
      return true;
    }

  if (auth_task == AU_ANY) // AU_ANY tasks require only an authenticated user
    {
      return true;
    }

  return (auth_user & auth_task) ? true : false;
}

/*
 * ext_ut_log_field () - a request value for a log line field.
 *
 *   The fields are separated by spaces and read back by ts_load_access_log
 *   (), so a value that is missing, not a string or empty is "-", and any
 *   character that is not printable, a space or '%' becomes '_'.
 */
static string
ext_ut_log_field (const Json::Value &request, const char *key)
{
  const Json::Value &value = request[key];
  string field;

  if (!value.isString () || value.asString ().empty ())
    {
      return "-";
    }
  field = value.asString ();
  for (size_t i = 0; i < field.size (); ++i)
    {
      unsigned char c = (unsigned char) field[i];
      if (!isgraph (c) || c == '%')
	{
	  field[i] = '_';
	}
    }
  return field;
}

/*
 * ext_ut_write_log () - write "<kind> <requester> <client address> <task>
 *   <msg>", the line ut_access_log ()/ut_error_log () write for nvplist
 *   requests.
 *
 *   write_manager_access_log ()/write_manager_error_log () pass the line to
 *   LOG_INFO/LOG_ERROR as the format string, so '%' and control characters
 *   in msg become '_': msg may carry what a client sent.
 */
static void
ext_ut_write_log (const Json::Value &request, const char *kind, const char *msg, bool is_error)
{
  string head;
  /* no message: "" in the access log, "-" in the error log, as in ut_*_log () */
  string message = (msg != NULL) ? msg : (is_error ? "-" : "");

  /* _TASK is the task that runs (cub_cm_request_handler ()) */
  string task = ext_ut_log_field (request, "_TASK");
  if (task == "-")
    {
      task = ext_ut_log_field (request, "task");
    }

  head = string (kind) + " " + ext_ut_log_field (request, "_ID") + " " + ext_ut_log_field (request, "_CLIENTIP")
	 + " " + task;

  for (size_t i = 0; i < message.size (); ++i)
    {
      unsigned char c = (unsigned char) message[i];
      if (iscntrl (c) || c == '%')
	{
	  message[i] = '_';
	}
    }

  if (is_error)
    {
      write_manager_error_log (head.c_str (), message.c_str ());
    }
  else
    {
      write_manager_access_log (head.c_str (), message.c_str ());
    }
}

/*
 * ext_ut_access_log () - an access_log line for a JSON request, in the form
 *   of ut_access_log (); written to the access log.
 */
void
ext_ut_access_log (const Json::Value &request, const char *msg)
{
  ext_ut_write_log (request, ACCESS_LOG, msg, false);
}

/*
 * ext_ut_error_log () - an access_err line for a JSON request, in the form
 *   of ut_error_log (); written to the error log, where ts_load_access_log
 *   () reads access_err lines.
 */
void
ext_ut_error_log (const Json::Value &request, const char *msg)
{
  ext_ut_write_log (request, ACCESS_ERR, msg, true);
}

int ext_get_mon_interval (Json::Value &request, Json::Value &response)
{
  response["task"] = request["task"];
  time_t interval;
  if (false == (cm_mon_stat::get_instance())->get_mon_interval (interval))
    {
      return build_server_header (response, ERR_WITH_MSG,
				  "Get interval failed, because the monitoring module is not initialized!");
    }
  response["interval"] = int (interval);
  return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
}

int ext_set_mon_interval (Json::Value &request, Json::Value &response)
{
  int interval = 0;
  response["task"] = request["task"];
  JSON_FIND_V (request, "interval",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(interval) missing in the request"));
  interval = request["interval"].asInt();
  if (interval < MIN_INTERVAL)
    {
      stringstream sstr;
      sstr << "The interval " << interval << " seconds is less than the minimum interval " << MIN_INTERVAL << " seconds";
      return build_server_header (response, ERR_WITH_MSG, sstr.str().c_str());
    }
  if (interval >= MAX_INTERVAL)
    {
      stringstream sstr;
      sstr << "The interval " << interval << " seconds is bigger than or equal to the maximum interval " << MAX_INTERVAL <<
	   " seconds";
      return build_server_header (response, ERR_WITH_MSG, sstr.str().c_str());
    }
  if (true == (cm_mon_stat::get_instance())->set_mon_interval (interval))
    {
      return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
    }
  else
    {
      return build_server_header (response, ERR_WITH_MSG,
				  "Set monitoring interval for monitoring statistic failed!");
    }
}

int ext_get_mon_statistic (Json::Value &request, Json::Value &response)
{
  response["task"] = request["task"];
  string errmsg = "";
  JSON_FIND_V (request, "metric",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(metric) missing in the request"));
  JSON_FIND_V (request, "dtype",
	       build_server_header (response, ERR_PARAM_MISSING, "Parameter(dtype) missing in the request"));
  if (0 == strncmp ("db_", request["metric"].asString().c_str(), strlen ("db_")))
    {
      JSON_FIND_V (request, "dbname",
		   build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbname) missing in the request"));
    }
  if (0 == strncmp ("vol_", request["metric"].asString().c_str(), strlen ("vol_")))
    {
      JSON_FIND_V (request, "dbname",
		   build_server_header (response, ERR_PARAM_MISSING, "Parameter(dbname) missing in the request"));
      JSON_FIND_V (request, "volname",
		   build_server_header (response, ERR_PARAM_MISSING, "Parameter(volname) missing in the request"));
    }
  if (0 == strncmp ("broker_", request["metric"].asString().c_str(), strlen ("broker_")))
    {
      JSON_FIND_V (request, "bname",
		   build_server_header (response, ERR_PARAM_MISSING, "Parameter(bname) missing in the request"));
    }
  if (true == (cm_mon_stat::get_instance())->get_mon_statistic (request, response, errmsg))
    {
      return build_server_header (response, ERR_NO_ERROR, STATUS_NONE);
    }
  else
    {
      return build_server_header (response, ERR_WITH_MSG, errmsg.c_str());
    }
}

static int count_and_get_last_word (string str, char *word)
{
  stringstream ss (str);
  string token;
  int count = 0;

  while (ss >> token)
    {
      count++;
    }

  if (token.length () >= TOKEN_LENGTH)
    {
      word[0] = '\0';
      return -1;
    }

  snprintf (word, TOKEN_LENGTH, "%s", token.c_str ());

  return count;
}

static int is_invalid_time (char *str)
{
  int hour, minute;
  char colon;
  string timestr = str;

  stringstream ss (timestr);

  if (! (ss >> hour >> colon >> minute))
    {
      return 1;
    }

  if (!ss.eof() || colon != ':' || hour < 0 || hour > 23 || minute < 0 || minute > 59)
    {
      return 1;
    }

  return 0;
}
