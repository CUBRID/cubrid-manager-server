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

/*
 * cm_config.cpp -
 */

#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>

#include <string>
#include <vector>

#if defined(WINDOWS)
#include <process.h>
#include <io.h>
#include <sys/types.h>
#include <sys/stat.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "cm_porting.h"
#include "cm_config.h"
#include "cm_dep.h"
#include "cm_server_util.h"

#define DEFAULT_MONITOR_INTERVAL 5
#define DEFAULT_THREAD_NUM       8
#define DEFAULT_CMS_PORT         8001

#define DEFAULT_AUTOJOB_TIMEOUT  43200    /* timeout for all autojobs, 12 hours */
#define MIN_AUTOJOB_TIMEOUT      60    /* min timeout for all autojobs, 60 sec */

#define MAX_THREAD_NUM           64
#define MIN_THREAD_NUM           1
/* Reject multi connection with "ALL USER" */

#define NUM_DBMT_FILE            25

#define DEFAULT_CWM_PATH_SHORT            "/share/webmanager"
#define DEFAULT_SSL_CERTIFICATE           "cm_ssl_cert.crt"
#define DEFAULT_SSL_PRIVATEKEY            "cm_ssl_cert.key"
#define DEFAULT_SSL_CERT_AUTO_GENERATE    TRUE

#define DEFAULT_LOG_FILE_COUNT            10
#define DEFAULT_LOG_FILE_SIZE             (4 * 1024 * 1024)

const char *autobackup_conf_entry[AUTOBACKUP_CONF_ENTRY_NUM] =
{
  "dbname", "backupid", "path", "period_type", "period_date", "time",
  "level", "archivedel", "updatestatus", "storeold", "onoff",
  "zip", "check", "mt", "bknum"
};

const char *autobackup_period_type[AUTOBACKUP_PERIOD_TYPE_NUM] =
{
  AUTO_BACKUP_PERIOD_TYPE_MONTHLY, AUTO_BACKUP_PERIOD_TYPE_WEEKLY,
  AUTO_BACKUP_PERIOD_TYPE_DAILY, AUTO_BACKUP_PERIOD_TYPE_HOURLY,
  AUTO_BACKUP_PERIOD_TYPE_SPECIAL
};

const char *autobackup_period_week[AUTOBACKUP_PERIOD_WEEK_NUM] =
{
  WEEK_SUNDAY_L, WEEK_MONDAY_L, WEEK_TUESDAY_L, WEEK_WEDNESDAY_L,
  WEEK_THURSDAY_L, WEEK_FRIDAY_L, WEEK_SATURDAY_L
};

const char *autoaddvol_conf_entry[AUTOADDVOL_CONF_ENTRY_NUM] =
{
  "dbname", "data", "data_warn_outofspace", "data_ext_page",
  "index", "index_warn_outofspace", "index_ext_page"
};

const char *autohistory_conf_entry[AUTOHISTORY_CONF_ENTRY_NUM] =
{
  "onoff",
  "startyear", "startmonth", "startday",
  "starthour", "startminute", "startsecond",
  "endyear", "endmonth", "endday",
  "endhour", "endminute", "endsecond",
  "memory", "cpu"
};

const char *autounicas_conf_entry[AUTOUNICAS_CONF_ENTRY_NUM] =
{
  "bname", "cpumonitor", "busymonitor", "logcpu", "logbusy",
  "cpurestart", "busyrestart", "cpulimit", "busytimelimit"
};

static T_DBMT_FILE_INFO dbmt_file[NUM_DBMT_FILE] =
{
  {FID_DBMT_CONF, DBMT_CONF_DIR, "cm.conf"},
  {FID_DBMT_PASS, DBMT_CONF_DIR, "cm.pass"},
  {FID_DBMT_CUBRID_PASS, DBMT_CONF_DIR, "cmdb.pass"},
  {FID_CONN_LIST, DBMT_LOG_DIR, "conlist"},
  {FID_AUTO_ADDVOLDB_CONF, DBMT_CONF_DIR, "autoaddvoldb.conf"},
  {FID_AUTO_ADDVOLDB_LOG, DBMT_LOG_DIR, "autoaddvoldb.log"},
  {FID_AUTO_BACKUPDB_CONF, DBMT_CONF_DIR, "autobackupdb.conf"},
  {FID_AUTO_HISTORY_CONF, DBMT_CONF_DIR, "autohistory.conf"},
  {FID_AUTO_EXECQUERY_CONF, DBMT_CONF_DIR, "autoexecquery.conf"},
  {FID_PSVR_DBINFO_TEMP, DBMT_LOG_DIR, "cmdbinfo.temp"},
  {FID_LOCK_CONN_LIST, DBMT_TMP_DIR, "conlist.lock"},
  {FID_LOCK_PSVR_DBINFO, DBMT_TMP_DIR, "cmdbinfo.lock"},
  {FID_LOCK_SVR_LOG, DBMT_TMP_DIR, "cmlog.lock"},
  {FID_LOCK_DBMT_PASS, DBMT_TMP_DIR, "cmpass.lock"},
  {FID_LOCK_AUTO_CONF, DBMT_TMP_DIR, "autoconf.lock"},
  {FID_LOCK_AUTO_JOBS, DBMT_TMP_DIR, "autojobs.lock"},
  {FID_DIAG_ACTIVITY_LOG, DBMT_CONF_DIR, "diagactivitylog.conf"},
  {FID_DIAG_STATUS_TEMPLATE, DBMT_CONF_DIR, "diagstatustemplate.conf"},
  {FID_DIAG_ACTIVITY_TEMPLATE, DBMT_CONF_DIR, "diagactivitytemplate.conf"},
  {FID_DIAG_SERVER_PID, DBMT_LOG_DIR, "diag.pid"},
  {FID_CMSERVER_PID, DBMT_PID_DIR, DBMT_CUB_CMS_PID},
  {FID_CMS_LOG, DBMT_LOG_DIR, "cub_manager.log"},
  {FID_CMS_ERROR_LOG, DBMT_LOG_DIR, "cub_manager.err"},
  {FID_AUTO_JOBS_CONF, DBMT_CONF_DIR, "autojobs.conf"},
  {FID_SHARD_CONF, DBMT_CONF_DIR, "shard.conf"},
};

sys_config sco;

static int check_file (char *fname, char *pname);
static int check_path (char *path, char *pname);
static int check_max_sessions_per_user (void);
static int parse_token_active_time (const char *val);
static T_SESSION_IP_CHECK parse_session_ip_check (const char *val);
static void parse_allowed_db_dirs (const char *val);
static void set_default_allowed_db_dirs (void);

/* allowed_db_dirs of cm.conf, expanded; see parse_allowed_db_dirs () */
static std::vector<std::string> allowed_db_dirs;

void
sys_config_init (void)
{
  memset (&sco, 0, sizeof (sco));
}

int
uReadEnvVariables (char *progname)
{
  char tmpstrbuf[DBMT_ERROR_MSG_SIZE];
  tmpstrbuf[0] = '\0';

#if !defined (DO_NOT_USE_CUBRIDENV)
  sco.szCubrid = getenv ("CUBRID");
  sco.szCubrid_databases = getenv ("CUBRID_DATABASES");
#else
  sco.szCubrid = CUBRID_PREFIXDIR;
  sco.szCubrid_databases = CUBRID_VARDIR;
#endif
  sco.szProgname = strdup (progname);    /* not an env variable */
  if (sco.szCubrid == NULL)
    {
#if !defined (DO_NOT_USE_CUBRIDENV)
      snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server : Environment variable CUBRID not set. - %s\n",
		sco.szProgname);
#else
      snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server : CUBRID prefix directory was not set. - %s\n",
		sco.szProgname);
#endif
      ut_record_cubrid_utility_log_stderr (tmpstrbuf);
      return -1;
    }
  if (sco.szCubrid_databases == NULL)
    {
#if !defined (DO_NOT_USE_CUBRIDENV)
      snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server : Environment variable CUBRID_DATABASES not set. - %s\n",
		sco.szProgname);
#else
      snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server : CUBRID databases directory was not set. - %s\n",
		sco.szProgname);
#endif
      ut_record_cubrid_utility_log_stderr (tmpstrbuf);
      return -1;
    }

#if !defined (DO_NOT_USE_CUBRIDENV)
  sco.dbmt_tmp_dir =
	  (char *) malloc (strlen (sco.szCubrid) + strlen (DBMT_TMP_DIR) + 2);
#else
  sco.dbmt_tmp_dir = (char *) malloc (strlen (CUBRID_TMPDIR) + 1);
#endif
  if (sco.dbmt_tmp_dir == NULL)
    {
      perror ("malloc");
      return -1;
    }
#if !defined (DO_NOT_USE_CUBRIDENV)
#ifdef WINDOWS
  sprintf (sco.dbmt_tmp_dir, "%s\\%s", sco.szCubrid, DBMT_TMP_DIR);
#else
  sprintf (sco.dbmt_tmp_dir, "%s/%s", sco.szCubrid, DBMT_TMP_DIR);
#endif
#else
  sprintf (sco.dbmt_tmp_dir, "%s", CUBRID_TMPDIR);
#endif

  return 1;
}

/* Read cm.conf and fill system configuration structure */
/* It fills the global variable 'sco' */
int
uReadSystemConfig (void)
{
  FILE *conf_file;
  char cbuf[1024];
  char ent_name[128], ent_val[128];
  const char *separator = " \t=";
  char *token;
  int cm_port = 0;
  int str_len = 0;
  char access_log_buf[PATH_MAX];
  char error_log_buf[PATH_MAX];
  char *saveptr;

  conf_file = fopen (conf_get_dbmt_file (FID_DBMT_CONF, cbuf), "rt");
  if (conf_file == NULL)
    {
      return -1;
    }

  sco.iCMS_port = DEFAULT_CMS_PORT;
  sco.iMonitorInterval = DEFAULT_MONITOR_INTERVAL;
  sco.iSupportMonStat = FALSE;
  sco.iHttpTimeout = 30;
  sco.iAsyncJobTtlSec = DEFAULT_ASYNC_JOB_TTL_SEC;
  sco.iMaxNumAsyncTask = DEFAULT_MAX_NUM_ASYNC_TASK;
  sco.iAsyncLongJobSec = DEFAULT_ASYNC_LONG_JOB_SEC;
  sco.iAutoJobTimeout = DEFAULT_AUTOJOB_TIMEOUT;
  sco.iMaxLogFiles = DEFAULT_LOG_FILE_COUNT;
  sco.iMaxLogFileSize = DEFAULT_LOG_FILE_SIZE;
  sco.iSSLCertAutoGenerate = DEFAULT_SSL_CERT_AUTO_GENERATE;
  sco.szSSLCertSan[0] = '\0';
  sco.szSmtpServer[0] = '\0';
  strcpy (sco.szAutoUpdateURL, "");
  strcpy (sco.szCMSVersion, "");
  sco.iTokenActiveTime = DEFAULT_TOKEN_ACTIVE_TIME;
  sco.session_ip_check = DEFAULT_SESSION_IP_CHECK;
  snprintf (sco.szMaxSessionsPerUser, PATH_MAX, "%d", DEFAULT_MAX_SESSIONS_PER_USER);
  snprintf (sco.szCWMPath, PATH_MAX, "%s%s", sco.szCubrid,
	    DEFAULT_CWM_PATH_SHORT);

  conf_get_dbmt_file (FID_CMS_LOG, access_log_buf);
  conf_get_dbmt_file (FID_CMS_ERROR_LOG, error_log_buf);

  snprintf (sco.szAccessLog, PATH_MAX, "%s", access_log_buf);
  snprintf (sco.szErrorLog, PATH_MAX, "%s", error_log_buf);

  allowed_db_dirs.clear ();

  while (fgets (cbuf, sizeof (cbuf), conf_file))
    {
      size_t len = strlen (cbuf);

      if (len > 0 && cbuf[len - 1] != '\n')
	{
	  int ch = fgetc (conf_file);

	  if (ch != EOF && ch != '\n')
	    {
	      char err_buf[DBMT_ERROR_MSG_SIZE];
	      char name[64];
	      size_t n = strcspn (cbuf, " \t=");

	      while (ch != EOF && ch != '\n')
		{
		  ch = fgetc (conf_file);
		}
	      strcpy_limit (name, cbuf, (n + 1 < sizeof (name)) ? n + 1 : sizeof (name));
	      snprintf (err_buf, DBMT_ERROR_MSG_SIZE,
			"CUBRID Manager Server : the line of %s in cm.conf is longer than %d characters; it is ignored.\n",
			name, (int) sizeof (cbuf) - 1);
	      ut_record_cubrid_utility_log_stderr (err_buf);
	      continue;
	    }
	  /* the line just fits, or is the last one without a newline */
	}

      ut_trim (cbuf);
      if (cbuf[0] == '\0' || cbuf[0] == '#')
	{
	  continue;
	}

      /*
      * put the first token into var ent_name,
      * the separator is ' ', '\t', '='
      */
      if ((token = STRTOK (cbuf, separator, &saveptr)) == NULL)
	{
	  continue;
	}
      ut_trim (token);
      strcpy_limit (ent_name, token, sizeof (ent_name));

      /*
      * put the rest of the string into var ent_val.
      */
      if ((token = STRTOK (NULL, "\0", &saveptr)) == NULL)
	{
	  continue;
	}
      if (ut_trim (token) == NULL)
	{
	  continue;
	}

      /*
      * if the first charactor is '=',
      * the token should move one more step.
      */
      if (token[0] == '=')
	{
	  token++;
	}

      if (ut_trim (token) == NULL)
	{
	  continue;
	}
      strcpy_limit (ent_val, token, sizeof (ent_val));

      if (strcasecmp (ent_name, "cm_port") == 0)
	{
	  cm_port = atoi (ent_val);
	  sco.iCMS_port = cm_port;
	}
      else if (strcasecmp (ent_name, "MonitorInterval") == 0 ||
	       strcasecmp (ent_name, "cm_process_monitor_interval") == 0)
	{
	  sco.iMonitorInterval = atoi (ent_val);

	  /* check value range of system parameters */
	  if (sco.iMonitorInterval < DEFAULT_MONITOR_INTERVAL)
	    {
	      sco.iMonitorInterval = DEFAULT_MONITOR_INTERVAL;
	    }

	}
      else if (strcasecmp (ent_name, "auto_job_timeout") == 0)
	{
	  int timeout = atoi (ent_val);
	  if (MIN_AUTOJOB_TIMEOUT <= timeout)
	    {
	      sco.iAutoJobTimeout = timeout;
	    }
	  else
	    {
	      sco.iAutoJobTimeout = DEFAULT_AUTOJOB_TIMEOUT;
	    }
	}
      else if (strcasecmp (ent_name, "max_log_filesize") == 0)
	{
	  str_len = (int) strlen (ent_val);
	  if ((ent_val[str_len - 1] == 'M') || (ent_val[str_len - 1] == 'm'))
	    {
	      ent_val[str_len - 1] = '\0';
	    }
	  if (atoi (ent_val) > 0)
	    {
	      sco.iMaxLogFileSize = (atoi (ent_val) * 1024 * 1024);
	    }
	}
      else if (strcasecmp (ent_name, "max_log_files") == 0)
	{
	  if (atoi (ent_val) > 0)
	    {
	      sco.iMaxLogFiles = atoi (ent_val);
	    }
	}
      else if (strcasecmp (ent_name, "web_manager_path") == 0)
	{
	  /* The path validation will be checked in uCheckSystemConfig */
	  snprintf (sco.szCWMPath, PATH_MAX, "%s", ent_val);
	}

      else if (strcasecmp (ent_name, "support_mon_statistic") == 0)
	{
	  if (strcasecmp (ent_val, "yes") == 0)
	    {
	      sco.iSupportMonStat = TRUE;
	    }
	  else
	    {
	      sco.iSupportMonStat = FALSE;
	    }
	}
      else if (strcasecmp (ent_name, "ssl_cert_auto_generate") == 0)
	{
	  /*
	   * An unknown value keeps the default (YES): with NO a missing or
	   * shipped key pair is not replaced, so a typo must not turn generation off.
	   */
	  if (strcasecmp (ent_val, "yes") == 0)
	    {
	      sco.iSSLCertAutoGenerate = TRUE;
	    }
	  else if (strcasecmp (ent_val, "no") == 0)
	    {
	      sco.iSSLCertAutoGenerate = FALSE;
	    }
	  else
	    {
	      char err_buf[DBMT_ERROR_MSG_SIZE];

	      snprintf (err_buf, DBMT_ERROR_MSG_SIZE,
			"CUBRID Manager Server : invalid ssl_cert_auto_generate in cm.conf (%s). "
			"It must be YES or NO. Using the default YES.\n", ent_val);
	      ut_record_cubrid_utility_log_stderr (err_buf);
	      sco.iSSLCertAutoGenerate = DEFAULT_SSL_CERT_AUTO_GENERATE;
	    }
	}
      else if (strcasecmp (ent_name, "ssl_cert_san") == 0)
	{
	  /*
	   * Names and addresses added to the subject alternative names of a
	   * key pair generated by cub_manager; checked by cm_ssl_cert.cpp, which
	   * logs the entries it cannot use. Taken from token, not ent_val, which
	   * is shorter than a list of names may be. A line longer than cbuf is
	   * ignored above, so token always fits.
	   */
	  strcpy_limit (sco.szSSLCertSan, token, sizeof (sco.szSSLCertSan));
	}
      else if (strcasecmp (ent_name, "smtp_server") == 0)
	{
	  /*
	   * Kept as written; cub_manager checks it at startup and logs a
	   * value it cannot use (ext_load_smtp_server_conf ()). Taken from
	   * token, not ent_val, which is shorter than a host name may be.
	   */
	  strcpy_limit (sco.szSmtpServer, token, sizeof (sco.szSmtpServer));
	}
      else if (strcasecmp (ent_name, "allowed_db_dirs") == 0)
	{
	  /*
	   * Taken from token, not ent_val, which is shorter than a list of
	   * directories may be (a line longer than cbuf is ignored above).
	   * A later allowed_db_dirs line replaces an earlier one.
	   */
	  parse_allowed_db_dirs (token);
	}
      else if (strcasecmp (ent_name, "http_timeout") == 0 ||
	       strcasecmp (ent_name, "HttpTimeout") == 0)
	{
	  sco.iHttpTimeout = atoi (ent_val);
	}
      else if (strcasecmp (ent_name, "async_job_ttl_sec") == 0)
	{
	  int ttl = atoi (ent_val);
	  if (MIN_ASYNC_JOB_TTL_SEC <= ttl && ttl <= MAX_ASYNC_JOB_TTL_SEC)
	    {
	      sco.iAsyncJobTtlSec = ttl;
	    }
	  else
	    {
	      char err_buf[DBMT_ERROR_MSG_SIZE];

	      snprintf (err_buf, DBMT_ERROR_MSG_SIZE,
			"CUBRID Manager Server: invalid async_job_ttl_sec in cm.conf (%s). use default (%d)\n",
			ent_val, DEFAULT_ASYNC_JOB_TTL_SEC);
	      ut_record_cubrid_utility_log_stderr (err_buf);
	      sco.iAsyncJobTtlSec = DEFAULT_ASYNC_JOB_TTL_SEC;
	    }
	}
      else if (strcasecmp (ent_name, "max_num_async_task") == 0)
	{
	  int max_task = atoi (ent_val);
	  if (max_task < 1 || max_task > MAX_NUM_ASYNC_TASK_LIMIT)
	    {
	      char err_buf[DBMT_ERROR_MSG_SIZE];

	      snprintf (err_buf, DBMT_ERROR_MSG_SIZE,
			"CUBRID Manager Server: invalid max_num_async_task in cm.conf (%s). use default (%d)\n",
			ent_val, DEFAULT_MAX_NUM_ASYNC_TASK);
	      ut_record_cubrid_utility_log_stderr (err_buf);

	      sco.iMaxNumAsyncTask = DEFAULT_MAX_NUM_ASYNC_TASK;
	    }
	  else
	    {
	      sco.iMaxNumAsyncTask = max_task;
	    }
	}
      else if (strcasecmp (ent_name, "async_long_job_sec") == 0)
	{
	  int long_job_sec = atoi (ent_val);

	  if (MIN_ASYNC_LONG_JOB_SEC <= long_job_sec && long_job_sec <= MAX_ASYNC_LONG_JOB_SEC)
	    {
	      sco.iAsyncLongJobSec = long_job_sec;
	    }
	  else
	    {
	      char err_buf[DBMT_ERROR_MSG_SIZE];

	      snprintf (err_buf, DBMT_ERROR_MSG_SIZE,
			"CUBRID Manager Server: invalid async_long_job_sec in cm.conf (%s). use default (%d)\n",
			ent_val, DEFAULT_ASYNC_LONG_JOB_SEC);
	      ut_record_cubrid_utility_log_stderr (err_buf);
	      sco.iAsyncLongJobSec = DEFAULT_ASYNC_LONG_JOB_SEC;
	    }
	}
      else if (strcasecmp (ent_name, "auto_update_url") == 0 ||
	       strcasecmp (ent_name, "AutoUpdateURL") == 0)
	{
	  snprintf (sco.szAutoUpdateURL, PATH_MAX, "%s", ent_val);
	}
      else if (strcasecmp (ent_name, "cubrid_server_ver") == 0 ||
	       strcasecmp (ent_name, "CubridServerVer") == 0)
	{
	  snprintf (sco.szCMSVersion, PATH_MAX, "%s", ent_val);
	}
      else if (strcasecmp (ent_name, "token_active_time") == 0 ||
	       strcasecmp (ent_name, "TokenActiveTime") == 0)
	{
	  ut_trim (ent_val);
	  sco.iTokenActiveTime = parse_token_active_time (ent_val);
	}
      else if (strcasecmp (ent_name, "session_ip_check") == 0)
	{
	  ut_trim (ent_val);
	  sco.session_ip_check = parse_session_ip_check (ent_val);
	}
      else if (strcasecmp (ent_name, "max_sessions_per_user") == 0)
	{
	  /* checked in uCheckSystemConfig () */
	  ut_trim (ent_val);
	  snprintf (sco.szMaxSessionsPerUser, PATH_MAX, "%s", ent_val);
	}
    }
  fclose (conf_file);

  if (allowed_db_dirs.empty ())
    {
      set_default_allowed_db_dirs ();
    }

#ifdef HOST_MONITOR_PROC
  sco.hmtab1 = 1;
  sco.hmtab2 = 1;
  sco.hmtab3 = 1;
#ifdef HOST_MONITOR_IO
  sco.hmtab4 = 1;
#else
  sco.hmtab4 = 0;
#endif /* HOST_MONITOR_IO */
#else
  sco.hmtab1 = 0;
  sco.hmtab2 = 0;
  sco.hmtab3 = 0;
  sco.hmtab4 = 0;
#endif /* HOST_MONITOR_PROC */

  return 1;
}

/* Check system configuration */
/* It is to be called after uReadSystemConfig() */
int
uCheckSystemConfig (char *progname)
{
  int retval;
  char filepath[PATH_MAX];
  char tmpstrbuf[DBMT_ERROR_MSG_SIZE];

  tmpstrbuf[0] = '\0';

  if (progname == NULL)
    {
      fprintf (stderr, "progname should not be NULL.\n");
      return -1;
    }

  if (check_max_sessions_per_user () < 0)
    {
      return -1;
    }

  /* create tmp directory */
  if (access (sco.dbmt_tmp_dir, F_OK) < 0)
    {
      mkdir (sco.dbmt_tmp_dir, 0755);
    }

  /* CUBRID databases.txt file check */
  sprintf (filepath, "%s/%s", sco.szCubrid_databases, CUBRID_DATABASE_TXT);
  if (access (filepath, F_OK) < 0)
    {
      FILE *fp;
      fp = fopen (filepath, "w");
      if (fp)
	{
	  fclose (fp);
	}
    }
  retval = check_file (filepath, progname);
  if (retval < 0)
    {
      return -1;
    }

  if (check_file (conf_get_dbmt_file (FID_DBMT_PASS, filepath), progname) < 0)
    {
      return -1;
    }
  if (check_file (conf_get_dbmt_file (FID_DBMT_CUBRID_PASS, filepath), progname) < 0)
    {
      return -1;
    }
  /*
   * cubrid manager only supports https connections. The private key and
   * certificate are not checked here: they may not exist yet, and
   * cm_ssl_cert_ensure () checks, generates or replaces them when the server
   * starts (start_service ()), and logs why it cannot.
   */
  snprintf (sco.szSSLKey, PATH_MAX, "%s/conf/%s", sco.szCubrid, DEFAULT_SSL_PRIVATEKEY);
  snprintf (sco.szSSLCertificate, PATH_MAX, "%s/conf/%s", sco.szCubrid, DEFAULT_SSL_CERTIFICATE);

#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (filepath, "%s/%s", sco.szCubrid, DBMT_LOG_DIR);
#else
  sprintf (filepath, "%s", DBMT_LOG_DIR);
#endif
  if (check_path (filepath, progname) < 0)
    {
      return -1;
    }
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (filepath, "%s/%s", sco.szCubrid, DBMT_CONF_DIR);
#else
  sprintf (filepath, "%s", DBMT_CONF_DIR);
#endif
  if (check_path (filepath, progname) < 0)
    {
      return -1;
    }
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (filepath, "%s/%s", sco.szCubrid, DBMT_TMP_DIR);
#else
  sprintf (filepath, "%s", DBMT_TMP_DIR);
#endif
  if (check_path (filepath, progname) < 0)
    {
      return -1;
    }

  return 1;
}

char *
conf_get_dbmt_file (T_DBMT_FILE_ID dbmt_fid, char *buf)
{
  int i;

  buf[0] = '\0';
  for (i = 0; i < NUM_DBMT_FILE; i++)
    {
      if (dbmt_fid == dbmt_file[i].fid)
	{
#if !defined (DO_NOT_USE_CUBRIDENV)
	  sprintf (buf, "%s/%s/%s", sco.szCubrid, dbmt_file[i].dir_name,
		   dbmt_file[i].file_name);
#else
	  sprintf (buf, "%s/%s", dbmt_file[i].dir_name, dbmt_file[i].file_name);
#endif
	  break;
	}
    }
  return buf;
}

char *
conf_get_dbmt_file2 (T_DBMT_FILE_ID dbmt_fid, char *buf)
{
  int i;

  buf[0] = '\0';
  for (i = 0; i < NUM_DBMT_FILE; i++)
    {
      if (dbmt_fid == dbmt_file[i].fid)
	{
	  strcpy (buf, dbmt_file[i].file_name);
	  break;
	}
    }
  return buf;
}

int
auto_conf_delete (T_DBMT_FILE_ID fid, char *dbname)
{
  char conf_file[PATH_MAX], tmpfile[PATH_MAX];
  char conf_dbname[128];
  char strbuf[MAX_JOB_CONFIG_FILE_LINE_LENGTH];
  FILE *infp, *outfp;
  int fileio_failed = 0;

  /*
   * the read (infp) - modify (in the fgets/fputs loop below) - write
   * (move_file ()) sequence has to be atomic with respect to other
   * threads/processes touching the same auto*.conf file, or a concurrent
   * writer's change can be silently lost when this function's tmpfile
   * overwrites it. auto_conf_mutex is shared by all of the auto*.conf
   * files (addvoldb/backupdb/history/execquery) rather than one mutex per
   * file: these are low-frequency admin-driven config edits, so a single
   * coarse lock is simpler and cheap enough.
   */
  file_resource_guard guard (*cm_auto_conf_mutex (), FID_LOCK_AUTO_CONF);
  if (!guard.ok ())
    {
      return -1;
    }

  conf_get_dbmt_file (fid, conf_file);
  if ((infp = fopen (conf_file, "r")) == NULL)
    {
      return -1;
    }
  gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task_ac_del", TS_AUTOCONF_DELETE, PATH_MAX);
  if ((outfp = fopen (tmpfile, "w")) == NULL)
    {
      fclose (infp);
      return -1;
    }

  while (fgets (strbuf, sizeof (strbuf), infp))
    {
      if (sscanf (strbuf, "%127s", conf_dbname) < 1)
	{
	  continue;
	}
      if (strcmp (dbname, conf_dbname) != 0)
	{
	  if (fputs (strbuf, outfp) == EOF)
	    {
	      fileio_failed = 1;
	    }
	}
    }
  if (ferror (infp))
    {
      /* fgets () can't tell EOF from a read error (NFS drop, bad sector,
       * ...) - either way the loop just stops, so a read error partway
       * through would otherwise leave outfp with only the lines read so
       * far, and fileio_failed alone wouldn't catch it. */
      fileio_failed = 1;
    }
  fclose (infp);
  if (fclose (outfp) != 0)
    {
      fileio_failed = 1;
    }

  if (fileio_failed)
    {
      /*
       * outfp's contents are incomplete/unreliable (e.g. disk full, quota
       * exceeded, other I/O error): never move a possibly-truncated
       * tmpfile over conf_file, which would silently drop every entry
       * after the failure point
       */
      LOG_ERROR ("auto_conf_delete (): failed writing '%s' while rewriting '%s'; "
		 "leaving '%s' untouched", tmpfile, conf_file, conf_file);
      unlink (tmpfile);
      return -1;
    }

  if (move_file (tmpfile, conf_file) < 0)
    {
      return -1;
    }
  return 0;
}

int
auto_conf_rename (T_DBMT_FILE_ID fid, char *src_dbname, char *dest_dbname)
{
  char conf_file[PATH_MAX], tmpfile[PATH_MAX];
  char conf_dbname[128];
  char strbuf[1024], *p;
  FILE *infp, *outfp;
  int fileio_failed = 0;

  file_resource_guard guard (*cm_auto_conf_mutex (), FID_LOCK_AUTO_CONF);
  if (!guard.ok ())
    {
      return -1;
    }

  conf_get_dbmt_file (fid, conf_file);
  if ((infp = fopen (conf_file, "r")) == NULL)
    {
      return -1;
    }
  gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task_ac_ren", TS_AUTOCONF_RENAME, PATH_MAX);
  if ((outfp = fopen (tmpfile, "w")) == NULL)
    {
      fclose (infp);
      return -1;
    }

  while (fgets (strbuf, sizeof (strbuf), infp))
    {
      if (sscanf (strbuf, "%127s", conf_dbname) < 1)
	{
	  continue;
	}
      if (strcmp (conf_dbname, src_dbname) == 0)
	{
	  p = strstr (strbuf, src_dbname);
	  p += strlen (src_dbname);
	  if (fprintf (outfp, "%s%s", dest_dbname, p) < 0)
	    {
	      fileio_failed = 1;
	    }
	}
      else
	{
	  if (fputs (strbuf, outfp) == EOF)
	    {
	      fileio_failed = 1;
	    }
	}
    }
  if (ferror (infp))
    {
      fileio_failed = 1;
    }
  fclose (infp);
  if (fclose (outfp) != 0)
    {
      fileio_failed = 1;
    }

  if (fileio_failed)
    {
      LOG_ERROR ("auto_conf_rename (): failed writing '%s' while rewriting '%s'; "
		 "leaving '%s' untouched", tmpfile, conf_file, conf_file);
      unlink (tmpfile);
      return -1;
    }

  if (move_file (tmpfile, conf_file) < 0)
    {
      return -1;
    }
  return 0;
}

int
auto_conf_execquery_update_dbuser (const char *src_db_uid,
				   const char *dest_db_uid,
				   const char *dest_db_passwd)
{
  char conf_file_path[PATH_MAX], tmpfile_path[PATH_MAX];
  char dbname[64], query_id[64], db_uid[64], dbmt_uid[64];
  char *strbuf, *p;
  int buf_len, get_len;
  FILE *conf_file, *tmpfile;
  int fileio_failed = 0;

  file_resource_guard guard (*cm_auto_conf_mutex (), FID_LOCK_AUTO_CONF);
  if (!guard.ok ())
    {
      return -1;
    }

  conf_get_dbmt_file (FID_AUTO_EXECQUERY_CONF, conf_file_path);
  if ((conf_file = fopen (conf_file_path, "r")) == NULL)
    {
      return -1;
    }
  gen_tempfile_path (tmpfile_path, sco.dbmt_tmp_dir, "DBMT_task_ac_swit", TS_AUTOCONF_SWIT, PATH_MAX);
  if ((tmpfile = fopen (tmpfile_path, "w")) == NULL)
    {
      fclose (conf_file);
      return -1;
    }

  strbuf = NULL;
  buf_len = get_len = 0;
  while ((get_len = ut_getline (&strbuf, &buf_len, conf_file)) != -1)
    {
      if (sscanf
	  (strbuf, "%63s %63s %63s %*s %63s", dbname, query_id, db_uid, dbmt_uid) < 4)
	{
	  continue;
	}

      if (uStringEqual (db_uid, src_db_uid))
	{
	  p = strstr (strbuf, dbmt_uid);
	  if (p)
	    {
	      p = strchr (p, ' ');
	    }
	  if (fprintf (tmpfile, "%s %s %s %s %s%s", dbname, query_id, dest_db_uid,
		       dest_db_passwd, dbmt_uid, p) < 0)
	    {
	      fileio_failed = 1;
	    }
	}
      else
	{
	  if (fputs (strbuf, tmpfile) == EOF)
	    {
	      fileio_failed = 1;
	    }
	}
      FREE_MEM (strbuf);
      buf_len = 0;
    }

  if (strbuf != NULL)
    {
      FREE_MEM (strbuf);
    }

  if (ferror (conf_file) || !feof (conf_file))
    {
      /*
       * ut_getline ()/ut_getdelim () can return -1 without the loop
       * having reached EOF: a line over MAX_LINE (cm_server_util.cpp)
       * or a realloc () failure both give up mid-file, and neither
       * ever fails a read on conf_file, so ferror () alone stays 0.
       * !feof () catches those too - feof () is only set on the one
       * path that really did read to the end of the file.
       */
      fileio_failed = 1;
    }
  fclose (conf_file);
  if (fclose (tmpfile) != 0)
    {
      fileio_failed = 1;
    }

  if (fileio_failed)
    {
      LOG_ERROR ("auto_conf_execquery_update_dbuser (): failed writing '%s' while "
		 "rewriting '%s'; leaving '%s' untouched",
		 tmpfile_path, conf_file_path, conf_file_path);
      unlink (tmpfile_path);
      return -1;
    }

  if (move_file (tmpfile_path, conf_file_path) < 0)
    {
      return -1;
    }

  return 0;
}

/* 1-based field numbers of an autoexecquery.conf line, as setautoexecquery writes it */
enum AUTOEXECQUERY_CONF_FIELD
{
  AUTOEXECQUERY_CONF_FIELD_DB_UID = 3,
  AUTOEXECQUERY_CONF_FIELD_OWNER = 5
};

/*
 * delete_execquery_entries_by_field () - rewrite autoexecquery.conf without
 *   the entries whose field_no-th field is target
 *
 *   A line that has fewer fields than field_no is not an entry
 *   aj_load_execquery_conf () runs, and is dropped too. If the file cannot
 *   be read to the end or the temp file cannot be written, the conf file is
 *   left as it is.
 *
 *   return: AUTO_CONF_DELETE_OK, also when there is no autoexecquery.conf,
 *           or AUTO_CONF_DELETE_FAILED
 *   field_no (in): AUTOEXECQUERY_CONF_FIELD_DB_UID or AUTOEXECQUERY_CONF_FIELD_OWNER
 *   target (in): the value of the entries to delete
 *   caller (in): the name of the caller, for the log
 *   task_code (in): the task code for the temp file name
 */
static T_AUTO_CONF_DELETE_RESULT
delete_execquery_entries_by_field (AUTOEXECQUERY_CONF_FIELD field_no, const char *target, const char *caller,
				   int task_code)
{
  char conf_file_path[PATH_MAX], tmpfile_path[PATH_MAX];
  char field[64];
  const char *scan_format;
  char *strbuf;
  int buf_len, get_len;
  FILE *conf_file, *tmpfile;
  int fileio_failed = 0;

  switch (field_no)
    {
    case AUTOEXECQUERY_CONF_FIELD_DB_UID:
      scan_format = "%*s %*s %63s";
      break;
    case AUTOEXECQUERY_CONF_FIELD_OWNER:
      scan_format = "%*s %*s %*s %*s %63s";
      break;
    default:
      return AUTO_CONF_DELETE_FAILED;
    }

  file_resource_guard guard (*cm_auto_conf_mutex (), FID_LOCK_AUTO_CONF);
  if (!guard.ok ())
    {
      LOG_ERROR ("%s (): failed to lock autoexecquery.conf", caller);
      return AUTO_CONF_DELETE_FAILED;
    }

  conf_get_dbmt_file (FID_AUTO_EXECQUERY_CONF, conf_file_path);
  if ((conf_file = fopen (conf_file_path, "r")) == NULL)
    {
      if (errno == ENOENT)
	{
	  /* no autoexecquery.conf: no entry to delete */
	  return AUTO_CONF_DELETE_OK;
	}
      LOG_ERROR ("%s (): failed to open '%s'", caller, conf_file_path);
      return AUTO_CONF_DELETE_FAILED;
    }
  gen_tempfile_path (tmpfile_path, sco.dbmt_tmp_dir, "DBMT_task_ac_del_user", task_code, PATH_MAX);
  if ((tmpfile = fopen (tmpfile_path, "w")) == NULL)
    {
      fclose (conf_file);
      LOG_ERROR ("%s (): failed to open the temp file '%s'", caller, tmpfile_path);
      return AUTO_CONF_DELETE_FAILED;
    }

  strbuf = NULL;
  buf_len = get_len = 0;
  while ((get_len = ut_getline (&strbuf, &buf_len, conf_file)) != -1)
    {
      if (sscanf (strbuf, scan_format, field) < 1)
	{
	  continue;
	}

      if (uStringEqual (field, target))
	{
	  continue;
	}
      else
	{
	  if (fputs (strbuf, tmpfile) == EOF)
	    {
	      fileio_failed = 1;
	    }
	}
      FREE_MEM (strbuf);
      buf_len = 0;
    }

  if (strbuf != NULL)
    {
      FREE_MEM (strbuf);
    }

  if (ferror (conf_file) || !feof (conf_file))
    {
      fileio_failed = 1;
    }
  fclose (conf_file);
  if (fclose (tmpfile) != 0)
    {
      fileio_failed = 1;
    }

  if (fileio_failed)
    {
      LOG_ERROR ("%s (): failed writing '%s' while "
		 "rewriting '%s'; leaving '%s' untouched",
		 caller, tmpfile_path, conf_file_path, conf_file_path);
      unlink (tmpfile_path);
      return AUTO_CONF_DELETE_FAILED;
    }

  if (move_file (tmpfile_path, conf_file_path) < 0)
    {
      LOG_ERROR ("%s (): failed to move '%s' to '%s'", caller, tmpfile_path, conf_file_path);
      return AUTO_CONF_DELETE_FAILED;
    }

  return AUTO_CONF_DELETE_OK;
}

/*
 * auto_conf_execquery_delete_by_dbuser () - delete the auto execution
 *   queries run as a DB user, after deleteuser drops the user
 *
 *   return: AUTO_CONF_DELETE_OK, also when there is no autoexecquery.conf,
 *           or AUTO_CONF_DELETE_FAILED
 *   target_db_uid (in): the DB user name
 */
T_AUTO_CONF_DELETE_RESULT
auto_conf_execquery_delete_by_dbuser (const char *target_db_uid)
{
  return delete_execquery_entries_by_field (AUTOEXECQUERY_CONF_FIELD_DB_UID, target_db_uid,
	 "auto_conf_execquery_delete_by_dbuser", TS_DELETEUSER);
}

/*
 * auto_conf_execquery_delete_by_owner () - delete the auto execution queries
 *   that a CMS user registered, after deletedbmtuser deletes the user
 *
 *   setautoexecquery reuses a stored password only for an entry of the same
 *   owner, so an entry left behind would let a new CMS user of the same id
 *   run its own query with the password of the deleted one. It would also
 *   keep running, and no other user can see it with getautoexecquery.
 *
 *   return: AUTO_CONF_DELETE_OK, also when there is no autoexecquery.conf,
 *           or AUTO_CONF_DELETE_FAILED
 *   owner (in): the CMS user id
 */
T_AUTO_CONF_DELETE_RESULT
auto_conf_execquery_delete_by_owner (const char *owner)
{
  return delete_execquery_entries_by_field (AUTOEXECQUERY_CONF_FIELD_OWNER, owner,
	 "auto_conf_execquery_delete_by_owner", TS_DELETEDBMTUSER);
}

/*
 * check_max_sessions_per_user () - max_sessions_per_user of cm.conf must be
 *   an integer from MIN_MAX_SESSIONS_PER_USER to MAX_MAX_SESSIONS_PER_USER.
 *   Any other value is an error and CMS does not start: it limits the
 *   sessions of every user, so a typo must not be replaced silently by some
 *   other limit.
 */
static int
check_max_sessions_per_user (void)
{
  char err_buf[DBMT_ERROR_MSG_SIZE];
  const char *val = sco.szMaxSessionsPerUser;
  char *end = NULL;
  long n;

  errno = 0;
  n = strtol (val, &end, 10);
  if (val[0] == '\0' || end == NULL || *end != '\0' || errno == ERANGE
      || n < MIN_MAX_SESSIONS_PER_USER || n > MAX_MAX_SESSIONS_PER_USER)
    {
      snprintf (err_buf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server : invalid max_sessions_per_user in cm.conf (%s). "
		"It must be an integer from %d to %d.\n",
		val, MIN_MAX_SESSIONS_PER_USER, MAX_MAX_SESSIONS_PER_USER);
      ut_record_cubrid_utility_log_stderr (err_buf);
      return -1;
    }

  return 0;
}

/*
 * parse_token_active_time () - token_active_time in seconds.
 *   It must be an integer from 1 to INT_MAX. Any other value is logged and
 *   the default (DEFAULT_TOKEN_ACTIVE_TIME) is used, as before, so that an
 *   existing cm.conf keeps working. This is the only place that interprets
 *   token_active_time; the session code uses sco.iTokenActiveTime.
 */
static int
parse_token_active_time (const char *val)
{
  char err_buf[DBMT_ERROR_MSG_SIZE];
  char *end = NULL;
  long n;

  errno = 0;
  n = strtol (val, &end, 10);
  if (val[0] == '\0' || end == NULL || *end != '\0' || errno == ERANGE
      || n < 1 || n > INT_MAX)
    {
      snprintf (err_buf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server : invalid token_active_time in cm.conf (%s). "
		"It must be an integer from 1 to %d. Using the default %d.\n",
		val, INT_MAX, DEFAULT_TOKEN_ACTIVE_TIME);
      ut_record_cubrid_utility_log_stderr (err_buf);
      return DEFAULT_TOKEN_ACTIVE_TIME;
    }

  return (int) n;
}

/*
 * parse_session_ip_check () - session_ip_check: off, log or enforce, in any
 *   case. Any other value is logged and the default
 *   (DEFAULT_SESSION_IP_CHECK, log) is used: CMS still starts, and the
 *   default only adds log messages, so a typo does not stop requests.
 */
static T_SESSION_IP_CHECK
parse_session_ip_check (const char *val)
{
  char err_buf[DBMT_ERROR_MSG_SIZE];

  if (strcasecmp (val, "off") == 0)
    {
      return SESSION_IP_CHECK_OFF;
    }
  if (strcasecmp (val, "log") == 0)
    {
      return SESSION_IP_CHECK_LOG;
    }
  if (strcasecmp (val, "enforce") == 0)
    {
      return SESSION_IP_CHECK_ENFORCE;
    }

  snprintf (err_buf, DBMT_ERROR_MSG_SIZE,
	    "CUBRID Manager Server : invalid session_ip_check in cm.conf (%s). "
	    "It must be off, log or enforce. Using the default log.\n", val);
  ut_record_cubrid_utility_log_stderr (err_buf);

  return DEFAULT_SESSION_IP_CHECK;
}

/* log a problem with an allowed_db_dirs entry of cm.conf */
static void
log_allowed_db_dirs (const char *reason, const std::string &entry)
{
  char err_buf[DBMT_ERROR_MSG_SIZE];

  snprintf (err_buf, DBMT_ERROR_MSG_SIZE, "CUBRID Manager Server : allowed_db_dirs in cm.conf: %s: %s\n",
	    reason, entry.c_str ());
  ut_record_cubrid_utility_log_stderr (err_buf);
}

static bool
is_env_name_char (char c)
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

/*
 * expand_conf_dir () - expand the environment variables in `entry` into
 *   `expanded`. A variable is written $NAME or ${NAME}, NAME made of letters,
 *   digits and '_', on every platform (the %NAME% of Windows is not expanded).
 */
static bool
expand_conf_dir (const std::string &entry, std::string &expanded, std::string &reason)
{
  size_t i = 0;

  expanded.clear ();
  while (i < entry.size ())
    {
      if (entry[i] != '$')
	{
	  expanded += entry[i++];
	  continue;
	}

      bool braced = (i + 1 < entry.size () && entry[i + 1] == '{');
      size_t start = i + (braced ? 2 : 1);
      size_t end = start;

      while (end < entry.size () && is_env_name_char (entry[end]))
	{
	  end++;
	}
      if (end == start || (braced && (end >= entry.size () || entry[end] != '}')))
	{
	  reason = "'$' does not start a variable ($NAME or ${NAME})";
	  return false;
	}

      std::string name = entry.substr (start, end - start);
      const char *value = getenv (name.c_str ());

      if (value == NULL || value[0] == '\0')
	{
	  reason = "environment variable " + name + " is not set or empty";
	  return false;
	}
      expanded += value;
      i = end + (braced ? 1 : 0);
    }

  return true;
}

/*
 * parse_allowed_db_dirs () - allowed_db_dirs: the directories under which the
 *   DB utility tasks (backupdb, restoredb, createdb, addvoldb, copydb,
 *   renamedb, unloaddb, loaddb, ...) may use paths, separated by ';' (not ':',
 *   which is part of a Windows drive name), for example
 *   allowed_db_dirs=$CUBRID_DATABASES;/data/cubrid
 */
static void
parse_allowed_db_dirs (const char *val)
{
  std::string list = (val != NULL) ? val : "";
  size_t pos = 0;

  allowed_db_dirs.clear ();
  while (pos <= list.size ())
    {
      size_t next = list.find (';', pos);
      std::string entry = list.substr (pos, (next == std::string::npos) ? std::string::npos : next - pos);
      std::string expanded, reason;
      struct stat st;

      pos = (next == std::string::npos) ? list.size () + 1 : next + 1;

      size_t first = entry.find_first_not_of (" \t");
      if (first == std::string::npos)
	{
	  continue;		/* empty entry, as in "a;;b" or a trailing ';' */
	}
      entry = entry.substr (first, entry.find_last_not_of (" \t") - first + 1);

      if (!expand_conf_dir (entry, expanded, reason))
	{
	  log_allowed_db_dirs ((reason + "; the entry is ignored").c_str (), entry);
	  continue;
	}
      if (!is_absolute_path (expanded))
	{
	  log_allowed_db_dirs ("not an absolute path; the entry is ignored", entry);
	  continue;
	}
      if (stat (expanded.c_str (), &st) != 0)
	{
	  log_allowed_db_dirs ("the directory does not exist (yet); the entry is kept", entry);
	}
      else if ((st.st_mode & S_IFMT) != S_IFDIR)
	{
	  log_allowed_db_dirs ("not a directory; the entry is ignored", entry);
	  continue;
	}

      allowed_db_dirs.push_back (expanded);
    }

  if (allowed_db_dirs.empty ())
    {
      log_allowed_db_dirs ("no usable directory; the default is used", "$CUBRID_DATABASES");
    }
}

/* the default of allowed_db_dirs: $CUBRID_DATABASES */
static void
set_default_allowed_db_dirs (void)
{
  allowed_db_dirs.clear ();
  if (sco.szCubrid_databases != NULL && sco.szCubrid_databases[0] != '\0')
    {
      allowed_db_dirs.push_back (sco.szCubrid_databases);
    }
}

/*
 * get_allowed_db_dirs () - the directories of allowed_db_dirs, expanded,
 *   read by uReadSystemConfig () at startup and not changed afterwards; never
 *   empty once it has run (see parse_allowed_db_dirs ()). The entries are
 *   kept as written after expansion: the caller resolves them (symbolic
 *   links, case on Windows) when it compares a path.
 */
const std::vector<std::string> &
get_allowed_db_dirs (void)
{
  return allowed_db_dirs;
}

static int
check_file (char *fname, char *pname)
{
  char tmpstrbuf[DBMT_ERROR_MSG_SIZE];
  char errbuf[CM_STRERROR_BUF_LEN];

  tmpstrbuf[0] = '\0';

  if (access (fname, F_OK | R_OK | W_OK) < 0)
    {
      snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server : %s - %s. - %s\n", fname,
		STRERROR_R (errno, errbuf, sizeof (errbuf)), pname);
      ut_record_cubrid_utility_log_stderr (tmpstrbuf);
      return -1;
    }
  return 1;
}

static int
check_path (char *dirname, char *pname)
{
  /* check if directory exists */
  char tmpstrbuf[DBMT_ERROR_MSG_SIZE];
  char errbuf[CM_STRERROR_BUF_LEN];

  tmpstrbuf[0] = '\0';

  if (access (dirname, F_OK | W_OK | R_OK | X_OK) < 0)
    {
      snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server :  %s - %s. - %s\n", dirname,
		STRERROR_R (errno, errbuf, sizeof (errbuf)), pname);
      ut_record_cubrid_utility_log_stderr (tmpstrbuf);
      return -1;
    }
  return 1;
}
