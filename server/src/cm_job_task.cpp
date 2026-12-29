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
 * cm_job_task.cpp -
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <ctype.h>            /* isalpha(), isspace() */
#include <fcntl.h>
#include <errno.h>

#if defined(WINDOWS)
#include <process.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <io.h>
#include <tlhelp32.h>
#include <sys/types.h>
#include <sys/stat.h>         /* _S_IREAD, _S_IWRITE */
#else
#include <sys/types.h>        /* umask()         */
#include <sys/stat.h>         /* umask(), stat() */
#include <fnmatch.h>
#include <libgen.h>           /* strfind() */
#include <sys/shm.h>
#include <unistd.h>
#include <sys/wait.h>         /* wait()          */
#include <dirent.h>           /* opendir() ...   */
#include <pwd.h>              /* getpwuid_r() */
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/utsname.h>
#include <pthread.h>
#if !defined(HPUX)
#include <sys/procfs.h>
#endif
#endif


#include "cm_log.h"
#include "cm_stat.h"
#include "cm_porting.h"
#include "cm_server_util.h"
#include "cm_log_name.h"
#include "cm_task_file.h"
#include "cm_job_task.h"
#include "cm_auto_task.h"
#include "cm_dep.h"
#include "cm_config.h"
#include "cm_cmd_exec.h"
#include "cm_user.h"
#include "cm_text_encryption.h"
#include "cm_connect_info.h"
#include "cm_server_autoupdate.h"
#include "cm_ssl_cert.h"
#include "cm_db_user_sql.h"
#include "cm_arg_limit.h"
#include "cm_cancel_child.h"
#if !defined(WINDOWS)
#include "cm_os_release.h"
#endif

#include <list>
#include <map>
#include <string>
#include <utility>
#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <set>
#include <stdexcept>
#include <algorithm>

#include<assert.h>

using namespace std;

#define PATTERN_LOG 1
#define PATTERN_VOL 2

#define MAX_MSG_LINE  10000

#define DBMT_ERR_MSG_SET(ERR_BUF, MSG)    \
    strncpy(ERR_BUF, MSG, DBMT_ERROR_MSG_SIZE - 1)
#define CUBRID_ERR_MSG_SET(ERR_BUF)       \
    DBMT_ERR_MSG_SET(ERR_BUF, db_error_string(1))

#define MAX_BROKER_NAMELENGTH 128
#define MAX_AS_COUNT          200
#define SET_LONGLONG_STR(STR, LL_VALUE) sprintf(STR, "%lld", (long long) LL_VALUE);

#define QUERY_BUFFER_MAX        4096

#if !defined(WINDOWS)
#define STRING_APPEND(buffer_p, avail_size_holder, ...)                      \
    do {                                                                     \
        if (avail_size_holder > 0) {                                         \
            int n = snprintf (buffer_p, avail_size_holder, __VA_ARGS__);     \
            if (n > 0)        {                                              \
                if ((size_t) n < avail_size_holder) {                        \
                    buffer_p += n; avail_size_holder -= n;                   \
                } else {                                                     \
                    buffer_p += (avail_size_holder - 1);                     \
                    avail_size_holder = 0;                                   \
                }                                                            \
            }                                                                \
        }                                                                    \
    } while (0)
#else /* !WINDOWS */
#define STRING_APPEND(buffer_p, avail_size_holder, ...)                      \
    do {                                                                     \
        if (avail_size_holder > 0) {                                         \
            int n = _snprintf (buffer_p, avail_size_holder, __VA_ARGS__);    \
            if (n < 0 || (size_t) n >= avail_size_holder) {                  \
                buffer_p += (avail_size_holder - 1);                         \
                avail_size_holder = 0;                                       \
                *buffer_p = '\0';                                            \
            } else {                                                         \
                buffer_p += n; avail_size_holder -= n;                       \
            }                                                                \
        }                                                                    \
    } while (0)
#endif /* !WINDOWS */

#define        ER_FEATURE_DEPRECATED   -2
#define        ER_VIOLATE_SECURITY     -3

#if defined (WINDOWS)
#define UNLINK(file) _unlink(file)
#else
#define UNLINK(file) unlink(file)
#endif

#if defined (WINDOWS)
#define UNLINK(file) _unlink(file)
#else
#define UNLINK(file) unlink(file)
#endif
#define MAX_TRIES_FIND_CHILD_PID 20


typedef struct
{
  char dbname[DB_NAME_LEN];
  char server_mode[64];
  char server_msg[1024];
} T_DB_MODE_INFO;

typedef struct
{
  char hostname[MAXHOSTNAMELEN];
  char dbname[DB_NAME_LEN];
  char logpath[PATH_MAX];
  char state[64];
  int pid;
  char mode[16];        /* mode of copylogdb proc. */
} T_HA_LOG_PROC_INFO;

typedef struct
{
  char dbname[DB_NAME_LEN];
  int pid;
  char state[64];
} T_HA_DB_PROC_INFO;

typedef struct
{
  char dbname[DB_NAME_LEN];
  int num_ap;
  int num_cp;
  T_DB_MODE_INFO *dbmode_info;
  T_HA_DB_PROC_INFO *dbproc_info;
  T_HA_LOG_PROC_INFO *applylogdb_info;
  T_HA_LOG_PROC_INFO *copylogdb_info;
} T_HA_DBSERVER_INFO;

typedef struct
{
  char hostname[MAXHOSTNAMELEN];
  char ip[64];
  char state[64];
  int priority;
} T_HA_NODE_INFO;

typedef struct
{
  int num_dbinfo;
  int num_nodeinfo;
  T_HA_DBSERVER_INFO *db_info;
  T_HA_NODE_INFO *node_info;
  char current_node[MAXHOSTNAMELEN];
  char current_node_state[64];
} T_HA_SERVER_INFO_ALL;

typedef struct
{
  INT64 delay_time;
  INT64 insert_counter;
  INT64 update_counter;
  INT64 delete_counter;
  INT64 commit_counter;
  INT64 fail_counter;
} T_STANDBY_SERVER_STAT;

typedef struct
{
  INT64 num_req;
  INT64 num_query;
  INT64 num_tran;
  INT64 num_long_query;
  INT64 num_long_tran;
  INT64 num_error_query;
  int num_busy_count;
  int num_session;
} T_BROKER_DIAGDATA;

#define MAX_STATDUMP_PROC 16
typedef struct
{
  int pid;         /* the dispatcher pid run_child_env () returned */
  int status;
  int interval;
  time_t started;
  int worker_pid;  /* pid of the dispatcher's own worker child */
  long long dispatcher_start_time;
  long long worker_start_time;
} T_STATDUMP_STAT;

/*
 * T_STATDUMP_CANDIDATE - a statdump found running at cub_manager startup
 * that carries STATDUMP_OWNER_ENV, i.e. one a previous cub_manager
 * started. dbname is without "@host" (the statdump_daemon key), and the
 * start times are in the units of _get_proc_start_time ().
 */
typedef struct
{
  string dbname;
  int interval;
  int dispatcher_pid;
  long long dispatcher_start_time;
  int worker_pid;
  long long worker_start_time;
  time_t started;
} T_STATDUMP_CANDIDATE;

typedef enum
{
  COLLECT_STATDUMP_OK,           /* candidates holds every statdump found */
  COLLECT_STATDUMP_UNSUPPORTED,  /* not implemented on this platform */
  COLLECT_STATDUMP_FAILED        /* the process list could not be read */
} T_COLLECT_STATDUMP_RESULT;

typedef enum
{
  TARGET_CLASS_FILE_NOT_GIVEN,   /* neither key: the task covers every class */
  TARGET_CLASS_FILE_GIVEN,       /* "input-class-file": the client's own file */
  TARGET_CLASS_FILE_CREATED,     /* "class-names" written to a temporary file the caller removes */
  TARGET_CLASS_FILE_EMPTY,       /* "class-names" without any class name */
  TARGET_CLASS_FILE_FAILED       /* *err_code and _dbmt_error tell why */
} T_TARGET_CLASS_FILE;

typedef enum
{
  STATDUMP_PROC_MATCHED,     /* a statdump a cub_manager of this CUBRID started */
  STATDUMP_PROC_NOT_OURS,    /* any other process */
  STATDUMP_PROC_UNREADABLE   /* gone, or its information could not be read */
} T_STATDUMP_PROC_MATCH;

typedef struct
{
  char sql_id [128];
  int offset;
  int len;
} TS_SQL_INFO;

/*
 * statdump_daemon - one entry per database, dbname is the map key
 */
static map <string, T_STATDUMP_STAT> statdump_daemon;

#define	STATD_STARTING	0
#define	STATD_RUNNING	1
#define	STATD_STOPPING	2

/*
 * values of the "launch" key in the start_statdump response
 */
#define STATDUMP_LAUNCH_NEW       "new"
#define STATDUMP_LAUNCH_EXISTING  "existing"

/*
 * environment entry given to every statdump that start_statdump runs. The
 * dispatcher and the worker both inherit it, so that it tells the
 * statdump processes cub_manager started apart from the ones run by
 * anyone else, also after cub_manager is restarted.
 */
#define STATDUMP_OWNER_ENV_NAME   "CMS_STATDUMP_OWNER"
#define STATDUMP_OWNER_ENV        STATDUMP_OWNER_ENV_NAME "=1"

/* digits of the longest interval taken, so that it always fits in int */
#define MAX_STATDUMP_INTERVAL_DIGITS  9


#if defined(WINDOWS)
static void replace_colon (char *path);
#endif

static char *to_upper_str (char *str, char *buf);
static char *to_lower_str (char *str, char *buf);
static int uca_conf_write (T_CM_BROKER_CONF *uc_conf, char *del_broekr,
			   char *_dbmt_error);
static char *get_user_name (int uid, char *name_buf);
static const char *_op_get_port_from_config (T_CM_BROKER_CONF *uc_conf,
    char *broker_name);

static int _tsParseSpacedb (nvplist *req, nvplist *res, char *dbname,
			    char *_dbmt_error, GeneralSpacedbResult *cmd_res);
static void _ts_gen_spaceinfo (nvplist *res, const char *filename,
			       const char *dbinstalldir, const char *type, int pagesize);

static void _tsAppendDBMTUserList (nvplist *res, T_DBMT_USER *dbmt_user,
				   char *_dbmt_error);
static int _ts_lockdb_parse_us (nvplist *res, FILE *infile);

static int get_dbitemdir (char *item_dir, size_t item_dir_size, char *dbname,
			  char *err_buf, int itemtype);
static int get_dblogdir (char *log_dir, size_t log_dir_size, char *dbname,
			 char *err_buf);
static int get_dbvoldir (char *vol_dir, size_t vol_dir_size, char *dbname,
			 char *err_buf);
static int op_make_triggerinput_file_add (nvplist *req, char *input_filename);
static int op_make_triggerinput_file_drop (nvplist *req, char *input_filename);
static int op_make_triggerinput_file_alter (nvplist *req, char *input_filename);

static int get_broker_info_from_filename (char *path, char *br_name, int *as_id);

static char *cm_get_abs_file_path (const char *filename, char *buf, size_t len);
static int check_dbpath (char *dir, char *_dbmt_error);

static int file_to_nvpairs (char *filepath, nvplist *res);
static int file_to_nvp_by_separator (FILE *fp, nvplist *res, char separator);
static int obsolete_version_autoexecquery_conf (const char *conf_line);
static int alter_dblocation (const char *dbname, const char *new_dbpath, char *_dbmt_error);
static void print_db_stat_to_res (T_CM_DB_PROC_STAT *db_stat, nvplist *res);
static int record_ha_topology_to_struct (FILE *infile, int get_all_dbmode,
    char *dblist, char *_dbmt_error, T_HA_SERVER_INFO_ALL **all_info_out);
static char *get_mode_from_output_file (char *mode, int buf_len,
					FILE *outputfile, char *_dbmt_error);
static void dbinfo_list_free (T_HA_SERVER_INFO_ALL *all_info);
static void print_dbinfo_list_to_res (T_HA_SERVER_INFO_ALL *all_info,
				      nvplist *res);
static void print_ha_proc_info (T_HA_LOG_PROC_INFO *ha_log_proc,
				int elem_num, int is_copylogdb, nvplist *res);
static int dbname_exist_in_dbinfo_list (int nitem, char *dbname,
					T_HA_SERVER_INFO_ALL *all_info);
static char *get_ip_from_hostname (char *hostname, char *ipaddr, int ip_len);
static int parse_standby_server_stat (T_STANDBY_SERVER_STAT *stat,
				      FILE *outfile, char *_dbmt_error);
static int analyze_heartbeat_cmd_outfile (FILE *infile, char *_dbmt_error);
static char *cub_admin_cmd_name (char *cmd_name, int buf_len);
static int cmd_get_db_mode (T_DB_MODE_INFO *dbmode, char *dbname,
			    char *dbmt_error);
static int fill_dbmode_into_dbinfo_list (T_HA_SERVER_INFO_ALL **all_info,
    char *_dbmt_error);
static int parse_ha_proc_msg_to_all_info_array (char *buf, char *_dbmt_error,
    T_HA_SERVER_INFO_ALL **all_info, int *nitem,
    int *nalloc, int *nproc_alloc, int get_all_dbmode,
    char *dblist);
static int parse_ha_node_to_all_info_array (char *buf, T_HA_SERVER_INFO_ALL **all_info,
    int *node_alloc, char *_dbmt_error);
static int is_name_in_list (char *dbname, char *dblist);
static int cmd_heartbeat_list (T_HA_SERVER_INFO_ALL **all_info,
			       int get_all_dbmode, char *dblist, char *_dbmt_error);
static int cmd_heartbeat_act (char *_dbmt_error);
static int cmd_heartbeat_deact (char *_dbmt_error);
static int cmd_changemode (char *dbname, char *modify, char *force,
			   char *server_mode_out, int mode_len, char *_dbmt_error);
static int run_csql_statement (const char *sql_stat, char *dbname,
			       char *dbuser, char *dbpasswd, char *outfilepath, char *_dbmt_error);
static int write_db_user_sql_file (const char *path, const std::vector<std::string> &statements);
static int run_db_user_sql (nvplist *req, const std::vector<std::string> &statements, int task_code,
			    char *_dbmt_error);
static SQL_BACKSLASH_MODE read_db_backslash_mode (const char *dbname);
static void collect_nv_section_values (nvplist *req, const char *section, std::vector<std::string> &values);
static int report_invalid_db_user_sql (DB_USER_SQL_STATUS status, char *_dbmt_error);

/* the groups and the privileges of a database user, as updateuser finds them before changing them */
struct db_user_state
{
  std::vector<std::string> direct_groups;
  std::set<std::string> granted_classes;
};

static int read_db_user_state (nvplist *req, const char *user, db_user_state &state, char *_dbmt_error);
static int read_db_system_classes (nvplist *req, std::set<std::string> &system_classes, char *_dbmt_error);
static int read_db_partitions (nvplist *req, std::map<std::string, std::string> &partition_of, char *_dbmt_error);
static bool request_has_partition_name (nvplist *req, int sect, int sect_len);
static bool contains_db_name (const std::vector<std::string> &names, const std::string &name);

static void set_copylogdb_mode (T_HA_LOG_PROC_INFO *copylogdb);

static int _op_get_session_from_broker (char *broker_list,
					T_CM_CAS_INFO_ALL *cas_info_all);
static void _op_print_br_diagdata_to_res (nvplist *res,
    T_BROKER_DIAGDATA br_diagdata);
static int _write_conf_to_file (nvplist *req, char *conf_path, char *_dbmt_error);
static int _get_folders_with_keyword (char *search_folder_path,
				      const char *keyword, nvplist *res, char *_dbmt_error);

#define FOLDER_KEYWORD_MAX_LEN 255

typedef enum
{
  FOLDER_KEYWORD_VALID,
  FOLDER_KEYWORD_EMPTY,
  FOLDER_KEYWORD_TOO_LONG,
  FOLDER_KEYWORD_PATH_CHAR,
  FOLDER_KEYWORD_PARENT_DIR,
  FOLDER_KEYWORD_INVALID_CHAR
} FOLDER_KEYWORD_CHECK;

static FOLDER_KEYWORD_CHECK check_folder_keyword (const char *keyword);
static void format_folder_keyword_error (FOLDER_KEYWORD_CHECK result, char *_dbmt_error);
static void add_folder_to_list (nvplist *res, const char *folder_name);
static void add_empty_folder_list (nvplist *res);
static int _get_block_from_log (FILE *fp, char *block_buf, int len);
static int
_update_nvplist_name (nvplist *ref, const char *name, const char *value);
static int _get_confpath_by_name (const char *conf_name, char *conf_path, int buflen, char *_dbmt_error);

static void _write_auto_update_log (char *line_buf, int is_success);
static char *_get_format_time ();
static void read_stdout_stderr_as_err (char *tmp_out_file, char *tmp_err_file,
				       char *_dbmt_error);
static void set_child_exit_error (const char *util_name, int exit_status, char *_dbmt_error);
static CANCEL_CHILD_RESULT run_cancellable_task (const char *const argv[], const char *stdin_file, char *stdout_file,
    char *stderr_file, int *exit_status);
static int run_child_with_msg (const char *const argv[], int wait_flag,
			       char *task_name, char *stdout_file, char *_dbmt_error,
			       const char *envp[] = NULL);
static int _check_backup_info (const char *conf_item[], int check_backupid,
			       char *_dbmt_error);
static int _verify_user_passwd (char *dbname, char *dbuser, char *dbpasswd,
				char *_dbmt_error);

static int get_sql_info (char *dbmt_file, int *file_size);
static int get_sql_text (char *tmpfile, char *query_p, TS_SQL_INFO *qry_info, int query_file_size);
static int get_next_sqltext (FILE *qfp, char *qry_buf, int offset, int query_file_size);

static bool loaddb_path_given (const char *path);
static bool read_schema_file_list (const char *list_file, std::vector<std::string> &entries, char *_dbmt_error);
static bool is_authorized_loaddb_files (char *const files[], int count, const char *schema_file_list,
					const char *dbname, char *_dbmt_error);
static void delete_loaddb_file (const char *path, const char *dbname, std::string &kept);
static void delete_schema_files (const char *schema_list_file, const char *dbname, std::string &kept);

static int file_not_exist (char *path, char *skip_code, char *_dbmt_error);
static int schema_file_not_exist (const char *schema_list_file, char *_dbmt_error);
static int expand_path (const char *src, char *dst, int dest_len);

static int is_ha_updates_disabled (char *dbname, char *_dbmt_error);
static int create_input_class_file (nvplist *req, const char *filename, char *_dbmt_error);
static T_TARGET_CLASS_FILE prepare_target_class_file (nvplist *req, const char *tmp_prefix, int task_code,
    char *tmp_class_file, size_t tmp_class_file_size,
    const char **class_file, int *err_code, char *_dbmt_error);
static bool has_invalid_class_name (nvplist *req, char *_dbmt_error);
static bool has_request_key (nvplist *req, const char *key);

static char *allowed_env[]=
{
  "$CUBRID",
  "$CUBRID_DATABASES"
};
static int allowed_env_len = sizeof (allowed_env) / sizeof (char *);

enum allowed_env_num
{
  ENV_CUBRID = 0,
  ENV_CUBRID_DATABASES = 1
};

static int
_verify_user_passwd (char *dbname, char *dbuser, char *dbpasswd,
		     char *_dbmt_error)
{
  int retval = ERR_NO_ERROR;

  /* every user can access db_user view. */
  const char *sql_stat = "select 1 from db_root";

  if (dbname == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbname");
      return ERR_PARAM_MISSING;
    }

  if (dbuser == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbuser");
      return ERR_PARAM_MISSING;
    }

  /*
  * using csql to verify the user's password.
  */
  retval = run_csql_statement (sql_stat, dbname, dbuser, dbpasswd, NULL, _dbmt_error);    /* csql */

  return retval;
}

/*
 * set_child_exit_error () - fill _dbmt_error with how a utility failed, for
 *   a utility that left no message of its own.
 *
 *   util_name(in): the utility, such as "backupdb"
 *   exit_status(in): what run_child_env () (RUN_FOREGROUND) returned in
 *                    exit_status, for which ut_child_exited_ok () is false
 *   _dbmt_error(out): the message, DBMT_ERROR_MSG_SIZE bytes
 */
static void
set_child_exit_error (const char *util_name, int exit_status, char *_dbmt_error)
{
#if !defined (WINDOWS)
  if (WIFSIGNALED (exit_status))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s was terminated by signal: %d", util_name,
		WTERMSIG (exit_status));
      return;
    }
  if (WIFEXITED (exit_status))
    {
      exit_status = WEXITSTATUS (exit_status);
    }
#endif
  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s failed with exit status: %d", util_name, exit_status);
}

/*
 * the control of the job this thread runs, or NULL when the job cannot be
 * cancelled. A thread runs one job, so a task gets it here and not through
 * T_TASK_FUNC, which all tasks share.
 */
static thread_local cancel_child_control *thread_cancel_control = NULL;

/* where run_cancellable_task () of this thread leaves its result; used only with thread_cancel_control */
static thread_local CANCEL_CHILD_RESULT *thread_run_result = NULL;

/*
 * set_thread_cancel_control () - make run_cancellable_task () of this thread run
 *   the utility with control.
 *
 *   control(in): the control of the job, or NULL when the job ends. It must
 *                be alive until then.
 *   run_result(out): what run_cancellable_task () returned to the task. It is
 *                    not changed if the task ends before it calls that. As
 *                    control, it must be alive until the job ends.
 */
void
set_thread_cancel_control (cancel_child_control *control, CANCEL_CHILD_RESULT *run_result)
{
  thread_cancel_control = control;
  thread_run_result = run_result;
}

/*
 * run_cancellable_task () - run the utility of a task in cancellable_tasks []
 *   and wait for it: with run_cancellable_child () if the job can be cancelled,
 *   otherwise with run_child_env () as the other tasks do.
 *
 *   A task calls this once, for its main utility: the job cannot be cancelled
 *   after it (CANCEL_PHASE_FINISHING).
 *
 *   return: CANCEL_CHILD_EXITED only when the utility ended by itself, and
 *           then exit_status is for ut_child_exited_ok (). With any other
 *           value the task must not go on to what follows the utility.
 */
static CANCEL_CHILD_RESULT
run_cancellable_task (const char *const argv[], const char *stdin_file, char *stdout_file, char *stderr_file,
		      int *exit_status)
{
  CANCEL_CHILD_RESULT result;

  if (thread_cancel_control == NULL)
    {
      return (run_child_env (argv, RUN_FOREGROUND, stdin_file, stdout_file, stderr_file, exit_status) < 0)
	     ? CANCEL_CHILD_START_FAILED : CANCEL_CHILD_EXITED;
    }

  result = run_cancellable_child (argv, stdin_file, stdout_file, stderr_file, *thread_cancel_control,
				  CANCEL_CHILD_GRACE_MSEC, exit_status);
  *thread_run_result = result;
  if (result == CANCEL_CHILD_START_FAILED || result == CANCEL_CHILD_WAIT_FAILED)
    {
      /* the arguments are not logged: they can hold a password */
      LOG_ERROR ("run_cancellable_task (): %s of %s failed", (result == CANCEL_CHILD_START_FAILED) ? "start" : "wait",
		 argv[1]);
    }
  return result;
}

/*
 * run_child_with_msg () - run a child process (via run_child_env ()), read its
 * error file into _dbmt_error on failure.
 *
 * envp (in) : extra "KEY=VALUE" entries that apply only to this child
 *
 * The child gets an empty stdin. Without this it inherits the stdin of
 * cub_manager, which can be the terminal the manager was started from, and a
 * utility that prompts for a password (killtran without the DBA password)
 * waits there forever.
 */
static int
run_child_with_msg (const char *const argv[], int wait_flag, char *task_name,
		    char *stdout_file, char *_dbmt_error, const char *envp[])
{
  char tmp_out_file[PATH_MAX];
  char tmp_err_file[PATH_MAX];
  char buf[PATH_MAX];
#if defined(WINDOWS)
  const char *stdin_file = NULL;
#else
  const char *stdin_file = "/dev/null";
#endif

  int exit_code = 0;
  int ret_val = ERR_NO_ERROR;

  tmp_out_file[0] = '\0';
  tmp_err_file[0] = '\0';

  if (stdout_file == NULL)
    {
      snprintf (buf, PATH_MAX - 1, "%s_out_tmp", task_name);
      gen_tempfile_path (tmp_out_file, sco.dbmt_tmp_dir, buf, TS_RUN_CHILD, PATH_MAX);
    }
  else
    {
      snprintf (tmp_out_file, PATH_MAX, "%s", stdout_file);
    }
  snprintf (buf, PATH_MAX - 1, "%s_err_tmp", task_name);
  gen_tempfile_path (tmp_err_file, sco.dbmt_tmp_dir, buf, TS_RUN_CHILD, PATH_MAX);

  if (run_child_env
      (argv, wait_flag, stdin_file, tmp_out_file, tmp_err_file, &exit_code, envp) < 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", argv[0]);
      ret_val = ERR_SYSTEM_CALL;
      goto rm_return;
    }

  if (read_error_file (tmp_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      ret_val = ERR_WITH_MSG;
      goto rm_return;
    }

  if (exit_code != EXIT_SUCCESS)
    {
      read_stdout_stderr_as_err (tmp_out_file, NULL, _dbmt_error);
      ret_val = ERR_WITH_MSG;
      goto rm_return;
    }

rm_return:
  if (stdout_file == NULL)
    {
      unlink (tmp_out_file);
    }
  unlink (tmp_err_file);
  return ret_val;
}

int
ts_add_nvp_time (nvplist *ref, const char *name, time_t t, const char *fmt,
		 int type)
{
  char strbuf[64];
  if (t == 0)
    {
      return (nv_add_nvp (ref, name, ""));
    }
  else
    {
      time_to_str (t, fmt, strbuf, type);
      return (nv_add_nvp (ref, name, strbuf));
    }
}

/*
 * The path of the server error log that error_log in cubrid.conf gives the
 * database dbname, resolved as the engine does (CBRD-26446). The caller has
 * checked that dbname is a database (uRetrieveDBDirectory ()).
 *   return: DB_ERR_LOG_PATH_RESOLVED with the path in path,
 *           DB_ERR_LOG_PATH_NOT_SET or DB_ERR_LOG_PATH_UNRESOLVABLE
 */
T_DB_ERR_LOG_PATH
ts_get_db_err_log_path (const char *dbname, char *path, size_t size)
{
  std::string param, resolved;

  if (dbname == NULL || dbname[0] == '\0')
    {
      return DB_ERR_LOG_PATH_NOT_SET;
    }

#if !defined (DO_NOT_USE_CUBRIDENV)
  const std::string conf_file = std::string (sco.szCubrid) + "/conf/" + CUBRID_CUBRID_CONF;
  const std::string log_dir = std::string (sco.szCubrid) + "/log";
#else
  const std::string conf_file = std::string (CUBRID_CONFDIR) + "/" + CUBRID_CUBRID_CONF;
  const std::string log_dir = CUBRID_LOGDIR;
#endif

  std::ifstream conf (conf_file.c_str ());
  if (!conf || !ut_get_db_err_log_param (conf, dbname, param))
    {
      return DB_ERR_LOG_PATH_NOT_SET;
    }
#if defined(WINDOWS)
  std::replace (param.begin (), param.end (), '\\', '/');
#endif
  if (!ut_resolve_err_log_param (param, log_dir, resolved) || resolved.size () >= size)
    {
      return DB_ERR_LOG_PATH_UNRESOLVABLE;
    }
  snprintf (path, size, "%s", resolved.c_str ());
  return DB_ERR_LOG_PATH_RESOLVED;
}

int
ts_get_broker_diagdata (nvplist *cli_request, nvplist *cli_response,
			char *_dbmt_error)
{
  int i;
  char *broker_list = NULL;
  T_CM_BROKER_INFO_ALL uc_info;
  T_CM_BROKER_INFO *br_info = NULL;
  T_BROKER_DIAGDATA br_diagdata;
  T_CM_ERROR error;
  int get_all_diagdata = 0;

  memset (&br_diagdata, 0, sizeof (T_BROKER_DIAGDATA));

  /* get broker info, if broker name is NULL then get all of them,
  else get specified broker diagdata. */
  broker_list = nv_get_val (cli_request, "bname");

  if (broker_list == NULL)
    {
      get_all_diagdata = 1;
    }

  if (cm_get_broker_info (&uc_info, &error) < 0)
    {
      strcpy (_dbmt_error, error.err_msg);
      return ERR_NO_ERROR;
    }

  ts_add_nvp_time (cli_response, "time", time (NULL),
		   "%04d/%02d/%02d %02d:%02d:%02d", TIME_STR_FMT_DATE_TIME);

  for (i = 0; i < uc_info.num_info; i++)
    {
      br_info = uc_info.br_info + i;

      if (strcmp (br_info->status, "OFF") == 0)
	{
	  continue;
	}

      if (get_all_diagdata || is_name_in_list (br_info->name, broker_list))
	{
	  int session = 0;
	  T_CM_CAS_INFO_ALL cas_info_all;

	  session = _op_get_session_from_broker (br_info->name, &cas_info_all);

	  if (session < 0)
	    {
	      strcpy_limit (_dbmt_error, "Couldn't get session from broker", DBMT_ERROR_MSG_SIZE);
	      return ERR_WITH_MSG;
	    }

	  br_diagdata.num_req += br_info->num_req;
	  br_diagdata.num_query += br_info->num_query;
	  br_diagdata.num_tran += br_info->num_tran;
	  br_diagdata.num_long_query += br_info->num_long_query;
	  br_diagdata.num_long_tran += br_info->num_long_tran;
	  br_diagdata.num_error_query += br_info->num_error_query;
	  br_diagdata.num_busy_count += br_info->num_busy_count;
	  br_diagdata.num_session += session;

	  /* if the bname_list is not NULL, then get each broker diagdata. */
	  if (get_all_diagdata == 0)
	    {
	      nv_add_nvp (cli_response, "open", "broker");
	      nv_add_nvp (cli_response, "bname", br_info->name);
	      _op_print_br_diagdata_to_res (cli_response, br_diagdata);
	      nv_add_nvp (cli_response, "close", "broker");

	      /* init br_diagdata to get the next broker diagdata. */
	      memset (&br_diagdata, 0, sizeof (T_BROKER_DIAGDATA));
	    }

	  /* free spaces that malloced in cm_cas_info_free */
	  cm_cas_info_free (&cas_info_all, NULL);
	}
    }

  /* free spaces that malloced in cm_broker_info_free */
  cm_broker_info_free (&uc_info);

  /* return the sum of the diagdata to res, when bname token is NULL. */
  if (get_all_diagdata)
    {
      _op_print_br_diagdata_to_res (cli_response, br_diagdata);
    }

  return ERR_NO_ERROR;
}

static int
_op_get_session_from_broker (char *broker_list,
			     T_CM_CAS_INFO_ALL *cas_info_all)
{
  int i;
  int session_t = 0;
  T_CM_CAS_INFO *as_info = NULL;
  T_CM_ERROR error;

  if (cm_get_cas_info (broker_list, cas_info_all, NULL, &error) < 0)
    {
      return -1;
    }

  for (i = 0; i < cas_info_all->num_info; i++)
    {
      as_info = cas_info_all->as_info + i;
      if (uStringEqual (as_info->status, "BUSY"))
	{
	  session_t += 1;
	}
    }
  return session_t;
}

static void
_op_print_br_diagdata_to_res (nvplist *res, T_BROKER_DIAGDATA br_diagdata)
{
#ifdef JSON_SUPPORT
  nv_add_nvp (res, "open", "cas_mon");
#else
  nv_add_nvp (res, "cas_mon", "start");
#endif

  /*
  * "cas_mon_act_session" is left for campatibility, from version 8.3.1
  * the "cas_mon_session" is used instead of "cas_mon_act_session"
  */
  nv_add_nvp_int (res, "cas_mon_act_session", br_diagdata.num_busy_count);

  nv_add_nvp_int (res, "cas_mon_session", br_diagdata.num_busy_count);
  nv_add_nvp_int (res, "cas_mon_active", br_diagdata.num_session);
  nv_add_nvp_int64 (res, "cas_mon_req", br_diagdata.num_req);
  nv_add_nvp_int64 (res, "cas_mon_query", br_diagdata.num_query);
  nv_add_nvp_int64 (res, "cas_mon_tran", br_diagdata.num_tran);
  nv_add_nvp_int64 (res, "cas_mon_long_query", br_diagdata.num_long_query);
  nv_add_nvp_int64 (res, "cas_mon_long_tran", br_diagdata.num_long_tran);
  nv_add_nvp_int64 (res, "cas_mon_error_query", br_diagdata.num_error_query);

#ifdef JSON_SUPPORT
  nv_add_nvp (res, "close", "cas_mon");
#else
  nv_add_nvp (res, "cas_mon", "end");
#endif
}

int
ts_get_diagdata (nvplist *cli_request, nvplist *cli_response,
		 char *_dbmt_error)
{
  int i;
  /*T_CM_DIAG_MONITOR_DB_VALUE server_result; */
  char *db_name, *broker_name;
  char *mon_db, *mon_cas;
  T_CM_BROKER_INFO_ALL uc_info;
  T_CM_BROKER_INFO *br_info;
  int num_busy_count = 0;
  INT64 num_req, num_query, num_tran, num_long_query, num_long_tran,
	num_error_query;
  T_CM_ERROR error;

  db_name = nv_get_val (cli_request, "db_name");
  mon_db = nv_get_val (cli_request, "mon_db");
  mon_cas = nv_get_val (cli_request, "mon_cas");

  /*
  if (cm_get_diag_data (&server_result, db_name, mon_db) == 0)
  {
  #ifdef JSON_SUPPORT
      nv_add_nvp (cli_response, "open", "db_mon");
  #else
      nv_add_nvp (cli_response, "db_mon", "start");
  #endif
      nv_add_nvp_int64 (cli_response, "mon_cub_query_open_page",
                        server_result.query_open_page);
      nv_add_nvp_int64 (cli_response, "mon_cub_query_opened_page",
                        server_result.query_opened_page);
      nv_add_nvp_int64 (cli_response, "mon_cub_query_slow_query",
                        server_result.query_slow_query);
      nv_add_nvp_int64 (cli_response, "mon_cub_query_full_scan",
                        server_result.query_full_scan);
      nv_add_nvp_int64 (cli_response, "mon_cub_lock_deadlock",
                        server_result.lock_deadlock);
      nv_add_nvp_int64 (cli_response, "mon_cub_lock_request",
                        server_result.lock_request);
      nv_add_nvp_int64 (cli_response, "mon_cub_conn_cli_request",
                        server_result.conn_cli_request);
      nv_add_nvp_int64 (cli_response, "mon_cub_conn_aborted_clients",
                        server_result.conn_aborted_clients);
      nv_add_nvp_int64 (cli_response, "mon_cub_conn_conn_req",
                        server_result.conn_conn_req);
      nv_add_nvp_int64 (cli_response, "mon_cub_conn_conn_reject",
                        server_result.conn_conn_reject);
      nv_add_nvp_int64 (cli_response, "mon_cub_buffer_page_write",
                        server_result.buffer_page_write);
      nv_add_nvp_int64 (cli_response, "mon_cub_buffer_page_read",
                        server_result.buffer_page_read);
  #ifdef JSON_SUPPORT
      nv_add_nvp (cli_response, "close", "db_mon");
  #else
      nv_add_nvp (cli_response, "db_mon", "end");
  #endif
  }
  */

  if (mon_cas != NULL && strcmp (mon_cas, "yes") == 0)
    {
      num_req = num_query = num_tran = num_long_query = num_long_tran =
	  num_error_query = 0;

      broker_name = nv_get_val (cli_request, "broker_name");

      if (cm_get_broker_info (&uc_info, &error) < 0)
	{
	  strcpy (_dbmt_error, error.err_msg);
	  return ERR_NO_ERROR;
	}

      for (i = 0; i < uc_info.num_info; i++)
	{
	  br_info = uc_info.br_info + i;

	  if (strcmp (br_info->status, "OFF") != 0 &&
	      (broker_name == NULL || strcasecmp (broker_name, br_info->name) == 0))
	    {
	      num_req += br_info->num_req;
	      num_query += br_info->num_query;
	      num_tran += br_info->num_tran;
	      num_long_query += br_info->num_long_query;
	      num_long_tran += br_info->num_long_tran;
	      num_error_query += br_info->num_error_query;
	      num_busy_count += br_info->num_busy_count;
	    }
	}
#ifdef JSON_SUPPORT
      nv_add_nvp (cli_response, "open", "cas_mon");
#else
      nv_add_nvp (cli_response, "cas_mon", "start");
#endif
      nv_add_nvp_int (cli_response, "cas_mon_act_session", num_busy_count);
      nv_add_nvp_int64 (cli_response, "cas_mon_req", num_req);
      nv_add_nvp_int64 (cli_response, "cas_mon_query", num_query);
      nv_add_nvp_int64 (cli_response, "cas_mon_tran", num_tran);
      nv_add_nvp_int64 (cli_response, "cas_mon_long_query", num_long_query);
      nv_add_nvp_int64 (cli_response, "cas_mon_long_tran", num_long_tran);
      nv_add_nvp_int64 (cli_response, "cas_mon_error_query", num_error_query);

#ifdef JSON_SUPPORT
      nv_add_nvp (cli_response, "close", "cas_mon");
#else
      nv_add_nvp (cli_response, "cas_mon", "end");
#endif
    }

  return ERR_NO_ERROR;
}

int
ts_userinfo (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int retval;

  retval = cm_ts_userinfo (req, res, _dbmt_error);

  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }

  _update_nvplist_name (res, "name", ENCRYPT_ARG ("name"));
  _update_nvplist_name (res, "id", ENCRYPT_ARG ("id"));

  return ERR_NO_ERROR;
}

/*
 * ts_create_user () - createuser: CREATE USER and GRANT, run by csql as one
 * transaction so that an HA database replicates them to the other nodes
 * (CBRD-28630). The engine's cm_ts_create_user () made the user through the
 * C API, which makes no replication log.
 *
 *   username       : the user to create; an existing user is an error
 *   userpass       : its password; missing, "" or "__NULL__" gives a user
 *                    without one
 *   groups         : the groups the user becomes a member of
 *   addmembers     : the users that become members of the user
 *   authorization  : <class>:<value>, the privileges on each class
 *                    (build_grant_sql ()). A partition (db_partition) is
 *                    not granted: SQL refuses GRANT on it, and it gets the
 *                    privileges of its partitioned class.
 *
 * A group, member or class that does not exist, or a GRANT that the login
 * user may not give, fails the request and nothing is created.
 * cm_ts_create_user () skipped them and created the user without them.
 */
int
ts_create_user (nvplist *req, nvplist *res, char *_dbmt_error)
{
  const char *user = nv_get_val (req, "username");
  const char *password = nv_get_val (req, "userpass");
  std::vector<std::string> groups, members, statements;
  std::map<std::string, std::string> partition_of;
  std::string sql;
  DB_USER_SQL_STATUS status;
  int sect, sect_len;

  if (user == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "username");
      return ERR_PARAM_MISSING;
    }
  if (password == NULL || uStringEqual (password, "__NULL__"))
    {
      password = "";
    }

  collect_nv_section_values (req, "groups", groups);
  collect_nv_section_values (req, "addmembers", members);

  status = build_create_user_sql (user, password, groups, members,
				  read_db_backslash_mode (nv_get_val (req, "_DBNAME")), sql);
  if (status != DB_USER_SQL_OK)
    {
      return report_invalid_db_user_sql (status, _dbmt_error);
    }
  statements.push_back (sql);

  nv_locate (req, "authorization", &sect, &sect_len);
  if (sect >= 0 && request_has_partition_name (req, sect, sect_len))
    {
      int ret = read_db_partitions (req, partition_of, _dbmt_error);

      if (ret != ERR_NO_ERROR)
	{
	  return ret;
	}
    }
  for (int i = 0; sect >= 0 && i < sect_len; i++)
    {
      char *class_name, *value;
      std::string partitioned_class;

      nv_lookup (req, sect + i, &class_name, &value);
      /* a partition gets the privileges of its partitioned class: SQL refuses GRANT on it */
      if (class_name == NULL || value == NULL || find_partitioned_class (class_name, partition_of, partitioned_class))
	{
	  continue;
	}
      status = build_grant_sql (user, class_name, atoi (value), statements);
      if (status != DB_USER_SQL_OK)
	{
	  return report_invalid_db_user_sql (status, _dbmt_error);
	}
    }

  return run_db_user_sql (req, statements, TS_CREATEUSER, _dbmt_error);
}

/*
 * ts_delete_user () - deleteuser: DROP USER, run by csql so that an HA
 * database replicates it to the other nodes (CBRD-28630). The engine's
 * cm_ts_delete_user () dropped the user through the C API, which makes no
 * replication log.
 */
int
ts_delete_user (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int retval;
  char *db_uid = nv_get_val (req, "username");
  std::string sql;

  if (db_uid == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "username");
      return ERR_PARAM_MISSING;
    }
  if (build_drop_user_sql (db_uid, sql) != DB_USER_SQL_OK)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "Invalid user name: %s", db_uid);
      return ERR_WITH_MSG;
    }

  retval = run_db_user_sql (req, std::vector<std::string> (1, sql), TS_DELETEUSER, _dbmt_error);
  if (retval == ERR_NO_ERROR)
    {
      auto_conf_execquery_delete_by_dbuser (db_uid);
    }

  return retval;
}

/*
 * ts_update_user () - updateuser: ALTER USER, REVOKE and GRANT, run by csql
 * as one transaction so that an HA database replicates them to the other
 * nodes (CBRD-28630). The engine's cm_ts_update_user () changed the user
 * through the C API, which makes no replication log.
 *
 *   username       : the user to change
 *   userpass       : the new password, if given; "" and "__NULL__" are refused
 *   groups         : the groups the user is a member of after the request.
 *                    The user leaves its other direct groups, also when
 *                    groups is not given, as cm_ts_update_user () did.
 *   removemembers  : users that stop being members of the user
 *   addmembers     : users that become members of the user
 *   authorization  : when given, the privileges of the user on classes other
 *                    than system classes are replaced by <class>:<value>
 *                    (build_grant_sql ()); a system class
 *                    (is_system_class_name ()) is skipped.
 *                    SQL refuses GRANT and REVOKE on a partition
 *                    (db_partition): a partition of the request is not
 *                    granted, as it gets the privileges of its partitioned
 *                    class, and a partition the user has privileges on is
 *                    revoked through its partitioned class. A partitioned
 *                    class is granted SELECT before its REVOKE, for its
 *                    partitions made after the user got the privileges
 *                    (plan_class_revokes ()).
 *
 * REVOKE revokes what the class owner gave when the login user is a DBA or
 * the owner (au_compare_grantor_and_return ()). A privilege the user got from
 * another user (who had it with the grant option) is not found then, and the
 * request fails with "GRANT not found."; cm_ts_update_user () ignored that
 * and left the privilege. That user has to revoke it first.
 *
 * The groups and the privileges the user has are read first, through the
 * C API (cm_ts_userinfo (), cm_ts_class_info ()): reading needs no
 * replication. Only the differences are run as statements.
 *
 * A group, member or class that does not exist, or a GRANT or REVOKE the
 * login user may not run, fails the request and nothing is changed.
 * cm_ts_update_user () skipped a group, member or class that did not exist,
 * and a GRANT that failed.
 */
int
ts_update_user (nvplist *req, nvplist *res, char *_dbmt_error)
{
  const char *new_db_user_name;
  const char *new_db_user_pass;
  char *db_name;
  int ret;
  std::vector<std::string> groups, remove_members, add_members, statements;
  std::set<std::string> system_classes;
  std::map<std::string, std::string> partition_of;
  std::vector<std::string> revoke_classes, grant_first_classes;
  db_user_state state;
  std::string sql;
  DB_USER_SQL_STATUS status = DB_USER_SQL_OK;
  int sect, sect_len;

  new_db_user_name = nv_get_val (req, "username");
  new_db_user_pass = nv_get_val (req, "userpass");
  db_name = nv_get_val (req, "_DBNAME");

  if (new_db_user_name == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "username");
      return ERR_PARAM_MISSING;
    }
  if (new_db_user_pass)
    {
      if (uStringEqual (new_db_user_pass, "__NULL__")
	  || uStringEqual (new_db_user_pass, ""))
	{
	  sprintf (_dbmt_error, "%s", "user password is empty!");
	  return ERR_WITH_MSG;
	}
    }

  ret = read_db_user_state (req, new_db_user_name, state, _dbmt_error);
  if (ret != ERR_NO_ERROR)
    {
      return ret;
    }

  if (new_db_user_pass != NULL)
    {
      status = build_alter_user_password_sql (new_db_user_name, new_db_user_pass,
					      read_db_backslash_mode (db_name), sql);
      if (status != DB_USER_SQL_OK)
	{
	  return report_invalid_db_user_sql (status, _dbmt_error);
	}
      statements.push_back (sql);
    }

  /* the user leaves the direct groups it is not asked to be in, and joins the others */
  collect_nv_section_values (req, "groups", groups);
  for (const std::string &group : state.direct_groups)
    {
      if (!contains_db_name (groups, group))
	{
	  status = build_drop_member_sql (group, new_db_user_name, sql);
	  if (status != DB_USER_SQL_OK)
	    {
	      return report_invalid_db_user_sql (status, _dbmt_error);
	    }
	  statements.push_back (sql);
	}
    }
  for (const std::string &group : groups)
    {
      if (!contains_db_name (state.direct_groups, group))
	{
	  status = build_add_member_sql (group, new_db_user_name, sql);
	  if (status != DB_USER_SQL_OK)
	    {
	      return report_invalid_db_user_sql (status, _dbmt_error);
	    }
	  statements.push_back (sql);
	}
    }

  collect_nv_section_values (req, "removemembers", remove_members);
  for (const std::string &member : remove_members)
    {
      status = build_drop_member_sql (new_db_user_name, member, sql);
      if (status != DB_USER_SQL_OK)
	{
	  return report_invalid_db_user_sql (status, _dbmt_error);
	}
      statements.push_back (sql);
    }
  collect_nv_section_values (req, "addmembers", add_members);
  for (const std::string &member : add_members)
    {
      status = build_add_member_sql (new_db_user_name, member, sql);
      if (status != DB_USER_SQL_OK)
	{
	  return report_invalid_db_user_sql (status, _dbmt_error);
	}
      statements.push_back (sql);
    }

  nv_locate (req, "authorization", &sect, &sect_len);
  if (sect >= 0)
    {
      ret = read_db_system_classes (req, system_classes, _dbmt_error);
      if (ret != ERR_NO_ERROR)
	{
	  return ret;
	}
      /* a class the user has privileges on may be partitioned, with partitions not named among them
       * (plan_class_revokes ()): read the partitions then, or when the request may name one */
      bool may_have_partition = false;

      for (const std::string &class_name : state.granted_classes)
	{
	  may_have_partition = may_have_partition || !is_system_class_name (class_name, system_classes);
	}
      may_have_partition = may_have_partition || request_has_partition_name (req, sect, sect_len);
      if (may_have_partition)
	{
	  ret = read_db_partitions (req, partition_of, _dbmt_error);
	  if (ret != ERR_NO_ERROR)
	    {
	      return ret;
	    }
	}

      /* a partition is revoked through its partitioned class (plan_class_revokes ()) */
      plan_class_revokes (state.granted_classes, system_classes, partition_of, revoke_classes, grant_first_classes);
      for (const std::string &class_name : grant_first_classes)
	{
	  status = build_grant_sql (new_db_user_name, class_name, SQL_PRIV_SELECT, statements);
	  if (status != DB_USER_SQL_OK)
	    {
	      return report_invalid_db_user_sql (status, _dbmt_error);
	    }
	}
      for (const std::string &class_name : revoke_classes)
	{
	  status = build_revoke_all_sql (new_db_user_name, class_name, sql);
	  if (status != DB_USER_SQL_OK)
	    {
	      return report_invalid_db_user_sql (status, _dbmt_error);
	    }
	  statements.push_back (sql);
	}

      for (int i = 0; i < sect_len; i++)
	{
	  char *class_name, *value;
	  std::string partitioned_class;

	  nv_lookup (req, sect + i, &class_name, &value);
	  /* a partition gets the privileges of its partitioned class: SQL refuses GRANT on it */
	  if (class_name == NULL || value == NULL || is_system_class_name (class_name, system_classes)
	      || find_partitioned_class (class_name, partition_of, partitioned_class))
	    {
	      continue;
	    }
	  status = build_grant_sql (new_db_user_name, class_name, atoi (value), statements);
	  if (status != DB_USER_SQL_OK)
	    {
	      return report_invalid_db_user_sql (status, _dbmt_error);
	    }
	}
    }

  if (!statements.empty ())
    {
      ret = run_db_user_sql (req, statements, TS_UPDATEUSER, _dbmt_error);
      if (ret != ERR_NO_ERROR)
	{
	  return ret;
	}
    }

#ifndef PK_AUTHENTICAITON
  if (new_db_user_pass)
    {
      char hexacoded[PASSWD_ENC_LENGTH];

      /*
       * update db_user's passwd in autoexecquery.conf
       *
       */
      uEncrypt (PASSWD_LENGTH, new_db_user_pass, hexacoded);
      if (auto_conf_execquery_update_dbuser (new_db_user_name, new_db_user_name, hexacoded) < 0)
	{
	  /*
	   * The password change itself already succeeded.
	   * this is a best-effort cache sync failing, not the requested operation.
	   */
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		    "WARNING: "
		    "the password for database user '%s' on database '%s' was "
		    "changed, but updating the cached password in "
		    "autoexecquery.conf failed (lock timeout, file I/O error, "
		    "or an internal update error); manual check recommended",
		    new_db_user_name, db_name);
	  nv_update_val (res, "note", _dbmt_error);
	  ut_error_log (req, _dbmt_error);
	  return ERR_NO_ERROR;
	}
    }
#endif
  return ERR_NO_ERROR;
}


int
ts_class_info (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname;
  T_DB_SERVICE_MODE db_mode;
  int ha_mode = 0;

  dbname = nv_get_val (req, "_DBNAME");
  if (dbname == NULL)
    {
      return ERR_PARAM_MISSING;
    }

  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      strcpy_limit (_dbmt_error, dbname, DBMT_ERROR_MSG_SIZE);
      return ERR_STANDALONE_MODE;
    }

  if (db_mode == DB_SERVICE_MODE_NONE)
    {
      /*
       * server not running: spawn cub_jobsa ourselves via run_child_env(),
       */
      char *uid = nv_get_val (req, "_DBID");
      char *passwd = nv_get_val (req, "_DBPASSWD");
      char *cli_ver_val = nv_get_val (req, "_CLIENT_VERSION");

      return cmd_class_info_sa (dbname, uid, passwd, cli_ver_val, res, _dbmt_error);
    }

  return cm_ts_class_info (req, res, _dbmt_error);    /* server already running (CS mode): call cm_common libs */
}

int
ts_class (nvplist *req, nvplist *res, char *_dbmt_error)
{
  return cm_ts_class (req, res, _dbmt_error);
}

#if defined(WINDOWS)
static void
replace_colon (char *path)
{
  char *p;
  for (p = path; *p; p++)
    {
      if (*p == '|')
	{
	  *p = ':';
	}
    }
}
#endif

int
ts_update_attribute (nvplist *req, nvplist *res, char *_dbmt_error)
{
  return cm_ts_update_attribute (req, res, _dbmt_error);
}

int
ts2_get_unicas_info (nvplist *in, nvplist *out, char *_dbmt_error)
{
  T_CM_BROKER_INFO_ALL uc_info;
  int i;
  T_CM_BROKER_CONF uc_conf;
  T_CM_ERROR error;
  char *broker_name;

  broker_name = nv_get_val (in, "bname");
  memset (&uc_info, 0, sizeof (T_CM_BROKER_INFO_ALL));
  if (cm_get_broker_conf (&uc_conf, NULL, &error) < 0)
    {
      strcpy (_dbmt_error, error.err_msg);
      return ERR_WITH_MSG;
    }
  if (cm_get_broker_info (&uc_info, &error) < 0)
    {
      char *p;
      int tmp_val;

      strcpy (_dbmt_error, error.err_msg);
      nv_add_nvp (out, "open", "brokersinfo");
      for (i = 0; i < uc_conf.num_broker; i++)
	{
	  /*
	  *add broker info to response according to the requested
	  * dbname.if dbname is null, then print all the brokers.
	  */
	  if ((broker_name != NULL) &&
	      (uc_info.br_info != NULL) &&
	      (strcmp (uc_info.br_info[i].name, broker_name) != 0))
	    {
	      continue;
	    }
	  nv_add_nvp (out, "open", "broker");
	  nv_add_nvp (out, "name",
		      cm_br_conf_get_value (& (uc_conf.br_conf[i]), "%"));
	  nv_add_nvp (out, "port",
		      cm_br_conf_get_value (& (uc_conf.br_conf[i]), "BROKER_PORT"));
	  nv_add_nvp (out, "appl_server_shm_id",
		      cm_br_conf_get_value (& (uc_conf.br_conf[i]), "APPL_SERVER_SHM_ID"));
	  p = cm_br_conf_get_value (& (uc_conf.br_conf[i]), "SOURCE_ENV");
	  tmp_val = 1;
	  if (p == NULL || *p == '\0')
	    {
	      tmp_val = 0;
	    }
	  nv_add_nvp_int (out, "source_env", tmp_val);
	  p = cm_br_conf_get_value (& (uc_conf.br_conf[i]), "ACCESS_LIST");
	  tmp_val = 1;
	  if (p == NULL || *p == '\0')
	    {
	      tmp_val = 0;
	    }
	  nv_add_nvp_int (out, "access_list", tmp_val);
	  nv_add_nvp (out, "close", "broker");
	}
      nv_add_nvp (out, "close", "brokersinfo");
      nv_add_nvp (out, "brokerstatus", "OFF");
    }
  else
    {
      char *shmid;
      nv_add_nvp (out, "open", "brokersinfo");
      for (i = 0; i < uc_info.num_info; i++)
	{
	  /*
	  *add broker info to response according to the requested
	  * dbname.if dbname is null, then print all the brokers.
	  */
	  if ((broker_name != NULL) &&
	      (uc_info.br_info != NULL) &&
	      (strcmp (uc_info.br_info[i].name, broker_name) != 0))
	    {
	      continue;
	    }
	  nv_add_nvp (out, "open", "broker");
	  nv_add_nvp (out, "name", uc_info.br_info[i].name);
	  nv_add_nvp (out, "type", uc_info.br_info[i].as_type);
	  if (strcmp (uc_info.br_info[i].status, "OFF") != 0)
	    {
	      nv_add_nvp_int (out, "pid", uc_info.br_info[i].pid);
	      nv_add_nvp_int (out, "port", uc_info.br_info[i].port);
	      nv_add_nvp_int (out, "as", uc_info.br_info[i].num_as);
	      nv_add_nvp_int (out, "jq", uc_info.br_info[i].num_job_q);
#ifdef GET_PSINFO
	      nv_add_nvp_int (out, "thr", uc_info.br_info[i].num_thr);
	      nv_add_nvp_float (out, "cpu", uc_info.br_info[i].pcpu, "%.2f");
	      nv_add_nvp_int (out, "time", uc_info.br_info[i].cpu_time);
#endif
	      nv_add_nvp_int (out, "req", uc_info.br_info[i].num_req);
	      nv_add_nvp_int64 (out, "tran", uc_info.br_info[i].num_tran);
	      nv_add_nvp_int64 (out, "query", uc_info.br_info[i].num_query);
	      nv_add_nvp_int64 (out, "long_tran", uc_info.br_info[i].num_long_tran);
	      nv_add_nvp_int64 (out, "long_query", uc_info.br_info[i].num_long_query);
	      nv_add_nvp_int64 (out, "error_query", uc_info.br_info[i].num_error_query);
	      nv_add_nvp_float (out, "long_tran_time",
				uc_info.br_info[i].long_transaction_time / 1000.0f, "%.2f");
	      nv_add_nvp_float (out, "long_query_time",
				uc_info.br_info[i].long_query_time / 1000.0f, "%.2f");

	      nv_add_nvp (out, "keep_conn", uc_info.br_info[i].keep_connection);

	      nv_add_nvp (out, "auto", uc_info.br_info[i].auto_add);
	      nv_add_nvp (out, "ses", uc_info.br_info[i].session_timeout);
	      nv_add_nvp (out, "sqll", uc_info.br_info[i].sql_log_mode);
	      nv_add_nvp (out, "log", uc_info.br_info[i].log_dir);
	      nv_add_nvp (out, "access_mode", uc_info.br_info[i].access_mode);
	    }
	  else
	    {
	      nv_add_nvp (out, "port", _op_get_port_from_config (&uc_conf, uc_info.br_info[i].name));
	    }
	  nv_add_nvp (out, "state", uc_info.br_info[i].status);
	  nv_add_nvp_int (out, "source_env",
			  uc_info.br_info[i].source_env_flag);
	  nv_add_nvp_int (out, "access_list",
			  uc_info.br_info[i].access_list_flag);
	  shmid =
		  cm_br_conf_get_value (cm_conf_find_broker (&uc_conf, uc_info.br_info[i].name),
					"APPL_SERVER_SHM_ID");
	  nv_add_nvp (out, "appl_server_shm_id", shmid);
	  nv_add_nvp (out, "close", "broker");
	}
      nv_add_nvp (out, "close", "brokersinfo");
      nv_add_nvp (out, "brokerstatus", "ON");
      cm_broker_info_free (&uc_info);
    }

  cm_broker_conf_free (&uc_conf);
  return ERR_NO_ERROR;
}


int
ts2_start_unicas (nvplist *in, nvplist *out, char *_dbmt_error)
{
  T_CM_ERROR error;

#if !defined (WINDOWS)
  const char *argv[3];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  char cubrid_err_file[PATH_MAX];
  int argc = 0;
  int retval = ERR_NO_ERROR;
  int rc;
#endif

#if defined (WINDOWS)
  if (cm_broker_env_start (&error) < 0)
    {
      strcpy (_dbmt_error, error.err_msg);
      return ERR_WITH_MSG;
    }

  return ERR_NO_ERROR;
#else
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (cmd_name, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, UTIL_BROKER_NAME);
#else
  sprintf (cmd_name, "%s/%s", CUBRID_BINDIR, UTIL_BROKER_NAME);
#endif
  argv[argc++] = cmd_name;
  argv[argc++] = "start";
  argv[argc++] = NULL;

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "broker_start", TS2_STARTBROKER, PATH_MAX);
  /*
   * ut_child_exited_ok () replaces the previous raw "rc != 0" comparison.
   */
  if (run_child_env (argv, RUN_FOREGROUND, NULL, NULL, cubrid_err_file, &rc) < 0 || !ut_child_exited_ok (rc))
    {
      if (read_error_file (cubrid_err_file, _dbmt_error, -1) < 0)
	{
	  retval = ERR_WITH_MSG;
	}
    }

  unlink (cubrid_err_file);
  return retval;
#endif
}

int
ts2_stop_unicas (nvplist *in, nvplist *out, char *_dbmt_error)
{
  T_CM_ERROR error;
  if (cm_broker_env_stop (&error) < 0)
    {
      strcpy (_dbmt_error, error.err_msg);
      return ERR_WITH_MSG;
    }

  return ERR_NO_ERROR;
}

int
ts2_get_admin_log_info (nvplist *in, nvplist *out, char *_dbmt_error)
{
  char buf[PATH_MAX];
  struct stat statbuf;

  cm_get_broker_file (UC_FID_ADMIN_LOG, buf);

  if (stat (buf, &statbuf) != 0)
    {
      return ERR_STAT;
    }
  nv_add_nvp (out, "open", "adminloginfo");
  nv_add_nvp (out, "path", buf);
  nv_add_nvp (out, "owner", get_user_name (statbuf.st_uid, buf));
  nv_add_nvp_int (out, "size", statbuf.st_size);
  ts_add_nvp_time (out, "lastupdate", statbuf.st_mtime, "%04d.%02d.%02d", NV_ADD_DATE);
  nv_add_nvp (out, "close", "adminloginfo");

  return ERR_NO_ERROR;
}

int
ts2_get_logfile_info (nvplist *in, nvplist *out, char *_dbmt_error)
{
#if defined(WINDOWS)
  HANDLE handle;
  WIN32_FIND_DATA data;
  char find_file[PATH_MAX];
  int found;
#else
  DIR *dp;
  struct dirent *dirp;
#endif
  struct stat statbuf;
  T_CM_BROKER_CONF uc_conf;
  char logdir[PATH_MAX], err_logdir[PATH_MAX], access_logdir[PATH_MAX];
  const char *v;
  char *bname, *from, buf[COMPOSED_PATH_MAX];
  char *cur_file;
  T_CM_ERROR error;
  bool shard;
  size_t bname_len;

  bname = nv_get_val (in, "broker");
  from = nv_get_val (in, "from");
  nv_add_nvp (out, "broker", bname);
  nv_add_nvp (out, "from", from);
  nv_add_nvp (out, "open", "logfileinfo");

  if (bname == NULL)
    {
      strcpy (_dbmt_error, "broker");
      return ERR_PARAM_MISSING;
    }
  /*
   * The type of a log file is told from what follows the broker name: the
   * name itself can hold "access", "err" or "log" (a broker "myaccess").
   * ut_is_broker_log_file () has checked that the file name starts with it.
   */
  bname_len = strlen (bname);
  if (cm_get_broker_conf (&uc_conf, NULL, &error) < 0)
    {
      strcpy (_dbmt_error, error.err_msg);
      return ERR_WITH_MSG;
    }
  v = cm_br_conf_get_value (cm_conf_find_broker (&uc_conf, bname), "ERROR_LOG_DIR");
  if (v == NULL)
    {
      v = BROKER_LOG_DIR "/error_log";
    }
  cm_get_abs_file_path (v, err_logdir, sizeof (logdir));

  v = cm_br_conf_get_value (cm_conf_find_broker (&uc_conf, bname), "LOG_DIR");
  if (v == NULL)
    {
      v = BROKER_LOG_DIR "/sql_log";
    }
  cm_get_abs_file_path (v, logdir, sizeof (err_logdir));

  /* the names of the CAS logs depend on it, see ut_is_broker_log_file () */
  v = cm_br_conf_get_value (cm_conf_find_broker (&uc_conf, bname), "SHARD");
  shard = (v != NULL && uStringEqualIgnoreCase (v, "ON"));

  cm_get_abs_file_path (BROKER_LOG_DIR, access_logdir, sizeof (access_logdir));

  cm_broker_conf_free (&uc_conf);

#if defined(WINDOWS)
  snprintf (find_file, PATH_MAX - 1, "%s/*", access_logdir);
  handle = FindFirstFile (find_file, &data);
  if (handle != INVALID_HANDLE_VALUE)
#else
  dp = opendir (access_logdir);
  if (dp != NULL)
#endif
    {
#if defined(WINDOWS)
      for (found = 1; found; found = FindNextFile (handle, &data))
#else
      while ((dirp = readdir (dp)) != NULL)
#endif
	{
#if defined(WINDOWS)
	  cur_file = data.cFileName;
#else
	  cur_file = dirp->d_name;
#endif
	  if (!ut_is_broker_log_file (cur_file, bname, shard))
	    {
	      continue;
	    }
	  snprintf (buf, sizeof (buf) - 1, "%s/%s", access_logdir, cur_file);
	  if (stat (buf, &statbuf) != 0 || !ut_is_regular_file_mode (statbuf.st_mode))
	    {
	      continue;
	    }
	  nv_add_nvp (out, "open", "logfile");
	  if (strstr (cur_file + bname_len, "access") != NULL)
	    {
	      nv_add_nvp (out, "type", "access");
	    }
	  nv_add_nvp (out, "path", buf);
	  nv_add_nvp (out, "owner", get_user_name (statbuf.st_uid, buf));
	  nv_add_nvp_int (out, "size", statbuf.st_size);
	  ts_add_nvp_time (out, "lastupdate", statbuf.st_mtime, "%04d.%02d.%02d", NV_ADD_DATE);
	  nv_add_nvp (out, "close", "logfile");
	}
#if defined(WINDOWS)
      FindClose (handle);
#else
      closedir (dp);
#endif
    }
#if defined(WINDOWS)
  snprintf (find_file, PATH_MAX - 1, "%s/*", err_logdir);
  handle = FindFirstFile (find_file, &data);
  if (handle != INVALID_HANDLE_VALUE)
#else
  dp = opendir (err_logdir);
  if (dp != NULL)
#endif
    {
#if defined(WINDOWS)
      for (found = 1; found; found = FindNextFile (handle, &data))
#else
      while ((dirp = readdir (dp)) != NULL)
#endif
	{
#if defined(WINDOWS)
	  cur_file = data.cFileName;
#else
	  cur_file = dirp->d_name;
#endif
	  if (!ut_is_broker_log_file (cur_file, bname, shard))
	    {
	      continue;
	    }
	  snprintf (buf, sizeof (buf) - 1, "%s/%s", err_logdir, cur_file);
	  if (stat (buf, &statbuf) != 0 || !ut_is_regular_file_mode (statbuf.st_mode))
	    {
	      continue;
	    }
	  nv_add_nvp (out, "open", "logfile");
	  if (strstr (cur_file + bname_len, "access") != NULL)
	    {
	      nv_add_nvp (out, "type", "access");
	    }
	  else if (strstr (cur_file + bname_len, "err") != NULL)
	    {
	      nv_add_nvp (out, "type", "error");
	    }
	  nv_add_nvp (out, "path", buf);
	  nv_add_nvp (out, "owner", get_user_name (statbuf.st_uid, buf));
	  nv_add_nvp_int (out, "size", statbuf.st_size);
	  ts_add_nvp_time (out, "lastupdate", statbuf.st_mtime, "%04d.%02d.%02d", NV_ADD_DATE);
	  nv_add_nvp (out, "close", "logfile");
	}
#if defined(WINDOWS)
      FindClose (handle);
#else
      closedir (dp);
#endif
    }
#if defined(WINDOWS)
  snprintf (find_file, PATH_MAX - 1, "%s/*", logdir);
  handle = FindFirstFile (find_file, &data);
  if (handle != INVALID_HANDLE_VALUE)
#else
  dp = opendir (logdir);
  if (dp != NULL)
#endif
    {
#if defined(WINDOWS)
      for (found = 1; found; found = FindNextFile (handle, &data))
#else
      while ((dirp = readdir (dp)) != NULL)
#endif
	{
#if defined(WINDOWS)
	  cur_file = data.cFileName;
#else
	  cur_file = dirp->d_name;
#endif
	  if (!ut_is_broker_log_file (cur_file, bname, shard))
	    {
	      continue;
	    }
	  snprintf (buf, sizeof (buf) - 1, "%s/%s", logdir, cur_file);
	  if (stat (buf, &statbuf) != 0 || !ut_is_regular_file_mode (statbuf.st_mode))
	    {
	      continue;
	    }
	  nv_add_nvp (out, "open", "logfile");
	  if (strstr (cur_file + bname_len, "access") != NULL)
	    {
	      nv_add_nvp (out, "type", "access");
	    }
	  else if (strstr (cur_file + bname_len, "log") != NULL)
	    {
	      nv_add_nvp (out, "type", "script");
	    }
	  nv_add_nvp (out, "path", buf);
	  nv_add_nvp (out, "owner", get_user_name (statbuf.st_uid, buf));
	  nv_add_nvp_int (out, "size", statbuf.st_size);
	  ts_add_nvp_time (out, "lastupdate", statbuf.st_mtime, "%04d.%02d.%02d", NV_ADD_DATE);
	  nv_add_nvp (out, "close", "logfile");
	}
#if defined(WINDOWS)
      FindClose (handle);
#else
      closedir (dp);
#endif
    }

  nv_add_nvp (out, "close", "logfileinfo");

  return ERR_NO_ERROR;
}

int
ts2_get_add_broker_info (nvplist *in, nvplist *out, char *_dbmt_error)
{
  FILE *infile;
  char broker_conf_path[PATH_MAX], strbuf[1024];

  cm_get_broker_file (UC_FID_CUBRID_BROKER_CONF, broker_conf_path);

  if (access (broker_conf_path, F_OK) < 0)
    {
      strcpy (_dbmt_error, broker_conf_path);
      return ERR_FILE_OPEN_FAIL;
    }

  infile = fopen (broker_conf_path, "r");
  if (infile == NULL)
    {
      strcpy (_dbmt_error, broker_conf_path);
      return ERR_FILE_OPEN_FAIL;
    }

  nv_add_nvp (out, "confname", "broker");
  nv_add_nvp (out, "open", "conflist");

  while (fgets (strbuf, sizeof (strbuf), infile) != NULL)
    {
      uRemoveCRLF (strbuf);
      nv_add_nvp (out, "confdata", strbuf);
    }
  nv_add_nvp (out, "close", "conflist");
  fclose (infile);

  return ERR_NO_ERROR;
}

int
ts2_delete_broker (nvplist *in, nvplist *out, char *_dbmt_error)
{
  char *bname;
  int retval = ERR_NO_ERROR;
  T_CM_BROKER_CONF uc_conf;
  T_CM_ERROR error;

  if ((bname = nv_get_val (in, "bname")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "bname");
      return ERR_PARAM_MISSING;
    }

  if (cm_get_broker_conf (&uc_conf, NULL, &error) < 0)
    {
      strcpy (_dbmt_error, error.err_msg);
      return ERR_WITH_MSG;
    }

  retval = uca_conf_write (&uc_conf, bname, _dbmt_error);

  cm_broker_conf_free (&uc_conf);

  return retval;
}


int
ts2_get_broker_status (nvplist *in, nvplist *out, char *_dbmt_error)
{
  T_CM_CAS_INFO_ALL as_info_set;
  T_CM_JOB_INFO_ALL job_info_set;
  T_CM_ERROR error;
  char *bname, buf[1024];
  char *blist;
  int more_than_one_broker = 0;
  int i;

  if ((blist = nv_get_val (in, "bname")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "bname");
      return ERR_PARAM_MISSING;
    }

  /* if there is more than one brokers, there should be more than one ',' separator. */
  if (strstr (blist, ",") != NULL)
    {
      more_than_one_broker = 1;
    }

  while (blist != NULL)
    {
      bname = blist;

      if ((blist = strchr (blist, ',')) != NULL)
	{
	  blist[0] = '\0';
	  blist++;
	}

      ut_trim (bname);

      if (more_than_one_broker != 0)
	{
	  nv_add_nvp (out, "open", "broker");
	}

      nv_add_nvp (out, "bname", bname);
      ts_add_nvp_time (out, "time", time (NULL),
		       "%04d/%02d/%02d %02d:%02d:%02d", TIME_STR_FMT_DATE_TIME);
      if (cm_get_cas_info (bname, &as_info_set, &job_info_set, &error) >= 0)
	{
	  for (i = 0; i < as_info_set.num_info; i++)
	    {
	      if (strcmp (as_info_set.as_info[i].service_flag, "ON") != 0)
		{
		  continue;
		}

	      nv_add_nvp (out, "open", "asinfo");

	      nv_add_nvp_int (out, "as_id", as_info_set.as_info[i].id);
	      nv_add_nvp_int (out, "as_pid", as_info_set.as_info[i].pid);
	      nv_add_nvp_int (out, "as_c",
			      as_info_set.as_info[i].num_request);
	      /* add "as_port" nvp in windows:
	      as_port only shows up on windows platform. */
#if defined(WINDOWS)
	      nv_add_nvp_int (out, "as_port", as_info_set.as_info[i].as_port);
#endif
	      nv_add_nvp_int (out, "as_psize", as_info_set.as_info[i].psize);
	      nv_add_nvp (out, "as_status", as_info_set.as_info[i].status);
	      nv_add_nvp_float (out, "as_cpu", as_info_set.as_info[i].pcpu, "%.2f");
	      cm_cpu_time_str (as_info_set.as_info[i].cpu_time, buf);
	      nv_add_nvp (out, "as_ctime", buf);
	      ts_add_nvp_time (out, "as_lat",
			       as_info_set.as_info[i].last_access_time,
			       "%02d/%02d/%02d %02d:%02d:%02d", NV_ADD_DATE_TIME);
	      nv_add_nvp (out, "as_cur", as_info_set.as_info[i].log_msg);
	      nv_add_nvp_int64 (out, "as_num_query", as_info_set.as_info[i].num_queries_processed);
	      nv_add_nvp_int64 (out, "as_num_tran", as_info_set.as_info[i].num_transactions_processed);
	      nv_add_nvp_int64 (out, "as_long_query", as_info_set.as_info[i].num_long_queries);
	      nv_add_nvp_int64 (out, "as_long_tran", as_info_set.as_info[i].num_long_transactions);
	      nv_add_nvp_int64 (out, "as_error_query", as_info_set.as_info[i].num_error_queries);
	      nv_add_nvp (out, "as_dbname", as_info_set.as_info[i].database_name);
	      nv_add_nvp (out, "as_dbhost", as_info_set.as_info[i].database_host);
	      ts_add_nvp_time (out, "as_lct", as_info_set.as_info[i].last_connect_time,
			       "%02d/%02d/%02d %02d:%02d:%02d", NV_ADD_DATE_TIME);
	      /* add "as_client_ip" nvp. */
	      nv_add_nvp (out, "as_client_ip", as_info_set.as_info[i].clt_ip_addr);
	      nv_add_nvp (out, "close", "asinfo");
	    }
	  for (i = 0; i < job_info_set.num_info; i++)
	    {
	      nv_add_nvp (out, "open", "jobinfo");
	      nv_add_nvp_int (out, "job_id", job_info_set.job_info[i].id);
	      nv_add_nvp_int (out, "job_priority",
			      job_info_set.job_info[i].priority);
	      nv_add_nvp (out, "job_ip", job_info_set.job_info[i].ipstr);
	      ts_add_nvp_time (out, "job_time",
			       job_info_set.job_info[i].recv_time, "%02d:%02d:%02d", NV_ADD_TIME);
	      snprintf (buf, sizeof (buf) - 1, "%s:%s",
			job_info_set.job_info[i].script, job_info_set.job_info[i].prgname);
	      nv_add_nvp (out, "job_request", buf);
	      nv_add_nvp (out, "close", "jobinfo");
	    }
	  cm_cas_info_free (&as_info_set, &job_info_set);
	}
      if (more_than_one_broker != 0)
	{
	  nv_add_nvp (out, "close", "broker");
	}
    }

  return ERR_NO_ERROR;
}



int
ts2_set_broker_conf (nvplist *in, nvplist *out, char *_dbmt_error)
{
  FILE *outfile;
  char broker_conf_path[PATH_MAX];
  char *conf, *confdata;
  int nv_len, i;

  cm_get_broker_file (UC_FID_CUBRID_BROKER_CONF, broker_conf_path);

  if ((outfile = fopen (broker_conf_path, "w")) == NULL)
    {
      return ERR_TMPFILE_OPEN_FAIL;
    }

  nv_len = in->nvplist_leng;
  for (i = 1; i < nv_len; i++)
    {
      nv_lookup (in, i, &conf, &confdata);
      if ((conf != NULL) && (strcmp (conf, "confdata") == 0))
	{
	  if (confdata == NULL)
	    {
	      fprintf (outfile, "\n");
	    }
	  else
	    {
	      fprintf (outfile, "%s\n", confdata);
	    }
	}
    }

  fclose (outfile);

  return ERR_NO_ERROR;
}

int
ts2_start_broker (nvplist *in, nvplist *out, char *_dbmt_error)
{
  char *bname;
  T_CM_ERROR error;

#if !defined (WINDOWS)
  const char *argv[4];
  char cubrid_err_file[PATH_MAX];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  int retval = ERR_NO_ERROR;
  int argc = 0;
  int rc = 0;
#endif

  if ((bname = nv_get_val (in, "bname")) == NULL)
    {
      strcpy (_dbmt_error, "broker name");
      return ERR_PARAM_MISSING;
    }

#if defined (WINDOWS)
  if (cm_broker_on (bname, &error) < 0)
    {
      strcpy (_dbmt_error, error.err_msg);
      return ERR_WITH_MSG;
    }
  return ERR_NO_ERROR;
#else

#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (cmd_name, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, UTIL_BROKER_NAME);
#else
  sprintf (cmd_name, "%s/%s", CUBRID_BINDIR, UTIL_BROKER_NAME);
#endif

  argv[argc++] = cmd_name;
  argv[argc++] = "on";
  argv[argc++] = bname;
  argv[argc++] = NULL;

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "broker_start", TS2_STARTBROKER, PATH_MAX);

  if (run_child_env (argv, RUN_FOREGROUND, NULL, NULL, cubrid_err_file, &rc) < 0 || !ut_child_exited_ok (rc))
    {
      if (read_error_file (cubrid_err_file, _dbmt_error, -1) < 0)
	{
	  retval = ERR_WITH_MSG;
	}
    }

  unlink (cubrid_err_file);
  return retval;
#endif
}

int
ts2_stop_broker (nvplist *in, nvplist *out, char *_dbmt_error)
{
  char *bname;
  T_CM_ERROR error;

  if ((bname = nv_get_val (in, "bname")) == NULL)
    {
      strcpy (_dbmt_error, "broker name");
      return ERR_PARAM_MISSING;
    }

  if (cm_broker_off (bname, &error) < 0)
    {
      strcpy (_dbmt_error, error.err_msg);
      return ERR_WITH_MSG;
    }
  return ERR_NO_ERROR;
}

int
ts2_restart_broker_as (nvplist *in, nvplist *out, char *_dbmt_error)
{
  char *bname, *asnum;
  T_CM_ERROR error;
  T_CM_BROKER_INFO_ALL uc_info;

  int num_as = 0;

  bname = nv_get_val (in, "bname");
  asnum = nv_get_val (in, "asnum");

  if (bname == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "bname");
      return ERR_PARAM_MISSING;
    }

  if (asnum == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "asnum");
      return ERR_PARAM_MISSING;
    }

  if (cm_get_broker_info (&uc_info, &error) < 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", error.err_msg);
      return ERR_WITH_MSG;
    }

  num_as = atoi (asnum);
  if ((num_as <= 0) || (num_as > uc_info.br_info->num_as))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"Broker query id(%d) is not exist.", num_as);
      return ERR_WITH_MSG;
    }

  if (cm_broker_as_restart (bname, num_as, &error) < 0)
    {
      strcpy (_dbmt_error, error.err_msg);
      return ERR_WITH_MSG;
    }
  return ERR_NO_ERROR;
}

int
ts_set_sysparam (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char conf_path[PATH_MAX];
  char *conf_name;
  int retval;

  conf_name = nv_get_val (req, "confname");
  if (conf_name == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "confname");
      return ERR_PARAM_MISSING;
    }

  if (_get_confpath_by_name (conf_name, conf_path, sizeof (conf_path), _dbmt_error) < 0)
    {
      return ERR_WITH_MSG;
    }

  /*
   * The task is open to DBC and DBO, but cm.conf (security settings of CMS)
   * and databases.txt (where each database lives) decide what those users
   * may do, so only an admin may write them. This is the one task that may
   * write them, which FOR_WRITE refuses, so they are checked here instead.
   * Checked on the resolved path, so any confname that names one of them
   * (cmconf, databases, cm.conf, ...) is covered. cubrid_broker.conf is
   * checked here in the same way: configuring brokers requires AU_BRK, which
   * DBC and DBO do not include. Any other file is written under the same
   * rules as in the other file tasks.
   */
  if (is_admin_conf_file (conf_path))
    {
      if (!dbmt_user_has_auth (nv_get_val (req, "_ID"), AU_ADMIN))
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s",
		    "The user don't have authority to execute the task: setsysparam for cm.conf or "
		    "databases.txt (ADMIN is required)");
	  return ERR_WITH_MSG;
	}
    }
  else if (is_broker_conf_file (conf_path))
    {
      if (!dbmt_user_has_auth (nv_get_val (req, "_ID"), AU_BRK))
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s",
		    "The user don't have authority to execute the task: setsysparam for "
		    "cubrid_broker.conf (BRK is required)");
	  return ERR_WITH_MSG;
	}
    }
  else if (!is_authorized_filename (conf_path, FOR_WRITE, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  retval = _write_conf_to_file (req, conf_path, _dbmt_error);
  if (retval == ERR_FILE_OPEN_FAIL)
    {
      return ERR_TMPFILE_OPEN_FAIL;
    }

  return retval;
}

int
ts_get_all_sysparam (nvplist *req, nvplist *res, char *_dbmt_error)
{
  FILE *infile;
  char conf_path[PATH_MAX], strbuf[1024 * 200];
  char *conf_name;
  int ret = 0;

  conf_name = nv_get_val (req, "confname");
  if (conf_name == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "confname");
      return ERR_PARAM_MISSING;
    }

  ret = _get_confpath_by_name (conf_name, conf_path, sizeof (conf_path), _dbmt_error);
  if (ret < 0)
    {
      return ERR_WITH_MSG;
    }

  if (access (conf_path, F_OK) < 0)
    {
      strcpy (_dbmt_error, conf_path);
      return ERR_FILE_OPEN_FAIL;
    }

  infile = fopen (conf_path, "r");
  if (infile == NULL)
    {
      strcpy (_dbmt_error, conf_path);
      return ERR_FILE_OPEN_FAIL;
    }

  nv_add_nvp (res, "confname", conf_name);
  nv_add_nvp (res, "open", "conflist");

  while (fgets (strbuf, sizeof (strbuf), infile) != NULL)
    {
      uRemoveCRLF (strbuf);
      nv_add_nvp (res, "confdata", strbuf);
    }
  nv_add_nvp (res, "close", "conflist");
  fclose (infile);

  return ERR_NO_ERROR;
}

static int
_get_confpath_by_name (const char *conf_name, char *conf_path, int buflen, char *_dbmt_error)
{
  int retval = 0;

  if (uStringEqual (conf_name, "cubridconf"))
    {
      snprintf (conf_path, buflen - 1, "%s/conf/%s", sco.szCubrid,
		CUBRID_CUBRID_CONF);
    }
  else if (uStringEqual (conf_name, "cmconf"))
    {
      snprintf (conf_path, buflen - 1, "%s/conf/%s", sco.szCubrid,
		CUBRID_DBMT_CONF);
    }
  else if (uStringEqual (conf_name, "haconf"))
    {
      snprintf (conf_path, buflen - 1, "%s/conf/%s", sco.szCubrid,
		CUBRID_HA_CONF);
    }
  else if (uStringEqual (conf_name, "databases"))
    {
      snprintf (conf_path, buflen - 1, "%s/%s", sco.szCubrid_databases,
		CUBRID_DATABASE_TXT);
    }
  else if (uStringEqual (conf_name, "shard.conf"))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "deprecated: %s.", conf_name);
      retval = ER_FEATURE_DEPRECATED;
    }
  else if (attempt_to_access_parent_dir (conf_name))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "violation of security for conf name: %s.", conf_name);
      retval = ER_VIOLATE_SECURITY;
    }
  else
    {
      snprintf (conf_path, buflen - 1, "%s/conf/%s", sco.szCubrid, conf_name);
    }

  /*
   * FOR_READ: this only maps confname to a path, for getallsysparam (read)
   * and setsysparam (write). setsysparam checks the write itself, because it
   * is the one task that may write cm.conf and databases.txt (for an admin)
   * and cubrid_broker.conf (for a user with AU_BRK), which FOR_WRITE refuses.
   */
  if (retval == 0 && !is_authorized_filename (conf_path, FOR_READ, _dbmt_error))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "conf path is not authorized: %s.", conf_name);
      retval = ER_VIOLATE_SECURITY;
    }

  return retval;
}

/*
 * _write_conf_to_file () - replace the contents of conf_path with the
 *   "confdata" values of req, one per line.
 *
 *   An executable file is refused and left as it is (see
 *   ut_open_for_content_write ()), and a new file is not created executable.
 *
 *   return: ERR_NO_ERROR; ERR_WITH_MSG for an executable file, the reason in
 *     _dbmt_error; ERR_FILE_OPEN_FAIL if the file cannot be opened, with
 *     _dbmt_error not changed, so that each caller reports it as before.
 */
static int
_write_conf_to_file (nvplist *req, char *conf_path, char *_dbmt_error)
{
  char *conf, *conf_data;
  int nv_len, i;
  FILE *outfile = NULL;

  switch (ut_open_for_content_write (conf_path, &outfile, _dbmt_error, DBMT_ERROR_MSG_SIZE))
    {
    case CONTENT_WRITE_OK:
      break;
    case CONTENT_WRITE_EXECUTABLE:
      return ERR_WITH_MSG;
    default:
      return ERR_FILE_OPEN_FAIL;
    }

  nv_len = req->nvplist_leng;
  for (i = 1; i < nv_len; i++)
    {
      nv_lookup (req, i, &conf, &conf_data);
      if ((conf != NULL) && (strcmp (conf, "confdata") == 0))
	{
	  if (conf_data == NULL)
	    {
	      fprintf (outfile, "\n");
	    }
	  else
	    {
	      fprintf (outfile, "%s\n", conf_data);
	    }
	}
    }

  fclose (outfile);

  return ERR_NO_ERROR;
}

int
tsCreateDBMTUser (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int num_authinfo = 0, num_dbmt_user;
  char *dbmt_id, *passwd_p;
  int i, retval;
  char dbmt_passwd[PASSWD_ENC_LENGTH];
  T_DBMT_USER dbmt_user;
  T_DBMT_USER_AUTHINFO *authinfo = NULL;

  const char *casauth, *dbcreate, *status_monitor;

  memset (&dbmt_user, 0, sizeof (T_DBMT_USER));

  if ((dbmt_id = nv_get_val (req, "targetid")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "target id");
      return ERR_PARAM_MISSING;
    }
  if ((passwd_p = nv_get_val (req, "password")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "password");
      return ERR_PARAM_MISSING;
    }

  if (0 != IsValidUserName (dbmt_id))
    {
      sprintf (_dbmt_error,
	       "Invalid user name!User name should begin with a letter,and  can only contain letters, digits, or underscore.");
      return ERR_WITH_MSG;
    }

  if (strlen (passwd_p) > PASSWD_LENGTH)
    {
      sprintf (_dbmt_error, "invalid password!");
      return ERR_WITH_MSG;
    }

  uEncrypt (PASSWD_LENGTH, passwd_p, dbmt_passwd);

  {
    file_resource_guard guard (*cm_cmdb_pass_mutex (), FID_LOCK_DBMT_PASS);

    if (!guard.ok ())
      {
	snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "internal lock error");
	return ERR_WITH_MSG;
      }

    if ((retval = dbmt_user_read_locked (&dbmt_user, _dbmt_error)) != ERR_NO_ERROR)
      {
	return retval;
      }
    num_dbmt_user = dbmt_user.num_dbmt_user;
    for (i = 0; i < num_dbmt_user; i++)
      {
	if (strcmp (dbmt_user.user_info[i].user_name, dbmt_id) == 0)
	  {
	    dbmt_user_free (&dbmt_user);
	    sprintf (_dbmt_error, "%s", dbmt_id);
	    return ERR_DBMTUSER_EXIST;
	  }
      }

    /* set authority info */
    if ((casauth = nv_get_val (req, "casauth")) == NULL)
      {
	casauth = "";
      }
    authinfo =
	    (T_DBMT_USER_AUTHINFO *) increase_capacity (authinfo,
		sizeof (T_DBMT_USER_AUTHINFO),
		num_authinfo, num_authinfo + 1);
    if (authinfo == NULL)
      {
	dbmt_user_free (&dbmt_user);
	return ERR_MEM_ALLOC;
      }
    num_authinfo++;
    dbmt_user_set_authinfo (& (authinfo[num_authinfo - 1]), "unicas", casauth);

    if ((dbcreate = nv_get_val (req, "dbcreate")) == NULL)
      {
	dbcreate = "";
      }
    authinfo =
	    (T_DBMT_USER_AUTHINFO *) increase_capacity (authinfo,
		sizeof (T_DBMT_USER_AUTHINFO),
		num_authinfo, num_authinfo + 1);
    if (authinfo == NULL)
      {
	dbmt_user_free (&dbmt_user);
	return ERR_MEM_ALLOC;
      }
    num_authinfo++;
    dbmt_user_set_authinfo (& (authinfo[num_authinfo - 1]), "dbcreate", dbcreate);

    if ((status_monitor = nv_get_val (req, "statusmonitorauth")) == NULL)
      {
	status_monitor = "";
      }
    authinfo =
	    (T_DBMT_USER_AUTHINFO *) increase_capacity (authinfo,
		sizeof (T_DBMT_USER_AUTHINFO),
		num_authinfo, num_authinfo + 1);
    if (authinfo == NULL)
      {
	dbmt_user_free (&dbmt_user);
	return ERR_MEM_ALLOC;
      }
    num_authinfo++;
    dbmt_user_set_authinfo (& (authinfo[num_authinfo - 1]), "statusmonitorauth", status_monitor);

    /* set user info */
    {
      size_t new_size = sizeof (T_DBMT_USER_INFO) * (num_dbmt_user + 1);
      T_DBMT_USER_INFO *tmp = (T_DBMT_USER_INFO *)
			      (dbmt_user.user_info == NULL ? malloc (new_size) : realloc (dbmt_user.user_info, new_size));

      if (tmp == NULL)
	{
	  dbmt_user_free (&dbmt_user);
	  if (authinfo != NULL)
	    {
	      free (authinfo);
	    }
	  return ERR_MEM_ALLOC;
	}
      memset (tmp + num_dbmt_user, 0, sizeof (T_DBMT_USER_INFO));
      dbmt_user.user_info = tmp;
    }
    num_dbmt_user++;
    dbmt_user_set_userinfo (& (dbmt_user.user_info[num_dbmt_user - 1]), dbmt_id,
			    dbmt_passwd, num_authinfo, authinfo, 0, NULL);
    dbmt_user.num_dbmt_user = num_dbmt_user;

    retval = dbmt_user_write_auth_locked (&dbmt_user, _dbmt_error);
    if (retval != ERR_NO_ERROR)
      {
	dbmt_user_free (&dbmt_user);
	return retval;
      }
    dbmt_user_write_pass_locked (&dbmt_user, _dbmt_error);
  }

  /* add dblist */
  retval = ut_get_dblist (res, 0);
  if (retval != ERR_NO_ERROR)
    {
      ut_error_log (req, "error while adding database lists to response");
      return retval;
    }

  _tsAppendDBMTUserList (res, &dbmt_user, _dbmt_error);
  dbmt_user_free (&dbmt_user);

  return tsUpdateDBMTUser (req, res, _dbmt_error);
}


int
tsDeleteDBMTUser (nvplist *req, nvplist *res, char *_dbmt_error)
{
  T_DBMT_USER dbmt_user;
  char *dbmt_id;
  int i, retval, usr_index;
  char file[PATH_MAX];

  if ((dbmt_id = nv_get_val (req, "targetid")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "target id");
      return ERR_PARAM_MISSING;
    }

  {
    file_resource_guard guard (*cm_cmdb_pass_mutex (), FID_LOCK_DBMT_PASS);

    if (!guard.ok ())
      {
	snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "internal lock error");
	return ERR_WITH_MSG;
      }

    if ((retval = dbmt_user_read_locked (&dbmt_user, _dbmt_error)) != ERR_NO_ERROR)
      {
	return retval;
      }

    usr_index = -1;
    for (i = 0; i < dbmt_user.num_dbmt_user; i++)
      {
	if (strcmp (dbmt_user.user_info[i].user_name, dbmt_id) == 0)
	  {
	    dbmt_user.user_info[i].user_name[0] = '\0';
	    usr_index = i;
	    break;
	  }
      }
    if (usr_index < 0)
      {
	strcpy (_dbmt_error, conf_get_dbmt_file2 (FID_DBMT_CUBRID_PASS, file));
	dbmt_user_free (&dbmt_user);
	return ERR_FILE_INTEGRITY;
      }

    retval = dbmt_user_write_auth_locked (&dbmt_user, _dbmt_error);
    if (retval != ERR_NO_ERROR)
      {
	dbmt_user_free (&dbmt_user);
	return retval;
      }
    dbmt_user_write_pass_locked (&dbmt_user, _dbmt_error);
  }

  /* The user is gone: drop every session of it, so its tokens stop working. */
  dbmt_user_delete_all_sessions_of_user (dbmt_id);

  /* add dblist */
  retval = ut_get_dblist (res, 0);
  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }

  _tsAppendDBMTUserList (res, &dbmt_user, _dbmt_error);
  dbmt_user_free (&dbmt_user);

  return ERR_NO_ERROR;
}

int
tsUpdateDBMTUser (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int i, j, usr_index, retval;
  int cas_idx = -1, dbcreate_idx = -1, status_monitor_idx = -1;
  char *dbmt_id;
  char file[PATH_MAX];
  T_DBMT_USER dbmt_user;
  T_DBMT_USER_DBINFO *usr_dbinfo = NULL;
  T_DBMT_USER_AUTHINFO *usr_authinfo = NULL;
  int num_dbinfo = 0, num_authinfo = 0;
  char *z_name, *z_value;
  char *dbname, *dbid, *dbpassword, *casauth, *dbcreate, *status_monitor;
  char *broker_address;

  int is_update_auth = 0;

  memset (&dbmt_user, 0, sizeof (T_DBMT_USER));

  if ((dbmt_id = nv_get_val (req, "targetid")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "target id");
      return ERR_PARAM_MISSING;
    }

  for (i = 0; i < req->nvplist_leng; ++i)
    {
      dbname = dbid = dbpassword = NULL;
      broker_address = NULL;

      nv_lookup (req, i, &z_name, &z_value);

      if (uStringEqual (z_name, "open")
	  && uStringEqual (z_value, "authoritylist"))
	{
	  is_update_auth = 1;
	  continue;
	}

      if (uStringEqual (z_name, "open") && uStringEqual (z_value, "dbauth"))
	{
	  nv_lookup (req, ++i, &z_name, &z_value);
	  while (!uStringEqual (z_name, "close"))
	    {
	      if (uStringEqual (z_name, "dbname"))
		{
		  dbname = z_value;
		}
	      else if (uStringEqual (z_name, "dbid"))
		{
		  dbid = z_value;
		}
	      else if (uStringEqual (z_name, "dbpassword"))
		{
		  dbpassword = z_value;
		}
	      else if (uStringEqual (z_name, "dbbrokeraddress"))
		{
		  broker_address = z_value;
		}
	      else
		{
		  if (usr_dbinfo != NULL)
		    {
		      free (usr_dbinfo);
		    }
		  return ERR_REQUEST_FORMAT;
		}
	      nv_lookup (req, ++i, &z_name, &z_value);
	      if (i >= req->nvplist_leng)
		{
		  break;
		}
	    }
	}
      if (dbname == NULL || dbid == NULL)
	{
	  continue;
	}
      usr_dbinfo =
	      (T_DBMT_USER_DBINFO *) increase_capacity (usr_dbinfo,
		  sizeof (T_DBMT_USER_DBINFO),
		  num_dbinfo, num_dbinfo + 1);
      if (usr_dbinfo == NULL)
	{
	  return ERR_MEM_ALLOC;
	}
      num_dbinfo++;
      dbmt_user_set_dbinfo (& (usr_dbinfo[num_dbinfo - 1]), dbname, "admin",
			    dbid, broker_address);
    }

  if ((casauth = nv_get_val (req, "casauth")) != NULL)
    {
      cas_idx = num_authinfo;

    }
  if ((dbcreate = nv_get_val (req, "dbcreate")) != NULL)
    {
      dbcreate_idx = num_authinfo + 1;

    }
  if ((status_monitor = nv_get_val (req, "statusmonitorauth")) != NULL)
    {
      status_monitor_idx = num_authinfo + 2;

    }

  if ((casauth != NULL) || (dbcreate != NULL) || (status_monitor != NULL))
    {
      usr_authinfo =
	      (T_DBMT_USER_AUTHINFO *) increase_capacity (usr_authinfo,
		  sizeof (T_DBMT_USER_AUTHINFO),
		  num_authinfo, num_authinfo + 3);
      if (usr_authinfo == NULL)
	{
	  free (usr_dbinfo);
	  return ERR_MEM_ALLOC;
	}
      num_authinfo += 3;
    }

  if (casauth != NULL && cas_idx >= 0)
    {
      dbmt_user_set_authinfo (& (usr_authinfo[cas_idx]), "unicas", casauth);
    }
  if (dbcreate != NULL && dbcreate_idx >= 0)
    {
      dbmt_user_set_authinfo (& (usr_authinfo[dbcreate_idx]), "dbcreate", dbcreate);
    }
  if (status_monitor != NULL && status_monitor_idx >= 0)
    {
      dbmt_user_set_authinfo (& (usr_authinfo[status_monitor_idx]),
			      "statusmonitorauth", status_monitor);
    }

  {
    file_resource_guard guard (*cm_cmdb_pass_mutex (), FID_LOCK_DBMT_PASS);

    if (!guard.ok ())
      {
	if (usr_dbinfo != NULL)
	  {
	    free (usr_dbinfo);
	  }
	if (usr_authinfo != NULL)
	  {
	    free (usr_authinfo);
	  }
	return ERR_TMPFILE_OPEN_FAIL;
      }

    if ((retval = dbmt_user_read_locked (&dbmt_user, _dbmt_error)) != ERR_NO_ERROR)
      {
	if (usr_dbinfo != NULL)
	  {
	    free (usr_dbinfo);
	  }
	if (usr_authinfo != NULL)
	  {
	    free (usr_authinfo);
	  }
	return retval;
      }

    usr_index = -1;
    for (i = 0; i < dbmt_user.num_dbmt_user; i++)
      {
	if (strcmp (dbmt_user.user_info[i].user_name, dbmt_id) == 0)
	  {
	    usr_index = i;
	    break;
	  }
      }
    if (usr_index < 0)
      {
	strcpy (_dbmt_error, conf_get_dbmt_file2 (FID_DBMT_CUBRID_PASS, file));
	dbmt_user_free (&dbmt_user);
	if (usr_dbinfo != NULL)
	  {
	    free (usr_dbinfo);
	  }
	if (usr_authinfo != NULL)
	  {
	    free (usr_authinfo);
	  }
	return ERR_FILE_INTEGRITY;
      }

    /* auth info */
    if (dbmt_user.user_info[usr_index].authinfo == NULL)
      {
	dbmt_user.user_info[usr_index].num_authinfo = num_authinfo;
	dbmt_user.user_info[usr_index].authinfo = usr_authinfo;
	usr_authinfo = NULL;

      }
    else if (usr_authinfo != NULL)
      {
	T_DBMT_USER_INFO *current_user_info =
		(T_DBMT_USER_INFO *) & (dbmt_user.user_info[usr_index]);

	for (j = 0; j < num_authinfo; j++)
	  {
	    int find_idx = -1;
	    for (i = 0; i < current_user_info->num_authinfo; i++)
	      {
		if (strcmp (current_user_info->authinfo[i].domain, usr_authinfo[j].domain) == 0)
		  {
		    find_idx = i;
		    break;
		  }
	      }
	    if (find_idx == -1)
	      {
		current_user_info->authinfo =
			(T_DBMT_USER_AUTHINFO *) increase_capacity (current_user_info->authinfo,
			    sizeof (T_DBMT_USER_AUTHINFO),
			    current_user_info->num_authinfo,
			    current_user_info->num_authinfo + 1);
		if (current_user_info->authinfo == NULL)
		  {
		    if (usr_dbinfo)
		      {
			free (usr_dbinfo);
		      }
		    if (usr_authinfo)
		      {
			free (usr_authinfo);
		      }
		    return ERR_MEM_ALLOC;
		  }
		current_user_info->num_authinfo++;
		find_idx = current_user_info->num_authinfo - 1;
	      }
	    dbmt_user_set_authinfo (& (current_user_info->authinfo[find_idx]),
				    usr_authinfo[j].domain, usr_authinfo[j].auth);
	  }
      }

    /*
     * The legacy items are merged into authinfo, but an account that also has
     * a user_auth entry (made or changed by the *_new API) is checked by
     * user_auth only. Recompute the bits of the changed items in user_auth so
     * the change takes effect.
     */
    dbmt_user_sync_user_auth (&dbmt_user.user_info[usr_index],
			      (dbcreate != NULL ? AU_DBC : 0)
			      | (casauth != NULL ? AU_BRK : 0)
			      | (status_monitor != NULL ? AU_MON : 0));

    /* db info */
    if (dbmt_user.user_info[usr_index].dbinfo == NULL)
      {
	dbmt_user.user_info[usr_index].num_dbinfo = num_dbinfo;
	dbmt_user.user_info[usr_index].dbinfo = usr_dbinfo;
	usr_dbinfo = NULL;

      }
    else if (usr_dbinfo != NULL)
      {
	T_DBMT_USER_INFO *current_user_info =
		(T_DBMT_USER_INFO *) & (dbmt_user.user_info[usr_index]);

	for (j = 0; j < num_dbinfo; j++)
	  {
	    int find_idx = -1;
	    for (i = 0; i < current_user_info->num_dbinfo; i++)
	      {
		if (strcmp (current_user_info->dbinfo[i].dbname, usr_dbinfo[j].dbname) == 0)
		  {
		    find_idx = i;
		    break;
		  }
	      }
	    if (find_idx == -1)
	      {
		current_user_info->dbinfo =
			(T_DBMT_USER_DBINFO *) increase_capacity (current_user_info->dbinfo,
			    sizeof (T_DBMT_USER_DBINFO),
			    current_user_info->num_dbinfo,
			    current_user_info->num_dbinfo + 1);
		if (current_user_info->dbinfo == NULL)
		  {
		    FREE_MEM (usr_dbinfo);
		    FREE_MEM (usr_authinfo);
		    return ERR_MEM_ALLOC;
		  }
		current_user_info->num_dbinfo++;
		find_idx = current_user_info->num_dbinfo - 1;
	      }
	    dbmt_user_set_dbinfo (& (current_user_info->dbinfo[find_idx]),
				  usr_dbinfo[j].dbname, usr_dbinfo[j].auth,
				  usr_dbinfo[j].uid, usr_dbinfo[j].broker_address);
	  }
      }

    retval = dbmt_user_write_auth_locked (&dbmt_user, _dbmt_error);
    if (retval != ERR_NO_ERROR)
      {
	dbmt_user_free (&dbmt_user);
	if (usr_dbinfo)
	  {
	    free (usr_dbinfo);
	  }
	if (usr_authinfo)
	  {
	    free (usr_authinfo);
	  }
	return retval;
      }
  }

  /* add dblist */
  retval = ut_get_dblist (res, 0);
  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }

  _tsAppendDBMTUserList (res, &dbmt_user, _dbmt_error);
  dbmt_user_free (&dbmt_user);
  if (usr_dbinfo)
    {
      free (usr_dbinfo);
    }
  if (usr_authinfo)
    {
      free (usr_authinfo);
    }
  return ERR_NO_ERROR;
}

int
tsChangeDBMTUserPasswd (nvplist *req, nvplist *res, char *_dbmt_error)
{
  T_DBMT_USER dbmt_user;
  int i, retval, usr_index;
  char *dbmt_id, *new_passwd, *requester_id;
  char file[PATH_MAX];

  if ((dbmt_id = nv_get_val (req, "targetid")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "target id");
      return ERR_PARAM_MISSING;
    }
  if ((new_passwd = nv_get_val (req, "newpassword")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "new password");
      return ERR_PARAM_MISSING;
    }

  if (!strcmp (new_passwd, ""))
    {
      sprintf (_dbmt_error, "%s", "NULL password");
      return ERR_WITH_MSG;
    }

  /*
   * _ID is the caller, set from the session; a client cannot supply it
   * (cub_strip_internal_keys ()).
   */
  if ((requester_id = nv_get_val (req, "_ID")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "_ID");
      return ERR_PARAM_MISSING;
    }

  {
    file_resource_guard guard (*cm_cmdb_pass_mutex (), FID_LOCK_DBMT_PASS);

    if (!guard.ok ())
      {
	snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "internal lock error");
	return ERR_WITH_MSG;
      }

    if ((retval = dbmt_user_read_locked (&dbmt_user, _dbmt_error)) != ERR_NO_ERROR)
      {
	return retval;
      }

    /*
     * Every user may change their own password; only a user with AU_ADMIN may
     * change another user's (admin's included). The task itself is AU_ANY.
     */
    if (strcmp (dbmt_id, requester_id) != 0)
      {
	unsigned int requester_auth = 0;

	for (i = 0; i < dbmt_user.num_dbmt_user; i++)
	  {
	    if (strcmp (dbmt_user.user_info[i].user_name, requester_id) == 0)
	      {
		requester_auth = dbmt_user_effective_auth (&dbmt_user.user_info[i]);
		break;
	      }
	  }

	if ((requester_auth & AU_ADMIN) == 0)
	  {
	    dbmt_user_free (&dbmt_user);
	    snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s",
		      "Only an admin user can change the password of another user.");
	    return ERR_WITH_MSG;
	  }
      }

    usr_index = -1;
    for (i = 0; i < dbmt_user.num_dbmt_user; i++)
      {
	if (strcmp (dbmt_user.user_info[i].user_name, dbmt_id) == 0)
	  {
	    if (new_passwd == NULL)
	      {
		dbmt_user.user_info[i].user_passwd[0] = '\0';
	      }
	    else
	      {
		char hexacoded[PASSWD_ENC_LENGTH];

		uEncrypt (PASSWD_LENGTH, new_passwd, hexacoded);
		strcpy (dbmt_user.user_info[i].user_passwd, hexacoded);
	      }
	    usr_index = i;
	    break;
	  }
      }
    if (usr_index < 0)
      {
	strcpy (_dbmt_error, conf_get_dbmt_file2 (FID_DBMT_CUBRID_PASS, file));
	dbmt_user_free (&dbmt_user);
	return ERR_FILE_INTEGRITY;
      }

    retval = dbmt_user_write_pass_locked (&dbmt_user, _dbmt_error);
    if (retval != ERR_NO_ERROR)
      {
	dbmt_user_free (&dbmt_user);
	return retval;
      }
  }

  /* add dblist */
  retval = ut_get_dblist (res, 0);
  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }

  _tsAppendDBMTUserList (res, &dbmt_user, _dbmt_error);
  dbmt_user_free (&dbmt_user);

  return ERR_NO_ERROR;
}


int
tsGetDBMTUserInfo (nvplist *req, nvplist *res, char *_dbmt_error)
{
  T_DBMT_USER dbmt_user;
  int retval;

  retval = ut_get_dblist (res, 0);
  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }
  retval = dbmt_user_read (&dbmt_user, _dbmt_error);
  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }
  _tsAppendDBMTUserList (res, &dbmt_user, _dbmt_error);
  dbmt_user_free (&dbmt_user);

  return ERR_NO_ERROR;
}

/*
 * join_db_path () - `dir`/`name` into `buf`. False if it does not fit:
 *   a cut path is not the one the task would use, so it must not be checked
 *   in its place (a cut "../.." could pass where the whole path would not).
 */
static bool
join_db_path (char *buf, size_t size, const char *dir, const char *name, char *_dbmt_error)
{
  int n = snprintf (buf, size, "%s/%s", dir, name);

  if (n < 0 || (size_t) n >= size)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "path is too long: %s/%s", dir, name);
      return false;
    }
  return true;
}

/*
 * is_authorized_exvol_paths () - createdb: each extended volume of the
 *   "exvol" section of `req` (NAME = PURPOSE;NPAGES;PATH) is created as
 *   PATH/NAME, and createdb creates PATH itself first (uCreateDir ()). Both
 *   are a new location, so both must be under allowed_db_dirs (NULL dbname):
 *   PATH/NAME alone is not enough, a NAME with ".." could bring an outside
 *   PATH back in. Checked before createdb creates any directory or file.
 */
static bool
is_authorized_exvol_paths (nvplist *req, char *_dbmt_error)
{
  int pos, len, i;
  char *tn, *tv;
  char buf[1024], *val[3];
  char vol_path[PATH_MAX];

  nv_locate (req, "exvol", &pos, &len);
  for (i = pos; i < len + pos; ++i)
    {
      nv_lookup (req, i, &tn, &tv);
      if (tn == NULL || tv == NULL)
	{
	  continue;
	}
      /* createdb reads the value into a buffer of the same size: a longer one is refused, not cut */
      if (strlen (tv) >= sizeof (buf))
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "path is too long: %s", tn);
	  return false;
	}
      strcpy_limit (buf, tv, sizeof (buf));
      if (string_tokenize2 (buf, val, 3, ';') < 0)
	{
	  continue;		/* skipped by createdb as well */
	}
      if (!is_authorized_db_path (val[2], NULL, _dbmt_error)
	  || !join_db_path (vol_path, sizeof (vol_path), val[2], tn, _dbmt_error)
	  || !is_authorized_db_path (vol_path, NULL, _dbmt_error))
	{
	  return false;
	}
    }
  return true;
}

/*
 * open_db_dir_file_for_write () - open `path`, a file createdb writes in a
 *   directory the request names, with ut_open_for_content_write (): an
 *   executable file there is refused and left as it is, as the contents
 *   written come from the request and from files a task can write.
 *
 *   return: ERR_NO_ERROR with *fp open; ERR_WITH_MSG for an executable file,
 *     the reason in _dbmt_error; ERR_FILE_OPEN_FAIL with `path` in
 *     _dbmt_error, as before, if it cannot be opened.
 */
static int
open_db_dir_file_for_write (const char *path, FILE **fp, char *_dbmt_error)
{
  switch (ut_open_for_content_write (path, fp, _dbmt_error, DBMT_ERROR_MSG_SIZE))
    {
    case CONTENT_WRITE_OK:
      return ERR_NO_ERROR;
    case CONTENT_WRITE_EXECUTABLE:
      return ERR_WITH_MSG;
    default:
      strcpy_limit (_dbmt_error, path, DBMT_ERROR_MSG_SIZE);
      return ERR_FILE_OPEN_FAIL;
    }
}

int
tsCreateDB (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int retval = ERR_NO_ERROR;
  int cmdb_pass_registration_failed = 0;
  char *dbname = NULL;
  char *dbmt_user_name = NULL;
  char *charset = NULL;

  char *dbpagenum = NULL;
  char *dbpagesize = NULL;
  char *logpagenum = NULL;
  char *logpagesize = NULL;
  char dbvolsize[512];
  char logvolsize[512];

  char *genvolpath = NULL;
  char *logvolpath = NULL;
#if defined(WINDOWS)
  char logvolpath_buf[1024];
#endif
  char *overwrite_config_file = NULL;
  char targetdir[PATH_MAX];
  char extvolfile[COMPOSED_PATH_MAX];
  char createdb_err_file[PATH_MAX];
  T_DBMT_USER dbmt_user;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[20];
  int argc = 0;
  int gen_dir_created, log_dir_created, ext_dir_created;
  int exit_status = 0;
  CANCEL_CHILD_RESULT run_result;
  char *overwrite_exvol_file = NULL;
  bool donot_overwrite_exvol = false;
  bool extvol_file_exists = false;

  targetdir[0] = '\0';
  extvolfile[0] = '\0';
  createdb_err_file[0] = '\0';

  gen_dir_created = log_dir_created = ext_dir_created = 0;

  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      strcpy (_dbmt_error, "database name");
      return ERR_PARAM_MISSING;
    }

  if ((dbpagenum = nv_get_val (req, "numpage")) == NULL)
    {
      strcpy (_dbmt_error, "numpage");
      return ERR_PARAM_MISSING;
    }

  if ((dbpagesize = nv_get_val (req, "pagesize")) == NULL)
    {
      strcpy (_dbmt_error, "pagesize");
      return ERR_PARAM_MISSING;
    }

  if ((logpagenum = nv_get_val (req, "logsize")) == NULL)
    {
      strcpy (_dbmt_error, "logsize");
      return ERR_PARAM_MISSING;
    }

  if ((logpagesize = nv_get_val (req, "logpagesize")) == NULL)
    {
      strcpy (_dbmt_error, "logpagesize");
      return ERR_PARAM_MISSING;
    }

  if ((dbmt_user_name = nv_get_val (req, "_ID")) == NULL)
    {
      strcpy (_dbmt_error, "_ID");
      return ERR_PARAM_MISSING;
    }

  if ((charset = nv_get_val (req, "charset")) == NULL)
    {
      strcpy (_dbmt_error, "charset");
      return ERR_PARAM_MISSING;
    }

  genvolpath = nv_get_val (req, "genvolpath");
  logvolpath = nv_get_val (req, "logvolpath");
  overwrite_config_file = nv_get_val (req, "overwrite_config_file");
  overwrite_exvol_file = nv_get_val (req, "overwrite_exvol_file");

  if (overwrite_exvol_file != NULL && strcasecmp (overwrite_exvol_file, "no") == 0)
    {
      donot_overwrite_exvol = true;
    }

  if (genvolpath == NULL)
    {
      strcpy (_dbmt_error, "volumn path");
      return ERR_PARAM_MISSING;
    }
  else
    {
      /* check_dbpath () turns '\\' into '/', so it comes first. */
      if ((retval = check_dbpath (genvolpath, _dbmt_error)) != ERR_NO_ERROR)
	{
	  return retval;
	}
      if (!is_authorized_db_path (genvolpath, NULL, _dbmt_error))
	{
	  return ERR_WITH_MSG;
	}
    }

  if (logvolpath != NULL)
    {
      if (logvolpath[0] == '\0')
	{
	  logvolpath = NULL;
	}
      else
	{
	  /* as genvolpath */
	  if ((retval = check_dbpath (logvolpath, _dbmt_error)) != ERR_NO_ERROR)
	    {
	      return retval;
	    }
	  if (!is_authorized_db_path (logvolpath, NULL, _dbmt_error))
	    {
	      return ERR_WITH_MSG;
	    }
	}
    }

  if (!is_authorized_exvol_paths (req, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  /* caculate dbvolsize & logvolsize */
  snprintf (dbvolsize, sizeof (dbvolsize) - 1, "%lldB",
	    ((long long) atoi (dbpagesize) * (long long) atoi (dbpagenum)));
  snprintf (logvolsize, sizeof (logvolsize) - 1, "%lldB",
	    ((long long) atoi (logpagesize) * (long long) atoi (logpagenum)));

  /* create directory */
  strcpy (targetdir, genvolpath);
  if (access (genvolpath, F_OK) < 0)
    {
      retval = uCreateDir (genvolpath);
      if (retval != ERR_NO_ERROR)
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", genvolpath);
	  return retval;
	}
      else
	{
	  gen_dir_created = 1;
	}
    }

  if (logvolpath != NULL && access (logvolpath, F_OK) < 0)
    {
      retval = uCreateDir (logvolpath);
      if (retval != ERR_NO_ERROR)
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", logvolpath);
	  return retval;
	}
      else
	{
	  log_dir_created = 1;
	}
    }

  if (access (genvolpath, W_OK) < 0)
    {
      char errbuf[CM_STRERROR_BUF_LEN];
      sprintf (_dbmt_error, "%s: %s\n", genvolpath, STRERROR_R (errno, errbuf, sizeof (errbuf)));
      return ERR_WITH_MSG;
    }

  if (logvolpath != NULL && access (logvolpath, W_OK) < 0)
    {
      char errbuf[CM_STRERROR_BUF_LEN];
      sprintf (_dbmt_error, "%s: %s\n", genvolpath, STRERROR_R (errno, errbuf, sizeof (errbuf)));
      return ERR_WITH_MSG;
    }

  /* copy config file to the directory and update config file */
  if ((overwrite_config_file == NULL)    /* for backword compatibility */
      || (strcasecmp (overwrite_config_file, "NO") != 0))
    {
      char strbuf[1024];
      FILE *infile = NULL;
      FILE *outfile = NULL;
      char dstrbuf[COMPOSED_PATH_MAX];
      int open_err;

#if !defined (DO_NOT_USE_CUBRIDENV)
      snprintf (dstrbuf, sizeof (dstrbuf), "%s/conf/%s", sco.szCubrid,
		CUBRID_CUBRID_CONF);
#else
      snprintf (dstrbuf, sizeof (dstrbuf), "%s/%s", CUBRID_CONFDIR,
		CUBRID_CUBRID_CONF);
#endif
      infile = fopen (dstrbuf, "r");
      if (infile == NULL)
	{
	  strcpy (_dbmt_error, dstrbuf);
	  return ERR_FILE_OPEN_FAIL;
	}

      snprintf (dstrbuf, sizeof (dstrbuf), "%s/%s", targetdir, CUBRID_CUBRID_CONF);
      open_err = open_db_dir_file_for_write (dstrbuf, &outfile, _dbmt_error);
      if (open_err != ERR_NO_ERROR)
	{
	  fclose (infile);
	  return open_err;
	}

      while (fgets (strbuf, sizeof (strbuf), infile))
	{
	  const char *param;

	  param = "data_buffer_pages";
	  if (!strncmp (strbuf, param, strlen (param))
	      && nv_get_val (req, param))
	    {
	      fprintf (outfile, "%s=%s\n", param, nv_get_val (req, param));
	      continue;
	    }

	  param = "media_failure_support";
	  if (!strncmp (strbuf, param, strlen (param))
	      && nv_get_val (req, param))
	    {
	      fprintf (outfile, "%s=%s\n", param, nv_get_val (req, param));
	      continue;
	    }

	  param = "max_clients";
	  if (!strncmp (strbuf, param, strlen (param))
	      && nv_get_val (req, param))
	    {
	      fprintf (outfile, "%s=%s\n", param, nv_get_val (req, param));
	      continue;
	    }

	  fputs (strbuf, outfile);
	}
      fclose (infile);
      fclose (outfile);
    }

  /* remove warning out of space message.
  * judge creation failed if created page size is smaller then
  * 343 page, write message with volumn expend to error file.
  */
  if (0)
    {
      FILE *infile = NULL;
      FILE *outfile = NULL;
      char oldfilename[PATH_MAX];
      char newfilename[PATH_MAX];
      memset (oldfilename, '\0', sizeof (oldfilename));
      memset (newfilename, '\0', sizeof (newfilename));

      snprintf (oldfilename, PATH_MAX - 1, "%s/%s", targetdir,
		CUBRID_CUBRID_CONF);
      infile = fopen (oldfilename, "r");
      if (infile == NULL)
	{
	  strcpy (_dbmt_error, oldfilename);
	  return ERR_FILE_OPEN_FAIL;
	}

      snprintf (newfilename, PATH_MAX - 1, "%s/tempcubrid.conf", targetdir);
      outfile = fopen (newfilename, "w");
      if (outfile == NULL)
	{
	  fclose (infile);
	  strcpy (_dbmt_error, newfilename);
	  return ERR_FILE_OPEN_FAIL;
	}

      fclose (infile);
      fclose (outfile);

      unlink (oldfilename);
      rename (newfilename, oldfilename);
    }

  /* construct spec file */
  if (1)
    {
      int pos, len, i;
      char *tn, *tv;
      FILE *outfile;
      char buf[1024], *val[3];
#if defined(WINDOWS)
      char val2_buf[1024];
#endif
      char extvol_path[PATH_MAX];
      int open_err;

      snprintf (extvolfile, sizeof (extvolfile), "%s/extvol.spec", targetdir);
      open_err = open_db_dir_file_for_write (extvolfile, &outfile, _dbmt_error);
      if (open_err != ERR_NO_ERROR)
	{
	  return open_err;
	}

      nv_locate (req, "exvol", &pos, &len);
      for (i = pos; i < len + pos; ++i)
	{
	  nv_lookup (req, i, &tn, &tv);
	  if (tv == NULL)
	    {
	      continue;
	    }
	  strcpy_limit (buf, tv, sizeof (buf));
	  if (string_tokenize2 (buf, val, 3, ';') < 0)
	    {
	      continue;
	    }

#if defined(WINDOWS)
	  val[2] = nt_style_path (val[2], val2_buf);
#endif
	  fprintf (outfile, "NAME %s PATH %s PURPOSE %s NPAGES %s\n\n",
		   tn, val[2], val[0], val[1]);
	  /* create directory, if needed */
	  if (access (val[2], F_OK) < 0)
	    {
	      retval = uCreateDir (val[2]);
	      if (retval != ERR_NO_ERROR)
		{
		  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", val[2]);
		  fclose (outfile);
		  return retval;
		}
	      else
		{
		  ext_dir_created = 1;
		}
	    }

	  snprintf (extvol_path, PATH_MAX - 1, "%s/%s", val[2], tn);

	  if (donot_overwrite_exvol && access (extvol_path, F_OK) == 0)
	    {
	      if (!extvol_file_exists)
		{
		  sprintf (_dbmt_error, "ext volume files exists: %s", tn);
		  extvol_file_exists = true;
		}
	      else
		{
		  strcat (_dbmt_error, ", ");
		  strcat (_dbmt_error, tn);
		}
	    }
	}

      fclose (outfile);
    }

  if (extvol_file_exists)
    {
      return ERR_WITH_MSG;
    }

  /* construct command */
  cubrid_cmd_name (cmd_name);
#if defined(WINDOWS)
  nt_style_path (targetdir, targetdir);
#endif
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_CREATEDB;

  argv[argc++] = "--" CREATE_FILE_PATH_L;
  argv[argc++] = targetdir;

  argv[argc++] = "--" CREATE_DB_VOLUMN_SIZE_L;
  argv[argc++] = dbvolsize;

  argv[argc++] = "--" CREATE_LOG_VOLUMN_SIZE_L;
  argv[argc++] = logvolsize;

  argv[argc++] = "--" CREATE_DB_PAGE_SIZE_L;
  argv[argc++] = dbpagesize;

  argv[argc++] = "--" CREATE_LOG_PAGE_SIZE_L;
  argv[argc++] = logpagesize;

  if (logvolpath)
    {
#if defined(WINDOWS)
      logvolpath = nt_style_path (logvolpath, logvolpath_buf);
      /*
      remove_end_of_dir_ch(logvolpath);
      */
#endif
      argv[argc++] = "--" CREATE_LOG_PATH_L;
      argv[argc++] = logvolpath;
    }
  if (extvolfile[0] != '\0')
    {
      argv[argc++] = "--" CREATE_MORE_VOLUME_FILE_L;
      argv[argc++] = extvolfile;
    }

  argv[argc++] = dbname;
  argv[argc++] = charset;
  argv[argc++] = NULL;

  gen_tempfile_path (createdb_err_file, sco.dbmt_tmp_dir, "createdb_err_file", TS_CREATEDB, PATH_MAX);

  run_result = run_cancellable_task (argv, NULL, NULL, createdb_err_file, &exit_status);    /* createdb */

  /*
   * Cancelled, or its end is not known. Whatever createdb wrote to the error
   * file, nothing is deleted: the folders may hold files of the new database.
   */
  if (run_result != CANCEL_CHILD_EXITED && run_result != CANCEL_CHILD_START_FAILED)
    {
      unlink (createdb_err_file);
      sprintf (_dbmt_error, "%s", argv[0]);
      return ERR_SYSTEM_CALL;
    }

  if (read_error_file (createdb_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      int pos, len, i;
      char *tn, *tv;
      char buf[1024], *val[3];

      if ((access (genvolpath, F_OK) == 0) && (gen_dir_created))
	{
	  uRemoveDir (genvolpath, REMOVE_DIR_FORCED);
	}
      if ((logvolpath != NULL) && (access (logvolpath, F_OK) == 0)
	  && (log_dir_created))
	{
	  uRemoveDir (logvolpath, REMOVE_DIR_FORCED);
	}

      nv_locate (req, "exvol", &pos, &len);
      for (i = pos; i < len + pos; ++i)
	{
	  nv_lookup (req, i, &tn, &tv);
	  if (tv == NULL)
	    {
	      continue;
	    }
	  strcpy_limit (buf, tv, sizeof (buf));
	  if (string_tokenize2 (buf, val, 3, ';') < 0)
	    {
	      continue;
	    }
	  if ((access (val[2], F_OK) == 0) && (ext_dir_created))
	    {
	      uRemoveDir (val[2], REMOVE_DIR_FORCED);  /* ext vol path */
	    }
	}
      unlink (createdb_err_file);
      return ERR_WITH_MSG;
    }
  unlink (createdb_err_file);

  if (run_result == CANCEL_CHILD_START_FAILED)
    {
      int pos, len, i;
      char *tn, *tv;
      char buf[1024], *val[3];

      if (access (genvolpath, F_OK) == 0)
	{
	  uRemoveDir (genvolpath, REMOVE_DIR_FORCED);
	}
      if (logvolpath != NULL && access (logvolpath, F_OK) == 0)
	{
	  uRemoveDir (logvolpath, REMOVE_DIR_FORCED);
	}

      nv_locate (req, "exvol", &pos, &len);
      for (i = pos; i < len + pos; ++i)
	{
	  nv_lookup (req, i, &tn, &tv);
	  if (tv == NULL)
	    {
	      continue;
	    }
	  strcpy_limit (buf, tv, sizeof (buf));
	  if (string_tokenize2 (buf, val, 3, ';') < 0)
	    {
	      continue;
	    }
	  if (access (val[2], F_OK) == 0)
	    {
	      uRemoveDir (val[2], REMOVE_DIR_FORCED);  /* ext vol path */
	    }
	}

      sprintf (_dbmt_error, "%s", argv[0]);
      return ERR_SYSTEM_CALL;
    }

  /*
   * createdb failed without a message, for example it was killed. How far it
   * got is not known, and the database may already be in databases.txt, so
   * the files are left as they are; the database is not added to cmdb.pass.
   */
  if (!ut_child_exited_ok (exit_status))
    {
      set_child_exit_error (UTIL_OPTION_CREATEDB, exit_status, _dbmt_error);
      return ERR_WITH_MSG;
    }

  /*
   * add dbinfo to cmdb.pass
   *
   * NOTE: file_resource_guard::ok () can now return false when the
   * cross-process lock on cmdb.pass could not be acquired within the
   * bounded retry window
   */
  {
    file_resource_guard guard (*cm_cmdb_pass_mutex (), FID_LOCK_DBMT_PASS);
    bool registered = false;

    if (guard.ok () && dbmt_user_read_locked (&dbmt_user, _dbmt_error) == ERR_NO_ERROR)
      {
	int i;
	T_DBMT_USER_DBINFO tmp_dbinfo;

	memset (&tmp_dbinfo, 0, sizeof (tmp_dbinfo));
	dbmt_user_set_dbinfo (&tmp_dbinfo, dbname, dbmt_user_name, "dba", "");

	dbmt_user_db_delete (&dbmt_user, dbname);
	for (i = 0; i < dbmt_user.num_dbmt_user; i++)
	  {
	    if (strcmp (dbmt_user.user_info[i].user_name, dbmt_user_name) == 0)
	      {
		if (dbmt_user_add_dbinfo
		    (& (dbmt_user.user_info[i]), &tmp_dbinfo) == ERR_NO_ERROR
		    && dbmt_user_write_auth_locked (&dbmt_user, _dbmt_error) == ERR_NO_ERROR)
		  {
		    registered = true;
		  }
		break;
	      }
	  }
	dbmt_user_free (&dbmt_user);
      }

    /*
     * lock timeout, cmdb.pass could not be read, the user is not in it,
     * out of memory, or the new cmdb.pass could not be written
     */
    if (!registered)
      {
	cmdb_pass_registration_failed = 1;
      }
  }

  /*
   * Store the new database's DB login (user "dba", empty password) in the
   * caller's session, not in conlist.
   */
  dbmt_user_session_set_dblogin (nv_get_val (req, "_TOKEN"), dbname, "dba", "");

  /* restore warn out of space value */
  if (0)
    {
      char strbuf[1024];
      FILE *infile = NULL;
      FILE *outfile = NULL;
      char oldfilename[PATH_MAX];
      char newfilename[PATH_MAX];
      memset (oldfilename, '\0', sizeof (oldfilename));
      memset (newfilename, '\0', sizeof (newfilename));

      snprintf (oldfilename, PATH_MAX - 1, "%s/%s", targetdir,
		CUBRID_CUBRID_CONF);
      infile = fopen (oldfilename, "r");
      if (infile == NULL)
	{
	  strcpy (_dbmt_error, oldfilename);
	  return ERR_FILE_OPEN_FAIL;
	}

      snprintf (newfilename, PATH_MAX - 1, "%s/tempcubrid.conf", targetdir);
      outfile = fopen (newfilename, "w");
      if (outfile == NULL)
	{
	  fclose (infile);
	  strcpy (_dbmt_error, newfilename);
	  return ERR_FILE_OPEN_FAIL;
	}

      while (fgets (strbuf, sizeof (strbuf), infile))
	{
	  const char *p;
	  p = "warn_outofspace_factor";
	  if (!strncmp (strbuf, p, strlen (p)))
	    {
	      fprintf (outfile, "%s", p);
	      continue;
	    }

	  fputs (strbuf, outfile);
	}
      fclose (infile);
      fclose (outfile);

      unlink (oldfilename);
      rename (newfilename, oldfilename);
    }

  if ((overwrite_config_file == NULL)    /* for backward compatibility */
      || (strcasecmp (overwrite_config_file, "NO") != 0))
    {
      char strbuf[COMPOSED_PATH_MAX];

      snprintf (strbuf, sizeof (strbuf), "%s/%s", targetdir, CUBRID_CUBRID_CONF);
      unlink (strbuf);
    }

  if (extvolfile[0] != '\0')
    {
      unlink (extvolfile);
    }

  if (cmdb_pass_registration_failed)
    {
      /*
       * Warning: the createdb already happened, but may still need manual cleanup.
       */
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"WARNING: "
		"database '%s' was created on disk, but it could not be "
		"registered in cmdb.pass (lock timeout, file I/O error, or "
		"an internal update error); the database is NOT currently "
		"manageable through CMS for user '%s' until cmdb.pass is "
		"corrected manually; see the CMS error log for details",
		dbname, dbmt_user_name);
      nv_update_val (res, "note", _dbmt_error);
      ut_error_log (req, _dbmt_error);
      return ERR_NO_ERROR;
    }
  return ERR_NO_ERROR;
}

/*
 * BOOKKEEPING_FAILED_* - bits identifying which of the bookkeeping
 *   files tsDeleteDB ()/tsRenameDB () keep in sync with the database
 *   itself failed to update, for reporting via
 *   bookkeeping_failed_files_list () below. Both functions touch the
 *   same five files (cmdb.pass plus the four auto-job configs), so one
 *   shared set of bits/names covers both.
 */
#define BOOKKEEPING_FAILED_CMDB_PASS       (1 << 0)
#define BOOKKEEPING_FAILED_ADDVOLDB_CONF   (1 << 1)
#define BOOKKEEPING_FAILED_BACKUPDB_CONF   (1 << 2)
#define BOOKKEEPING_FAILED_HISTORY_CONF    (1 << 3)
#define BOOKKEEPING_FAILED_EXECQUERY_CONF  (1 << 4)

#define BOOKKEEPING_FAILED_LIST_BUF_SIZE 256

/*
 * bookkeeping_failed_files_list () - writes a comma-separated,
 *   human-readable list of the bookkeeping files corresponding to the
 *   BOOKKEEPING_FAILED_* bits set in failed_mask into buf.
 */
static void
bookkeeping_failed_files_list (int failed_mask, char *buf, size_t buf_size)
{
  static const struct
  {
    int bit;
    const char *name;
  } entries[] =
  {
    { BOOKKEEPING_FAILED_CMDB_PASS,      "cmdb.pass" },
    { BOOKKEEPING_FAILED_ADDVOLDB_CONF,  "the auto-job addvoldb config file" },
    { BOOKKEEPING_FAILED_BACKUPDB_CONF,  "the auto-job backupdb config file" },
    { BOOKKEEPING_FAILED_HISTORY_CONF,   "the auto-job history config file" },
    { BOOKKEEPING_FAILED_EXECQUERY_CONF, "the auto-job execquery config file" }
  };
  size_t i;
  int wrote_any = 0;

  if (buf_size == 0)
    {
      return;
    }

  buf[0] = '\0';
  for (i = 0; i < sizeof (entries) / sizeof (entries[0]); i++)
    {
      if (! (failed_mask & entries[i].bit))
	{
	  continue;
	}
      snprintf (buf + strlen (buf), buf_size - strlen (buf),
		"%s%s", wrote_any ? ", " : "", entries[i].name);
      wrote_any = 1;
    }
}

int
tsDeleteDB (nvplist *req, nvplist *res, char *_dbmt_error)
{
  T_DBMT_USER dbmt_user;
  int retval = ERR_NO_ERROR;
  int bookkeeping_failed_mask = 0;
  char *dbname = NULL, *delbackup;
  char cubrid_err_file[PATH_MAX];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[6];
  int argc = 0;

  /*dbvol path & db log path. */
  char dbvolpath[PATH_MAX];
  char dblogpath[PATH_MAX];

  cubrid_err_file[0] = '\0';

  if ((dbname = nv_get_val (req, "_DBNAME")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "database name");
      return ERR_PARAM_MISSING;
    }

  if (_isRegisteredDB (dbname) == 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", dbname);
      return ERR_DB_NONEXISTANT;
    }

  delbackup = nv_get_val (req, "delbackup");

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_DELETEDB;
  if (uStringEqual (delbackup, "y"))
    {
      argv[argc++] = "--" DELETE_DELETE_BACKUP_L;
    }
  argv[argc++] = dbname;
  argv[argc++] = NULL;

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "deletedb_err", TS_DELETEDB, PATH_MAX);

  /*get dbvolpath and dblogpath. */
  get_dbvoldir (dbvolpath, sizeof (dbvolpath), dbname, cubrid_err_file);
  get_dblogdir (dblogpath, sizeof (dblogpath), dbname, cubrid_err_file);

  retval = run_child_env (argv, RUN_FOREGROUND, NULL, NULL, cubrid_err_file, NULL);    /* deletedb */

  if (read_error_file (cubrid_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      if (access (cubrid_err_file, F_OK) == 0)
	{
	  unlink (cubrid_err_file);
	}
      return ERR_WITH_MSG;
    }
  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  if (retval < 0)
    {
      strcpy (_dbmt_error, argv[0]);
      return ERR_SYSTEM_CALL;
    }

  /*
   * NOTE: each of these four auto_conf_*_delete () calls is a thin macro
   * around auto_conf_delete () (see cm_config.h), and auto_conf_delete ()
   * takes its own bounded-retry file_resource_guard lock internally.
   */
  if (auto_conf_addvol_delete (FID_AUTO_ADDVOLDB_CONF, dbname) < 0)
    {
      bookkeeping_failed_mask |= BOOKKEEPING_FAILED_ADDVOLDB_CONF;
    }
  if (auto_conf_backup_delete (FID_AUTO_BACKUPDB_CONF, dbname) < 0)
    {
      bookkeeping_failed_mask |= BOOKKEEPING_FAILED_BACKUPDB_CONF;
    }
  if (auto_conf_history_delete (FID_AUTO_HISTORY_CONF, dbname) < 0)
    {
      bookkeeping_failed_mask |= BOOKKEEPING_FAILED_HISTORY_CONF;
    }
  if (auto_conf_execquery_delete (FID_AUTO_EXECQUERY_CONF, dbname) < 0)
    {
      bookkeeping_failed_mask |= BOOKKEEPING_FAILED_EXECQUERY_CONF;
    }

  {
    file_resource_guard guard (*cm_cmdb_pass_mutex (), FID_LOCK_DBMT_PASS);

    if (guard.ok () && dbmt_user_read_locked (&dbmt_user, _dbmt_error) == ERR_NO_ERROR)
      {
	dbmt_user_db_delete (&dbmt_user, dbname);
	if (dbmt_user_write_auth_locked (&dbmt_user, _dbmt_error) != ERR_NO_ERROR)
	  {
	    bookkeeping_failed_mask |= BOOKKEEPING_FAILED_CMDB_PASS;
	  }
	dbmt_user_free (&dbmt_user);
      }
    else
      {
	bookkeeping_failed_mask |= BOOKKEEPING_FAILED_CMDB_PASS;
      }
  }

  /* The following delete sequence can delete folder hierarchy like :
  * <database log folder>/<database vol folder>
  * and <database vol folder>/<database log folder>.
  */
  rmdir (dbvolpath);
  rmdir (dblogpath);
  rmdir (dbvolpath);

  if (bookkeeping_failed_mask)
    {
      char failed_files[BOOKKEEPING_FAILED_LIST_BUF_SIZE];

      /*
       * Warning: the deletedb already happened, but may still need manual cleanup
       */
      bookkeeping_failed_files_list (bookkeeping_failed_mask, failed_files, sizeof (failed_files));
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"WARNING: "
		"database '%s' was deleted, but the following bookkeeping "
		"file(s) could not be updated (lock timeout, file I/O "
		"error, or an internal update error): %s; manual check "
		"recommended; see the CMS error log for details",
		dbname, failed_files);
      nv_update_val (res, "note", _dbmt_error);
      ut_error_log (req, _dbmt_error);
      return ERR_NO_ERROR;
    }
  return ERR_NO_ERROR;
}

int
tsRenameDB (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname = NULL;
  char *newdbname = NULL;
  char *exvolpath = NULL;
  char *advanced = NULL;
  char *forcedel = NULL;
  char task_name[TASKNAME_LEN];

  const char *argv[10];

  int argc = 0;
  int retval = 0;
  int bookkeeping_failed_mask = 0;
  T_DB_SERVICE_MODE db_mode;
  T_DBMT_USER dbmt_user;

  char cmd_name[CUBRID_CMD_NAME_LEN];
  char tmpfile[PATH_MAX];
  bool vol_file_does_not_exist = false;
  char err_buf[DBMT_ERROR_MSG_SIZE];

  cmd_name[0] = '\0';
  tmpfile[0] = '\0';
  task_name[0] = '\0';
  err_buf[0] = '\0';

  if ((dbname = nv_get_val (req, "_DBNAME")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbname");
      return ERR_PARAM_MISSING;
    }
  if ((newdbname = nv_get_val (req, "rename")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "rename");
      return ERR_PARAM_MISSING;
    }
  if ((exvolpath = nv_get_val (req, "exvolpath")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "exvolpath");
      return ERR_PARAM_MISSING;
    }
  if ((advanced = nv_get_val (req, "advanced")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "advanced");
      return ERR_PARAM_MISSING;
    }
  if ((forcedel = nv_get_val (req, "forcedel")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "forcedel");
      return ERR_PARAM_MISSING;
    }

  db_mode = cms_database_mode (dbname, NULL);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }
  else if (db_mode == DB_SERVICE_MODE_CS)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_DB_ACTIVE;
    }

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_RENAMEDB;

  if (uStringEqual (advanced, "on"))
    {
      FILE *outfile;
      int i, flag = 0, line = 0;
      char *n, *v;
#if defined(WINDOWS)
      char n_buf[1024], v_buf[1024];
#endif
      char *p;

      gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task", TS_RENAMEDB, PATH_MAX);
      if ((outfile = fopen (tmpfile, "w")) == NULL)
	{
	  return ERR_TMPFILE_OPEN_FAIL;
	}
      for (i = 0; i < req->nvplist_leng; i++)
	{
	  nv_lookup (req, i, &n, &v);
	  if (n == NULL)
	    {
	      fclose (outfile);
	      unlink (tmpfile);
	      if (v != NULL)
		{
		  strcpy (_dbmt_error, v);
		  return ERR_DIR_CREATE_FAIL;
		}
	      else
		{
		  strcpy (_dbmt_error, "Lost all parameters.");
		  return ERR_WITH_MSG;
		}
	    }

	  if (!strcmp (n, "open") && !strcmp (v, "volume"))
	    {
	      flag = 1;
	    }
	  else if (!strcmp (n, "close") && !strcmp (v, "volume"))
	    {
	      flag = 0;
	      break;
	    }
	  else if (flag == 1)
	    {
	      if (v == NULL)
		{
		  fclose (outfile);
		  unlink (tmpfile);
		  strcpy (_dbmt_error, "invalid volume parameters");
		  return ERR_WITH_MSG;
		}
#if defined(WINDOWS)
	      replace_colon (n);
	      replace_colon (v);
#endif
	      /*
	       * The new path of a volume of this database. renamedb works on an
	       * existing database, so its registered directories count (dbname):
	       * a volume may stay where it is, even outside allowed_db_dirs.
	       */
	      if (!is_authorized_db_path (v, dbname, _dbmt_error))
		{
		  fclose (outfile);
		  unlink (tmpfile);
		  return ERR_WITH_MSG;
		}
	      p = strrchr (v, '/');
	      if (p)
		{
		  *p = '\0';
		}
	      /* the directory created below, checked as well */
	      if (!is_authorized_db_path (v, dbname, _dbmt_error))
		{
		  fclose (outfile);
		  unlink (tmpfile);
		  return ERR_WITH_MSG;
		}
	      if (uCreateDir (v) != ERR_NO_ERROR)
		{
		  fclose (outfile);
		  strcpy (_dbmt_error, v);
		  return ERR_DIR_CREATE_FAIL;
		}
	      if (p)
		{
		  *p = '/';
		}
#if defined(WINDOWS)
	      n = nt_style_path (n, n_buf);
	      v = nt_style_path (v, v_buf);
#endif
	      if (access (n, F_OK) != 0)
		{
		  if (vol_file_does_not_exist)
		    {
		      int len = strlen (err_buf);
		      snprintf (err_buf + len, DBMT_ERROR_MSG_SIZE - len, ", %s", n);
		    }
		  else
		    {
		      snprintf (err_buf, DBMT_ERROR_MSG_SIZE, "volume files does not exist: %s", n);
		      vol_file_does_not_exist = true;
		    }
		  continue;
		}
	      fprintf (outfile, "%d %s %s\n", line++, n, v);

	    }            /* close "else if (flag == 1)" */
	}            /* close "for" loop */
      fclose (outfile);

      if (vol_file_does_not_exist)
	{
	  unlink (tmpfile);
	  DBMT_ERR_MSG_SET (_dbmt_error, err_buf);
	  return ERR_WITH_MSG;
	}

      argv[argc++] = "--" RENAME_CONTROL_FILE_L;
      argv[argc++] = tmpfile;
    }                /* close "if (adv_flag != NULL)" */
  else if (exvolpath != NULL && !uStringEqual (exvolpath, "none"))
    {
      /* where the extended volumes of this database move to; as above */
      if (!is_authorized_db_path (exvolpath, dbname, _dbmt_error))
	{
	  return ERR_WITH_MSG;
	}
      if (uCreateDir (exvolpath) != ERR_NO_ERROR)
	{
	  strcpy (_dbmt_error, exvolpath);
	  return ERR_DIR_CREATE_FAIL;
	}
      argv[argc++] = "--" RENAME_EXTENTED_VOLUME_PATH_L;
      argv[argc++] = exvolpath;
    }

  if (uStringEqual (forcedel, "y"))
    {
      argv[argc++] = "--" RENAME_DELETE_BACKUP_L;
    }

  argv[argc++] = dbname;
  argv[argc++] = newdbname;
  argv[argc++] = NULL;

  strncpy (task_name, "renamedb", TASKNAME_LEN);
  retval = run_child_with_msg (argv, 1, task_name, NULL, _dbmt_error);

  if (tmpfile[0] != '\0')
    {
      unlink (tmpfile);
    }

  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }

  if (auto_conf_addvol_rename (FID_AUTO_ADDVOLDB_CONF, dbname, newdbname) < 0)
    {
      bookkeeping_failed_mask |= BOOKKEEPING_FAILED_ADDVOLDB_CONF;
    }
  if (auto_conf_backup_rename (FID_AUTO_BACKUPDB_CONF, dbname, newdbname) < 0)
    {
      bookkeeping_failed_mask |= BOOKKEEPING_FAILED_BACKUPDB_CONF;
    }
  if (auto_conf_history_rename (FID_AUTO_HISTORY_CONF, dbname, newdbname) < 0)
    {
      bookkeeping_failed_mask |= BOOKKEEPING_FAILED_HISTORY_CONF;
    }
  if (auto_conf_execquery_rename (FID_AUTO_EXECQUERY_CONF, dbname, newdbname) < 0)
    {
      bookkeeping_failed_mask |= BOOKKEEPING_FAILED_EXECQUERY_CONF;
    }

  {
    file_resource_guard guard (*cm_cmdb_pass_mutex (), FID_LOCK_DBMT_PASS);

    if (guard.ok () && dbmt_user_read_locked (&dbmt_user, _dbmt_error) == ERR_NO_ERROR)
      {
	int i, j;
	for (i = 0; i < dbmt_user.num_dbmt_user; i++)
	  {
	    for (j = 0; j < dbmt_user.user_info[i].num_dbinfo; j++)
	      {
		if (strcmp (dbmt_user.user_info[i].dbinfo[j].dbname, dbname) == 0)
		  {
		    strcpy (dbmt_user.user_info[i].dbinfo[j].dbname, newdbname);
		  }
	      }
	  }
	if (dbmt_user_write_auth_locked (&dbmt_user, _dbmt_error) != ERR_NO_ERROR)
	  {
	    bookkeeping_failed_mask |= BOOKKEEPING_FAILED_CMDB_PASS;
	  }
	dbmt_user_free (&dbmt_user);
      }
    else
      {
	bookkeeping_failed_mask |= BOOKKEEPING_FAILED_CMDB_PASS;
      }
  }

  if (bookkeeping_failed_mask)
    {
      char failed_files[BOOKKEEPING_FAILED_LIST_BUF_SIZE];

      /*
       * Warning: the renamedb already happened, but may still need manual cleanup
       * see the API-level decision recorded in docs/api/renamedb.md.
       */
      bookkeeping_failed_files_list (bookkeeping_failed_mask, failed_files, sizeof (failed_files));
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"WARNING: "
		"database '%s' was renamed to '%s', but the following "
		"bookkeeping file(s) could not be updated (lock timeout, "
		"file I/O error, or an internal update error): %s; stale "
		"entries still referencing the old name '%s' may remain "
		"and should be checked and cleaned up manually; see the CMS "
		"error log for details",
		dbname, newdbname, failed_files, dbname);
      nv_update_val (res, "note", _dbmt_error);
      ut_error_log (req, _dbmt_error);
      return ERR_NO_ERROR;
    }
  return ERR_NO_ERROR;
}

int
tsStartDB (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname;
  char err_buf[ERR_MSG_SIZE];
  T_DB_SERVICE_MODE db_mode;
  int retval;

  if ((dbname = nv_get_val (req, "_DBNAME")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "database name");
      return ERR_PARAM_MISSING;
    }

  db_mode = cms_database_mode (dbname, NULL);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }
  if (db_mode == DB_SERVICE_MODE_CS)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "database is already running: %s", dbname);
      return ERR_WITH_MSG;
    }

  retval = cmd_start_server (dbname, err_buf, sizeof (err_buf));
  if (retval < 0)
    {
      DBMT_ERR_MSG_SET (_dbmt_error, err_buf);
      return ERR_WITH_MSG;
    }
  else if (retval == 1)
    {
      DBMT_ERR_MSG_SET (_dbmt_error, err_buf);
    }

  /* recount active db num and write to file */
  uWriteDBnfo ();

  return retval == 0 ? ERR_NO_ERROR : ERR_WARNING;
}

int
tsStopDB (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname;
  T_DB_SERVICE_MODE db_mode;

  if ((dbname = nv_get_val (req, "_DBNAME")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "database name");
      return ERR_PARAM_MISSING;
    }

  db_mode = cms_database_mode (dbname, NULL);
  if (db_mode != DB_SERVICE_MODE_CS)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_DB_INACTIVE;
    }

  if (cmd_stop_server (dbname, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      return ERR_WITH_MSG;
    }

  /* recount active db num and write to file */
  uWriteDBnfo ();

  return ERR_NO_ERROR;
}

int
tsDbspaceInfo (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname = NULL;
  int retval = ERR_NO_ERROR;
  const char *err_message;
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  int ha_mode = 0;
  T_CUBRID_MODE cubrid_mode;
  GeneralSpacedbResult *cmd_res;
  T_DB_SERVICE_MODE db_mode;

  /* get dbname */
  if ((dbname = nv_get_val (req, "_DBNAME")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "database name");
      return ERR_PARAM_MISSING;
    }

  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }

  nv_add_nvp (res, "dbname", dbname);
  nv_add_nvp (res, "pagesize", "-1");
  nv_add_nvp (res, "logpagesize", "-1");

  cubrid_mode =
	  (db_mode == DB_SERVICE_MODE_NONE) ? CUBRID_MODE_SA : CUBRID_MODE_CS;

  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname, sizeof (dbname_at_hostname));
      cmd_res = cmd_spacedb (dbname_at_hostname, cubrid_mode);
    }
  else
    {
      cmd_res = cmd_spacedb (dbname, cubrid_mode);
    }

  if (cmd_res == NULL)
    {
      sprintf (_dbmt_error, "spacedb %s", dbname);
      retval = ERR_SYSTEM_CALL;
    }
  else if (cmd_res->has_error())
    {
      err_message = cmd_res->get_err_msg();
      strcpy (_dbmt_error, err_message);
      retval = ERR_WITH_MSG;
    }
  else
    {
      retval = _tsParseSpacedb (req, res, dbname, _dbmt_error, cmd_res);
    }

  delete cmd_res;
  return retval;
}

static int
nv_append_nvp (nvplist *dest, const nvplist *src)
{
  int i;

  if (dest == NULL || src == NULL)
    {
      return -1;
    }

  for (i = 0; i < src->nvplist_size; ++i)
    {
      if (src->nvpairs[i] == NULL
	  || dst_buffer (src->nvpairs[i]->name) == NULL)
	{
	  continue;
	}

      nv_add_nvp (dest, dst_buffer (src->nvpairs[i]->name),
		  dst_buffer (src->nvpairs[i]->value));
    }

  return 1;
}

int
ts_dbs_spaceInfo (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int i, sect, sect_len;
  char *tval;
  nvplist *cli_request;
  nvplist *cli_response;

  cli_request = nv_create (5, NULL, "\n", ":", "\n");
  cli_response = nv_create (5, NULL, "\n", ":", "\n");
  nv_add_nvp (cli_request, "_DBNAME", "");

  nv_locate (req, "dblist", &sect, &sect_len);
  if (sect >= 0)
    {
      for (i = 0; i < sect_len; ++i)
	{
	  nv_lookup (req, sect + i, NULL, &tval);
	  nv_update_val (cli_request, "_DBNAME", tval);
	  nv_add_nvp (res, "open", tval);
	  if (tsDbspaceInfo (cli_request, cli_response, _dbmt_error) == ERR_NO_ERROR)
	    {
	      nv_append_nvp (res, cli_response);
	    }
	  nv_reset_nvp (cli_response);
	  nv_add_nvp (res, "close", tval);
	}
    }
  nv_destroy (cli_request);
  nv_destroy (cli_response);
  return ERR_NO_ERROR;
}

int
tsRunAddvoldb (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname = NULL;
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  int ha_mode = 0;
  char *volpu = NULL;
  char *volpath = NULL;
  char *dbvolsize = NULL;
  char dbvolsize_t[512];
#if defined(WINDOWS)
  char volpath_buf[PATH_MAX];
#endif
  char *volname = NULL;
  char db_dir[PATH_MAX];
  T_DB_SERVICE_MODE db_mode;
  char err_file[PATH_MAX];
  int ret;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[15];
  int argc = 0;
  int free_space_mb;

  err_file[0] = '\0';

  if ((dbname = nv_get_val (req, "_DBNAME")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "database name");
      return ERR_PARAM_MISSING;
    }

  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }

  if ((volpu = nv_get_val (req, "purpose")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "purpose");
      return ERR_PARAM_MISSING;
    }

  volpath = nv_get_val (req, "path");
  volname = nv_get_val (req, "volname");

  if ((dbvolsize = nv_get_val (req, "size_need_mb")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "size_nee_mb");
      return ERR_PARAM_MISSING;
    }

  if (uRetrieveDBDirectory (dbname, db_dir) != ERR_NO_ERROR)
    {
      strcpy (_dbmt_error, dbname);
      return ERR_DBDIRNAME_NULL;
    }

  /* check permission of the directory */
  if (access (db_dir, W_OK | X_OK | R_OK) < 0)
    {
      sprintf (_dbmt_error, "%s", db_dir);
      return ERR_PERMISSION;
    }

  if (volpath == NULL)
    {
      volpath = db_dir;
    }

  /* a volume of an existing database: its registered directories count (dbname) */
  if (!is_authorized_db_path (volpath, dbname, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }
  if (volname != NULL && volname[0] != '\0')
    {
      char vol_full_path[PATH_MAX];

      /* the volume is created as volpath/volname: a "../" in volname must not leave volpath */
      if (!join_db_path (vol_full_path, sizeof (vol_full_path), volpath, volname, _dbmt_error)
	  || !is_authorized_db_path (vol_full_path, dbname, _dbmt_error))
	{
	  return ERR_WITH_MSG;
	}
    }

  if (access (volpath, F_OK) < 0)
    {
      if (uCreateDir (volpath) != ERR_NO_ERROR)
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", volpath);
	  return ERR_DIR_CREATE_FAIL;
	}
    }

  free_space_mb = ut_disk_free_space (volpath);
  if (free_space_mb < atoi (dbvolsize))
    {
      sprintf (_dbmt_error, "Not enough free space in disk.");
      return ERR_WITH_MSG;
    }

  /*
  * Get the dbvolsize, the format looks like: size_need_mb:2.047(MB)
  */
  snprintf (dbvolsize_t, sizeof (dbvolsize_t) - 1, "%lldB",
	    (long long) (atof (dbvolsize) * BYTES_IN_M));

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_ADDVOLDB;

  if (db_mode == DB_SERVICE_MODE_NONE)
    {
      argv[argc++] = "--" ADDVOL_SA_MODE_L;
    }

#if defined(WINDOWS)
  volpath = nt_style_path (volpath, volpath_buf);
#endif

  argv[argc++] = "--" ADDVOL_FILE_PATH_L;
  argv[argc++] = volpath;

  if (volname)
    {
      argv[argc++] = "--" ADDVOL_VOLUME_NAME_L;
      argv[argc++] = volname;
    }

  argv[argc++] = "--" ADDVOL_DB_VOLUMN_SIZE_L;
  argv[argc++] = dbvolsize_t;

  argv[argc++] = "--" ADDVOL_PURPOSE_L;
  argv[argc++] = volpu;

  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname, sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = dbname;
    }

  argv[argc++] = NULL;

  gen_tempfile_path (err_file, sco.dbmt_tmp_dir, "runaddvoldb_err_tmp", TS_ADDVOLDB, PATH_MAX);

  ret = run_child_env (argv, RUN_FOREGROUND, NULL, NULL, err_file, NULL);    /* addvoldb */
  if (read_error_file (err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      if (access (err_file, F_OK) == 0)
	{
	  unlink (err_file);
	}
      return ERR_WITH_MSG;
    }

  if (access (err_file, F_OK) == 0)
    {
      unlink (err_file);
    }
  if (ret < 0)
    {
      sprintf (_dbmt_error, "%s", argv[0]);
      return ERR_SYSTEM_CALL;
    }

  nv_add_nvp (res, "dbname", dbname);
  nv_add_nvp (res, "purpose", volpu);

  return ERR_NO_ERROR;
}

int
ts_copydb (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *srcdbname = NULL;
  char *destdbname = NULL;
  char *logpath = NULL;
  char *destdbpath = NULL;
  char *exvolpath = NULL;
  int move_flag = 0;
  int overwrite_flag = 0;
  int adv_flag = 0;
  char tmpfile[PATH_MAX], cmd_name[CUBRID_CMD_NAME_LEN],
       lob_base_path[PATH_MAX];
  char src_conf_file[COMPOSED_PATH_MAX], dest_conf_file[COMPOSED_PATH_MAX];
  char conf_dir[PATH_MAX];
  int i = -1;
  int retval = -1;
  int exit_status = 0;
  CANCEL_CHILD_RESULT run_result;
  int cmdb_pass_sync_failed = 0;
  bool src_delete_failed = false;
  char src_delete_error[DBMT_ERROR_MSG_SIZE];
  char cubrid_err_file[PATH_MAX];
  T_DBMT_USER dbmt_user;
  T_DB_SERVICE_MODE db_mode;
  const char *argv[15];
  int argc = 0;

  /* init var */
  tmpfile[0] = '\0';
  cmd_name[0] = '\0';
  lob_base_path[0] = '\0';
  src_conf_file[0] = '\0';
  dest_conf_file[0] = '\0';
  conf_dir[0] = '\0';
  cubrid_err_file[0] = '\0';
  src_delete_error[0] = '\0';

  if ((srcdbname = nv_get_val (req, "srcdbname")) == NULL)
    {
      strcpy (_dbmt_error, "source database name");
      return ERR_PARAM_MISSING;
    }
  if ((destdbname = nv_get_val (req, "destdbname")) == NULL)
    {
      strcpy (_dbmt_error, "destination database name");
      return ERR_PARAM_MISSING;
    }

  adv_flag = uStringEqual (nv_get_val (req, "advanced"), "on") ? 1 : 0;
  overwrite_flag = uStringEqual (nv_get_val (req, "overwrite"), "y") ? 1 : 0;
  move_flag = uStringEqual (nv_get_val (req, "move"), "y") ? 1 : 0;

  if ((logpath = nv_get_val (req, "logpath")) == NULL)
    {
      strcpy (_dbmt_error, "log path");
      return ERR_PARAM_MISSING;
    }
  if ((destdbpath = nv_get_val (req, "destdbpath")) == NULL && adv_flag == 0)
    {
      strcpy (_dbmt_error, "database directory path");
      return ERR_PARAM_MISSING;
    }
  if ((exvolpath = nv_get_val (req, "exvolpath")) == NULL && adv_flag == 0)
    {
      strcpy (_dbmt_error, "extended volume path");
      return ERR_PARAM_MISSING;
    }

  /*
   * The copy is a new database: its paths must be under allowed_db_dirs
   * (NULL dbname). destdbpath and exvolpath are used only without advanced;
   * with it, each volume path is checked below.
   */
  if (!is_authorized_db_path (logpath, NULL, _dbmt_error)
      || (adv_flag == 0 && !is_authorized_db_path (destdbpath, NULL, _dbmt_error))
      || (adv_flag == 0 && !is_authorized_db_path (exvolpath, NULL, _dbmt_error)))
    {
      return ERR_WITH_MSG;
    }

  db_mode = cms_database_mode (srcdbname, NULL);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", srcdbname);
      return ERR_STANDALONE_MODE;
    }
  else if (db_mode == DB_SERVICE_MODE_CS)
    {
      sprintf (_dbmt_error, "%s", srcdbname);
      return ERR_DB_ACTIVE;
    }

  /* create command */
  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_COPYDB;
  argv[argc++] = "--" COPY_LOG_PATH_L;
  argv[argc++] = logpath;

  if (adv_flag)
    {
      FILE *outfile;
      int flag = 0, line = 0;
      char *n, *v;
#if defined(WINDOWS)
      char n_buf[1024], v_buf[1024];
#endif
      char *p;

      gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task", TS_COPYDB, PATH_MAX);
      if ((outfile = fopen (tmpfile, "w")) == NULL)
	{
	  return ERR_TMPFILE_OPEN_FAIL;
	}
      for (i = 0; i < req->nvplist_leng; i++)
	{
	  nv_lookup (req, i, &n, &v);
	  if (n == NULL || v == NULL)
	    {
	      fclose (outfile);
	      if (v != NULL)
		{
		  strcpy (_dbmt_error, v);
		}
	      return ERR_DIR_CREATE_FAIL;
	    }

	  if (!strcmp (n, "open") && !strcmp (v, "volume"))
	    {
	      flag = 1;
	    }
	  else if (!strcmp (n, "close") && !strcmp (v, "volume"))
	    {
	      flag = 0;
	    }
	  else if (flag == 1)
	    {
#if defined(WINDOWS)
	      replace_colon (n);
	      replace_colon (v);
#endif
	      /* the path of a volume of the new database */
	      if (!is_authorized_db_path (v, NULL, _dbmt_error))
		{
		  fclose (outfile);
		  unlink (tmpfile);
		  return ERR_WITH_MSG;
		}
	      p = strrchr (v, '/');
	      if (p)
		{
		  *p = '\0';
		}
	      /* the directory whose lob subdirectory is created below, checked as well */
	      if (!is_authorized_db_path (v, NULL, _dbmt_error))
		{
		  fclose (outfile);
		  unlink (tmpfile);
		  return ERR_WITH_MSG;
		}
	      snprintf (lob_base_path, PATH_MAX - 1, "%s/lob", v);
	      if (uCreateDir (lob_base_path) != ERR_NO_ERROR)
		{
		  fclose (outfile);
		  strcpy (_dbmt_error, lob_base_path);
		  return ERR_DIR_CREATE_FAIL;
		}
	      if (p)
		{
		  *p = '/';
		}
#if defined(WINDOWS)
	      n = nt_style_path (n, n_buf);
	      v = nt_style_path (v, v_buf);
#endif
	      fprintf (outfile, "%d %s %s\n", line++, n, v);
	    }
	}
      fclose (outfile);
      argv[argc++] = "--" COPY_CONTROL_FILE_L;
      argv[argc++] = tmpfile;
    }
  else
    {
      /* adv_flag == 0 */
      snprintf (lob_base_path, PATH_MAX - 1, "%s/lob", destdbpath);
      if (uCreateDir (lob_base_path) != ERR_NO_ERROR)
	{
	  strcpy (_dbmt_error, lob_base_path);
	  return ERR_DIR_CREATE_FAIL;
	}
      if (uCreateDir (exvolpath) != ERR_NO_ERROR)
	{
	  strcpy (_dbmt_error, exvolpath);
	  return ERR_DIR_CREATE_FAIL;
	}
      argv[argc++] = "--" COPY_FILE_PATH_L;
      argv[argc++] = destdbpath;
      argv[argc++] = "--" COPY_EXTENTED_VOLUME_PATH_L;
      argv[argc++] = exvolpath;
    }
  if (overwrite_flag)
    {
      argv[argc++] = "--" COPY_REPLACE_L;
    }
  argv[argc++] = "-" COPY_LOB_BASE_PATH_S;
  argv[argc++] = lob_base_path;
  argv[argc++] = srcdbname;
  argv[argc++] = destdbname;
  argv[argc++] = NULL;

  if (uCreateDir (logpath) != ERR_NO_ERROR)
    {
      strcpy (_dbmt_error, logpath);
      return ERR_DIR_CREATE_FAIL;
    }

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "copydb_err_tmp", TS_COPYDB, PATH_MAX);

  run_result = run_cancellable_task (argv, NULL, NULL, cubrid_err_file, &exit_status);    /* copydb */
  if (adv_flag)
    {
      unlink (tmpfile);
    }
  if (read_error_file (cubrid_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      if (access (cubrid_err_file, F_OK) == 0)
	{
	  unlink (cubrid_err_file);
	}
      return ERR_WITH_MSG;
    }
  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  if (run_result != CANCEL_CHILD_EXITED)
    {
      strcpy (_dbmt_error, argv[0]);
      return ERR_SYSTEM_CALL;
    }
  /* a copy that failed without a message must not go on to delete the source */
  if (!ut_child_exited_ok (exit_status))
    {
      set_child_exit_error (UTIL_OPTION_COPYDB, exit_status, _dbmt_error);
      return ERR_WITH_MSG;
    }

  /* copy config file */
  if (uRetrieveDBDirectory (srcdbname, conf_dir) != ERR_NO_ERROR)
    {
      strcpy (_dbmt_error, srcdbname);
      return ERR_DBDIRNAME_NULL;
    }
  snprintf (src_conf_file, sizeof (src_conf_file), "%s/%s", conf_dir, CUBRID_CUBRID_CONF);

  if (uRetrieveDBDirectory (destdbname, conf_dir) != ERR_NO_ERROR)
    {
      strcpy (_dbmt_error, destdbname);
      return ERR_DBDIRNAME_NULL;
    }
  snprintf (dest_conf_file, sizeof (dest_conf_file), "%s/%s", conf_dir, CUBRID_CUBRID_CONF);

  /*
   * Doesn't copy if src and desc is same. As before, a failed copy of
   * cubrid.conf does not fail copydb, whose database is already copied; an
   * executable cubrid.conf in the destination is not overwritten either
   * (see ut_copy_file ()), and that is logged.
   */
  if (strcmp (src_conf_file, dest_conf_file) != 0)
    {
      char copy_error[DBMT_ERROR_MSG_SIZE];

      if (ut_copy_file (src_conf_file, dest_conf_file, copy_error, sizeof (copy_error)) == CONTENT_WRITE_EXECUTABLE)
	{
	  ut_error_log (req, copy_error);
	}
    }

  /* if move, delete exist database */
  if (move_flag)
    {
      char cmd_name[CUBRID_CMD_NAME_LEN];
      const char *argv[5];

      cubrid_cmd_name (cmd_name);
      argv[0] = cmd_name;
      argv[1] = UTIL_OPTION_DELETEDB;
      argv[2] = srcdbname;
      argv[3] = NULL;

      gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "copydb_del_err_tmp", TS_COPYDB, PATH_MAX);
      /* not run_cancellable_task (): the deletion of the source must not be cancelled */
      retval = run_child_env (argv, RUN_FOREGROUND, NULL, NULL, cubrid_err_file, &exit_status);    /* deletedb */

      /*
       * The copy is complete, so cmdb.pass is still updated for it below. The
       * source keeps its cmdb.pass entry, so that it can be deleted again.
       */
      if (retval < 0)
	{
	  src_delete_failed = true;
	  snprintf (src_delete_error, sizeof (src_delete_error), "%s", argv[0]);
	}
      else if (!ut_child_exited_ok (exit_status))
	{
	  src_delete_failed = true;
	  if (read_error_file (cubrid_err_file, src_delete_error, sizeof (src_delete_error)) == 0)
	    {
	      set_child_exit_error (UTIL_OPTION_DELETEDB, exit_status, src_delete_error);
	    }
	}
      unlink (cubrid_err_file);
    }

  /* cmdb.pass update after delete */
  {
    file_resource_guard guard (*cm_cmdb_pass_mutex (), FID_LOCK_DBMT_PASS);

    if (!guard.ok () || dbmt_user_read_locked (&dbmt_user, _dbmt_error) != ERR_NO_ERROR)
      {
	cmdb_pass_sync_failed = 1;
	goto copydb_finale;
      }

    dbmt_user_db_delete (&dbmt_user, destdbname);
    for (i = 0; i < dbmt_user.num_dbmt_user; i++)
      {
	int dbinfo_idx;
	T_DBMT_USER_DBINFO tmp_info;

	dbinfo_idx = dbmt_user_search (& (dbmt_user.user_info[i]), srcdbname);
	if (dbinfo_idx < 0)
	  {
	    continue;
	  }
	tmp_info = dbmt_user.user_info[i].dbinfo[dbinfo_idx];
	strcpy (tmp_info.dbname, destdbname);
	if (dbmt_user_add_dbinfo (& (dbmt_user.user_info[i]), &tmp_info) != ERR_NO_ERROR)
	  {
	    dbmt_user_free (&dbmt_user);
	    cmdb_pass_sync_failed = 1;
	    goto copydb_finale;
	  }
      }
    if (move_flag && !src_delete_failed)
      {
	dbmt_user_db_delete (&dbmt_user, srcdbname);
      }
    if (dbmt_user_write_auth_locked (&dbmt_user, _dbmt_error) != ERR_NO_ERROR)
      {
	cmdb_pass_sync_failed = 1;
      }
    dbmt_user_free (&dbmt_user);
  }

copydb_finale:
  if (src_delete_failed)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"database '%s' was copied to '%s', but the source database could not be deleted%s: %s",
		srcdbname, destdbname, cmdb_pass_sync_failed ? ", and cmdb.pass could not be updated" : "",
		src_delete_error);
      ut_error_log (req, _dbmt_error);
      return ERR_WITH_MSG;
    }
  if (cmdb_pass_sync_failed)
    {
      /*
       * Warning: the copy already happened, but may still need manual cleanup
       */
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"WARNING: "
		"database '%s' was copied to '%s', but cmdb.pass could "
		"not be updated with the new database's dbinfo (lock "
		"timeout, read failure, or an internal update error); "
		"the copy itself succeeded, but '%s' may not be "
		"manageable through CMS until cmdb.pass is corrected "
		"manually%s; see the CMS error log for details",
		srcdbname, destdbname, destdbname,
		move_flag ? " (note: 'move' was requested, so the source "
		"database's cmdb.pass entry may also still "
		"be present and need manual cleanup)" : "");
      nv_update_val (res, "note", _dbmt_error);
      ut_error_log (req, _dbmt_error);
      return ERR_NO_ERROR;
    }
  return ERR_NO_ERROR;
}

int
ts_plandump (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname = NULL;
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  int ha_mode = 0;
  T_DB_SERVICE_MODE db_mode;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  char *plandrop = NULL;
  const char *argv[10];
  int argc = 0;
  char cubrid_err_file[PATH_MAX];
  char tmpfilepath[PATH_MAX];
  int retval = ERR_NO_ERROR;

  cubrid_err_file[0] = '\0';

  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      strcpy (_dbmt_error, "database name");
      return ERR_PARAM_MISSING;
    }
  plandrop = nv_get_val (req, "plandrop");

  /*
   * Showing the plans is open to any logged-in user (AU_ANY in the task
   * table), but plandrop:"y" drops the plan cache of the database, which
   * changes its state: that needs the same authority as the other database
   * operations (DBC or DBO; ADMIN passes).
   */
  if (uStringEqual (plandrop, "y")
      && !dbmt_user_has_auth (nv_get_val (req, "_ID"), AU_DBC | AU_DBO))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s",
		"The user don't have authority to execute the task: plandump with plandrop "
		"(one of DBC, DBO is required)");
      return ERR_WITH_MSG;
    }

  /*
  * check the running mode of current database,
  * return error if it is DB_SERVICE_MODE_SA.
  */
  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_PLANDUMP;
  if (uStringEqual (plandrop, "y"))
    {
      argv[argc++] = "--" PLANDUMP_DROP_L;
    }

  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname,
			     sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = dbname;
    }

  argv[argc++] = NULL;

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "plandump_err_tmp", TS_PLANDUMP, PATH_MAX);

  /*
  * create a new tmp file to record the content
  * that returned by plandump.
  */
  gen_tempfile_path (tmpfilepath, sco.dbmt_tmp_dir, "DBMT_task", TS_PLANDUMP, PATH_MAX);

  if (run_child_env (argv, RUN_FOREGROUND, NULL, tmpfilepath, cubrid_err_file, NULL) < 0)    /* plandump */
    {
      strcpy (_dbmt_error, argv[0]);
      retval = ERR_SYSTEM_CALL;
      goto rm_tmpfile;
    }

  if (read_error_file (cubrid_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      retval = ERR_WITH_MSG;
      goto rm_tmpfile;
    }

  /* add file content to response line by line. */
  nv_add_nvp (res, "open", "log");
  if (file_to_nvpairs (tmpfilepath, res) < 0)
    {
      retval = ERR_TMPFILE_OPEN_FAIL;
    }
  nv_add_nvp (res, "close", "log");

rm_tmpfile:
  unlink (tmpfilepath);
  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  return retval;
}

int
ts_paramdump (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname = NULL;
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  int ha_mode = 0;
  char *bothclientserver = NULL;
  T_DB_SERVICE_MODE db_mode;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[10];
  int argc = 0;
  char cubrid_err_file[PATH_MAX];
  FILE *infile = NULL;
  char tmpfilepath[PATH_MAX];
  int retval = ERR_NO_ERROR;

  cubrid_err_file[0] = '\0';

  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      strcpy (_dbmt_error, "database name");
      return ERR_PARAM_MISSING;
    }

  /* add  both & SA & CS mode. */
  bothclientserver = nv_get_val (req, "both");

  /*
  * check the running mode of current database,
  * return error if it is DB_SERVICE_MODE_SA.
  */
  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_PARAMDUMP;
  if (db_mode == DB_SERVICE_MODE_NONE)
    {
      argv[argc++] = "--" PARAMDUMP_SA_MODE_L;
    }
  else
    {
      argv[argc++] = "--" PARAMDUMP_CS_MODE_L;
    }

  if (uStringEqual (bothclientserver, "y"))
    {
      argv[argc++] = "--" PARAMDUMP_BOTH_L;
    }

  if (CUBRID_VERS (cubrid_version_major,cubrid_version_minor) >= 1105)
    {
      argv[argc++] = "--" PLANDUMP_FOR_CM;
    }

  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname, sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = dbname;
    }

  argv[argc++] = NULL;

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "paramdump_err_tmp", TS_PARAMDUMP, PATH_MAX);

  /*
  * create a new tmp file to record the content
  * that returned by plandump.
  */
  gen_tempfile_path (tmpfilepath, sco.dbmt_tmp_dir, "DBMT_task", TS_PARAMDUMP, PATH_MAX);

  if (run_child_env (argv, RUN_FOREGROUND, NULL, tmpfilepath, cubrid_err_file, NULL) < 0)    /* paramdump */
    {
      strcpy (_dbmt_error, argv[0]);
      retval = ERR_SYSTEM_CALL;
      goto rm_tmpfile;
    }

  if (read_error_file (cubrid_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      retval = ERR_WITH_MSG;
      goto rm_tmpfile;
    }

  /* add dbname to response. */
  nv_add_nvp (res, "dbname", dbname);

  if ((infile = fopen (tmpfilepath, "r")) == NULL)
    {
      retval = ERR_TMPFILE_OPEN_FAIL;
      goto rm_tmpfile;
    }

  /* add file content to response line by line. */
  if (file_to_nvp_by_separator (infile, res, '=') < 0)
    {
      const char *tmperr = "Can't parse tmpfile of paramdump.";
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", tmperr);
      retval = ERR_WITH_MSG;
      fclose (infile);
      goto rm_tmpfile;
    }
  /* close tmp file. */
  fclose (infile);

rm_tmpfile:
  unlink (tmpfilepath);
  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  return retval;
}

int
ts_optimizedb (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname, *classname;
  T_DB_SERVICE_MODE db_mode;
  int ha_mode = 0;

  dbname = nv_get_val (req, "_DBNAME");
  if (dbname == NULL)
    {
      strcpy_limit (_dbmt_error, "database name", DBMT_ERROR_MSG_SIZE);
      return ERR_PARAM_MISSING;
    }

  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      strcpy_limit (_dbmt_error, dbname, DBMT_ERROR_MSG_SIZE);
      return ERR_STANDALONE_MODE;
    }

  classname = nv_get_val (req, "classname");

  if (db_mode == DB_SERVICE_MODE_NONE)
    {
      /*
       * server not running: run the `cubrid optimizedb` using run_child_env ()
       */
      return cmd_optimizedb_sa (dbname, classname, _dbmt_error);
    }

  return cm_ts_optimizedb (req, res, _dbmt_error); /* server already running (CS mode): call cm_common libs */
}

/*
 * has_invalid_class_name () - check the "class-names" values of req before
 *   they are written to the file handed to a utility, one class name per
 *   line. A name with a newline or any other control character would break
 *   the format of the file, so it is refused here.
 *
 *   An empty name is refused as well. json_to_nv () keeps an empty string
 *   as a value without a buffer, which nv_get_val () answers as NULL. When
 *   the first value of "class-names" is empty, the request would look as if
 *   it had no "class-names", and the whole database would be the target.
 *
 *   req (in)   : client request.
 *   _dbmt_error (out) : error message buffer, set when true is returned.
 *
 *   return : true if a value of "class-names" is empty or has a control
 *            character, false otherwise.
 */
static bool
has_invalid_class_name (nvplist *req, char *_dbmt_error)
{
  int i;
  char *name = NULL;
  char *value = NULL;
  const unsigned char *p;

  for (i = 0; i < req->nvplist_leng; i++)
    {
      nv_lookup (req, i, &name, &value);
      if (name == NULL || strcmp (name, "class-names") != 0)
	{
	  continue;
	}

      if (value == NULL || value[0] == '\0')
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "A class name in 'class-names' is empty");
	  return true;
	}

      for (p = (const unsigned char *) value; *p != '\0'; p++)
	{
	  if (*p < 0x20 || *p == 0x7f)
	    {
	      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
			"A class name in 'class-names' has a newline or a control character");
	      return true;
	    }
	}
    }

  return false;
}

/*
 * has_request_key () - check whether req has key, whatever its value.
 *   nv_get_val () cannot tell a key given with an empty value from a key
 *   not given: json_to_nv () keeps an empty string as a value without a
 *   buffer, which nv_get_val () answers as NULL.
 *
 *   req (in)   : client request.
 *   key (in)   : the key to look for.
 *
 *   return : true if req has key, false otherwise.
 */
static bool
has_request_key (nvplist *req, const char *key)
{
  int i;
  char *name = NULL;
  char *value = NULL;

  for (i = 0; i < req->nvplist_leng; i++)
    {
      nv_lookup (req, i, &name, &value);
      if (name != NULL && strcmp (name, key) == 0)
	{
	  return true;
	}
    }

  return false;
}

int
ts_checkdb (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  char task_name[TASKNAME_LEN];
  char class_names_file[PATH_MAX];
  const char *argv[9];
  T_DB_SERVICE_MODE db_mode;

  int ha_mode = 0;
  int argc = 0;
  int retval = 0;
  int class_file_err = ERR_NO_ERROR;
  const char *class_file = NULL;
  T_TARGET_CLASS_FILE target_class_file = TARGET_CLASS_FILE_NOT_GIVEN;

  char *dbname = NULL;
  char *repair_db = NULL;

  dbname_at_hostname[0] = '\0';
  cmd_name[0] = '\0';
  class_names_file[0] = '\0';

  if ((repair_db = nv_get_val (req, "repairdb")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "repairdb");
      return ERR_PARAM_MISSING;
    }

  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbname");
      return ERR_PARAM_MISSING;
    }
  if (_isRegisteredDB (dbname) == 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", dbname);
      return ERR_DB_NONEXISTANT;
    }

  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_CHECKDB;
  if (db_mode == DB_SERVICE_MODE_NONE)
    {
      argv[argc++] = "--" CHECK_SA_MODE_L;
    }
  else
    {
      argv[argc++] = "--" CHECK_CS_MODE_L;
    }

  if (uStringEqual (repair_db, "y"))
    {
      argv[argc++] = "--" CHECK_REPAIR_L;
    }

  /*
   * "input-class-file" is a file on the CMS host, handed to cubrid checkdb as
   * it is. cubrid checkdb prints what it cannot take as a class name, and the
   * response carries the output, so only a path the DB utility tasks may use
   * is taken: under allowed_db_dirs of cm.conf (default $CUBRID_DATABASES) or
   * a directory of the database. An empty value is refused rather than taken
   * as no "input-class-file".
   */
  if (has_request_key (req, "input-class-file"))
    {
      const char *input_class_file = nv_get_val (req, "input-class-file");

      if (input_class_file == NULL)
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "'input-class-file' is empty");
	  return ERR_WITH_MSG;
	}

      if (!is_authorized_db_path (input_class_file, dbname, _dbmt_error))
	{
	  return ERR_WITH_MSG;
	}
    }

  if (has_invalid_class_name (req, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  /* once the temporary file of "class-names" is created, it is removed at the end of this function */
  target_class_file = prepare_target_class_file (req, "checkdb_input_class", TS_CHECKDB,
		      class_names_file, sizeof (class_names_file),
		      &class_file, &class_file_err, _dbmt_error);
  if (target_class_file == TARGET_CLASS_FILE_FAILED || target_class_file == TARGET_CLASS_FILE_EMPTY)
    {
      /* "class-names" without any class name is refused, not taken as the whole database */
      return class_file_err;
    }

  if (class_file != NULL)
    {
      argv[argc++] = "-" CHECK_INPUT_FILE_S;
      argv[argc++] = class_file;
    }

  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname,
			     sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = dbname;
    }

  argv[argc++] = NULL;

  strncpy (task_name, "checkdb", TASKNAME_LEN);
  retval = run_child_with_msg (argv, 1, task_name, NULL, _dbmt_error);

  if (target_class_file == TARGET_CLASS_FILE_CREATED)
    {
      unlink (class_names_file);
    }

  return retval;
}

int
ts_statdump (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname;
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  int ha_mode = 0;
  T_CM_DB_EXEC_STAT exec_stat;
  T_CM_ERROR err_buf;
  int retval = -1;
  T_DB_SERVICE_MODE db_mode;

  memset (&exec_stat, 0, sizeof (T_CM_DB_EXEC_STAT));
  memset (&err_buf, 0, sizeof (T_CM_ERROR));

  /* check the parameters of input. */
  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      strcpy (_dbmt_error, "dbname");
      retval = ERR_PARAM_MISSING;
      goto statdump_finale;
    }

  /* check the database mode. */
  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      retval = ERR_STANDALONE_MODE;
      goto statdump_finale;
    }

  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname, sizeof (dbname_at_hostname));
      retval = cms_get_db_exec_stat (dbname_at_hostname, &exec_stat, &err_buf);
    }
  else
    {
      retval = cms_get_db_exec_stat (dbname, &exec_stat, &err_buf);
    }

  /* call cms_get_db_exec_stat to get stat infomation. */
  if (retval < 0)
    {
      /* return error with message if the operation is not success. */
      strcpy (_dbmt_error, err_buf.err_msg);
      retval = ERR_WITH_MSG;
      goto statdump_finale;
    }

  /* set res with parameter in exec_stat. */
  nv_add_nvp (res, "dbname", dbname);
  ts_add_nvp_time (res, "time", time (NULL), "%04d/%02d/%02d %02d:%02d:%02d", TIME_STR_FMT_DATE_TIME);

  /* Execution statistics for the file io */
  nv_add_nvp_int64 (res, "num_file_creates", exec_stat.file_num_creates);
  nv_add_nvp_int64 (res, "num_file_removes", exec_stat.file_num_removes);
  nv_add_nvp_int64 (res, "num_file_ioreads", exec_stat.file_num_ioreads);
  nv_add_nvp_int64 (res, "num_file_iowrites", exec_stat.file_num_iowrites);
  nv_add_nvp_int64 (res, "num_file_iosynches", exec_stat.file_num_iosynches);
  nv_add_nvp_int64 (res, "num_file_page_allocs", exec_stat.file_num_page_allocs);
  nv_add_nvp_int64 (res, "num_file_page_deallocs", exec_stat.file_num_page_deallocs);

  /* Execution statistics for the page buffer manager */
  nv_add_nvp_int64 (res, "num_data_page_fetches", exec_stat.pb_num_fetches);
  nv_add_nvp_int64 (res, "num_data_page_dirties", exec_stat.pb_num_dirties);
  nv_add_nvp_int64 (res, "num_data_page_ioreads", exec_stat.pb_num_ioreads);
  nv_add_nvp_int64 (res, "num_data_page_iowrites", exec_stat.pb_num_iowrites);

  /* Execution statistics for the log manager */
  nv_add_nvp_int64 (res, "num_log_page_ioreads", exec_stat.log_num_ioreads);
  nv_add_nvp_int64 (res, "num_log_page_iowrites", exec_stat.log_num_iowrites);
  nv_add_nvp_int64 (res, "num_log_append_records", exec_stat.log_num_appendrecs);
  nv_add_nvp_int64 (res, "num_log_archives", exec_stat.log_num_archives);
#if 0                //no use
  nv_add_nvp_int (res, "num_log_start_checkpoints", exec_stat.log_num_start_checkpoints);
  nv_add_nvp_int (res, "num_log_end_checkpoints", exec_stat.log_num_end_checkpoints);
#endif
  nv_add_nvp_int64 (res, "num_log_wals", exec_stat.log_num_wals);

  /* Execution statistics for the lock manager */
  nv_add_nvp_int64 (res, "num_page_locks_acquired", exec_stat.lk_num_acquired_on_pages);
  nv_add_nvp_int64 (res, "num_object_locks_acquired", exec_stat.lk_num_acquired_on_objects);
  nv_add_nvp_int64 (res, "num_page_locks_converted", exec_stat.lk_num_converted_on_pages);
  nv_add_nvp_int64 (res, "num_object_locks_converted", exec_stat.lk_num_converted_on_objects);
  nv_add_nvp_int64 (res, "num_page_locks_re_requested", exec_stat.lk_num_re_requested_on_pages);
  nv_add_nvp_int64 (res, "num_object_locks_re_requested", exec_stat.lk_num_re_requested_on_objects);
  nv_add_nvp_int64 (res, "num_page_locks_waits", exec_stat.lk_num_waited_on_pages);
  nv_add_nvp_int64 (res, "num_object_locks_waits", exec_stat.lk_num_waited_on_objects);

  /* Execution statistics for transactions */
  nv_add_nvp_int64 (res, "num_tran_commits", exec_stat.tran_num_commits);
  nv_add_nvp_int64 (res, "num_tran_rollbacks", exec_stat.tran_num_rollbacks);
  nv_add_nvp_int64 (res, "num_tran_savepoints", exec_stat.tran_num_savepoints);
  nv_add_nvp_int64 (res, "num_tran_start_topops", exec_stat.tran_num_start_topops);
  nv_add_nvp_int64 (res, "num_tran_end_topops", exec_stat.tran_num_end_topops);
  nv_add_nvp_int64 (res, "num_tran_interrupts", exec_stat.tran_num_interrupts);

  /* Execution statistics for the btree manager */
  nv_add_nvp_int64 (res, "num_btree_inserts", exec_stat.bt_num_inserts);
  nv_add_nvp_int64 (res, "num_btree_deletes", exec_stat.bt_num_deletes);
  nv_add_nvp_int64 (res, "num_btree_updates", exec_stat.bt_num_updates);
  nv_add_nvp_int64 (res, "num_btree_covered", exec_stat.bt_num_covered);
  nv_add_nvp_int64 (res, "num_btree_noncovered", exec_stat.bt_num_noncovered);
  nv_add_nvp_int64 (res, "num_btree_resumes", exec_stat.bt_num_resumes);
  nv_add_nvp_int64 (res, "num_btree_multirange_optimization", exec_stat.bt_num_multi_range_opt);
  nv_add_nvp_int64 (res, "num_btree_splits", exec_stat.bt_num_splits);
  nv_add_nvp_int64 (res, "num_btree_merges", exec_stat.bt_num_merges);
  nv_add_nvp_int64 (res, "num_btree_get_stats", exec_stat.bt_num_get_stats);

  /* Execution statistics for the query manager */
  nv_add_nvp_int64 (res, "num_query_selects", exec_stat.qm_num_selects);
  nv_add_nvp_int64 (res, "num_query_inserts", exec_stat.qm_num_inserts);
  nv_add_nvp_int64 (res, "num_query_deletes", exec_stat.qm_num_deletes);
  nv_add_nvp_int64 (res, "num_query_updates", exec_stat.qm_num_updates);
  nv_add_nvp_int64 (res, "num_query_sscans", exec_stat.qm_num_sscans);
  nv_add_nvp_int64 (res, "num_query_iscans", exec_stat.qm_num_iscans);
  nv_add_nvp_int64 (res, "num_query_lscans", exec_stat.qm_num_lscans);
  nv_add_nvp_int64 (res, "num_query_setscans", exec_stat.qm_num_setscans);
  nv_add_nvp_int64 (res, "num_query_methscans", exec_stat.qm_num_methscans);
  nv_add_nvp_int64 (res, "num_query_nljoins", exec_stat.qm_num_nljoins);
  nv_add_nvp_int64 (res, "num_query_mjoins", exec_stat.qm_num_mjoins);
  nv_add_nvp_int64 (res, "num_query_objfetches", exec_stat.qm_num_objfetches);
  nv_add_nvp_int64 (res, "num_query_holdable_cursors", exec_stat.qm_num_holdable_cursors);

  /* Execution statistics for external sort */
  nv_add_nvp_int64 (res, "num_sort_io_pages", exec_stat.sort_num_io_pages);
  nv_add_nvp_int64 (res, "num_sort_data_pages", exec_stat.sort_num_data_pages);

  /* Execution statistics for network communication */
  nv_add_nvp_int64 (res, "num_network_requests", exec_stat.net_num_requests);

  /* flush control stat */
  nv_add_nvp_int64 (res, "num_adaptive_flush_pages", exec_stat.fc_num_pages);
  nv_add_nvp_int64 (res, "num_adaptive_flush_log_pages", exec_stat.fc_num_log_pages);
  nv_add_nvp_int64 (res, "num_adaptive_flush_max_pages", exec_stat.fc_tokens);

  /* prior lsa info */
  nv_add_nvp_int64 (res, "num_prior_lsa_list_size", exec_stat.prior_lsa_list_size);
  nv_add_nvp_int64 (res, "num_prior_lsa_list_maxed", exec_stat.prior_lsa_list_maxed);
  nv_add_nvp_int64 (res, "num_prior_lsa_list_removed", exec_stat.prior_lsa_list_removed);

  /* best space info */
  nv_add_nvp_int64 (res, "num_heap_stats_bestspace_entries", exec_stat.hf_stats_bestspace_entries);
  nv_add_nvp_int64 (res, "num_heap_stats_bestspace_maxed", exec_stat.hf_stats_bestspace_maxed);

  /* HA replication delay */
  nv_add_nvp_int64 (res, "time_ha_replication_delay", exec_stat.ha_repl_delay);

  /* Execution statistics for Plan cache */
  nv_add_nvp_int64 (res, "num_plan_cache_add", exec_stat.pc_num_add);
  nv_add_nvp_int64 (res, "num_plan_cache_lookup", exec_stat.pc_num_lookup);
  nv_add_nvp_int64 (res, "num_plan_cache_hit", exec_stat.pc_num_hit);
  nv_add_nvp_int64 (res, "num_plan_cache_miss", exec_stat.pc_num_miss);
  nv_add_nvp_int64 (res, "num_plan_cache_full", exec_stat.pc_num_full);
  nv_add_nvp_int64 (res, "num_plan_cache_delete", exec_stat.pc_num_delete);
  nv_add_nvp_int64 (res, "num_plan_cache_invalid_xasl_id", exec_stat.pc_num_invalid_xasl_id);
  nv_add_nvp_int64 (res, "num_plan_cache_query_string_hash_entries", exec_stat.pc_num_query_string_hash_entries);
  nv_add_nvp_int64 (res, "num_plan_cache_xasl_id_hash_entries", exec_stat.pc_num_xasl_id_hash_entries);
  nv_add_nvp_int64 (res, "num_plan_cache_class_oid_hash_entries", exec_stat.pc_num_class_oid_hash_entries);

  /* Other statistics */
  nv_add_nvp_int64 (res, "data_page_buffer_hit_ratio", exec_stat.pb_hit_ratio);

  retval = ERR_NO_ERROR;

statdump_finale:
  return retval;
}

/*
 * create_input_class_file () - write the "class-names" values of req to
 *   filename, one class name per line, so the resulting file can be
 *   handed to a utility (checkdb, compactdb) the same way a user supplied
 *   "input-class-file" is.
 *
 *   A list cut short (no space left in dbmt_tmp_dir, a quota) would make
 *   the utility run on part of the classes and still succeed, so a failed
 *   write, including the one fclose () flushes, fails the whole file: it is
 *   removed and no utility is run.
 *
 *   req (in)   : client request.
 *   filename (in) : path of the temporary file to create.
 *   _dbmt_error (out) : error message buffer.
 *
 *   return : ERR_NO_ERROR on success, ERR_TMPFILE_OPEN_FAIL when the file
 *            cannot be created, ERR_WITH_MSG when it cannot be written,
 *            ERR_PARAM_MISSING when "class-names" has no class name. No
 *            file is left unless ERR_NO_ERROR is returned.
 */
static int
create_input_class_file (nvplist *req, const char *filename, char *_dbmt_error)
{
  int i;
  char *name = NULL;
  char *value = NULL;
  int class_cnt = 0;
  int write_errno = 0;
  FILE *fp;

  fp = fopen (filename, "w");
  if (fp == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", filename);
      return ERR_TMPFILE_OPEN_FAIL;
    }

  for (i = 0; i < req->nvplist_leng; i++)
    {
      nv_lookup (req, i, &name, &value);
      if ((name != NULL) && (strcmp (name, "class-names") == 0) && (value != NULL) && (value[0] != '\0'))
	{
	  if (fprintf (fp, "%s\n", value) < 0)
	    {
	      write_errno = errno;
	      break;
	    }
	  class_cnt++;
	}
    }

  if (write_errno == 0 && ferror (fp))
    {
      write_errno = (errno != 0) ? errno : EIO;
    }

  /* fclose () writes what is still buffered: a full disk is often found only here */
  if (fclose (fp) != 0 && write_errno == 0)
    {
      write_errno = errno;
    }

  if (write_errno != 0)
    {
      unlink (filename);
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "cannot write the class names to a temporary file: %s",
		strerror (write_errno));
      return ERR_WITH_MSG;
    }

  if (class_cnt == 0)
    {
      unlink (filename);
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "class-names");
      return ERR_PARAM_MISSING;
    }

  return ERR_NO_ERROR;
}

/*
 * prepare_target_class_file () - find the file that lists the target
 *   classes of a utility given by the "input-class-file" or the
 *   "class-names" key of req. "class-names" is written to a temporary
 *   file in dbmt_tmp_dir by create_input_class_file (). The two keys
 *   cannot be given together.
 *
 *   req (in)   : client request.
 *   tmp_prefix (in) : prefix of the temporary file for "class-names".
 *   task_code (in) : task code for the name of the temporary file.
 *   tmp_class_file (out) : path of the temporary file. it is set only when
 *                          TARGET_CLASS_FILE_CREATED is returned, and the
 *                          caller removes the file when the utility ends.
 *   tmp_class_file_size (in) : size of tmp_class_file.
 *   class_file (out) : the file to hand to the utility, set when
 *                      TARGET_CLASS_FILE_GIVEN or TARGET_CLASS_FILE_CREATED
 *                      is returned, otherwise NULL.
 *   err_code (out) : ERR_ code when TARGET_CLASS_FILE_FAILED or
 *                    TARGET_CLASS_FILE_EMPTY is returned, otherwise
 *                    ERR_NO_ERROR.
 *   _dbmt_error (out) : error message buffer.
 *
 *   return : TARGET_CLASS_FILE_NOT_GIVEN when neither key is given,
 *            TARGET_CLASS_FILE_GIVEN for "input-class-file",
 *            TARGET_CLASS_FILE_CREATED for "class-names",
 *            TARGET_CLASS_FILE_EMPTY when "class-names" has no class name
 *            (no file is left), TARGET_CLASS_FILE_FAILED on error (no file
 *            is left).
 */
static T_TARGET_CLASS_FILE
prepare_target_class_file (nvplist *req, const char *tmp_prefix, int task_code,
			   char *tmp_class_file, size_t tmp_class_file_size,
			   const char **class_file, int *err_code, char *_dbmt_error)
{
  const char *input_class_file = nv_get_val (req, "input-class-file");
  const char *class_names = nv_get_val (req, "class-names");
  int retval;

  *class_file = NULL;
  *err_code = ERR_NO_ERROR;
  tmp_class_file[0] = '\0';

  if (input_class_file != NULL && class_names != NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "Use only one of the two keys: 'input-class-file' or 'class-names'");
      *err_code = ERR_WITH_MSG;
      return TARGET_CLASS_FILE_FAILED;
    }

  if (input_class_file == NULL && class_names == NULL)
    {
      return TARGET_CLASS_FILE_NOT_GIVEN;
    }

  if (class_names != NULL)
    {
      gen_tempfile_path (tmp_class_file, sco.dbmt_tmp_dir, tmp_prefix, task_code, tmp_class_file_size);

      /* create_input_class_file () leaves no file unless it succeeds */
      retval = create_input_class_file (req, tmp_class_file, _dbmt_error);
      if (retval == ERR_PARAM_MISSING)
	{
	  tmp_class_file[0] = '\0';
	  *err_code = retval;
	  return TARGET_CLASS_FILE_EMPTY;
	}
      else if (retval != ERR_NO_ERROR)
	{
	  tmp_class_file[0] = '\0';
	  *err_code = retval;
	  return TARGET_CLASS_FILE_FAILED;
	}

      input_class_file = tmp_class_file;
    }

  if (access (input_class_file, F_OK) < 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "input-class_file does not exists: %s", input_class_file);
      if (class_names != NULL)
	{
	  unlink (tmp_class_file);
	  tmp_class_file[0] = '\0';
	}
      *err_code = ERR_WITH_MSG;
      return TARGET_CLASS_FILE_FAILED;
    }

  *class_file = input_class_file;
  return (class_names != NULL) ? TARGET_CLASS_FILE_CREATED : TARGET_CLASS_FILE_GIVEN;
}

int
ts_compactdb (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char cmd_name[CUBRID_CMD_NAME_LEN];
  char out_file[PATH_MAX];
  char err_file[PATH_MAX];
  char class_names_file[PATH_MAX];
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];

  const char *argv[10];
  T_DB_SERVICE_MODE db_mode;

  int ha_mode = 0;
  int exit_code = 0;
  int argc = 0;
  int retval = ERR_NO_ERROR;
  int createtmpfile = 0;
  int class_file_err = ERR_NO_ERROR;
  const char *class_file = NULL;
  T_TARGET_CLASS_FILE target_class_file = TARGET_CLASS_FILE_NOT_GIVEN;

  char *dbname = NULL;
  char *verbose = NULL;

  cmd_name[0] = '\0';
  out_file[0] = '\0';
  err_file[0] = '\0';
  class_names_file[0] = '\0';

  dbname = nv_get_val (req, "dbname");
  if (dbname == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbname");
      return ERR_PARAM_MISSING;
    }
  if (_isRegisteredDB (dbname) == 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", dbname);
      return ERR_DB_NONEXISTANT;
    }

  verbose = nv_get_val (req, "verbose");
  if (verbose == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "verbose");
      return ERR_PARAM_MISSING;
    }

  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_COMPACTDB;
  if (uStringEqual (verbose, "y"))
    {
      argv[argc++] = "--" COMPACT_VERBOSE_L;
      createtmpfile = 1;
    }

  if (db_mode == DB_SERVICE_MODE_CS)
    {
      argv[argc++] = "--" COMPACT_CS_MODE_L;
    }
  else if (db_mode == DB_SERVICE_MODE_NONE)
    {
      argv[argc++] = "--" COMPACT_SA_MODE_L;
    }

  if (ha_mode)
    {
      if (is_ha_updates_disabled (dbname, _dbmt_error))
	{
	  return ERR_WITH_MSG;
	}
    }

  target_class_file = prepare_target_class_file (req, "compactdb_input_class", TS_COMPACTDB,
		      class_names_file, sizeof (class_names_file),
		      &class_file, &class_file_err, _dbmt_error);
  if (target_class_file == TARGET_CLASS_FILE_FAILED)
    {
      return class_file_err;
    }
  else if (target_class_file == TARGET_CLASS_FILE_EMPTY)
    {
      /* compactdb covers every class, and the request still answers the error */
      retval = class_file_err;
    }

  if (class_file != NULL)
    {
      argv[argc++] = "-" COMPACT_INPUT_CLASS_FILE_S;
      argv[argc++] = class_file;
    }

  snprintf (dbname_at_hostname, sizeof (dbname_at_hostname), "%s%s", dbname, ha_mode ? "@localhost" : "");
  argv[argc++] = dbname_at_hostname;
  argv[argc++] = NULL;

  if (createtmpfile != 0)
    {
      gen_tempfile_path (out_file, sco.dbmt_tmp_dir, "DBMT_task", TS_COMPACTDB, PATH_MAX);
    }
  else
    {
      gen_tempfile_path (out_file, sco.dbmt_tmp_dir, "compactdb_out_tmp", TS_COMPACTDB, PATH_MAX);
    }

  gen_tempfile_path (err_file, sco.dbmt_tmp_dir, "compactdb_err_tmp", TS_COMPACTDB, PATH_MAX);

  if (run_child_env (argv, RUN_FOREGROUND, NULL, out_file, err_file, &exit_code) < 0)
    {
      /* compactdb */
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", argv[0]);
      retval = ERR_SYSTEM_CALL;
      goto rm_tmpfile;
    }

  if (read_error_file (err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      retval = ERR_WITH_MSG;
      goto rm_tmpfile;
    }

  if (exit_code != EXIT_SUCCESS)
    {
      read_stdout_stderr_as_err (out_file, NULL, _dbmt_error);
      retval = ERR_WITH_MSG;
      goto rm_tmpfile;
    }

  if (createtmpfile != 0)
    {
      nv_add_nvp (res, "open", "log");
      /* add file content to response line by line. */
      if (file_to_nvpairs (out_file, res) < 0)
	{
	  retval = ERR_TMPFILE_OPEN_FAIL;
	}
      nv_add_nvp (res, "close", "log");
    }

rm_tmpfile:
  unlink (out_file);
  unlink (err_file);
  if (target_class_file == TARGET_CLASS_FILE_CREATED)
    {
      unlink (class_names_file);
    }
  return retval;
}

int
ts_backupdb (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname, *level, *removelog, *volname, *backupdir, *check;
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  int ha_mode = 0;
  char *mt, *zip;
  char backupfilepath[PATH_MAX];
  char inputfilepath[PATH_MAX];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[16];
  int argc = 0;
  FILE *inputfile;
  T_DB_SERVICE_MODE db_mode;
  char cubrid_err_file[PATH_MAX];
  int exit_status = 0;

  cubrid_err_file[0] = '\0';

  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      strcpy (_dbmt_error, "database name");
      return ERR_PARAM_MISSING;
    }

  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }
  level = nv_get_val (req, "level");
  volname = nv_get_val (req, "volname");
  backupdir = nv_get_val (req, "backupdir");
  removelog = nv_get_val (req, "removelog");
  check = nv_get_val (req, "check");
  mt = nv_get_val (req, "mt");
  zip = nv_get_val (req, "zip");

  if (backupdir == NULL || strlen (backupdir) == 0)
    {
      strcpy (_dbmt_error, "backupdir");
      return ERR_PARAM_MISSING;
    }

  /* a backup directory that does not fit is refused, not cut */
  if (volname != NULL)
    {
      if (!join_db_path (backupfilepath, sizeof (backupfilepath), backupdir, volname, _dbmt_error))
	{
	  return ERR_WITH_MSG;
	}
    }
  else if (snprintf (backupfilepath, sizeof (backupfilepath), "%s", backupdir) >= (int) sizeof (backupfilepath))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "path is too long: %s", backupdir);
      return ERR_WITH_MSG;
    }

  /* the backup directory (with volname) is created and written; dbname allows its registered directories */
  if (!is_authorized_db_path (backupfilepath, dbname, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  /* create directory */
  if (access (backupfilepath, F_OK) < 0)
    {
      if (uCreateDir (backupfilepath) != ERR_NO_ERROR)
	{
	  strcpy (_dbmt_error, backupfilepath);
	  return ERR_DIR_CREATE_FAIL;
	}
    }

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_BACKUPDB;
  if (db_mode == DB_SERVICE_MODE_NONE)
    {
      argv[argc++] = "--" BACKUP_SA_MODE_L;
    }
  else
    {
      argv[argc++] = "--" BACKUP_CS_MODE_L;
    }
  argv[argc++] = "--" BACKUP_LEVEL_L;
  argv[argc++] = level;
  argv[argc++] = "--" BACKUP_DESTINATION_PATH_L;
  argv[argc++] = backupfilepath;
  if (uStringEqual (removelog, "y"))
    {
      argv[argc++] = "--" BACKUP_REMOVE_ARCHIVE_L;
    }
  if (uStringEqual (check, "n"))
    {
      argv[argc++] = "--" BACKUP_NO_CHECK_L;
    }
  if (mt != NULL)
    {
      argv[argc++] = "--" BACKUP_THREAD_COUNT_L;
      argv[argc++] = mt;
    }
  if (zip != NULL && uStringEqual (zip, "y"))
    {
      argv[argc++] = "--" BACKUP_COMPRESS_L;
    }

  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname,
			     sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = dbname;
    }

  argv[argc++] = NULL;

  gen_tempfile_path (inputfilepath, sco.dbmt_tmp_dir, "DBMT_task", TS_BACKUPDB, PATH_MAX);
  inputfile = fopen (inputfilepath, "w");
  if (inputfile)
    {
      fprintf (inputfile, "y");
      fclose (inputfile);
    }
  else
    {
      return ERR_FILE_OPEN_FAIL;
    }

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "backupdb_err_tmp", TS_BACKUPDB, PATH_MAX);

  if (run_cancellable_task (argv, inputfilepath, NULL, cubrid_err_file, &exit_status) != CANCEL_CHILD_EXITED)
    {
      /* backupdb */
      strcpy (_dbmt_error, argv[0]);
      unlink (inputfilepath);
      if (access (cubrid_err_file, F_OK) == 0)
	{
	  unlink (cubrid_err_file);
	}
      return ERR_SYSTEM_CALL;
    }

  unlink (inputfilepath);

  if (read_error_file (cubrid_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      if (access (cubrid_err_file, F_OK) == 0)
	{
	  unlink (cubrid_err_file);
	}
      return ERR_WITH_MSG;
    }

  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  if (!ut_child_exited_ok (exit_status))
    {
      set_child_exit_error (UTIL_OPTION_BACKUPDB, exit_status, _dbmt_error);
      return ERR_WITH_MSG;
    }
  return ERR_NO_ERROR;
}

/*
 * is_plain_file_name () - `name` names a file in a directory given elsewhere:
 *   not empty, not "." or "..", and without '/' or '\\'. unloaddb puts the
 *   output prefix in front of each file it writes in its output directory,
 *   so a prefix with a directory part would write outside that directory.
 */
static bool
is_plain_file_name (const char *name)
{
  if (name == NULL || name[0] == '\0' || strcmp (name, ".") == 0 || strcmp (name, "..") == 0)
    {
      return false;
    }
  return strchr (name, '/') == NULL && strchr (name, '\\') == NULL;
}

int
ts_unloaddb (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname, *targetdir, *usehash, *hashdir, *target, *s1, *s2,
       *ref, *classonly, *delimit, *estimate, *prefix, *cach, *lofile,
       buf[COMPOSED_PATH_MAX], infofile[PATH_MAX], tmpfile[PATH_MAX], temp[PATH_MAX],
       n[256], v[256], cname[256], p1[64], p2[8], p3[8];

  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  int ha_mode = 0;
  int fullpath_len;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  char cubrid_err_file[PATH_MAX];
  int exit_status = 0;
  FILE *infile, *outfile;
  int i, flag = 0, no_class = 0, index_exist = 0, trigger_exist = 0;
  struct stat statbuf;
  const char *argv[30];
  int argc = 0;
  bool use_hash_file = false;
  T_DB_SERVICE_MODE db_mode;
  char fullpath[PATH_MAX + 16];	/* holds "<path>/files/" */
  char dba_user[32] = "dba";
  char *dbuser = NULL;
  char *dbpasswd = NULL;
  char *split_schema_files = NULL;
  char *as_dba = NULL;

  cubrid_err_file[0] = '\0';

  dbname = nv_get_val (req, "dbname");
  if (dbname == NULL)
    {
      strcpy (_dbmt_error, "database name");
      return ERR_PARAM_MISSING;
    }

  targetdir = nv_get_val (req, "targetdir");
  usehash = nv_get_val (req, "usehash");
  hashdir = nv_get_val (req, "hashdir");
  target = nv_get_val (req, "target");
  ref = nv_get_val (req, "ref");
  classonly = nv_get_val (req, "classonly");
  delimit = nv_get_val (req, "delimit");
  estimate = nv_get_val (req, "estimate");
  prefix = nv_get_val (req, "prefix");
  cach = nv_get_val (req, "cach");
  lofile = nv_get_val (req, "lofile");
  dbuser = nv_get_val (req, "dbuser");
  dbpasswd = nv_get_val (req, "dbpasswd");
  split_schema_files = nv_get_val (req, "split-schema-files");
  as_dba = nv_get_val (req, "as-dba");

  if (target == NULL)
    {
      strcpy (_dbmt_error, "target");
      return ERR_PARAM_MISSING;
    }

  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }

  if (targetdir == NULL)
    {
      strcpy (_dbmt_error, "targetdir");
      return ERR_PARAM_MISSING;
    }

  /*
   * "+D" is the files directory of the web manager (web_manager_path of
   * cm.conf, default $CUBRID/share/webmanager), left over from the web
   * manager removed in 2017.
   */
  if (strcmp (targetdir, "+D") == 0)
    {
      fullpath_len = snprintf (fullpath, sizeof (fullpath), "%s/files/", sco.szCWMPath);
    }
  else
    {
      fullpath_len = snprintf (fullpath, sizeof (fullpath), "%s", targetdir);
    }

  if (fullpath_len < 0 || fullpath_len >= (int) sizeof (fullpath))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "path is too long: %s", targetdir);
      return ERR_WITH_MSG;
    }

  /* written by unloaddb; dbname allows its registered directories */
  if (!is_authorized_db_path (fullpath, dbname, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  if (prefix != NULL && !uStringEqual (prefix, "none") && !is_plain_file_name (prefix))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "prefix must be a file name without a directory: %s", prefix);
      return ERR_WITH_MSG;
    }

  use_hash_file = (usehash != NULL && strcmp (usehash, "yes") == 0);
  if (use_hash_file)
    {
      if (hashdir == NULL)
	{
	  strcpy (_dbmt_error, "hashdir");
	  return ERR_PARAM_MISSING;
	}

      /* the hash file unloaddb writes; as targetdir */
      if (strcmp (hashdir, "none") != 0 && !is_authorized_db_path (hashdir, dbname, _dbmt_error))
	{
	  return ERR_WITH_MSG;
	}
    }

  if (access (fullpath, F_OK) < 0)
    {
      if (uCreateDir (fullpath) != ERR_NO_ERROR)
	{
	  strcpy (_dbmt_error, targetdir);
	  return ERR_DIR_CREATE_FAIL;
	}
    }

  /* Verify password for dbuser */
  if (dbuser == NULL)
    {
      dbuser = dba_user;
    }
  if (_verify_user_passwd (dbname, dbuser, dbpasswd, _dbmt_error) != ERR_NO_ERROR)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"Invalid password or missing password for database(%s): dbuser(%s).", dbname, dbuser);
      return ERR_WITH_MSG;
    }
  /* makeup upload class list file */
  gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task", TS_UNLOADDB, PATH_MAX);
  if ((outfile = fopen (tmpfile, "w")) == NULL)
    {
      return ERR_TMPFILE_OPEN_FAIL;
    }
  for (i = 0; i < req->nvplist_leng; i++)
    {
      nv_lookup (req, i, &s1, &s2);
      if (s1 == NULL)
	{
	  continue;
	}

      if (!strcmp (s1, "open"))
	{
	  flag = 1;
	}
      else if (!strcmp (s1, "close"))
	{
	  flag = 0;
	}
      else if (flag == 1 && !strcmp (s1, "classname"))
	{
	  snprintf (buf, sizeof (buf) - 1, "%s\n", s2);
	  fputs (buf, outfile);
	  no_class++;
	}
    }
  fclose (outfile);

  /* makeup command and execute */
  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_UNLOADDB;
  if (db_mode == DB_SERVICE_MODE_NONE)
    {
      argv[argc++] = "--" UNLOAD_SA_MODE_L;
    }
  else
    {
      argv[argc++] = "--" UNLOAD_CS_MODE_L;
    }
  if (no_class > 0)
    {
      argv[argc++] = "--" UNLOAD_INPUT_CLASS_FILE_L;
      argv[argc++] = tmpfile;
    }
  argv[argc++] = "--" UNLOAD_OUTPUT_PATH_L;
  argv[argc++] = fullpath;

  if (use_hash_file)
    {
      argv[argc++] = "--" UNLOAD_HASH_FILE_L;
      argv[argc++] = hashdir;
    }

  if (strcmp (target, "both") == 0)
    {
      argv[argc++] = "--" UNLOAD_SCHEMA_ONLY_L;
      argv[argc++] = "--" UNLOAD_DATA_ONLY_L;
    }
  else if (strcmp (target, "schema") == 0)
    {
      argv[argc++] = "--" UNLOAD_SCHEMA_ONLY_L;
    }
  else if (strcmp (target, "object") == 0)
    {
      argv[argc++] = "--" UNLOAD_DATA_ONLY_L;
    }

  if (uStringEqual (ref, "yes"))
    {
      argv[argc++] = "--" UNLOAD_INCLUDE_REFERENCE_L;
    }
  if (uStringEqual (classonly, "yes"))
    {
      argv[argc++] = "--" UNLOAD_INPUT_CLASS_ONLY_L;
    }
  if (uStringEqual (delimit, "yes"))
    {
      argv[argc++] = "--" UNLOAD_USE_DELIMITER_L;
    }
  if (estimate != NULL && !uStringEqual (estimate, "none"))
    {
      argv[argc++] = "--" UNLOAD_ESTIMATED_SIZE_L;
      argv[argc++] = estimate;
    }
  if (prefix != NULL && !uStringEqual (prefix, "none"))
    {
      argv[argc++] = "--" UNLOAD_OUTPUT_PREFIX_L;
      argv[argc++] = prefix;
    }
  if (cach != NULL && !uStringEqual (cach, "none"))
    {
      argv[argc++] = "--" UNLOAD_CACHED_PAGES_L;
      argv[argc++] = cach;
    }
  if (lofile != NULL && !uStringEqual (lofile, "none"))
    {
      argv[argc++] = "--" UNLOAD_LO_COUNT_L;
      argv[argc++] = lofile;
    }
  if (uStringEqual (as_dba, "yes"))
    {
      argv[argc++] = "--" UNLOAD_AS_DBA_L;
    }
  if (uStringEqual (split_schema_files, "yes"))
    {
      argv[argc++] = "--" UNLOAD_SPLIT_SCHEMA_L;
    }

  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname,
			     sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = dbname;
    }

  argv[argc++] = "--" UNLOAD_USER_L;
  argv[argc++] = dbuser;

  if (dbpasswd != NULL)
    {
      argv[argc++] = "--" UNLOAD_PASSWORD_L;
      argv[argc++] = dbpasswd;
    }

  argv[argc++] = NULL;

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "unloaddb_err_tmp", TS_UNLOADDB, PATH_MAX);

  if (run_cancellable_task (argv, NULL, NULL, cubrid_err_file, &exit_status) != CANCEL_CHILD_EXITED)
    {
      /* unloaddb */
      strcpy (_dbmt_error, argv[0]);
      unlink (tmpfile);
      if (access (cubrid_err_file, F_OK) == 0)
	{
	  unlink (cubrid_err_file);
	}
      return ERR_SYSTEM_CALL;
    }

  if (read_error_file (cubrid_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      unlink (tmpfile);
      if (access (cubrid_err_file, F_OK) == 0)
	{
	  unlink (cubrid_err_file);
	}
      return ERR_WITH_MSG;
    }
  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  unlink (tmpfile);
  if (!ut_child_exited_ok (exit_status))
    {
      set_child_exit_error (UTIL_OPTION_UNLOADDB, exit_status, _dbmt_error);
      return ERR_WITH_MSG;
    }

  /* makeup upload result information in unload.log file */
  snprintf (buf, sizeof (buf), "%s/%s_unloaddb.log", fullpath, dbname);
  nv_add_nvp (res, "open", "result");
  if ((infile = fopen (buf, "rt")) != NULL)
    {
      flag = 0;
      while (fgets (buf, sizeof (buf), infile))
	{
	  if (buf[0] == '-')
	    {
	      flag++;
	    }
	  else if (flag == 2 &&
		   sscanf (buf, "%255s %*s %63s %7s %*s %7s", cname, p1, p2, p3) == 4)
	    {
	      snprintf (buf, sizeof (buf) - 1, "%s %s/%s", p1, p2, p3);
	      nv_add_nvp (res, cname, buf);
	    }
	}
      fclose (infile);
    }
  nv_add_nvp (res, "close", "result");
  unlink ("unload.log");

  /* save uploaded result file to 'unloaddb.info' file */
  flag = 0;
  snprintf (infofile, PATH_MAX - 1, "%s/unloaddb.info",
	    sco.szCubrid_databases);
  if ((infile = fopen (infofile, "rt")) == NULL)
    {
      outfile = fopen (infofile, "w");
      if (outfile == NULL)
	{
	  strcpy (_dbmt_error, infofile);
	  return ERR_FILE_OPEN_FAIL;
	}

      snprintf (buf, sizeof (buf) - 1, "%% %s\n", dbname);
      fputs (buf, outfile);

      if (!strcmp (target, "both"))
	{
	  fprintf (outfile, "schema %s/%s%s\n", targetdir, dbname,
		   CUBRID_UNLOAD_EXT_SCHEMA);
	  fprintf (outfile, "object %s/%s%s\n", targetdir, dbname,
		   CUBRID_UNLOAD_EXT_OBJ);
	}
      else if (!strcmp (target, "schema"))
	{
	  fprintf (outfile, "schema %s/%s%s\n", targetdir, dbname,
		   CUBRID_UNLOAD_EXT_SCHEMA);
	}
      else if (!strcmp (target, "object"))
	{
	  fprintf (outfile, "object %s/%s%s\n", targetdir, dbname,
		   CUBRID_UNLOAD_EXT_OBJ);
	}

      /* check index file and append if exist */
      snprintf (buf, sizeof (buf) - 1, "%s/%s%s", targetdir, dbname,
		CUBRID_UNLOAD_EXT_INDEX);
      if (stat (buf, &statbuf) == 0)
	{
	  fprintf (outfile, "index %s/%s%s\n", targetdir, dbname,
		   CUBRID_UNLOAD_EXT_INDEX);
	}
      /* check trigger file and append if exist */
      snprintf (buf, sizeof (buf) - 1, "%s/%s%s", targetdir, dbname,
		CUBRID_UNLOAD_EXT_TRIGGER);
      if (stat (buf, &statbuf) == 0)
	{
	  fprintf (outfile, "trigger %s/%s%s\n", targetdir, dbname,
		   CUBRID_UNLOAD_EXT_TRIGGER);
	}
      fclose (outfile);
    }
  else
    {
      gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task", TS_UNLOADDB, PATH_MAX);
      outfile = fopen (tmpfile, "w");
      if (outfile == NULL)
	{
	  fclose (infile);
	  strcpy (_dbmt_error, tmpfile);
	  return ERR_TMPFILE_OPEN_FAIL;
	}

      while (fgets (buf, sizeof (buf), infile))
	{
	  if (sscanf (buf, "%255s %255s", n, v) != 2)
	    {
	      fputs (buf, outfile);
	      continue;
	    }
	  if (!strcmp (n, "%") && !strcmp (v, dbname))
	    {
	      fputs (buf, outfile);

	      if (!strcmp (target, "both"))
		{
		  fprintf (outfile, "schema %s/%s%s\n", targetdir, dbname,
			   CUBRID_UNLOAD_EXT_SCHEMA);
		  fprintf (outfile, "object %s/%s%s\n", targetdir, dbname,
			   CUBRID_UNLOAD_EXT_OBJ);
		}
	      else if (!strcmp (target, "schema"))
		{
		  fprintf (outfile, "schema %s/%s%s\n", targetdir, dbname,
			   CUBRID_UNLOAD_EXT_SCHEMA);
		}
	      else if (!strcmp (target, "object"))
		{
		  fprintf (outfile, "object %s/%s%s\n", targetdir, dbname,
			   CUBRID_UNLOAD_EXT_OBJ);
		}

	      /* check index file and append if exist */
	      snprintf (temp, PATH_MAX - 1, "%s/%s%s", targetdir, dbname,
			CUBRID_UNLOAD_EXT_INDEX);
	      if (stat (temp, &statbuf) == 0)
		{
		  fprintf (outfile, "index %s/%s%s\n", targetdir, dbname,
			   CUBRID_UNLOAD_EXT_INDEX);
		  index_exist = 1;
		}
	      /* check trigger file and append if exist */
	      snprintf (temp, PATH_MAX - 1, "%s/%s%s", targetdir, dbname,
			CUBRID_UNLOAD_EXT_TRIGGER);
	      if (stat (temp, &statbuf) == 0)
		{
		  fprintf (outfile, "trigger %s/%s%s\n", targetdir, dbname,
			   CUBRID_UNLOAD_EXT_TRIGGER);
		  trigger_exist = 1;
		}
	      flag = 1;
	      continue;
	    }
	  if (!strcmp (target, "both") || !strcmp (target, "schema"))
	    {
	      snprintf (temp, PATH_MAX - 1, "%s/%s%s", targetdir, dbname,
			CUBRID_UNLOAD_EXT_SCHEMA);
	      if (!strcmp (n, "schema") && !strcmp (v, temp))
		{
		  continue;
		}
	    }
	  if (!strcmp (target, "both") || !strcmp (target, "object"))
	    {
	      snprintf (temp, PATH_MAX - 1, "%s/%s%s", targetdir, dbname,
			CUBRID_UNLOAD_EXT_OBJ);
	      if (!strcmp (n, "object") && !strcmp (v, temp))
		{
		  continue;
		}
	    }
	  if (index_exist)
	    {
	      snprintf (temp, PATH_MAX - 1, "%s/%s%s", targetdir, dbname,
			CUBRID_UNLOAD_EXT_INDEX);
	      if (!strcmp (n, "index") && !strcmp (v, temp))
		{
		  continue;
		}
	    }
	  if (trigger_exist)
	    {
	      snprintf (temp, PATH_MAX - 1, "%s/%s%s", targetdir, dbname,
			CUBRID_UNLOAD_EXT_TRIGGER);
	      if (!strcmp (n, "trigger") && !strcmp (v, temp))
		{
		  continue;
		}
	    }
	  fputs (buf, outfile);
	}            /* end of while(fgets()) */
      if (flag == 0)
	{
	  fprintf (outfile, "%% %s\n", dbname);
	  if (!strcmp (target, "both"))
	    {
	      fprintf (outfile, "schema %s/%s%s\n", targetdir, dbname,
		       CUBRID_UNLOAD_EXT_SCHEMA);
	      fprintf (outfile, "object %s/%s%s\n", targetdir, dbname,
		       CUBRID_UNLOAD_EXT_OBJ);
	    }
	  else if (!strcmp (target, "schema"))
	    {
	      fprintf (outfile, "schema %s/%s%s\n", targetdir, dbname,
		       CUBRID_UNLOAD_EXT_SCHEMA);
	    }
	  else if (!strcmp (target, "object"))
	    {
	      fprintf (outfile, "object %s/%s%s\n", targetdir, dbname,
		       CUBRID_UNLOAD_EXT_OBJ);
	    }
	  /* check index file and append if exist */
	  snprintf (temp, PATH_MAX - 1, "%s/%s%s", targetdir, dbname,
		    CUBRID_UNLOAD_EXT_INDEX);
	  if (stat (temp, &statbuf) == 0)
	    {
	      fprintf (outfile, "index %s/%s%s\n", targetdir, dbname,
		       CUBRID_UNLOAD_EXT_INDEX);
	      index_exist = 1;
	    }
	  /* check trigger file and append if exist */
	  snprintf (temp, PATH_MAX - 1, "%s/%s%s", targetdir, dbname,
		    CUBRID_UNLOAD_EXT_TRIGGER);
	  if (stat (temp, &statbuf) == 0)
	    {
	      fprintf (outfile, "trigger %s/%s%s\n", targetdir, dbname,
		       CUBRID_UNLOAD_EXT_TRIGGER);
	      trigger_exist = 1;
	    }
	}
      fclose (infile);
      fclose (outfile);

      /* copyback */
      infile = fopen (tmpfile, "rt");
      if (infile == NULL)
	{
	  strcpy (_dbmt_error, tmpfile);
	  return ERR_TMPFILE_OPEN_FAIL;
	}

      outfile = fopen (infofile, "w");
      if (outfile == NULL)
	{
	  strcpy (_dbmt_error, infofile);
	  fclose (infile);
	  return ERR_FILE_OPEN_FAIL;
	}

      while (fgets (buf, sizeof (buf), infile))
	{
	  fputs (buf, outfile);
	}
      fclose (infile);
      fclose (outfile);
      unlink (tmpfile);
    }                /* end of if */

  return ERR_NO_ERROR;
}

int
ts_loaddb (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname, *checkoption, *period, *user, *schema, *object, *index,
       *error_control_file, *ignore_class_file, *estimated, *oiduse, *nolog,
       *statisticsuse, tmpfile[PATH_MAX];

  T_DB_SERVICE_MODE db_mode;
  char *dbuser, *dbpasswd;
  char cubrid_err_file[PATH_MAX];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[32];
  int argc = 0;
  char *no_user_specified_name = NULL;
  char *schema_file_list = NULL;
  char schema_file_list_opt [PATH_MAX];
  int exit_status = 0;

  cubrid_err_file[0] = '\0';

  if ((dbname = nv_get_val (req, "_DBNAME")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "database name");
      return ERR_PARAM_MISSING;
    }

  dbuser = nv_get_val (req, "_DBID");
  dbpasswd = nv_get_val (req, "_DBPASSWD");
  checkoption = nv_get_val (req, "checkoption");
  period = nv_get_val (req, "period");
  user = nv_get_val (req, "user");
  schema = nv_get_val (req, "schema");
  object = nv_get_val (req, "object");
  index = nv_get_val (req, "index");
  error_control_file = nv_get_val (req, "errorcontrolfile");
  ignore_class_file = nv_get_val (req, "ignoreclassfile");
#if 0                /* will be added */
  trigger = nv_get_val (req, "trigger");
#endif
  estimated = nv_get_val (req, "estimated");
  oiduse = nv_get_val (req, "oiduse");
  nolog = nv_get_val (req, "nolog");
  statisticsuse = nv_get_val (req, "statisticsuse");

  no_user_specified_name = nv_get_val (req, "no-user-specified-name");
  schema_file_list = nv_get_val (req, "schema-file-list");

  db_mode = cms_database_mode (dbname, NULL);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }
  else if (db_mode == DB_SERVICE_MODE_CS)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_DB_ACTIVE;
    }

  gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task", TS_LOADDB, PATH_MAX);
  cubrid_cmd_name (cmd_name);

  argc = 0;
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_LOADDB;

  if (checkoption != NULL)
    {
      if (strcmp (checkoption, "syntax") == 0)
	{
	  argv[argc++] = "--" LOAD_CHECK_ONLY_L;
	}
      else if (strcmp (checkoption, "load") == 0)
	{
	  argv[argc++] = "--" LOAD_LOAD_ONLY_L;
	}
    }

  if (dbuser)
    {
      argv[argc++] = "--" LOAD_USER_L;
      argv[argc++] = dbuser;
      if (dbpasswd)
	{
	  argv[argc++] = "--" LOAD_PASSWORD_L;
	  argv[argc++] = dbpasswd;
	}
    }

  /*    argv[argc++] = "-v"; */
  if (period != NULL && !uStringEqual (period, "none"))
    {
      argv[argc++] = "--" LOAD_PERIODIC_COMMIT_L;
      argv[argc++] = period;
    }

  if ((schema != NULL) && (strcmp (schema, "none") != 0))
    {
      argv[argc++] = "--" LOAD_SCHEMA_FILE_L;
      argv[argc++] = schema;
    }

  if ((object != NULL) && (strcmp (object, "none") != 0))
    {
      argv[argc++] = "--" LOAD_DATA_FILE_L;
      argv[argc++] = object;
    }

  if ((index != NULL) && (strcmp (index, "none") != 0))
    {
      argv[argc++] = "--" LOAD_INDEX_FILE_L;
      argv[argc++] = index;
    }

#if 0                /* will be added */
  if (trigger != NULL && !uStringEqual (trigger, "none"))
    {
      argv[argc++] = "-tf";
      argv[argc++] = trigger;
    }
#endif

  if (estimated != NULL && !uStringEqual (estimated, "none"))
    {
      argv[argc++] = "--" LOAD_ESTIMATED_SIZE_L;
      argv[argc++] = estimated;
    }

  if (uStringEqual (oiduse, "no"))
    {
      argv[argc++] = "--" LOAD_NO_OID_L;
    }

  if (uStringEqual (statisticsuse, "no"))
    {
      argv[argc++] = "--" LOAD_NO_STATISTICS_L;
    }

  if (uStringEqual (nolog, "yes"))
    {
      argv[argc++] = "--" LOAD_IGNORE_LOGGING_L;
    }

  if (error_control_file != NULL
      && !uStringEqual (error_control_file, "none"))
    {
      argv[argc++] = "--" LOAD_ERROR_CONTROL_FILE_L;
      argv[argc++] = error_control_file;
    }

  if (ignore_class_file != NULL && !uStringEqual (ignore_class_file, "none"))
    {
      argv[argc++] = "--" LOAD_IGNORE_CLASS_L;
      argv[argc++] = ignore_class_file;
    }
  if (uStringEqual (no_user_specified_name, "yes"))
    {
      argv[argc++] = "--" LOAD_NO_USER_SPECIFIED_NAME_L;
    }
  if (schema_file_list != NULL && !uStringEqual (schema_file_list, "none"))
    {
      if (is_invalid_schema_file_lists (schema_file_list, _dbmt_error))
	{
	  return ERR_WITH_MSG;
	}
      snprintf (schema_file_list_opt, PATH_MAX, "%s%s", "--" LOAD_SCHEMA_FILE_LIST_L "=", schema_file_list);
      argv[argc++] = schema_file_list_opt;
    }

  /*
   * Every file loaddb reads, and so every file it may delete afterwards
   * (delete_orignal_files), must be under allowed_db_dirs or a directory of
   * this database; if one is not, loaddb does not run at all.
   */
  {
    char *const files[] = { schema, object, index, error_control_file, ignore_class_file };

    if (!is_authorized_loaddb_files (files, (int) (sizeof (files) / sizeof (files[0])), schema_file_list, dbname,
				     _dbmt_error))
      {
	return ERR_WITH_MSG;
      }
  }

  if (file_not_exist (schema, "none", _dbmt_error) || file_not_exist (object, "none", _dbmt_error)
      || file_not_exist (index, "none", _dbmt_error) || file_not_exist (ignore_class_file, "none", _dbmt_error)
      || file_not_exist (schema_file_list, "none", _dbmt_error) || schema_file_not_exist (schema_file_list, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  argv[argc++] = dbname;
  argv[argc++] = NULL;

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "loaddb_err_tmp", TS_LOADDB, PATH_MAX);

#if defined(WINDOWS)
  const char *stdin_file = NULL;
#else
  /* an empty stdin: loaddb prompts for a missing password, see run_child_with_msg () */
  const char *stdin_file = "/dev/null";
#endif

  /* loaddb */
  if (run_cancellable_task (argv, stdin_file, tmpfile, cubrid_err_file, &exit_status) != CANCEL_CHILD_EXITED)
    {
      unlink (tmpfile);
      if (access (cubrid_err_file, F_OK) == 0)
	{
	  unlink (cubrid_err_file);
	}
      strcpy (_dbmt_error, argv[0]);
      return ERR_SYSTEM_CALL;
    }

  if (file_to_nvpairs (tmpfile, res) < 0)
    {
      if (access (cubrid_err_file, F_OK) == 0)
	{
	  unlink (cubrid_err_file);
	}
      strcpy (_dbmt_error, tmpfile);
      return ERR_TMPFILE_OPEN_FAIL;
    }
  unlink (tmpfile);

  /* the error file may not exist, don't check the error of it. */
  file_to_nvpairs (cubrid_err_file, res);

  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  /*
   * The original files are deleted only after a successful load. A file that
   * is not loaddb input, such as a volume or log of another database under
   * the same allowed directory, makes loaddb fail and so is never deleted.
   * A file the re-check refuses is kept, and the response note says so.
   */
  if (exit_status == 0 && uStringEqualIgnoreCase (nv_get_val (req, "delete_orignal_files"), "y"))
    {
      std::string kept;

      delete_loaddb_file (schema, dbname, kept);
      delete_loaddb_file (object, dbname, kept);
      delete_loaddb_file (index, dbname, kept);
      delete_schema_files (schema_file_list, dbname, kept);
      if (!kept.empty ())
	{
	  nv_update_val (res, "note", ("loaded, but the original files are not deleted: " + kept).c_str ());
	}
    }

  if (exit_status != 0)
    {
      set_child_exit_error (UTIL_OPTION_LOADDB, exit_status, _dbmt_error);
      return ERR_WITH_MSG;
    }

  return ERR_NO_ERROR;
}

/* a loaddb file parameter that names a file: given and not "none" */
static bool
loaddb_path_given (const char *path)
{
  return path != NULL && path[0] != '\0' && strcmp (path, "none") != 0;
}

/*
 * read_schema_file_list () - the files named in the schema file list
 *   `list_file` (one per line, relative to the directory of the list), as
 *   full paths in `entries`, environment variables of `list_file` expanded.
 *   Empty lines are skipped. False, with the reason in `_dbmt_error`, if the
 *   list cannot be read or a path does not fit.
 */
static bool
read_schema_file_list (const char *list_file, std::vector<std::string> &entries, char *_dbmt_error)
{
  std::string expanded, dir, line;

  if (!is_valid_filename (list_file, expanded))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "filename is not authorized: %s", list_file);
      return false;
    }

#if defined (WINDOWS)
  size_t pos = expanded.find_last_of ("/\\");
#else
  size_t pos = expanded.find_last_of ('/');
#endif
  dir = (pos == std::string::npos) ? std::string (".") : expanded.substr (0, (pos == 0) ? 1 : pos);

  std::ifstream file (expanded.c_str ());

  if (!file.is_open ())
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "file does not exists: %s", list_file);
      return false;
    }

  entries.clear ();
  while (std::getline (file, line))
    {
      if (!line.empty () && line[line.size () - 1] == '\r')
	{
	  line.erase (line.size () - 1);
	}
      if (line.empty ())
	{
	  continue;
	}
      if (dir.size () + 1 + line.size () >= PATH_MAX)
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "path is too long: %s/%s", dir.c_str (), line.c_str ());
	  return false;
	}
      entries.push_back (dir + "/" + line);
    }
  return true;
}

/*
 * is_authorized_loaddb_files () - loaddb: each given file of `files`
 *   (schema, object, index, error control and ignore class files), the
 *   schema file list and every file it names pass is_authorized_db_path ()
 *   for `dbname`. Checked before loaddb runs, so that every file
 *   delete_orignal_files may delete has passed it.
 */
static bool
is_authorized_loaddb_files (char *const files[], int count, const char *schema_file_list, const char *dbname,
			    char *_dbmt_error)
{
  for (int i = 0; i < count; i++)
    {
      if (loaddb_path_given (files[i]) && !is_authorized_db_path (files[i], dbname, _dbmt_error))
	{
	  return false;
	}
    }

  if (loaddb_path_given (schema_file_list))
    {
      std::vector<std::string> entries;

      if (!is_authorized_db_path (schema_file_list, dbname, _dbmt_error)
	  || !read_schema_file_list (schema_file_list, entries, _dbmt_error))
	{
	  return false;
	}
      for (size_t i = 0; i < entries.size (); i++)
	{
	  if (!is_authorized_db_path (entries[i].c_str (), dbname, _dbmt_error))
	    {
	      return false;
	    }
	}
    }
  return true;
}

/*
 * delete_loaddb_file () - delete_orignal_files: delete the loaddb file
 *   `path`, if given, after a successful load. It passed
 *   is_authorized_db_path () before loaddb ran; it is checked again here, as
 *   a link on the way may have changed since, and a file that no longer
 *   passes is kept, logged and added to `kept` ("<path> (<reason>)", "; "
 *   between files) for the response note. The file deleted is the one
 *   checked.
 */
static void
delete_loaddb_file (const char *path, const char *dbname, std::string &kept)
{
  char err[DBMT_ERROR_MSG_SIZE];
  std::string expanded;

  if (!loaddb_path_given (path))
    {
      return;
    }

  err[0] = '\0';
  if (!is_authorized_db_path (path, dbname, err) || !is_valid_filename (path, expanded))
    {
      LOG_WARN ("loaddb of %s: the original file is not deleted: %s", dbname, err);
      kept += (kept.empty () ? "" : "; ") + std::string (path) + " (" + err + ")";
      return;
    }
  unlink (expanded.c_str ());
}

/*
 * delete_schema_files () - delete_orignal_files: delete the files named in
 *   the schema file list, then the list itself, each through
 *   delete_loaddb_file ().
 */
static void
delete_schema_files (const char *schema_list_file, const char *dbname, std::string &kept)
{
  std::vector<std::string> entries;
  char err[DBMT_ERROR_MSG_SIZE];

  if (!loaddb_path_given (schema_list_file))
    {
      return;
    }

  err[0] = '\0';
  if (read_schema_file_list (schema_list_file, entries, err))
    {
      for (size_t i = 0; i < entries.size (); i++)
	{
	  delete_loaddb_file (entries[i].c_str (), dbname, kept);
	}
    }
  delete_loaddb_file (schema_list_file, dbname, kept);
}

int
ts_restoredb (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int retval = ERR_NO_ERROR;
  char *dbname, *date, *lv, *pathname, *partial, *recovery_path;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[17];
  int argc = 0;
  T_DB_SERVICE_MODE db_mode;
  char cubrid_err_file[PATH_MAX];
  int status;

  cubrid_err_file[0] = '\0';

  dbname = nv_get_val (req, "dbname");
  db_mode = cms_database_mode (dbname, NULL);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }
  else if (db_mode == DB_SERVICE_MODE_CS)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_DB_ACTIVE;
    }

  date = nv_get_val (req, "date");
  lv = nv_get_val (req, "level");
  pathname = nv_get_val (req, "pathname");
  partial = nv_get_val (req, "partial");
  recovery_path = nv_get_val (req, "recoverypath");

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_RESTOREDB;
  if ((date != NULL) && (strcmp (date, "none") != 0))
    {
      argv[argc++] = "--" RESTORE_UP_TO_DATE_L;
      argv[argc++] = date;
    }
  argv[argc++] = "--" RESTORE_LEVEL_L;
  argv[argc++] = lv;
  if (pathname != NULL && !uStringEqual (pathname, "none"))
    {
      /* the backup volume read; dbname allows its registered directories */
      if (!is_authorized_db_path (pathname, dbname, _dbmt_error))
	{
	  return ERR_WITH_MSG;
	}
      argv[argc++] = "--" RESTORE_BACKUP_FILE_PATH_L;
      argv[argc++] = pathname;
    }
  if (uStringEqual (partial, "y"))
    {
      argv[argc++] = "--" RESTORE_PARTIAL_RECOVERY_L;
    }

  if (recovery_path != NULL && !uStringEqual (recovery_path, "")
      && !uStringEqual (recovery_path, "none"))
    {
      /* check_dbpath () turns '\\' into '/', so it comes first */
      if ((retval = check_dbpath (recovery_path, _dbmt_error)) != ERR_NO_ERROR)
	{
	  return retval;
	}
      if (!is_authorized_db_path (recovery_path, NULL, _dbmt_error))
	{
	  return ERR_WITH_MSG;
	}

      /* use -u option to specify restore database path */
      argv[argc++] = "--" RESTORE_USE_DATABASE_LOCATION_PATH_L;
      if (access (recovery_path, F_OK) < 0)
	{
	  retval = uCreateDir (recovery_path);
	  if (retval != ERR_NO_ERROR)
	    {
	      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", recovery_path);
	      return retval;
	    }
	}

      if ((retval = alter_dblocation (dbname, recovery_path, _dbmt_error)) != ERR_NO_ERROR)
	{
	  return retval;
	}
    }
  argv[argc++] = dbname;
  argv[argc++] = NULL;

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "restoredb_err_tmp", TS_RESTOREDB, PATH_MAX);

  if (run_cancellable_task (argv, NULL, NULL, cubrid_err_file, &status) != CANCEL_CHILD_EXITED)
    {
      strcpy_limit (_dbmt_error, argv[0], DBMT_ERROR_MSG_SIZE);
      if (access (cubrid_err_file, F_OK) == 0)
	{
	  unlink (cubrid_err_file);
	}
      return ERR_SYSTEM_CALL;
    }

  if (!ut_child_exited_ok (status))
    {
      if (read_error_file (cubrid_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) == 0)
	{
	  set_child_exit_error (UTIL_OPTION_RESTOREDB, status, _dbmt_error);
	}
      if (access (cubrid_err_file, F_OK) == 0)
	{
	  unlink (cubrid_err_file);
	}
      return ERR_WITH_MSG;
    }

  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  return ERR_NO_ERROR;
}

int
ts_backup_vol_info (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname, *lv, *pathname, buf[1024], tmpfile[PATH_MAX];
  int ret;
  FILE *infile;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[10];
  int argc = 0;
  int status = EXIT_SUCCESS;

  dbname = nv_get_val (req, "dbname");
  gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task", TS_BACKUPVOLINFO, PATH_MAX);

  if (cms_is_database_active (dbname))
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_DB_ACTIVE;
    }

  if (cms_database_mode (dbname, NULL) == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }

  lv = nv_get_val (req, "level");
  pathname = nv_get_val (req, "pathname");

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_RESTOREDB;
  argv[argc++] = "--" RESTORE_LIST_L;
  if (lv != NULL &&
      (uStringEqual (lv, "0") || uStringEqual (lv, "1")
       || uStringEqual (lv, "2")))
    {
      argv[argc++] = "--" RESTORE_LEVEL_L;
      argv[argc++] = lv;
    }
  if (pathname != NULL && !uStringEqual (pathname, "none"))
    {
      /* the backup volume read (restoredb --list); dbname allows its registered directories */
      if (!is_authorized_db_path (pathname, dbname, _dbmt_error))
	{
	  return ERR_WITH_MSG;
	}
      argv[argc++] = "--" RESTORE_BACKUP_FILE_PATH_L;
      argv[argc++] = pathname;
    }

  argv[argc++] = dbname;
  argv[argc++] = NULL;

#if defined(WINDOWS)
  ret = run_child_env (argv, RUN_FOREGROUND, NULL, tmpfile, NULL, NULL);    /* restoredb -t */
#else
  ret = run_child_env (argv, RUN_FOREGROUND, "/dev/null", tmpfile, NULL, &status);    /* restoredb -t */
#endif
  if (ret < 0)
    {
      sprintf (_dbmt_error, "%s", argv[0]);
      return ERR_SYSTEM_CALL;
    }

  infile = fopen (tmpfile, "r");
  if (infile == NULL)
    {
      strcpy (_dbmt_error, tmpfile);
      return ERR_TMPFILE_OPEN_FAIL;
    }

  while (fgets (buf, sizeof (buf), infile))
    {
      uRemoveCRLF (buf);
      nv_add_nvp (res, "line", buf);
    }
  fclose (infile);
  unlink (tmpfile);

  if (status == EXIT_SUCCESS)
    {
      return ERR_NO_ERROR;
    }
  else
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "failed to get backup info");
      return ERR_WITH_MSG;
    }
}

int
ts_get_dbsize (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname;
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  int ha_mode = 0;
  char strbuf[COMPOSED_PATH_MAX], dbdir[PATH_MAX];
  int no_tpage = 0, baselen;
  long long log_size = 0;
  struct stat statbuf;
  GeneralSpacedbResult *cmd_res;
  T_CUBRID_MODE cubrid_mode;
#if defined(WINDOWS)
  char find_file[PATH_MAX];
  WIN32_FIND_DATA data;
  HANDLE handle;
  int found;
#else
  DIR *dirp;
  struct dirent *dp;
#endif
  char *cur_file;

  /* get dbname */
  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "database name");
      return ERR_PARAM_MISSING;
    }

  if (uRetrieveDBDirectory (dbname, dbdir) != ERR_NO_ERROR)
    {
      strcpy (_dbmt_error, dbname);
      return ERR_DBDIRNAME_NULL;
    }

  cubrid_mode =
	  (cms_database_mode (dbname, &ha_mode) ==
	   DB_SERVICE_MODE_NONE) ? CUBRID_MODE_SA : CUBRID_MODE_CS;

  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname,
			     sizeof (dbname_at_hostname));
      cmd_res = cmd_spacedb (dbname_at_hostname, cubrid_mode);
    }
  else
    {
      cmd_res = cmd_spacedb (dbname, cubrid_mode);
    }

  if (cmd_res == NULL || cmd_res->has_error())
    {
      sprintf (_dbmt_error, "spacedb %s", dbname);
      delete cmd_res;
      return ERR_SYSTEM_CALL;
    }


  /* get log volume info */
#if defined(WINDOWS)
  snprintf (find_file, PATH_MAX - 1, "%s/*", dbdir);
  if ((handle = FindFirstFile (find_file, &data)) == INVALID_HANDLE_VALUE)
#else
  if ((dirp = opendir (dbdir)) == NULL)
#endif
    {
      sprintf (_dbmt_error, "%s", dbdir);
      return ERR_DIROPENFAIL;
    }

  baselen = (int) strlen (dbname);
#if defined(WINDOWS)
  for (found = 1; found; found = FindNextFile (handle, &data))
#else
  while ((dp = readdir (dirp)) != NULL)
#endif
    {
#if defined(WINDOWS)
      cur_file = data.cFileName;
#else
      cur_file = dp->d_name;
#endif
      if (!strncmp (cur_file + baselen, "_lginf", 6)
	  || !strcmp (cur_file + baselen, CUBRID_ACT_LOG_EXT)
	  || !strncmp (cur_file + baselen, CUBRID_ARC_LOG_EXT, CUBRID_ARC_LOG_EXT_LEN))
	{
	  snprintf (strbuf, sizeof (strbuf) - 1, "%s/%s", dbdir, cur_file);
	  stat (strbuf, &statbuf);
	  log_size += statbuf.st_size;
	}
    }

#if defined(WINDOWS)
  FindClose (handle);
#else
  closedir (dirp);
#endif

  snprintf (strbuf, sizeof (strbuf) - 1, "%lld",
	    (long long) cmd_res->get_cnt_tpage() * cmd_res->get_page_size() + cmd_res->get_log_page_size() + log_size);
  nv_add_nvp (res, "dbsize", strbuf);

  return ERR_NO_ERROR;
}

/*
 * OS of the host from os-release(5), or "Unknown"; see cm_os_release.h.
 */
static void
get_os_info_detail (char *buf, size_t buf_size)
{
#if defined(WINDOWS)
  snprintf (buf, buf_size, "Unknown");
#else
  ut_get_os_release_detail (OS_RELEASE_PATH, OS_RELEASE_FALLBACK_PATH, buf, buf_size);
#endif
}

int
tsGetEnvironment (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char tmpfile[PATH_MAX];
  char strbuf[1024];
  FILE *infile;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[5];
  int rc = ERR_NO_ERROR;

  nv_add_nvp (res, "CUBRID", sco.szCubrid);
  nv_add_nvp (res, "CUBRID_DATABASES", sco.szCubrid_databases);
  nv_add_nvp (res, "CUBRID_DBMT", sco.szCubrid);
  //  nv_add_nvp (res, "CUBRID_CHARSET", getenv ("CUBRID_CHARSET"));
  gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task", TS_GETENV, PATH_MAX);

  cmd_name[0] = '\0';
  snprintf (cmd_name, sizeof (cmd_name) - 1, "%s/%s%s", sco.szCubrid,
	    CUBRID_DIR_BIN, UTIL_CUBRID_REL_NAME);

  argv[0] = cmd_name;
  argv[1] = NULL;

  run_child_env (argv, RUN_FOREGROUND, NULL, tmpfile, NULL, NULL);    /* cubrid_rel */

  if ((infile = fopen (tmpfile, "r")) != NULL)
    {
      fgets (strbuf, sizeof (strbuf), infile);
      fgets (strbuf, sizeof (strbuf), infile);
      uRemoveCRLF (strbuf);
      fclose (infile);
      unlink (tmpfile);
      nv_add_nvp (res, "CUBRIDVER", strbuf);
    }
  else
    {
      nv_add_nvp (res, "CUBRIDVER", "version information not available");
      rc = ERR_WITH_MSG;
    }

  gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task", TS_GET_BROKER_VERSION, PATH_MAX);
  snprintf (cmd_name, sizeof (cmd_name) - 1, "%s/bin/cubrid_broker%s",
	    sco.szCubrid, DBMT_EXE_EXT);

  argv[0] = cmd_name;
  argv[1] = "--version";
  argv[2] = NULL;

  run_child_env (argv, RUN_FOREGROUND, NULL, tmpfile, NULL, NULL);    /* cubrid_broker --version */

  if ((infile = fopen (tmpfile, "r")) != NULL)
    {
      fgets (strbuf, sizeof (strbuf), infile);
      fclose (infile);
      uRemoveCRLF (strbuf);
      unlink (tmpfile);
      nv_add_nvp (res, "BROKERVER", strbuf);
    }
  else
    {
      nv_add_nvp (res, "BROKERVER", "version information not available");
      rc = ERR_WITH_MSG;
    }

  if (sco.hmtab1 == 1)
    {
      nv_add_nvp (res, "HOSTMONTAB0", "ON");
    }
  else
    {
      nv_add_nvp (res, "HOSTMONTAB0", "OFF");
    }
  if (sco.hmtab2 == 1)
    {
      nv_add_nvp (res, "HOSTMONTAB1", "ON");
    }
  else
    {
      nv_add_nvp (res, "HOSTMONTAB1", "OFF");
    }
  if (sco.hmtab3 == 1)
    {
      nv_add_nvp (res, "HOSTMONTAB2", "ON");
    }
  else
    {
      nv_add_nvp (res, "HOSTMONTAB2", "OFF");
    }
  if (sco.hmtab4 == 1)
    {
      nv_add_nvp (res, "HOSTMONTAB3", "ON");
    }
  else
    {
      nv_add_nvp (res, "HOSTMONTAB3", "OFF");
    }

#if defined(WINDOWS)
  nv_add_nvp (res, "osinfo", "NT");
#elif LINUX
  nv_add_nvp (res, "osinfo", "LINUX");
#elif AIX
  nv_add_nvp (res, "osinfo", "AIX");
#elif HPUX
  nv_add_nvp (res, "osinfo", "HPUX");
#elif UNIXWARE7
  nv_add_nvp (res, "osinfo", "UNIXWARE7");
#elif SOLARIS
  nv_add_nvp (res, "osinfo", "SOLARIS");
#else
  nv_add_nvp (res, "osinfo", "unknown");
#endif

  get_os_info_detail (strbuf, sizeof (strbuf));
  nv_add_nvp (res, "osinfo_detail", strbuf);

  if (rc == ERR_WITH_MSG)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "some CUBRID Environments are not available");
    }

  return rc;
}

int
ts_startinfo (nvplist *req, nvplist *res, char *_dbmt_error)
{
  T_SERVER_STATUS_RESULT *cmd_res;
  int retval;

  /* add dblist */
  retval = ut_get_dblist (res, 1);
  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }

  nv_add_nvp (res, "open", "activelist");
  cmd_res = cmd_cms_server_status ();
  if (cmd_res != NULL)
    {
      T_SERVER_STATUS_INFO *info = (T_SERVER_STATUS_INFO *) cmd_res->result;
      int i;
      for (i = 0; i < cmd_res->num_result; i++)
	{
#ifdef JSON_SUPPORT
	  nv_add_nvp (res, "open", "active");
#endif
	  nv_add_nvp (res, "dbname", info[i].db_name);
#ifdef JSON_SUPPORT
	  nv_add_nvp (res, "close", "active");
#endif
	}
    }
  nv_add_nvp (res, "close", "activelist");

  uWriteDBnfo2 (cmd_res);
  cmd_cms_result_free (cmd_res);

  return ERR_NO_ERROR;
}

int
ts_kill_process (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *pid_str;
  int pid;
  char *tgt_name;

  if ((pid_str = nv_get_val (req, "pid")) == NULL)
    {
      strcpy (_dbmt_error, "pid");
      return ERR_PARAM_MISSING;
    }
  tgt_name = nv_get_val (req, "name");

  pid = atoi (pid_str);
  if (pid > 0)
    {
      if (kill (pid, SIGTERM) < 0)
	{
	  char errbuf[CM_STRERROR_BUF_LEN];
	  DBMT_ERR_MSG_SET (_dbmt_error, STRERROR_R (errno, errbuf, sizeof (errbuf)));
	  return ERR_WITH_MSG;
	}
    }

  nv_add_nvp (res, "name", tgt_name);
  uWriteDBnfo ();
  return ERR_NO_ERROR;
}

static int
ts_check_backup_id (const char *backupid)
{
  FILE *infile;
  char strbuf[SIZE_BUFFER_MAX];
  char strbuf_tmp[SIZE_BUFFER_MAX];
  char *conf_item[AUTOBACKUP_CONF_ENTRY_NUM];

  strbuf[0] = '\0';
  strbuf_tmp[0] = '\0';

  infile =
	  fopen (conf_get_dbmt_file (FID_AUTO_BACKUPDB_CONF, strbuf_tmp), "r");
  if (infile == NULL)
    {
      return 0;
    }

  while (fgets (strbuf, sizeof (strbuf), infile))
    {
      ut_trim (strbuf);
      if (strbuf[0] == '#')
	{
	  continue;
	}
      if (string_tokenize (strbuf, conf_item, AUTOBACKUP_CONF_ENTRY_NUM) < 0)
	{
	  continue;
	}
      if (strcmp (conf_item[1], backupid) == 0)
	{
	  fclose (infile);
	  return 1;
	}
    }
  fclose (infile);

  return 0;
}

static int
_check_backup_info (const char *conf_item[], int check_backupid,
		    char *_dbmt_error)
{
  char time_item[5];
  char dbname[NAME_MAX];
  char path_item[PATH_MAX];
  char conf_value_item[NAME_MAX];

  char *token = NULL;
  char *saveptr;

  int i = 0;
  int period_type_exist = 0;
  int period_date_exist = 0;
  int period_date = 0;

  time_item[0] = '\0';
  dbname[0] = '\0';
  path_item[0] = '\0';
  conf_value_item[0] = '\0';

  /* check the validation of dbname */
  snprintf (dbname, NAME_MAX, "%s", conf_item[0]);
  if (_isRegisteredDB (dbname) == 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", conf_item[0]);
      return ERR_DB_NONEXISTANT;
    }
  /* check the validation of backupid */
  if (check_backupid == 1)
    {
      if (ts_check_backup_id (conf_item[1]) == 1)
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		    "backupid(%s) already exist.", conf_item[1]);
	  return ERR_WITH_MSG;
	}
    }
  /* check the validation of path */
  snprintf (path_item, PATH_MAX, "%s", conf_item[2]);
  if (access (path_item, F_OK) < 0)
    {
      if (uCreateDir (path_item) == ERR_NO_ERROR)
	{
	  uRemoveDir (path_item, REMOVE_DIR_FORCED);
	}
      else
	{
	  char errbuf[CM_STRERROR_BUF_LEN];
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "Error : %s : %s",
		    conf_item[2], STRERROR_R (errno, errbuf, sizeof (errbuf)));
	  return ERR_WITH_MSG;
	}
    }
  else if (access (path_item, R_OK | W_OK) < 0)
    {
      char errbuf[CM_STRERROR_BUF_LEN];
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "Error : %s : %s",
		conf_item[2], STRERROR_R (errno, errbuf, sizeof (errbuf)));
      return ERR_WITH_MSG;
    }
  /* check the validation of period_type */
  for (i = 0; i < AUTOBACKUP_PERIOD_TYPE_NUM; i++)
    {
      if (strcmp (conf_item[3], autobackup_period_type[i]) == 0)
	{
	  period_type_exist = 1;
	  break;
	}
    }
  /* 0 is meaning period type is out of autobackup_period_type */
  if (period_type_exist == 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"(%s) is not allowed for parameter(%s).", conf_item[3],
		autobackup_conf_entry[3]);
      return ERR_WITH_MSG;
    }
  /* check the validation of period_date */
  /* period_date: Monthly */
  if ((strcmp (conf_item[3], AUTO_BACKUP_PERIOD_TYPE_MONTHLY) == 0))
    {
      snprintf (conf_value_item, NAME_MAX, "%s", conf_item[4]);
      token = STRTOK (conf_value_item, " ,", &saveptr);
      while (token != NULL)
	{
	  period_date = atoi (token);
	  if ((period_date <= 0) || (period_date > 31))
	    {
	      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
			"(%s) is not allowed for parameter(%s).", token,
			autobackup_conf_entry[4]);
	      return ERR_WITH_MSG;
	    }

	  token = STRTOK (NULL, " ,", &saveptr);
	}
    }
  /* period_date: Weekly */
  else if (strcmp (conf_item[3], AUTO_BACKUP_PERIOD_TYPE_WEEKLY) == 0)
    {
      snprintf (conf_value_item, NAME_MAX, "%s", conf_item[4]);
      token = STRTOK (conf_value_item, " ,", &saveptr);
      while (token != NULL)
	{
	  for (i = 0; i < AUTOBACKUP_PERIOD_WEEK_NUM; i++)
	    {
	      if (strcmp (token, autobackup_period_week[i]) == 0)
		{
		  period_date_exist = 1;
		  break;
		}
	    }
	  /* 0 is meaning period type is out of autobackup_period_type */
	  if (period_date_exist == 0)
	    {
	      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
			"(%s) is not allowed for parameter(%s).", token,
			autobackup_conf_entry[4]);
	      return ERR_WITH_MSG;
	    }

	  period_date_exist = 0;
	  token = STRTOK (NULL, " ,", &saveptr);
	}
    }
  /* period_date: Daily */
  else if (strcmp (conf_item[3], AUTO_BACKUP_PERIOD_TYPE_DAILY) == 0)
    {
      /* do nothing */
    }
  /* period_date: Hourly */
  else if (strcmp (conf_item[3], AUTO_BACKUP_PERIOD_TYPE_HOURLY) == 0)
    {
      period_date = atoi (conf_item[4]);
      if ((period_date <= 0) || (period_date > 24))
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		    "(%s) is not allowed for parameter(%s).", conf_item[4],
		    autobackup_conf_entry[4]);
	  return ERR_WITH_MSG;
	}
    }
  /* period_date: Special */
  else
    {
      snprintf (conf_value_item, NAME_MAX, "%s", conf_item[4]);
      token = STRTOK (conf_value_item, " ,", &saveptr);
      while (token != NULL)
	{
	  /* convert period_date from YYYY-MM-DD into YYYYMMDD */
	  period_date = atoi (token) * 10000;    /* convert year: YYYY0000 */
	  period_date += atoi (token + 5) * 100;    /* convert month: YYYYMM00 */
	  period_date += atoi (token + 8);    /* convert day: YYYYMMDD */

	  if (((period_date / 10000 - 1900) < 0)
	      || (((period_date % 10000) / 100) <= 0)
	      || (((period_date % 10000) / 100) > 12)
	      || ((period_date % 100) <= 0) || ((period_date % 100) > 31))
	    {
	      /* tm_year : True year - 1900 */
	      /* tm_mon : [0, 11] */
	      /* tm_mday : [1, 31] */
	      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
			"(%s) is not allowed for parameter(%s).",
			conf_item[4], autobackup_conf_entry[4]);
	      return ERR_WITH_MSG;
	    }
	  token = STRTOK (NULL, " ,", &saveptr);
	}
    }
  /* check time */
  if (strlen (conf_item[5]) == 4)
    {
      snprintf (time_item, sizeof (time_item), "%s", conf_item[5]);
      if ((time_item[0] < '0') || (time_item[0] >= '3'))
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		    "(%s) is not valid time format for parameter(%s).",
		    conf_item[5], autobackup_conf_entry[5]);
	  return ERR_WITH_MSG;
	}
      if ((time_item[1] < '0') || (time_item[1] > '9'))
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		    "(%s) is not valid time format for parameter(%s).",
		    conf_item[5], autobackup_conf_entry[5]);
	  return ERR_WITH_MSG;
	}
      if ((time_item[0] == '2') && (time_item[1] >= '4'))
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		    "(%s) is not valid time format for parameter(%s).",
		    conf_item[5], autobackup_conf_entry[5]);
	  return ERR_WITH_MSG;
	}
      if ((time_item[2] < '0') || (time_item[2] >= '6'))
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		    "(%s) is not valid time format for parameter(%s).",
		    conf_item[5], autobackup_conf_entry[5]);
	  return ERR_WITH_MSG;
	}
      if ((time_item[3] < '0') || (time_item[3] > '9'))
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		    "(%s) is not valid time format for parameter(%s).",
		    conf_item[5], autobackup_conf_entry[5]);
	  return ERR_WITH_MSG;
	}
    }
  else
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"(%s) is not valid time format for parameter(%s).",
		conf_item[5], autobackup_conf_entry[5]);
      return ERR_WITH_MSG;
    }
  /* check level: 0 (default ), 1, 2 */
  if ((conf_item[6][0] < '0') || (conf_item[6][0] >= '3'))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"(%c) is not allowed for parameter(%s).", conf_item[6][0],
		autobackup_conf_entry[6]);
      return ERR_WITH_MSG;
    }
  return ERR_NO_ERROR;
}

int
ts_backupdb_info (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char db_dir[PATH_MAX], log_dir[PATH_MAX];
  char *tok[3], vinf[COMPOSED_PATH_MAX], buf[LINE_MAX];
  char db_backup_dir[COMPOSED_PATH_MAX];
  FILE *infile;
  struct stat statbuf;

  char *dbname = NULL;

  db_dir[0] = '\0';
  log_dir[0] = '\0';
  vinf[0] = '\0';
  buf[0] = '\0';
  tok[0] = NULL;
  db_backup_dir[0] = '\0';    /* Used for extension for backup path. */

  dbname = nv_get_val (req, "dbname");
  if (dbname == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbname");
      return ERR_PARAM_MISSING;
    }

  if (cms_database_mode (dbname, NULL) == DB_SERVICE_MODE_SA)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }

  if (uRetrieveDBDirectory (dbname, db_dir) != ERR_NO_ERROR)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", dbname);
      return ERR_DBDIRNAME_NULL;
    }

  if (uRetrieveDBLogDirectory (dbname, log_dir) != ERR_NO_ERROR)
    {
      strcpy (_dbmt_error, dbname);
      return ERR_DBDIRNAME_NULL;
    }

  snprintf (vinf, sizeof (vinf), "%s/%s%s", log_dir, dbname,
	    CUBRID_BACKUP_INFO_EXT);

  if (access (vinf, F_OK) < 0)
    {
      goto exit_success;
    }

  if ((infile = fopen (vinf, "rt")) != NULL)
    {
      while (fgets (buf, sizeof (buf), infile))
	{
	  ut_trim (buf);
	  if (string_tokenize (buf, tok, 3) < 0)
	    {
	      continue;
	    }
	  if (stat (tok[2], &statbuf) == 0)
	    {
	      snprintf (vinf, sizeof (vinf), "level%s", tok[0]);
	      nv_add_nvp (res, "open", vinf);
	      nv_add_nvp (res, "path", tok[2]);
	      nv_add_nvp_int (res, "size", statbuf.st_size);
	      ts_add_nvp_time (res, "data", statbuf.st_mtime,
			       "%04d.%02d.%02d.%02d.%02d", NV_ADD_DATE_TIME);
	      nv_add_nvp (res, "close", vinf);
	    }
	}
      fclose (infile);
    }
  else
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", vinf);
      return ERR_PERMISSION;
    }

exit_success:
  /* In CUBRID Manager, $db_dir/backup is default path. */
  snprintf (db_backup_dir, sizeof (db_backup_dir), "%s/backup", db_dir);
  nv_add_nvp (res, "dbdir", db_backup_dir);

  nv_add_nvp_int (res, "freespace", ut_disk_free_space (db_dir));

  return ERR_NO_ERROR;
}

int
ts_unloaddb_info (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *n, *v, buf[1024];
  FILE *infile;
  int flag = 0;
  struct stat statbuf;

  snprintf (buf, sizeof (buf) - 1, "%s/unloaddb.info",
	    sco.szCubrid_databases);
  if ((infile = fopen (buf, "rt")) == NULL)
    {
      return ERR_NO_ERROR;
    }

  while (fgets (buf, sizeof (buf), infile))
    {
      uRemoveCRLF (buf);

      if ((v = strchr (buf, ' ')) == NULL)
	{
	  continue;
	}

      *v = '\0';
      n = buf;
      v++;

      while (*v == ' ')
	{
	  v++;
	}

      if (!strcmp (n, "%"))
	{
	  if (flag == 1)
	    {
	      nv_add_nvp (res, "close", "database");
	    }
	  else
	    {
	      flag = 1;
	    }
	  nv_add_nvp (res, "open", "database");
	  nv_add_nvp (res, "dbname", v);
	}
      else
	{
	  if (stat (v, &statbuf) == 0)
	    {
	      char timestr[64];
	      char tmpbuf[1024];
	      time_to_str (statbuf.st_mtime, "%04d.%02d.%02d %02d:%02d",
			   timestr, TIME_STR_FMT_DATE_TIME);
	      snprintf (tmpbuf, sizeof (tmpbuf) - 1, "%s;%s", v, timestr);
	      nv_add_nvp (res, n, tmpbuf);
	    }
	}
    }
  if (flag == 1)
    {
      nv_add_nvp (res, "close", "database");
    }
  fclose (infile);

  return ERR_NO_ERROR;
}

/* backup automation */

int
ts_get_backup_info (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname;
  FILE *infile;
  char strbuf[1024];
  char *conf_item[AUTOBACKUP_CONF_ENTRY_NUM];
  int i;

  if ((dbname = nv_get_val (req, "_DBNAME")) == NULL)
    {
      strcpy (_dbmt_error, "database name");
      return ERR_PARAM_MISSING;
    }

  nv_add_nvp (res, "dbname", dbname);
  infile = fopen (conf_get_dbmt_file (FID_AUTO_BACKUPDB_CONF, strbuf), "r");
  if (infile == NULL)
    {
      return ERR_NO_ERROR;
    }

  while (fgets (strbuf, sizeof (strbuf), infile))
    {
      ut_trim (strbuf);
      if (strbuf[0] == '#')
	{
	  continue;
	}
      if (string_tokenize (strbuf, conf_item, AUTOBACKUP_CONF_ENTRY_NUM) < 0)
	{
	  continue;
	}
      if (strcmp (conf_item[0], dbname) == 0)
	{
#ifdef JSON_SUPPORT
	  nv_add_nvp (res, "open", dbname);
#endif
	  for (i = 0; i < AUTOBACKUP_CONF_ENTRY_NUM; i++)
	    {
	      nv_add_nvp (res, autobackup_conf_entry[i], conf_item[i]);
	    }
#ifdef JSON_SUPPORT
	  nv_add_nvp (res, "close", dbname);
#endif
	}
    }
  fclose (infile);

  return ERR_NO_ERROR;
}

int
ts_set_backup_info (nvplist *req, nvplist *res, char *_dbmt_error)
{
  FILE *infile, *outfile;
  char line[LINE_MAX], tmpfile[PATH_MAX];
  char autofilepath[PATH_MAX];
  const char *conf_item[AUTOBACKUP_CONF_ENTRY_NUM];

  int i = 0;
  int retval = 0;
  int no_auto_job = 1;        /* 1 means there is no valid auto job */
  int backupid_exist = 0;

  autofilepath[0] = '\0';
  line[0] = '\0';
  tmpfile[0] = '\0';

  for (i = 0; i < AUTOBACKUP_CONF_ENTRY_NUM - 1; i++)
    {
      conf_item[i] = nv_get_val (req, autobackup_conf_entry[i]);
      if (conf_item[i] == NULL)
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s",
		    autobackup_conf_entry[i]);
	  return ERR_PARAM_MISSING;
	}

      if (strcmp (autobackup_conf_entry[i], "path") == 0)
	{
	  /*
	   * The auto backup job (aj_backupdb ()) creates and writes this
	   * directory later, as backupdb does: checked the same way, for the
	   * database (conf_item[0], read before "path"). Checked again when the
	   * job runs.
	   */
	  if (!is_authorized_db_path (conf_item[i], conf_item[0], _dbmt_error))
	    {
	      return ERR_WITH_MSG;
	    }
	}
    }

  conf_item[AUTOBACKUP_CONF_ENTRY_NUM - 1] =
	  nv_get_val (req, autobackup_conf_entry[AUTOBACKUP_CONF_ENTRY_NUM - 1]);
  if (conf_item[AUTOBACKUP_CONF_ENTRY_NUM - 1] == NULL)
    {
      conf_item[AUTOBACKUP_CONF_ENTRY_NUM - 1] = "1";
    }

  retval = _check_backup_info (conf_item, 0, _dbmt_error);
  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }

  /*
   * autobackupdb.conf is also rewritten by auto_conf_delete ()/
   * auto_conf_rename ()
   */
  file_resource_guard guard (*cm_auto_conf_mutex (), FID_LOCK_AUTO_CONF);
  if (!guard.ok ())
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "internal lock error");
      return ERR_WITH_MSG;
    }

  conf_get_dbmt_file (FID_AUTO_BACKUPDB_CONF, autofilepath);
  if (access (autofilepath, F_OK) < 0)
    {
      outfile = fopen (autofilepath, "w");
      if (outfile == NULL)
	{
	  strcpy (_dbmt_error, autofilepath);
	  return ERR_FILE_OPEN_FAIL;
	}
      for (i = 0; i < AUTOBACKUP_CONF_ENTRY_NUM; i++)
	{
	  fprintf (outfile, "%s ", conf_item[i]);
	}
      fprintf (outfile, "\n");
      fclose (outfile);
      return ERR_NO_ERROR;
    }

  if ((infile = fopen (autofilepath, "r")) == NULL)
    {
      strcpy (_dbmt_error, autofilepath);
      return ERR_FILE_OPEN_FAIL;
    }
  gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task", TS_SETBACKUPINFO, PATH_MAX);
  if ((outfile = fopen (tmpfile, "w")) == NULL)
    {
      fclose (infile);
      return ERR_TMPFILE_OPEN_FAIL;
    }
  while (fgets (line, sizeof (line), infile))
    {
      char conf_dbname[128], conf_backupid[128];

      if (sscanf (line, "%127s %127s", conf_dbname, conf_backupid) < 2)
	{
	  continue;
	}

      no_auto_job = 0;        /* 0 means there is some auto job in autobackupdb.conf */

      if ((strcmp (conf_dbname, conf_item[0]) == 0) &&
	  (strcmp (conf_backupid, conf_item[1]) == 0))
	{
	  for (i = 0; i < AUTOBACKUP_CONF_ENTRY_NUM; i++)
	    {
	      fprintf (outfile, "%s ", conf_item[i]);
	    }
	  fprintf (outfile, "\n");
	  backupid_exist = 1;
	}
      else
	{
	  fputs (line, outfile);
	}
    }
  fclose (infile);
  fclose (outfile);

  move_file (tmpfile, autofilepath);
  /* if config file is valid but no auto job plan, create it. */
  if (no_auto_job == 1)
    {
      outfile = fopen (autofilepath, "w");
      if (outfile == NULL)
	{
	  strcpy (_dbmt_error, autofilepath);
	  return ERR_FILE_OPEN_FAIL;
	}
      for (i = 0; i < AUTOBACKUP_CONF_ENTRY_NUM; i++)
	{
	  fprintf (outfile, "%s ", conf_item[i]);
	}
      fprintf (outfile, "\n");
      fclose (outfile);
      return ERR_NO_ERROR;
    }
  /* if config file is valid and there is some auto job plan, but no special backupid, throw exception */
  if (backupid_exist == 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"Backup plan does not exist. backupid is %s.", conf_item[1]);
      return ERR_WITH_MSG;
    }
  return ERR_NO_ERROR;
}

int
ts_add_backup_info (nvplist *req, nvplist *res, char *_dbmt_error)
{
  FILE *outfile;
  char autofilepath[PATH_MAX];
  const char *conf_item[AUTOBACKUP_CONF_ENTRY_NUM];

  int i = 0;
  int retval = 0;

  autofilepath[0] = '\0';

  for (i = 0; i < AUTOBACKUP_CONF_ENTRY_NUM - 1; i++)
    {
      conf_item[i] = nv_get_val (req, autobackup_conf_entry[i]);
      if (conf_item[i] == NULL)
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s",
		    autobackup_conf_entry[i]);
	  return ERR_PARAM_MISSING;
	}

      if (strcmp (autobackup_conf_entry[i], "path") == 0)
	{
	  /*
	   * The auto backup job (aj_backupdb ()) creates and writes this
	   * directory later, as backupdb does: checked the same way, for the
	   * database (conf_item[0], read before "path"). Checked again when the
	   * job runs.
	   */
	  if (!is_authorized_db_path (conf_item[i], conf_item[0], _dbmt_error))
	    {
	      return ERR_WITH_MSG;
	    }
	}
    }

  conf_item[AUTOBACKUP_CONF_ENTRY_NUM - 1] =
	  nv_get_val (req, autobackup_conf_entry[AUTOBACKUP_CONF_ENTRY_NUM - 1]);
  if (conf_item[AUTOBACKUP_CONF_ENTRY_NUM - 1] == NULL)
    {
      conf_item[AUTOBACKUP_CONF_ENTRY_NUM - 1] = "1";
    }

  retval = _check_backup_info (conf_item, 1, _dbmt_error);
  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }

  file_resource_guard guard (*cm_auto_conf_mutex (), FID_LOCK_AUTO_CONF);
  if (!guard.ok ())
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "internal lock error");
      return ERR_WITH_MSG;
    }

  conf_get_dbmt_file (FID_AUTO_BACKUPDB_CONF, autofilepath);
  if ((outfile = fopen (autofilepath, "a")) == NULL)
    {
      strcpy (_dbmt_error, autofilepath);
      return ERR_FILE_OPEN_FAIL;
    }
  for (i = 0; i < AUTOBACKUP_CONF_ENTRY_NUM; i++)
    {
      fprintf (outfile, "%s ", conf_item[i]);
    }
  fprintf (outfile, "\n");

  fclose (outfile);

  return ERR_NO_ERROR;
}

int
ts_delete_backup_info (nvplist *req, nvplist *res, char *_dbmt_error)
{
  FILE *infile, *outfile;
  char line[LINE_MAX], tmpfile[PATH_MAX];
  char autofilepath[PATH_MAX];

  char *dbname = NULL;
  char *backupid = NULL;

  line[0] = '\0';
  tmpfile[0] = '\0';
  autofilepath[0] = '\0';

  dbname = nv_get_val (req, "dbname");
  if (dbname == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "dbname");
      return ERR_PARAM_MISSING;
    }

  backupid = nv_get_val (req, "backupid");
  if (backupid == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "backupid");
      return ERR_PARAM_MISSING;
    }
  if (ts_check_backup_id (backupid) == 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"Backup plan does not exist. backupid is %s.", backupid);
      return ERR_WITH_MSG;
    }

  file_resource_guard guard (*cm_auto_conf_mutex (), FID_LOCK_AUTO_CONF);
  if (!guard.ok ())
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "internal lock error");
      return ERR_WITH_MSG;
    }

  conf_get_dbmt_file (FID_AUTO_BACKUPDB_CONF, autofilepath);
  if ((infile = fopen (autofilepath, "r")) == NULL)
    {
      strcpy (_dbmt_error, autofilepath);
      return ERR_FILE_OPEN_FAIL;
    }
  gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task", TS_DELETEBACKUPINFO, PATH_MAX);
  if ((outfile = fopen (tmpfile, "w")) == NULL)
    {
      fclose (infile);
      return ERR_TMPFILE_OPEN_FAIL;
    }

  while (fgets (line, sizeof (line), infile))
    {
      char conf_dbname[128], conf_backupid[128];

      if (sscanf (line, "%127s %127s", conf_dbname, conf_backupid) != 2)
	{
	  continue;
	}
      if ((strcmp (conf_dbname, dbname) != 0) ||
	  backupid == NULL || (strcmp (conf_backupid, backupid) != 0))
	{
	  fputs (line, outfile);
	}
    }
  fclose (infile);
  fclose (outfile);
  move_file (tmpfile, autofilepath);
  return ERR_NO_ERROR;
}

int
ts_get_log_info (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname, log_dir[PATH_MAX], buf[COMPOSED_PATH_MAX];
  char err_log_path[PATH_MAX];
  T_DB_ERR_LOG_PATH err_log;
  struct stat statbuf;
#if defined(WINDOWS)
  WIN32_FIND_DATA data;
  HANDLE handle;
  int found;
#else
  DIR *dirp = NULL;
  struct dirent *dp = NULL;
#endif
  char find_file[PATH_MAX];
  char *fname;

  dbname = nv_get_val (req, "_DBNAME");

  if ((dbname == NULL)
      || (uRetrieveDBDirectory (dbname, log_dir) != ERR_NO_ERROR))
    {
      if (dbname != NULL)
	{
	  strcpy (_dbmt_error, dbname);
	}
      return ERR_DBDIRNAME_NULL;
    }

  nv_add_nvp (res, "dbname", dbname);
  nv_add_nvp (res, "open", "loginfo");

  /* error_log of cubrid.conf: a relative path is under $CUBRID/log, as the engine has it */
  err_log = ts_get_db_err_log_path (dbname, err_log_path, sizeof (err_log_path));
  if (err_log == DB_ERR_LOG_PATH_NOT_SET)
    {
      snprintf (buf, sizeof (buf) - 1, "%s/%s.err", log_dir, dbname);
    }
  else if (err_log == DB_ERR_LOG_PATH_RESOLVED)
    {
      snprintf (buf, sizeof (buf) - 1, "%s", err_log_path);
    }

  /*
   * a regular file only, as the files of the directory below and getdberrorlog: not a directory
   * that error_log names by mistake, e.g. error_log=server
   */
  if (err_log != DB_ERR_LOG_PATH_UNRESOLVABLE && stat (buf, &statbuf) == 0
      && ut_is_regular_file_mode (statbuf.st_mode))
    {
      nv_add_nvp (res, "open", "log");
      nv_add_nvp (res, "path", buf);
      nv_add_nvp (res, ENCRYPT_ARG ("owner"),
		  get_user_name (statbuf.st_uid, buf));
      nv_add_nvp_int (res, "size", statbuf.st_size);
      ts_add_nvp_time (res, "lastupdate", statbuf.st_mtime, "%04d.%02d.%02d",
		       NV_ADD_DATE);
      nv_add_nvp (res, "close", "log");
    }

  snprintf (buf, sizeof (buf) - 1, "%s/cub_server.err", log_dir);
  if (stat (buf, &statbuf) == 0)
    {
      nv_add_nvp (res, "open", "log");
      nv_add_nvp (res, "path", buf);
      nv_add_nvp (res, ENCRYPT_ARG ("owner"),
		  get_user_name (statbuf.st_uid, buf));
      nv_add_nvp_int (res, "size", statbuf.st_size);
      ts_add_nvp_time (res, "lastupdate", statbuf.st_mtime, "%04d.%02d.%02d",
		       NV_ADD_DATE);
      nv_add_nvp (res, "close", "log");
    }

  /* looked up once here, not for each file of the directory */
  const ut_file_entry err_log_file (err_log == DB_ERR_LOG_PATH_RESOLVED ? err_log_path : "");
  const std::string server_log_dir = std::string (sco.szCubrid) + "/" + CUBRID_ERROR_LOG_DIR;

  snprintf (find_file, PATH_MAX - 1, "%s/%s", sco.szCubrid,
	    CUBRID_ERROR_LOG_DIR);
#if defined(WINDOWS)
  snprintf (&find_file[strlen (find_file)], PATH_MAX - strlen (find_file) - 1,
	    "/*");
  if ((handle = FindFirstFile (find_file, &data)) == INVALID_HANDLE_VALUE)
#else
  if ((dirp = opendir (find_file)) == NULL)
#endif
    {
      nv_add_nvp (res, "close", "loginfo");
      return ERR_NO_ERROR;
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
      if (!ut_is_db_server_err_log (fname, dbname))
	{
	  continue;
	}
      snprintf (buf, sizeof (buf) - 1, "%s/%s/%s", sco.szCubrid,
		CUBRID_ERROR_LOG_DIR, fname);
      if (err_log == DB_ERR_LOG_PATH_RESOLVED && err_log_file.is (server_log_dir, fname))
	{
	  /* the error_log of cubrid.conf, listed above */
	  continue;
	}
      if (stat (buf, &statbuf) == 0 && ut_is_regular_file_mode (statbuf.st_mode))
	{
	  nv_add_nvp (res, "open", "log");
	  nv_add_nvp (res, "path", buf);
	  nv_add_nvp (res, ENCRYPT_ARG ("owner"),
		      get_user_name (statbuf.st_uid, buf));
	  nv_add_nvp_int (res, "size", statbuf.st_size);
	  ts_add_nvp_time (res, "lastupdate", statbuf.st_mtime,
			   "%04d.%02d.%02d", NV_ADD_DATE);
	  nv_add_nvp (res, "close", "log");
	}
    }
#if defined(WINDOWS)
  FindClose (handle);
#else
  closedir (dirp);
#endif

  nv_add_nvp (res, "close", "loginfo");
  return ERR_NO_ERROR;
}

int
ts_view_log (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *filepath, *startline, *endline, buf[1024];
  FILE *infile;
  int no_line = 0, start, end;

  filepath = nv_get_val (req, "path");
  if (filepath == NULL)
    {
      strcpy (_dbmt_error, "filepath");
      return ERR_PARAM_MISSING;
    }

  if (!is_authorized_filename (filepath, FOR_READ, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  startline = nv_get_val (req, "start");
  endline = nv_get_val (req, "end");

  start = (startline == NULL ? -1 : atoi (startline));
  end = (endline == NULL ? -1 : atoi (endline));

  if ((infile = fopen (filepath, "rt")) == NULL)
    {
      sprintf (_dbmt_error, "%s", filepath);
      return ERR_FILE_OPEN_FAIL;
    }

  nv_add_nvp (res, "path", filepath);
  nv_add_nvp (res, "open", "log");
  while (fgets (buf, sizeof (buf), infile))
    {
      no_line++;
      if (start != -1 && end != -1)
	{
	  if (start > no_line || end < no_line)
	    {
	      continue;
	    }
	}

      uRemoveCRLF (buf);
      nv_add_nvp (res, "line", buf);
    }
  nv_add_nvp (res, "close", "log");
  fclose (infile);

  if (start != -1 && end != -1)
    {
      nv_add_nvp_int (res, "start", (start > no_line ? no_line : start));
      nv_add_nvp_int (res, "end", (end > no_line ? no_line : end));
    }

  nv_add_nvp_int (res, "total", no_line);

  return ERR_NO_ERROR;
}

int
ts_reset_log (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *path;
  FILE *outfile;

  path = nv_get_val (req, "path");
  if (path == NULL)
    {
      strcpy (_dbmt_error, "filepath");
      return ERR_PARAM_MISSING;
    }

  /* resetlog truncates the file: refuse $CUBRID/bin, lib, java as for any write */
  if (!is_authorized_filename (path, FOR_WRITE, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  outfile = fopen (path, "w");
  if (outfile == NULL)
    {
      strcpy (_dbmt_error, path);
      return ERR_FILE_OPEN_FAIL;
    }
  fclose (outfile);

  return ERR_NO_ERROR;
}

int
ts_get_auto_add_vol (nvplist *req, nvplist *res, char *_dbmt_error)
{
  FILE *infile = NULL;
  char *dbname;
  char strbuf[1024], file[PATH_MAX];
  char *conf_item[AUTOADDVOL_CONF_ENTRY_NUM];
  int i;

  if ((dbname = nv_get_val (req, "_DBNAME")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "database name");
      return ERR_PARAM_MISSING;
    }

  nv_add_nvp (res, autoaddvol_conf_entry[1], "OFF");
  nv_add_nvp (res, autoaddvol_conf_entry[2], "0.0");
  nv_add_nvp (res, autoaddvol_conf_entry[3], "0");
  nv_add_nvp (res, autoaddvol_conf_entry[4], "OFF");
  nv_add_nvp (res, autoaddvol_conf_entry[5], "0.0");
  nv_add_nvp (res, autoaddvol_conf_entry[6], "0");

  infile = fopen (conf_get_dbmt_file (FID_AUTO_ADDVOLDB_CONF, file), "r");
  if (infile == NULL)
    {
      return ERR_NO_ERROR;
    }

  while (fgets (strbuf, sizeof (strbuf), infile))
    {
      ut_trim (strbuf);
      if (strbuf[0] == '#')
	{
	  continue;
	}
      if (string_tokenize (strbuf, conf_item, AUTOADDVOL_CONF_ENTRY_NUM) < 0)
	{
	  continue;
	}
      if (strcmp (conf_item[0], dbname) == 0)
	{
	  for (i = 1; i < AUTOADDVOL_CONF_ENTRY_NUM; i++)
	    {
	      nv_update_val (res, autoaddvol_conf_entry[i], conf_item[i]);
	    }
	  break;
	}
    }
  fclose (infile);

  return ERR_NO_ERROR;
}

int
ts_set_auto_add_vol (nvplist *req, nvplist *res, char *_dbmt_error)
{
  FILE *infile, *outfile;
  char line[1024], tmpfile[PATH_MAX];
  char auto_addvol_conf_file[PATH_MAX];
  char *conf_item[AUTOADDVOL_CONF_ENTRY_NUM];
  int i;

  if ((conf_item[0] = nv_get_val (req, "_DBNAME")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "database name");
      return ERR_PARAM_MISSING;
    }

  for (i = 1; i < AUTOADDVOL_CONF_ENTRY_NUM; i++)
    {
      conf_item[i] = nv_get_val (req, autoaddvol_conf_entry[i]);
      if (conf_item[i] == NULL)
	{
	  strcpy (_dbmt_error, autoaddvol_conf_entry[i]);
	  return ERR_PARAM_MISSING;
	}
    }

  file_resource_guard guard (*cm_auto_conf_mutex (), FID_LOCK_AUTO_CONF);
  if (!guard.ok ())
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "internal lock error");
      return ERR_WITH_MSG;
    }

  conf_get_dbmt_file (FID_AUTO_ADDVOLDB_CONF, auto_addvol_conf_file);
  if (access (auto_addvol_conf_file, F_OK) < 0)
    {
      outfile = fopen (auto_addvol_conf_file, "w");
      if (outfile == NULL)
	{
	  strcpy (_dbmt_error, auto_addvol_conf_file);
	  return ERR_FILE_OPEN_FAIL;
	}
      for (i = 0; i < AUTOADDVOL_CONF_ENTRY_NUM; i++)
	{
	  fprintf (outfile, "%s ", conf_item[i]);
	}
      fprintf (outfile, "\n");
      fclose (outfile);
      return ERR_NO_ERROR;
    }

  infile = fopen (auto_addvol_conf_file, "r");
  if (infile == NULL)
    {
      strcpy (_dbmt_error, auto_addvol_conf_file);
      return ERR_FILE_OPEN_FAIL;
    }
  gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task", TS_SETAUTOADDVOL, PATH_MAX);
  outfile = fopen (tmpfile, "w");
  if (outfile == NULL)
    {
      fclose (infile);
      return ERR_TMPFILE_OPEN_FAIL;
    }

  while (fgets (line, sizeof (line), infile))
    {
      char conf_dbname[128];

      if (sscanf (line, "%127s", conf_dbname) < 1)
	{
	  continue;
	}

      if (strcmp (conf_dbname, conf_item[0]) != 0)
	{
	  fputs (line, outfile);
	}
    }
  for (i = 0; i < AUTOADDVOL_CONF_ENTRY_NUM; i++)
    {
      fprintf (outfile, "%s ", conf_item[i]);
    }
  fprintf (outfile, "\n");
  fclose (infile);
  fclose (outfile);

  move_file (tmpfile, auto_addvol_conf_file);

  return ERR_NO_ERROR;
}

int
ts_get_addvol_status (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname = NULL;
  char dbdir[PATH_MAX];

  if ((dbname = nv_get_val (req, "_DBNAME")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "database name");
      return ERR_PARAM_MISSING;
    }

  if (uRetrieveDBDirectory (dbname, dbdir) != ERR_NO_ERROR)
    {
      strcpy (_dbmt_error, dbname);
      return ERR_DBDIRNAME_NULL;
    }

  nv_add_nvp_int (res, "freespace", ut_disk_free_space (dbdir));
  nv_add_nvp (res, "volpath", dbdir);
  return ERR_NO_ERROR;
}

int
ts_get_tran_info (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname = NULL;
  char *dbpasswd = NULL;
  char *user = NULL;
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  int ha_mode = 0;
  char buf[1024];
  char tmpfile[PATH_MAX];
  char errfile[PATH_MAX];
  FILE *infile = NULL;
  char *tok[9];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[10];
  int argc = 0;
  int retval = 0;
  int tmp = 0;
  T_DB_SERVICE_MODE db_mode;
  int num_queries = 0;
  char *query_p = NULL;
  int query_file_size;
  TS_SQL_INFO *sql_info = NULL;
  int has_comma[] = {0, 0, 0, 0, 0, 0, 0, 1, 0};

  cmd_name[0] = '\0';
  buf[0] = '\0';
  tmpfile[0] = '\0';
  errfile[0] = '\0';
  dbname_at_hostname[0] = '\0';

  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      strncpy (_dbmt_error, "dbname", DBMT_ERROR_MSG_SIZE);
      return ERR_PARAM_MISSING;
    }

  if (cubrid_version_major < 11)
    {
      if ((user = nv_get_val (req, "dbuser")) == NULL)
	{
	  strncpy (_dbmt_error, "dbuser", DBMT_ERROR_MSG_SIZE);
	  return ERR_PARAM_MISSING;
	}
      dbpasswd = nv_get_val (req, "dbpasswd");
    }

  /* get database mode. */
  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      strncpy (_dbmt_error, dbname, DBMT_ERROR_MSG_SIZE);
      return ERR_STANDALONE_MODE;
    }

  gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task", TS_GETTRANINFO, PATH_MAX);
  gen_tempfile_path (errfile, sco.dbmt_tmp_dir, "DBMT_task_err", TS_GETTRANINFO, PATH_MAX);

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_TRANLIST;

  if (cubrid_version_major < 11)
    {
      argv[argc++] = "--" TRANLIST_USER_L;
      argv[argc++] = user;

      if (dbpasswd != NULL)
	{
	  argv[argc++] = "--" TRANLIST_PASSWORD_L;
	  argv[argc++] = dbpasswd;
	}
    }

  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname,
			     sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = dbname;
    }

  argv[argc++] = NULL;

  retval = run_child_env (argv, RUN_FOREGROUND, NULL, tmpfile, errfile, NULL);    /* tranlist */
  if (retval < 0)
    {
      strncpy (_dbmt_error, argv[0], DBMT_ERROR_MSG_SIZE);
      return ERR_SYSTEM_CALL;
    }

  if ((infile = fopen (errfile, "r")) == NULL)
    {
      return ERR_TMPFILE_OPEN_FAIL;
    }

  retval = ERR_NO_ERROR;
  tmp = 0;
  while (fgets (buf, sizeof (buf), infile))
    {
      ut_trim (buf);
      strncpy (_dbmt_error + tmp, buf, DBMT_ERROR_MSG_SIZE - tmp);
      tmp += (int) strlen (buf);
      retval = ERR_WITH_MSG;
    }

  if (retval != ERR_NO_ERROR)
    {
      fclose (infile);
      unlink (tmpfile);
      unlink (errfile);
      return retval;
    }

  fclose (infile);

  if ((num_queries = get_sql_info (tmpfile, &query_file_size)) > 0)
    {
      query_p = (char *) calloc (1, query_file_size);
      sql_info = (TS_SQL_INFO *) calloc (num_queries, sizeof (TS_SQL_INFO));
      retval = get_sql_text (tmpfile, query_p, sql_info, query_file_size);

      if (retval != num_queries)
	{
	  num_queries = 0;
	  if (query_p)
	    {
	      free (query_p);
	      query_p = NULL;
	    }

	  if (sql_info)
	    {
	      free (sql_info);
	      sql_info = NULL;
	    }
	}
    }

  if ((infile = fopen (tmpfile, "rt")) == NULL)
    {
      return ERR_TMPFILE_OPEN_FAIL;
    }
  nv_add_nvp (res, "dbname", dbname);
  nv_add_nvp (res, "open", "transactioninfo");
  while (fgets (buf, sizeof (buf), infile))
    {
      if (buf[0] == '-')
	{
	  break;
	}
    }
  while (fgets (buf, sizeof (buf), infile))
    {
      ut_trim (buf);
      if (buf[0] == '-')
	{
	  break;
	}
      if (string_tokenize3 (buf, tok, 9, has_comma) < 0)
	{
	  continue;
	}
      nv_add_nvp (res, "open", "transaction");
      nv_add_nvp (res, "tranindex", tok[0]);
      nv_add_nvp (res, ENCRYPT_ARG ("user"), tok[1]);
      nv_add_nvp (res, "host", tok[2]);
      nv_add_nvp (res, "pid", tok[3]);
      nv_add_nvp (res, "program", tok[4]);
      nv_add_nvp (res, "query_time", tok[5]);
      nv_add_nvp (res, "tran_time", tok[6]);
      nv_add_nvp (res, "wait_for_lock_holder", tok[7]);
      if (strncmp (tok[8], "***", 3) == 0)
	{
	  nv_add_nvp (res, "SQL_ID", "empty");
	}
      else
	{
	  int i;
	  char *qbuf;

	  nv_add_nvp (res, "SQL_ID", tok[8]);

	  for (i = 0; i < num_queries; i++)
	    {
	      if (strncmp (sql_info[i].sql_id, tok[8], strlen (tok[8])) == 0)
		{
		  qbuf = (char *) calloc (1, sql_info[i].len + 1);
		  if (qbuf != NULL)
		    {
		      strncpy (qbuf, query_p + sql_info[i].offset, sql_info[i].len);
		      nv_add_nvp (res, "SQL_Text", qbuf);

		      free (qbuf);
		    }
		}
	    }
	}
      nv_add_nvp (res, "close", "transaction");
    }
  nv_add_nvp (res, "close", "transactioninfo");

  if (query_p)
    {
      free (query_p);
    }

  if (sql_info)
    {
      free (sql_info);
    }

  fclose (infile);
  unlink (tmpfile);
  unlink (errfile);

  return ERR_NO_ERROR;
}

/*
 * Find file size of output file from 'cubrid tranlist database'
 * and number of SQL inside in it. (for calloc info)
 */

static int
get_sql_info (char *dbmt_file, int *file_size)
{
  int num_queries = 0;
  struct stat sb;
  FILE *qry_fp;
  char buf[4096];
  const char *sql_id_mark = "SQL_ID:";
  int sql_id_mark_len = strlen (sql_id_mark);

  if (stat (dbmt_file, &sb) < 0)
    {
      return -1;
    }

  if ((qry_fp = fopen (dbmt_file, "r")) == NULL)
    {
      return -1;
    }

  while (fgets (buf, sizeof (buf), qry_fp))
    {
      if (strncmp (buf, sql_id_mark, sql_id_mark_len) == 0)
	{
	  num_queries++;
	}
    }

  *file_size = sb.st_size;
  fclose (qry_fp);

  return num_queries;
}

/*
 * Mainiatin single dimension arrary to store all SQL_Text
 * And keep offset, length info for each SQL text in TS_SQL_INFO array
 * on query_p array.
 */

static int
get_sql_text (char *tmpfile, char *query_p, TS_SQL_INFO *sql_info, int query_file_size)
{
  FILE *qry_fp;
  int num_queries = 0;
  int sql_index = 0;
  int idx = 0;
  int offset = 0;
  int ret = -1;
  char buf[4096];
  char *sqlid_p;
  char *newline_p;
  const char *sql_id_mark = "SQL_ID:";
  int sql_id_mark_len = strlen (sql_id_mark);


  if ((qry_fp = fopen (tmpfile, "r")) == NULL)
    {
      return -1;
    }

  while (fgets (buf, sizeof (buf), qry_fp))
    {
      if (strncmp (buf, sql_id_mark, sql_id_mark_len) != 0)
	{
	  continue;
	}

      sqlid_p = strchr (buf, ':');
      if (sqlid_p == NULL || strlen (sqlid_p) < 2)
	{
	  continue;
	}

      sqlid_p+= 2; /* example tranlit output look like: SQL_ID: 5d5807aaab63c */

      newline_p = strchr (sqlid_p, '\n');
      if (newline_p)
	{
	  *newline_p = '\0';
	}

      num_queries++;
      snprintf (sql_info[sql_index].sql_id, sizeof (sql_info[sql_index].sql_id), "%s", sqlid_p);

      ret = get_next_sqltext (qry_fp, query_p, offset, query_file_size);
      if (ret > 0)
	{
	  sql_info[sql_index].offset = offset;
	  sql_info[sql_index].len = ret - offset;
	  offset = ret;
	}

      sql_index++;

    }

  fclose (qry_fp);

  return num_queries;
}

/*
 * A SQLText from tranlist output:
 *
 * 1. From 'Tran index : ..' to <newline> <EOF>
 * 2. From 'Tran index : ..' to <newline> and Before Next SQL ('SQL_ID:', ...)
 */

static int
get_next_sqltext (FILE *qfp, char *qry_buf, int offset_v, int query_file_size)
{
  bool found = false;
  bool end_of_query = false;
  const char *tran_index_mark = "Tran index :";
  const char *sql_id_mark = "SQL_ID:";
  char buf[4096];
  int offset = offset_v;
  int tran_index_mark_len = strlen (tran_index_mark);
  int line_length;

  if (qfp == NULL || qry_buf == NULL)
    {
      return -1;
    }

  while (fgets (buf, sizeof (buf), qfp))
    {
      if (found == false)         /* skip util we meet 'Tran Index :' line */
	{
	  if (strncmp (buf, tran_index_mark, tran_index_mark_len) == 0)
	    {
	      found = true;
	      continue;
	    }
	}

      line_length = strlen (buf);

      if (line_length == 1)      /* it could be only newline */
	{
	  char sbuf[4096];

	  if (fgets (sbuf, sizeof (sbuf), qfp) == NULL || strncmp (sbuf, sql_id_mark, strlen (sql_id_mark)) == 0)
	    {
	      qry_buf[offset - 1] = '\0';
	      end_of_query = true;

	      if (!feof (qfp))
		{
		  fseek (qfp, - (long) strlen (sbuf), SEEK_CUR); /* push back to iostream */
		}
	      break;
	    }
	}

      if ((offset + line_length) >= query_file_size)
	{
	  return -1;
	}

      memcpy (qry_buf + offset, buf, line_length);      /* copy a SQL text into qry_buf */

      offset += line_length;
      if (end_of_query)
	{
	  break;
	}
    }

  return offset;
}


/*
 *  read stdout and stderr files as error message.
 *
 */
static void
read_stdout_stderr_as_err (char *stdout_file, char *stderr_file,
			   char *_dbmt_error)
{
  FILE *fp;
  int len = 0;
  int len_tmp = 0;
  char buf[1024];

  if (stderr_file != NULL && access (stderr_file, F_OK) == 0)
    {
      fp = fopen (stderr_file, "r");
      if (fp != NULL)
	{
	  while (fgets (buf, sizeof (buf), fp) != NULL)
	    {
	      ut_trim (buf);
	      len_tmp = (int) strlen (buf);

	      if (len_tmp < DBMT_ERROR_MSG_SIZE - len - 1)
		{
		  strcpy (_dbmt_error, buf);
		  _dbmt_error += len_tmp;
		  len += len_tmp;
		}
	      else
		{
		  strcpy_limit (_dbmt_error, buf, DBMT_ERROR_MSG_SIZE - len);
		  strcpy_limit (_dbmt_error + DBMT_ERROR_MSG_SIZE - len - 4,
				"...", 4);
		  break;
		}
	    }
	  fclose (fp);
	}
    }

  if (stdout_file != NULL && access (stdout_file, F_OK) == 0)
    {
      fp = fopen (stdout_file, "r");
      if (fp != NULL)
	{
	  while (fgets (buf, sizeof (buf), fp) != NULL)
	    {
	      ut_trim (buf);
	      len_tmp = (int) strlen (buf);

	      if (len_tmp < DBMT_ERROR_MSG_SIZE - len - 1)
		{
		  strcpy (_dbmt_error, buf);
		  _dbmt_error += len_tmp;
		  len += len_tmp;
		}
	      else
		{
		  strcpy_limit (_dbmt_error, buf, DBMT_ERROR_MSG_SIZE - len);
		  strcpy_limit (_dbmt_error + DBMT_ERROR_MSG_SIZE - len - 4,
				"...", 4);
		  break;
		}
	    }
	  fclose (fp);
	}
    }
}

int
ts_killtran (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname = NULL;
  char *dbpasswd = NULL;
  char *type = NULL;
  char *param = NULL;
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  char task_name[TASKNAME_LEN];
  const char *argv[10];
  int ha_mode = 0;
  int argc = 0;
  int is_need_param = 1;
  int retval = 0;
  T_DB_SERVICE_MODE db_mode;

  task_name[0] = '\0';
  dbname_at_hostname[0] = '\0';
  cmd_name[0] = '\0';

  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      strcpy (_dbmt_error, "dbname");
      return ERR_PARAM_MISSING;
    }

  /*
   * killtran needs only the DBA password. Take it from the request's own
   * dbpasswd (CUBRID Admin's _DBPASSWD arrives here as dbpasswd, see
   * cub_accept_legacy_db_keys ()); without one, fall back to the DB login
   * the request processing filled in (_DBPASSWD: this session's login, or
   * empty). The decision there uses dbpasswd only together with dbuser, so
   * a password sent alone would otherwise be ignored.
   */
  if ((dbpasswd = nv_get_val (req, "dbpasswd")) == NULL)
    {
      dbpasswd = nv_get_val (req, "_DBPASSWD");
    }

  if ((type = nv_get_val (req, "type")) == NULL)
    {
      strcpy (_dbmt_error, "type");
      return ERR_PARAM_MISSING;
    }

  param = nv_get_val (req, "parameter");

  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_KILLTRAN;
  if (dbpasswd != NULL)
    {
      if (strcmp (type, "i") == 0 || strcmp (type, "u") == 0 || strcmp (type, "h") == 0 || strcmp (type, "p") == 0
	  || strcmp (type, "s") == 0)
	{
	  argv[argc++] = "--" KILLTRAN_DBA_PASSWORD_L;
	  argv[argc++] = dbpasswd;
	}
    }

  if (strcmp (type, "i") == 0)
    {
      /* remove (+) from formated string such as "1(+) | 1(-)" */
      /*char *p = strstr (param, "(");
      if (p != NULL)
      *p = '\0'; */

      argv[argc++] = "--" KILLTRAN_KILL_TRANSACTION_INDEX_L;
    }
  else if (strcmp (type, "u") == 0)
    {
      argv[argc++] = "--" KILLTRAN_KILL_USER_NAME_L;
    }
  else if (strcmp (type, "h") == 0)
    {
      argv[argc++] = "--" KILLTRAN_KILL_HOST_NAME_L;
    }
  else if (strcmp (type, "p") == 0)
    {
      argv[argc++] = "--" KILLTRAN_KILL_PROGRAM_NAME_L;
    }
  else if (strcmp (type, "s") == 0)
    {
      argv[argc++] = "--" KILLTRAN_KILL_SQL_ID_L;
    }
  else if (strcmp (type, "q") == 0)
    {
      argv[argc++] = "--" KILLTRAN_KILL_QUERY_INFO_L;
      is_need_param = 0;
    }
  else if (strcmp (type, "d") == 0)
    {
      argv[argc++] = "--" KILLTRAN_DISPLAY_INFORMATION_L;
      is_need_param = 0;
    }
  else
    {
      strcpy (_dbmt_error, "invalid value in type.");
      return ERR_WITH_MSG;
    }

  if (is_need_param)
    {
      if (param == NULL)
	{
	  strcpy (_dbmt_error, "parameter");
	  return ERR_PARAM_MISSING;
	}
      argv[argc++] = param;
      argv[argc++] = "--" KILLTRAN_FORCE_L;
    }
  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname,
			     sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = dbname;
    }

  argv[argc++] = NULL;

  strncpy (task_name, "killtran", TASKNAME_LEN);
  retval = run_child_with_msg (argv, 1, task_name, NULL, _dbmt_error);
  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }

  ts_get_tran_info (req, res, _dbmt_error);
  return ERR_NO_ERROR;
}

int
ts_lockdb (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char buf[1024], tmpfile[PATH_MAX], tmpfile2[PATH_MAX], s[32];
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  char task_name[TASKNAME_LEN];

  const char *argv[10];
  int argc = 0;
  int ha_mode = 0;
  int retval = 0;

  char *dbname = NULL;

  T_DB_SERVICE_MODE db_mode;
  FILE *infile, *outfile;

  buf[0] = '\0';
  tmpfile[0] = '\0';
  tmpfile2[0] = '\0';
  s[0] = '\0';
  dbname_at_hostname[0] = '\0';
  cmd_name[0] = '\0';
  task_name[0] = '\0';

  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbname");
      return ERR_PARAM_MISSING;
    }
  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }

  gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task_1", TS_LOCKDB, PATH_MAX);

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_LOCKDB;
  argv[argc++] = "--" LOCK_OUTPUT_FILE_L;
  argv[argc++] = tmpfile;

  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname,
			     sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = dbname;
    }

  argv[argc++] = NULL;

  strncpy (task_name, "lockdb", TASKNAME_LEN);

  retval = run_child_with_msg (argv, 1, task_name, NULL, _dbmt_error);
  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }

  infile = fopen (tmpfile, "rt");
  if (infile == NULL)
    {
      return ERR_TMPFILE_OPEN_FAIL;
    }

  /* create file that remove line feed at existed outputfile */
  gen_tempfile_path (tmpfile2, sco.dbmt_tmp_dir, "DBMT_task_2", TS_LOCKDB, PATH_MAX);

  outfile = fopen (tmpfile2, "w");
  if (outfile == NULL)
    {
      fclose (infile);
      return ERR_TMPFILE_OPEN_FAIL;
    }

  while (fgets (buf, sizeof (buf), infile))
    {
      if (sscanf (buf, "%31s", s) == 1)
	{
	  fputs (buf, outfile);
	}
    }
  fclose (infile);
  fclose (outfile);
  unlink (tmpfile);
  if ((infile = fopen (tmpfile2, "rt")) == NULL)
    {
      return ERR_TMPFILE_OPEN_FAIL;
    }

  if (_ts_lockdb_parse_us (res, infile) < 0)
    {
      /* parshing error */
      strcpy (_dbmt_error,
	      "Lockdb operation has been failed(Unexpected state).");
      fclose (infile);
      unlink (tmpfile2);
      return ERR_WITH_MSG;
    }

  fclose (infile);
  unlink (tmpfile2);

  return ERR_NO_ERROR;
}

int
ts_get_backup_list (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char buf[1024], file[PATH_MAX], s1[256], s2[256], *dbname, log_dir[512];
  FILE *infile;
  int lv = -1;

  dbname = nv_get_val (req, "dbname");
  if (dbname == NULL)
    {
      strcpy (_dbmt_error, "database name");
      return ERR_PARAM_MISSING;
    }

  if (uRetrieveDBLogDirectory (dbname, log_dir) != ERR_NO_ERROR)
    {
      strcpy (_dbmt_error, dbname);
      return ERR_DBDIRNAME_NULL;
    }

  snprintf (file, PATH_MAX - 1, "%s/%s%s", log_dir, dbname,
	    CUBRID_BACKUP_INFO_EXT);
  if ((infile = fopen (file, "rt")) != NULL)
    {
      while (fgets (buf, sizeof (buf), infile))
	{
	  sscanf (buf, "%255s %*s %255s", s1, s2);
	  lv = atoi (s1);
	  snprintf (buf, sizeof (buf) - 1, "level%d", lv);
	  nv_add_nvp (res, buf, s2);
	}
      fclose (infile);
    }
  for (lv++; lv <= 2; lv++)
    {
      snprintf (buf, sizeof (buf) - 1, "level%d", lv);
      nv_add_nvp (res, buf, "none");
    }

  return ERR_NO_ERROR;
}

static char *
remove_special_characters (char *str)
{
  char ret_old[MAX_LINE];
  char ret_new[MAX_LINE];
  unsigned int i = 0;
  unsigned int j = 0;

  ret_new[0] = '\0';
  snprintf (ret_old, sizeof (ret_old), "%s", str);

  for (i = 0; i < sizeof (ret_old); i ++)
    {
      if ((ret_old[i] == '[') || (ret_old[i] == ']'))
	{
	  continue;
	}
      ret_new[j] = ret_old[i];
      j++;
    }

  snprintf (str, sizeof (ret_old), "%s", ret_new);

  return str;
}

#if defined(WINDOWS)
static int
_get_dir_list (list < string > &files_list, const char *roor_dir, string special_key)
{
  HANDLE handle;
  WIN32_FIND_DATA ffd;
  char find_path[PATH_MAX];
  string cms_log_name;

  snprintf (find_path, PATH_MAX, "%s/*", roor_dir);

  handle = FindFirstFile (find_path, &ffd);
  if (handle == INVALID_HANDLE_VALUE)
    {
      return -1;
    }
  while (FindNextFile (handle, &ffd))
    {
      if (ffd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN
	  || ffd.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM)
	{
	  continue;
	}
      else if (! (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
	{
	  cms_log_name = ffd.cFileName;
	  if (special_key.length() == 0)
	    {
	      files_list.push_back (cms_log_name);
	    }
	  else
	    {
	      if (cms_log_name.find (special_key) < cms_log_name.length())
		{
		  files_list.push_back (cms_log_name);
		}
	    }
	}
    }
  FindClose (handle);

  return 0;
}

#else

static int
_get_dir_list (list < string > &files_list, const char *roor_dir, string special_key)
{
  DIR *dirptr = NULL;
  struct dirent *entry;
  string cms_log_name;

  if ((dirptr = opendir (roor_dir)) == NULL)
    {
      return -1;
    }
  while ((entry = readdir (dirptr)) != NULL)
    {
      if (strcmp (entry->d_name, ".") == 0 || strcmp (entry->d_name, "..") == 0)
	{
	  continue;
	}

      cms_log_name = entry->d_name;

      if (special_key.length() == 0)
	{
	  files_list.push_back (cms_log_name);
	}
      else
	{
	  if (cms_log_name.find (special_key) < cms_log_name.length())
	    {
	      files_list.push_back (cms_log_name);
	    }
	}
    }

  closedir (dirptr);
  return 0;
}
#endif

static list < string >
_get_filtered_files_list (list < string > &files_list, string file_exp)
{
  list < string >::iterator itor;
  list < string > ret_files_list;

  ret_files_list.clear();

  if (files_list.empty() == true)
    {
      return ret_files_list;
    }

  for (itor = files_list.begin(); itor != files_list.end(); itor++)
    {
      if ((*itor).find (file_exp) < (*itor).length())
	{
	  ret_files_list.push_back (*itor);
	}
    }
  return ret_files_list;
}

int
ts_load_access_log (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char buf[MAX_LINE], time[256];
  char root_dir[PATH_MAX];
  char log_full_dir[PATH_MAX];
  char err_full_dir[PATH_MAX];
  FILE *infile;
  char *tok[10];
  unsigned int message_line = 0;
  string log_exp = ".log";
  string err_exp = ".err";
  string cms_process_name = CMS_NAME;
  list < string > all_files_list;
  list < string > err_files_list;
  list < string > log_files_list;
  list < string >::iterator itor;

  buf[0] = '\0';
  time[0] = '\0';
  root_dir[0] = '\0';
  log_full_dir[0] = '\0';
  err_full_dir[0] = '\0';

  snprintf (root_dir, PATH_MAX, "%s/%s/", sco.szCubrid, DBMT_LOG_DIR);

  _get_dir_list (all_files_list, root_dir, cms_process_name);

  log_files_list = _get_filtered_files_list (all_files_list, log_exp);

#ifndef JSON_SUPPORT
  nv_add_nvp (res, "open", "accesslog");
#endif
  for (itor = log_files_list.begin(); itor != log_files_list.end(); itor++)
    {
      snprintf (log_full_dir, PATH_MAX, "%s%s", root_dir, (*itor).c_str());
      if ((infile = fopen (log_full_dir, "rt")) != NULL)
	{
	  while (fgets (buf, sizeof (buf), infile) != NULL)
	    {
	      remove_special_characters (buf);
	      ut_trim (buf);

	      if (string_tokenize (buf, tok, 9) < 0)
		{
		  continue;
		}

	      if (strcmp (tok[5], ACCESS_LOG) != 0)
		{
		  continue;
		}

	      if (message_line > MAX_MSG_LINE)
		{
		  nv_add_nvp (res, "full_line",
			      "The message is too much, please go to the log path and get the left.");
#ifndef JSON_SUPPORT
		  nv_add_nvp (res, "close", "errorlog");
#endif
		  fclose (infile);
		  return ERR_NO_ERROR;
		}
#ifdef JSON_SUPPORT
	      nv_add_nvp (res, "open", "accesslog");
#endif
	      nv_add_nvp (res, ENCRYPT_ARG ("user"), tok[6]);
	      nv_add_nvp (res, "taskname", tok[8]);
	      snprintf (time, sizeof (time) - 1, "%s %s", tok[0], tok[1]);
	      nv_add_nvp (res, "time", time);

#ifdef JSON_SUPPORT
	      nv_add_nvp (res, "close", "accesslog");
#endif

	      message_line++;
	    }
	  fclose (infile);
	}
    }

#ifndef JSON_SUPPORT
  nv_add_nvp (res, "close", "accesslog");
#endif

  err_files_list = _get_filtered_files_list (all_files_list, err_exp);
#ifndef JSON_SUPPORT
  nv_add_nvp (res, "open", "errorlog");
#endif
  for (itor = err_files_list.begin(); itor != err_files_list.end(); itor++)
    {
      snprintf (err_full_dir, PATH_MAX, "%s%s", root_dir, (*itor).c_str());
      if ((infile = fopen (err_full_dir, "rt")) != NULL)
	{
	  while (fgets (buf, sizeof (buf), infile) != NULL)
	    {
	      remove_special_characters (buf);
	      ut_trim (buf);

	      if (string_tokenize (buf, tok, 9) < 0)
		{
		  continue;
		}

	      if (strcmp (tok[5], ACCESS_ERR) != 0)
		{
		  continue;
		}

	      if (message_line > MAX_MSG_LINE)
		{
		  nv_add_nvp (res, "full_line",
			      "The message is too much, please go to the log path and get the left.");
#ifndef JSON_SUPPORT
		  nv_add_nvp (res, "close", "errorlog");
#endif
		  fclose (infile);
		  return ERR_NO_ERROR;
		}

#ifdef JSON_SUPPORT
	      nv_add_nvp (res, "open", "errorlog");
#endif
	      nv_add_nvp (res, ENCRYPT_ARG ("user"), tok[6]);
	      nv_add_nvp (res, "taskname", tok[8]);
	      snprintf (time, sizeof (time) - 1, "%s %s", tok[0], tok[1]);
	      nv_add_nvp (res, "time", time);
	      nv_add_nvp (res, "errornote", tok[8] + strlen (tok[8]) + 1);
#ifdef JSON_SUPPORT
	      nv_add_nvp (res, "close", "errorlog");
#endif

	      message_line++;
	    }
	  fclose (infile);
	}
    }
#ifndef JSON_SUPPORT
  nv_add_nvp (res, "close", "errorlog");
#endif
  return ERR_NO_ERROR;
}

static void
_get_error_access_log_files (nvplist *req, nvplist *res, bool is_access_log)
{
  char log_full_dir[PATH_MAX];
  char root_dir[PATH_MAX];
  list < string > log_files_list;
  list < string > all_files_list;
  list < string >::iterator itor;

  string cms_process_name = CMS_NAME;
  string log_exp = ".log";
  if (is_access_log == false)
    {
      log_exp = ".err";
    }

  log_full_dir[0] = '\0';

  snprintf (root_dir, PATH_MAX, "%s/%s/", sco.szCubrid, DBMT_LOG_DIR);

  _get_dir_list (all_files_list, root_dir, cms_process_name);
  log_files_list = _get_filtered_files_list (all_files_list, log_exp);

  if (log_files_list.empty() == true)
    {
      nv_add_nvp (res, "open", "logfileslist");

      snprintf (log_full_dir, PATH_MAX, "%s%s%s", root_dir, cms_process_name.c_str(), log_exp.c_str());
      nv_add_nvp (res, "logfile", log_full_dir);

      nv_add_nvp (res, "close", "logfileslist");
    }

  for (itor = log_files_list.begin(); itor != log_files_list.end(); itor++)
    {
      nv_add_nvp (res, "open", "logfileslist");

      snprintf (log_full_dir, PATH_MAX, "%s%s", root_dir, (*itor).c_str());
      nv_add_nvp (res, "logfile", log_full_dir);

      nv_add_nvp (res, "close", "logfileslist");
    }
}


int
ts_get_access_log_files (nvplist *req, nvplist *res, char *_dbmt_error)
{
  _get_error_access_log_files (req, res, true);

  return ERR_NO_ERROR;
}

int
ts_get_error_log_files (nvplist *req, nvplist *res, char *_dbmt_error)
{
  _get_error_access_log_files (req, res, false);

  return ERR_NO_ERROR;
}

int
tsGetAutoaddvolLog (nvplist *req, nvplist *res, char *_dbmt_error)
{
  FILE *infile;
  char strbuf[1024];
  char dbname[512];
  char volname[512];
  char purpose[512];
  char page[512];
  char time[512];
  char outcome[512];
  char file[PATH_MAX];
  char *start_time, *end_time;
  int nfields;

  start_time = nv_get_val (req, "start_time");
  end_time = nv_get_val (req, "end_time");

  infile = fopen (conf_get_dbmt_file (FID_AUTO_ADDVOLDB_LOG, file), "r");
  if (infile != NULL)
    {
      while (fgets (strbuf, sizeof (strbuf), infile))
	{
	  uRemoveCRLF (strbuf);
	  /*testdb testdb_x002 data 1024 2012-11-16,10:4:57 success */
	  volname[0] = purpose[0] = page[0] = time[0] = outcome[0] = '\0';
	  nfields = sscanf (strbuf, "%511s %511s %511s %511s %511s %511s", dbname,
			    volname, purpose, page, time, outcome);
	  if (nfields == 5)
	    {
	      strcpy (outcome, time);
	      strcpy (time, page);
	      strcpy (page, purpose);
	      strcpy (purpose, volname);
	      strcpy (volname, "none");
	    }
	  else if (nfields != 6)
	    {
	      continue;
	    }
	  if (start_time != NULL && strcmp (time, start_time) < 0)
	    {
	      continue;
	    }
	  if (end_time != NULL && strcmp (time, end_time) > 0)
	    {
	      continue;
	    }
	  nv_add_nvp (res, "open", "log");
	  nv_add_nvp (res, "dbname", dbname);
	  nv_add_nvp (res, "volname", volname);
	  nv_add_nvp (res, "purpose", purpose);
	  nv_add_nvp (res, "page", page);
	  nv_add_nvp (res, "time", time);
	  nv_add_nvp (res, "outcome", outcome);
	  nv_add_nvp (res, "close", "log");
	}
      fclose (infile);
    }
  return ERR_NO_ERROR;
}

int
ts_check_dir (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *n, *v;
  int i;
  for (i = 0; i < req->nvplist_leng; i++)
    {
      nv_lookup (req, i, &n, &v);
      if ((n != NULL) && (strcmp (n, "dir") == 0))
	{
	  if (v != NULL)
	    {
	      if (!is_authorized_filename (v, FOR_READ, _dbmt_error))
		{
		  return ERR_WITH_MSG;
		}
	    }

	  if ((v == NULL) || (access (v, F_OK) < 0))
	    {
	      nv_add_nvp (res, "noexist", v);
	    }
	}
    }

  return ERR_NO_ERROR;
}

int
ts_check_file (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *n, *v;
  int i;
  for (i = 0; i < req->nvplist_leng; i++)
    {
      nv_lookup (req, i, &n, &v);
      if ((n != NULL) && (strcmp (n, "file") == 0))
	{
	  if (v != NULL)
	    {
	      if (!is_authorized_filename (v, FOR_READ, _dbmt_error))
		{
		  return ERR_WITH_MSG;
		}
	    }

	  if ((v != NULL) && (access (v, F_OK) == 0))
	    {
	      nv_add_nvp (res, "existfile", v);
	    }
	}
    }

  return ERR_NO_ERROR;
}

int
ts_get_autobackupdb_error_log (nvplist *req, nvplist *res,
			       char *_dbmt_error)
{
  char buf[1024], logfile[PATH_MAX], s1[256], s2[256], time[512], dbname[256],
       backupid[256];
  char *start_time, *end_time;
  FILE *infile;

  start_time = nv_get_val (req, "start_time");
  end_time = nv_get_val (req, "end_time");

  snprintf (logfile, PATH_MAX - 1, "%s/log/manager/auto_backupdb.log",
	    sco.szCubrid);
  if ((infile = fopen (logfile, "r")) == NULL)
    {
      return ERR_NO_ERROR;
    }

  while (fgets (buf, sizeof (buf), infile))
    {
      if (sscanf (buf, "%255s %255s", s1, s2) != 2)
	{
	  continue;
	}
      if (!strncmp (s1, "DATE:", 5))
	{
	  snprintf (time, sizeof (time) - 1, "%s %s", s1 + 5, s2 + 5);
	  if (start_time != NULL && strcmp (time, start_time) < 0)
	    {
	      continue;
	    }
	  if (end_time != NULL && strcmp (time, end_time) > 0)
	    {
	      continue;
	    }
	  if (fgets (buf, sizeof (buf), infile) == NULL)
	    {
	      break;
	    }
	  sscanf (buf, "%255s %255s", s1, s2);
	  snprintf (dbname, sizeof (dbname) - 1, "%s", s1 + 7);
	  snprintf (backupid, sizeof (backupid) - 1, "%s", s2 + 9);
	  if (fgets (buf, sizeof (buf), infile) == NULL)
	    {
	      break;
	    }
	  uRemoveCRLF (buf);
	  nv_add_nvp (res, "open", "error");
	  nv_add_nvp (res, "dbname", dbname);
	  nv_add_nvp (res, "backupid", backupid);
	  nv_add_nvp (res, "error_time", time);
	  nv_add_nvp (res, "error_desc", buf + 3);
	  nv_add_nvp (res, "close", "error");
	}
    }
  fclose (infile);

  return ERR_NO_ERROR;
}

int
ts_get_autoexecquery_error_log (nvplist *req, nvplist *res,
				char *_dbmt_error)
{
  char buf[1024], logfile[PATH_MAX], s1[256], s2[256], s3[256], s4[256],
       time[512], dbname[256], username[256], query_id[256], error_code[256];
  char *start_time, *end_time;
  FILE *infile;

  start_time = nv_get_val (req, "start_time");
  end_time = nv_get_val (req, "end_time");

  snprintf (logfile, PATH_MAX - 1, "%s/log/manager/auto_execquery.log",
	    sco.szCubrid);
  if ((infile = fopen (logfile, "r")) == NULL)
    {
      return ERR_NO_ERROR;
    }

  while (fgets (buf, sizeof (buf), infile))
    {
      if (sscanf (buf, "%255s %255s", s1, s2) != 2)
	{
	  continue;
	}
      if (!strncmp (s1, "DATE:", 5))
	{
	  snprintf (time, sizeof (time) - 1, "%s %s", s1 + 5, s2 + 5);    /* 5 = strlen("DATE:"); 5 = strlen("TIME:"); */
	  if (start_time != NULL && strcmp (time, start_time) < 0)
	    {
	      continue;
	    }
	  if (end_time != NULL && strcmp (time, end_time) > 0)
	    {
	      continue;
	    }
	  if (fgets (buf, sizeof (buf), infile) == NULL)
	    {
	      break;
	    }

	  s3[0] = 0;
	  sscanf (buf, "%255s %255s %255s %255s", s1, s2, s3, s4);
	  snprintf (dbname, sizeof (dbname) - 1, "%s", s1 + 7);    /* 7 = strlen("DBNAME:") */
	  snprintf (username, sizeof (username) - 1, "%s", s2 + 14);    /* 14 = strlen("EMGR-USERNAME:") */
	  snprintf (query_id, sizeof (query_id) - 1, "%s", s3 + 9);    /* 9 = strlen("QUERY-ID:") */
	  snprintf (error_code, sizeof (error_code) - 1, "%s", s4 + 11);    /* 11 = strlen("ERROR-CODE:") */
	  if (fgets (buf, sizeof (buf), infile) == NULL)
	    {
	      break;
	    }

	  uRemoveCRLF (buf);
	  nv_add_nvp (res, "open", "error");
	  nv_add_nvp (res, "dbname", dbname);
	  nv_add_nvp (res, ENCRYPT_ARG ("username"), username);
	  nv_add_nvp (res, "query_id", query_id);
	  nv_add_nvp (res, "error_time", time);
	  nv_add_nvp (res, "error_code", error_code);
	  nv_add_nvp (res, "error_desc", buf + 3);
	  nv_add_nvp (res, "close", "error");
	}
    }
  fclose (infile);
  return ERR_NO_ERROR;
}

int
ts_trigger_operation (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *task, *dbname, *dbuser, *dbpasswd;
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  int ha_mode = 0;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[11];
  char input_file[PATH_MAX];
  char cubrid_err_file[PATH_MAX];
  int retval, argc;
  T_DB_SERVICE_MODE db_mode;

  input_file[0] = '\0';
  cubrid_err_file[0] = '\0';

  task = nv_get_val (req, "_TASK");
  if (task != NULL)
    {
      if (strcmp (task, "addtrigger") == 0)
	{
	  gen_tempfile_path (input_file, sco.dbmt_tmp_dir, "dbmt_task", TS_ADDNEWTRIGGER, PATH_MAX);
	}
      else if (strcmp (task, "droptrigger") == 0)
	{
	  gen_tempfile_path (input_file, sco.dbmt_tmp_dir, "dbmt_task", TS_DROPTRIGGER, PATH_MAX);
	}
      else if (strcmp (task, "altertrigger") == 0)
	{
	  gen_tempfile_path (input_file, sco.dbmt_tmp_dir, "dbmt_task", TS_ALTERTRIGGER, PATH_MAX);
	}
    }

  dbname = nv_get_val (req, "_DBNAME");
  dbuser = nv_get_val (req, "_DBID");
  dbpasswd = nv_get_val (req, "_DBPASSWD");

  cmd_name[0] = '\0';
  snprintf (cmd_name, sizeof (cmd_name) - 1, "%s/%s%s", sco.szCubrid,
	    CUBRID_DIR_BIN, UTIL_CSQL_NAME);
  argc = 0;
  argv[argc++] = cmd_name;

  db_mode = cms_database_mode (dbname, &ha_mode);
  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname,
			     sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = dbname;
    }

  argv[argc++] = NULL;
  argv[argc++] = "--" CSQL_INPUT_FILE_L;
  argv[argc++] = input_file;
  if (dbuser)
    {
      argv[argc++] = "--" CSQL_USER_L;
      argv[argc++] = dbuser;
      if (dbpasswd)
	{
	  argv[argc++] = "--" CSQL_PASSWORD_L;
	  argv[argc++] = dbpasswd;
	}
    }

  argv[argc++] = "--" CSQL_NO_AUTO_COMMIT_L;

  for (; argc < 11; argc++)
    {
      argv[argc] = NULL;
    }

  if (!_isRegisteredDB (dbname))
    {
      return ERR_DB_NONEXISTANT;
    }

  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }

  if (db_mode == DB_SERVICE_MODE_CS)
    {
      /* run csql command with -cs option */
      argv[2] = "--" CSQL_CS_MODE_L;
    }

  if (db_mode == DB_SERVICE_MODE_NONE)
    {
      /* run csql command with -sa option */
      argv[2] = "--" CSQL_SA_MODE_L;
    }

  /* csql -sa -i input_file dbname  */
  if (task != NULL)
    {
      if (strcmp (task, "addtrigger") == 0)
	{
	  if (op_make_triggerinput_file_add (req, input_file) == 0)
	    {
	      strcpy (_dbmt_error, argv[0]);
	      return ERR_TMPFILE_OPEN_FAIL;
	    }
	}
      else if (strcmp (task, "droptrigger") == 0)
	{
	  if (op_make_triggerinput_file_drop (req, input_file) == 0)
	    {
	      strcpy (_dbmt_error, argv[0]);
	      return ERR_TMPFILE_OPEN_FAIL;
	    }
	}
      else if (strcmp (task, "altertrigger") == 0)
	{
	  if (op_make_triggerinput_file_alter (req, input_file) == 0)
	    {
	      strcpy (_dbmt_error, argv[0]);
	      return ERR_TMPFILE_OPEN_FAIL;
	    }
	}
    }

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "trigger_operation_err_tmp", TS_GETTRIGGERINFO, PATH_MAX);

  {
    const char *extra_envp[] = TRANSACTION_NO_WAIT_MODE_ENVP;

    retval = run_child_env (argv, RUN_FOREGROUND, NULL, NULL, cubrid_err_file, NULL, extra_envp);    /* csql - trigger */
  }
  if (strlen (input_file) > 0)
    {
      unlink (input_file);
    }

  if (read_csql_error_file (cubrid_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      if (access (cubrid_err_file, F_OK) == 0)
	{
	  unlink (cubrid_err_file);
	}
      return ERR_WITH_MSG;
    }
  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  if (retval < 0)
    {
      strcpy (_dbmt_error, argv[0]);
      return ERR_SYSTEM_CALL;
    }

  nv_add_nvp (res, "dbname", dbname);

  return ERR_NO_ERROR;
}

int
ts_get_triggerinfo (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname;
  T_DB_SERVICE_MODE db_mode;
  int ha_mode = 0;

  dbname = nv_get_val (req, "_DBNAME");
  if (dbname == NULL)
    {
      return ERR_PARAM_MISSING;
    }

  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode == DB_SERVICE_MODE_SA)
    {
      strcpy_limit (_dbmt_error, dbname, DBMT_ERROR_MSG_SIZE);
      return ERR_STANDALONE_MODE;
    }

  if (db_mode == DB_SERVICE_MODE_NONE)
    {
      /*
       * server not running: spawn cub_sainfo ourselves via run_child_env(),
       */
      char *uid = nv_get_val (req, "_DBID");
      char *passwd = nv_get_val (req, "_DBPASSWD");

      return cmd_get_triggerinfo_sa (dbname, uid, passwd, res, _dbmt_error);
    }

  return cm_ts_get_triggerinfo (req, res, _dbmt_error); /* server already running (CS mode): call cm_common libs */
}

int
ts_set_autoexec_query (nvplist *req, nvplist *res, char *_dbmt_error)
{
  FILE *conf_file, *temp_file;
  char autoexecquery_conf_file[PATH_MAX];
  char tmpfile[PATH_MAX];
  char db_uid[64];
  char db_name[DB_NAME_LEN];
  char dbmt_uid[DBMT_USER_NAME_LEN];
  char enc_dbpasswd[PASSWD_ENC_LENGTH];
  nvplist *db_user_info;
  char line_buf[MAX_JOB_CONFIG_FILE_LINE_LENGTH];
  char *conf_item[AUTOEXECQUERY_CONF_ENTRY_NUM];
  int i, nvlist_index, nvlist_section_len;
  char *name, *value;

  if ((conf_item[0] = nv_get_val (req, "_DBNAME")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "database name");
      return ERR_PARAM_MISSING;
    }

  if ((conf_item[4] = nv_get_val (req, "_ID")) == NULL)
    {
      sprintf (_dbmt_error, "%s", "database user");
      return ERR_PARAM_MISSING;
    }

  file_resource_guard guard (*cm_auto_conf_mutex (), FID_LOCK_AUTO_CONF);
  if (!guard.ok ())
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "internal lock error");
      return ERR_WITH_MSG;
    }

  conf_get_dbmt_file (FID_AUTO_EXECQUERY_CONF, autoexecquery_conf_file);
  if (access (autoexecquery_conf_file, F_OK) == 0)
    {
      conf_file = fopen (autoexecquery_conf_file, "r");
    }
  else
    {
      conf_file = fopen (autoexecquery_conf_file, "w+");
    }
  if (conf_file == NULL)
    {
      return ERR_FILE_OPEN_FAIL;
    }

  gen_tempfile_path (tmpfile, sco.dbmt_tmp_dir, "DBMT_task", TS_SET_AUTO_EXEC_QRY, PATH_MAX);
  if ((temp_file = fopen (tmpfile, "w")) == NULL)
    {
      fclose (conf_file);
      return ERR_TMPFILE_OPEN_FAIL;
    }

  db_user_info = nv_create (5, NULL, "\n", ":", "\n");
  while (fgets (line_buf, sizeof (line_buf), conf_file) != NULL)
    {
      if (obsolete_version_autoexecquery_conf (line_buf))
	{
	  if (sscanf (line_buf, "%63s %*s %63s", db_name, dbmt_uid) < 2)
	    {
	      continue;
	    }

	  if ((strcmp (dbmt_uid, conf_item[4]) != 0)
	      || (strcmp (db_name, conf_item[0]) != 0))
	    {
	      /* configure item not set by current dbmt_user,
	      * or it has no relation with current database */
	      fputs (line_buf, temp_file);
	    }
	}
      else
	{
	  if (sscanf
	      (line_buf, "%63s %*s %63s %64s %63s", db_name, db_uid,
	       enc_dbpasswd, dbmt_uid) < 4)
	    {
	      continue;
	    }

	  if ((strcmp (dbmt_uid, conf_item[4]) != 0)
	      || (strcmp (db_name, conf_item[0]) != 0))
	    {
	      fputs (line_buf, temp_file);
	    }
	  else
	    {
	      nv_add_nvp (db_user_info, db_uid, enc_dbpasswd);
	    }
	}
    }
  fclose (conf_file);

  nv_locate (req, "planlist", &nvlist_index, &nvlist_section_len);
  if (nvlist_section_len == 0)
    {
      fclose (temp_file);
      move_file (tmpfile, autoexecquery_conf_file);

      return ERR_NO_ERROR;
    }

  name = value = NULL;
  for (i = nvlist_index + 1; i < nvlist_index + nvlist_section_len; i += 8)
    {
      /* open:queryplan */
      if (value != NULL && strcasecmp (value, "planlist") == 0)
	{
	  fclose (temp_file);
	  return ERR_NO_ERROR;
	}

      /* query_id */
      nv_lookup (req, i, &name, &value);
      conf_item[1] = value;

      /* db_uid */
      nv_lookup (req, i + 1, &name, &value);
      conf_item[2] = value;

      /* db_passwd */
      nv_lookup (req, i + 2, &name, &value);
      if (strcmp (value, "unknown") == 0)
	{
	  if ((conf_item[3] =
		       nv_get_val (db_user_info, conf_item[2])) == NULL)
	    {
	      uEncrypt (PASSWD_LENGTH, "", enc_dbpasswd);
	      conf_item[3] = enc_dbpasswd;
	    }
	}
      else if (strcmp (value, "none") == 0)
	{
	  uEncrypt (PASSWD_LENGTH, "", enc_dbpasswd);
	  conf_item[3] = enc_dbpasswd;
	}
      else
	{
	  uEncrypt (PASSWD_LENGTH, value, enc_dbpasswd);
	  conf_item[3] = enc_dbpasswd;
	}

      /* period */
      nv_lookup (req, i + 3, &name, &value);
      conf_item[5] = value;

      /* time detail */
      nv_lookup (req, i + 4, &name, &value);
      conf_item[6] = value;

      /* query string */
      nv_lookup (req, i + 5, &name, &value);
      if ((value != NULL) && (strlen (value) > MAX_AUTOQUERY_SCRIPT_SIZE))
	{
	  sprintf (_dbmt_error,
		   "Query script too long. MAX_AUTOQUERY_SCRIPT_SIZE:%d.",
		   MAX_AUTOQUERY_SCRIPT_SIZE);
	  fclose (temp_file);
	  return ERR_WITH_MSG;
	}
      else
	{
	  conf_item[7] = value;
	}

      fprintf (temp_file, "%s %s %s %s %s %s %s %s\n", conf_item[0],
	       conf_item[1], conf_item[2], conf_item[3], conf_item[4],
	       conf_item[5], conf_item[6], conf_item[7]);
      /* close:queryplan */
    }
  fclose (temp_file);
  move_file (tmpfile, autoexecquery_conf_file);

  nv_destroy (db_user_info);

  return ERR_NO_ERROR;
}

int
ts_get_autoexec_query (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int retval = ERR_NO_ERROR;
  FILE *conf_file;
  char autoexecquery_conf_file[PATH_MAX];
  int conf_item_num;
  char *dbname, *dbmt_uid;
  char line_buf[MAX_JOB_CONFIG_FILE_LINE_LENGTH];
  char *conf_item[AUTOEXECQUERY_CONF_ENTRY_NUM];
  char exectime_detail[256];

  conf_get_dbmt_file (FID_AUTO_EXECQUERY_CONF, autoexecquery_conf_file);
  if (access (autoexecquery_conf_file, F_OK) == 0)
    {
      conf_file = fopen (autoexecquery_conf_file, "r");
      if (!conf_file)
	{
	  return ERR_FILE_OPEN_FAIL;
	}
    }
  else
    {
      nv_add_nvp (res, "open", "planlist");
      nv_add_nvp (res, "close", "planlist");
      return ERR_NO_ERROR;
    }

  nv_add_nvp (res, "open", "planlist");
  dbname = nv_get_val (req, "_DBNAME");
  dbmt_uid = nv_get_val (req, "_ID");
  if (dbname == NULL || dbmt_uid == NULL)
    {
      goto err_ts_get_autoexec_query;
    }
  nv_add_nvp (res, "dbname", dbname);

  while (fgets (line_buf, sizeof (line_buf), conf_file) != NULL)
    {
      ut_trim (line_buf);

      if (obsolete_version_autoexecquery_conf (line_buf))
	{
	  conf_item_num = AUTOEXECQUERY_CONF_ENTRY_NUM - 2;
	}
      else
	{
	  conf_item_num = AUTOEXECQUERY_CONF_ENTRY_NUM;
	}

      if (string_tokenize_accept_laststring_space
	  (line_buf, conf_item, conf_item_num) < 0)
	{
	  strcpy_limit (_dbmt_error,
			"autoexecquery.conf contains syntax error.",
			DBMT_ERROR_MSG_SIZE);
	  retval = ERR_WITH_MSG;
	  goto err_ts_get_autoexec_query;
	}

      if (strcmp (dbname, conf_item[0]) != 0
	  || strcmp (dbmt_uid, conf_item[conf_item_num - 5]) != 0)
	{
	  continue;
	}

      nv_add_nvp (res, "open", "queryplan");
      nv_add_nvp (res, "query_id", conf_item[1]);

      if (conf_item_num == AUTOEXECQUERY_CONF_ENTRY_NUM)
	{
	  nv_add_nvp (res, ENCRYPT_ARG ("username"), conf_item[2]);
	}
      else
	{
	  nv_add_nvp (res, ENCRYPT_ARG ("username"), NULL);
	}

      nv_add_nvp (res, "period", conf_item[conf_item_num - 4]);
      snprintf (exectime_detail, sizeof (exectime_detail) - 1, "%s %s",
		conf_item[conf_item_num - 3], conf_item[conf_item_num - 2]);
      nv_add_nvp (res, "detail", exectime_detail);
      nv_add_nvp (res, "query_string", conf_item[conf_item_num - 1]);
      nv_add_nvp (res, "close", "queryplan");
    }

err_ts_get_autoexec_query:
  nv_add_nvp (res, "close", "planlist");
  fclose (conf_file);

  return retval;
}

int
ts_addstatustemplate (nvplist *cli_request, nvplist *cli_response,
		      char *diag_error)
{
  FILE *templatefile, *tempfile;
  char templatefilepath[PATH_MAX], tempfilepath[PATH_MAX];
  char buf[1024];
  char *templatename, *desc, *sampling_term, *dbname;
  int ret_val = ERR_NO_ERROR;

  templatename = nv_get_val (cli_request, "name");
  desc = nv_get_val (cli_request, "desc");
  sampling_term = nv_get_val (cli_request, "sampling_term");
  dbname = nv_get_val (cli_request, "db_name");

  if (templatename == NULL)
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s", "name");
      return ERR_PARAM_MISSING;
    }

  /* write related information to template config file */
  conf_get_dbmt_file (FID_DIAG_STATUS_TEMPLATE, templatefilepath);
  if (access (templatefilepath, F_OK) < 0)
    {
      templatefile = fopen (templatefilepath, "w");
      if (templatefile == NULL)
	{
	  if (diag_error)
	    {
	      strcpy (diag_error, templatefilepath);
	    }
	  return ERR_FILE_OPEN_FAIL;
	}
      fclose (templatefile);
    }

  if ((templatefile = fopen (templatefilepath, "r")) == NULL)
    {
      if (diag_error)
	{
	  strcpy (diag_error, templatefilepath);
	}
      return ERR_FILE_OPEN_FAIL;
    }

  snprintf (tempfilepath, PATH_MAX - 1, "%s/statustemplate_add.tmp",
	    sco.dbmt_tmp_dir);
  if ((tempfile = fopen (tempfilepath, "w+")) == NULL)
    {
      if (diag_error)
	{
	  strcpy (diag_error, tempfilepath);
	}
      fclose (templatefile);
      return ERR_FILE_OPEN_FAIL;
    }

  while (fgets (buf, sizeof (buf), templatefile))
    {
      if (strncmp (buf, "<<<", 3) == 0)
	{
	  fprintf (tempfile, "%s", buf);

	  /* template name */
	  if (! (fgets (buf, sizeof (buf), templatefile)))
	    {
	      break;
	    }
	  buf[strlen (buf) - 1] = '\0';
	  if (strcmp (buf, templatename) == 0)
	    {
	      strcpy (diag_error, templatename);
	      ret_val = ERR_TEMPLATE_ALREADY_EXIST;
	      break;
	    }

	  fprintf (tempfile, "%s\n", buf);

	  /* copy others */
	  while (fgets (buf, sizeof (buf), templatefile))
	    {
	      fprintf (tempfile, "%s", buf);
	      if (strncmp (buf, ">>>", 3) == 0)
		{
		  break;
		}
	    }
	}
    }

  if (ret_val == ERR_NO_ERROR)
    {
      int i, config_index, config_length;
      char *target_name, *target_value;

      /* add new template config */
      fprintf (tempfile, "<<<\n");
      fprintf (tempfile, "%s\n", templatename);
      if (desc)
	{
	  fprintf (tempfile, "%s\n", desc);
	}
      else
	{
	  fprintf (tempfile, " \n");
	}

      if (dbname)
	{
	  fprintf (tempfile, "%s\n", dbname);
	}
      else
	{
	  fprintf (tempfile, " \n");
	}

      fprintf (tempfile, "%s\n", sampling_term);

      if (nv_locate
	  (cli_request, "target_config", &config_index, &config_length) != 1)
	{
	  ret_val = ERR_REQUEST_FORMAT;
	}
      else
	{
	  for (i = config_index; i < config_index + config_length; i++)
	    {
	      if (nv_lookup (cli_request, i, &target_name, &target_value) == 1)
		{
		  fprintf (tempfile, "%s %s\n", target_name, target_value);
		}
	      else
		{
		  ret_val = ERR_REQUEST_FORMAT;
		  break;
		}
	    }
	  fprintf (tempfile, ">>>\n");
	}
    }

  fclose (tempfile);
  fclose (templatefile);

  if (ret_val == ERR_NO_ERROR)
    {
      unlink (templatefilepath);
      rename (tempfilepath, templatefilepath);
    }
  else
    {
      unlink (tempfilepath);
    }

  return ret_val;
}

int
ts_removestatustemplate (nvplist *cli_request, nvplist *cli_response,
			 char *diag_error)
{
  FILE *templatefile, *tempfile;
  char templatefilepath[PATH_MAX], tempfilepath[PATH_MAX];
  char buf[1024];
  char *templatename;
  int ret_val = ERR_NO_ERROR;

  templatename = nv_get_val (cli_request, "name");

  if (templatename == NULL)
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s", "name");
      return ERR_PARAM_MISSING;
    }

  /* write related information to template config file */
  conf_get_dbmt_file (FID_DIAG_STATUS_TEMPLATE, templatefilepath);
  if ((templatefile = fopen (templatefilepath, "r")) == NULL)
    {
      if (diag_error)
	{
	  strcpy (diag_error, templatefilepath);
	}
      return ERR_FILE_OPEN_FAIL;
    }

  snprintf (tempfilepath, PATH_MAX - 1, "%s/statustemplate_remove.tmp",
	    sco.dbmt_tmp_dir);
  if ((tempfile = fopen (tempfilepath, "w+")) == NULL)
    {
      if (diag_error)
	{
	  strcpy (diag_error, tempfilepath);
	}
      fclose (templatefile);
      return ERR_FILE_OPEN_FAIL;
    }

  while (fgets (buf, sizeof (buf), templatefile))
    {
      if (strncmp (buf, "<<<", 3) == 0)
	{
	  /* template name */
	  if (! (fgets (buf, sizeof (buf), templatefile)))
	    {
	      break;
	    }
	  buf[strlen (buf) - 1] = '\0';
	  if (strcmp (buf, templatename) == 0)
	    {
	      continue;
	    }

	  fprintf (tempfile, "<<<\n");
	  fprintf (tempfile, "%s\n", buf);

	  /* copy others */
	  while (fgets (buf, sizeof (buf), templatefile))
	    {
	      fprintf (tempfile, "%s", buf);
	      if (strncmp (buf, ">>>", 3) == 0)
		{
		  break;
		}
	    }
	}
    }

  fclose (tempfile);
  fclose (templatefile);

  if (ret_val == ERR_NO_ERROR)
    {
      unlink (templatefilepath);
      rename (tempfilepath, templatefilepath);
    }
  else
    {
      unlink (tempfilepath);
    }

  return ret_val;
}

int
ts_updatestatustemplate (nvplist *cli_request, nvplist *cli_response,
			 char *diag_error)
{
  FILE *templatefile, *tempfile;
  char templatefilepath[PATH_MAX], tempfilepath[PATH_MAX];
  char buf[1024];
  char *templatename, *desc, *sampling_term, *dbname;
  int ret_val = ERR_NO_ERROR;

  templatename = nv_get_val (cli_request, "name");
  desc = nv_get_val (cli_request, "desc");
  sampling_term = nv_get_val (cli_request, "sampling_term");
  dbname = nv_get_val (cli_request, "db_name");

  if (templatename == NULL)
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s", "name");
      return ERR_PARAM_MISSING;
    }

  /* write related information to template config file */
  conf_get_dbmt_file (FID_DIAG_STATUS_TEMPLATE, templatefilepath);
  if ((templatefile = fopen (templatefilepath, "r")) == NULL)
    {
      if (diag_error)
	{
	  strcpy (diag_error, templatefilepath);
	}
      return ERR_FILE_OPEN_FAIL;
    }

  gen_tempfile_path (tempfilepath, sco.dbmt_tmp_dir, "statustemplate_update", TS_UPDATESTATUSTEMPLATE, PATH_MAX);
  if ((tempfile = fopen (tempfilepath, "w+")) == NULL)
    {
      if (diag_error)
	{
	  strcpy (diag_error, tempfilepath);
	}
      fclose (templatefile);
      return ERR_FILE_OPEN_FAIL;
    }

  while (fgets (buf, sizeof (buf), templatefile))
    {
      if (strncmp (buf, "<<<", 3) == 0)
	{
	  fprintf (tempfile, "%s", buf);

	  /* template name */
	  if (! (fgets (buf, sizeof (buf), templatefile)))
	    {
	      break;
	    }
	  buf[strlen (buf) - 1] = '\0';
	  if (strcmp (buf, templatename) == 0)
	    {
	      int i, config_index, config_length;
	      char *target_name, *target_value;

	      /* add new configuration */
	      fprintf (tempfile, "%s\n", templatename);
	      if (desc)
		{
		  fprintf (tempfile, "%s\n", desc);
		}
	      else
		{
		  fprintf (tempfile, " \n");
		}

	      if (dbname)
		{
		  fprintf (tempfile, "%s\n", dbname);
		}
	      else
		{
		  fprintf (tempfile, " \n");
		}

	      fprintf (tempfile, "%s\n", sampling_term);

	      if (nv_locate
		  (cli_request, "target_config", &config_index,
		   &config_length) != 1)
		{
		  ret_val = ERR_REQUEST_FORMAT;
		  break;
		}
	      else
		{
		  for (i = config_index; i < config_index + config_length; i++)
		    {
		      if (nv_lookup
			  (cli_request, i, &target_name, &target_value) == 1)
			{
			  fprintf (tempfile, "%s %s\n", target_name, target_value);
			}
		      else
			{
			  ret_val = ERR_REQUEST_FORMAT;
			  break;
			}
		    }
		  if (ret_val != ERR_NO_ERROR)
		    {
		      break;
		    }
		  fprintf (tempfile, ">>>\n");
		}

	      continue;
	    }

	  fprintf (tempfile, "%s\n", buf);

	  /* copy others */
	  while (fgets (buf, sizeof (buf), templatefile))
	    {
	      fprintf (tempfile, "%s", buf);
	      if (strncmp (buf, ">>>", 3) == 0)
		{
		  break;
		}
	    }
	}
    }

  fclose (tempfile);
  fclose (templatefile);

  if (ret_val == ERR_NO_ERROR)
    {
      unlink (templatefilepath);
      rename (tempfilepath, templatefilepath);
    }
  else
    {
      unlink (tempfilepath);
    }

  return ret_val;
}

int
ts_getstatustemplate (nvplist *cli_request, nvplist *cli_response,
		      char *diag_error)
{
  FILE *templatefile;
  char templatefilepath[PATH_MAX];
  char buf[1024];
  char *templatename;
  char targetname[100], targetcolor[8], targetmag[32];
  int ret_val = ERR_NO_ERROR;

  templatename = nv_get_val (cli_request, "name");

  /* write related information to template config file */
  conf_get_dbmt_file (FID_DIAG_STATUS_TEMPLATE, templatefilepath);
  if ((templatefile = fopen (templatefilepath, "r")) == NULL)
    {
      return ERR_NO_ERROR;
    }
#ifdef JSON_SUPPORT
  nv_add_nvp (cli_response, "open", "templatelist");
#else
  nv_add_nvp (cli_response, "start", "templatelist");
#endif
  while (fgets (buf, sizeof (buf), templatefile))
    {
      if (strncmp (buf, "<<<", 3) == 0)
	{
	  /* template name */
	  if (! (fgets (buf, sizeof (buf), templatefile)))
	    {
	      break;
	    }
	  buf[strlen (buf) - 1] = '\0';
	  if (templatename)
	    {
	      if (strcmp (buf, templatename) != 0)
		{
		  continue;
		}
	    }
#ifdef JSON_SUPPORT
	  nv_add_nvp (cli_response, "open", "template");
#else
	  nv_add_nvp (cli_response, "start", "template");
#endif
	  nv_add_nvp (cli_response, "name", buf);
	  if (!fgets (buf, sizeof (buf), templatefile))
	    {
	      ret_val = ERR_WITH_MSG;
	      if (diag_error)
		{
		  strcpy (diag_error, "Invalid file format\n");
		  strcat (diag_error, templatefilepath);
		}

	      break;
	    }
	  buf[strlen (buf) - 1] = '\0';
	  nv_add_nvp (cli_response, "desc", buf);

	  if (!fgets (buf, sizeof (buf), templatefile))
	    {
	      ret_val = ERR_WITH_MSG;
	      if (diag_error)
		{
		  strcpy (diag_error, "Invalid file format\n");
		  strcat (diag_error, templatefilepath);
		}

	      break;
	    }
	  buf[strlen (buf) - 1] = '\0';
	  nv_add_nvp (cli_response, "db_name", buf);

	  if (!fgets (buf, sizeof (buf), templatefile))
	    {
	      ret_val = ERR_WITH_MSG;
	      if (diag_error)
		{
		  strcpy (diag_error, "Invalid file format\n");
		  strcat (diag_error, templatefilepath);
		}

	      break;
	    }
	  buf[strlen (buf) - 1] = '\0';
	  nv_add_nvp (cli_response, "sampling_term", buf);
#ifdef JSON_SUPPORT
	  nv_add_nvp (cli_response, "close", "target_config");
#else
	  nv_add_nvp (cli_response, "start", "target_config");
#endif
	  while (fgets (buf, sizeof (buf), templatefile))
	    {
	      int matched;
	      if (strncmp (buf, ">>>", 3) == 0)
		{
		  break;
		}
	      matched =
		      sscanf (buf, "%99s %7s %31s", targetname, targetcolor,
			      targetmag);
	      if (matched != 3)
		{
		  continue;    /* error file format */
		}
	      nv_add_nvp (cli_response, targetname, targetcolor);
	      nv_add_nvp (cli_response, targetname, targetmag);
	    }

#ifdef JSON_SUPPORT
	  nv_add_nvp (cli_response, "close", "target_config");
	  nv_add_nvp (cli_response, "close", "template");
#else
	  nv_add_nvp (cli_response, "end", "target_config");
	  nv_add_nvp (cli_response, "end", "template");
#endif

	}
    }
#ifdef JSON_SUPPORT
  nv_add_nvp (cli_response, "close", "templatelist");
#else
  nv_add_nvp (cli_response, "end", "templatelist");
#endif

  fclose (templatefile);

  return ret_val;
}


/*
 * analyzecaslog_mutex () - serializes the broker_log_top runs of
 *   ts_analyzecaslog ().
 *
 *   broker_log_top writes its result to fixed names in the current directory
 *   (log_top.q, log_top.res, or log_top.t with -t), and tasks run outside
 *   cm_mutex. Two analyzecaslog requests at the same time would overwrite or
 *   take each other's files, so the lock is held from the run until those
 *   files are moved to per request temp files.
 */
static mutex_t *
analyzecaslog_mutex (void)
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

/*
 * analyzecaslog_file_key () - the key two logfile values of analyzecaslog
 *   are compared by, to find the same log file given twice.
 *
 *   return: the real path of the file when it can be resolved (links,
 *           "." and "..", and on Windows the case of the name), otherwise
 *           the value with its environment variables expanded, otherwise
 *           the value as it is
 *   logfile (in): a logfile value that passed is_authorized_filename ()
 */
static std::string
analyzecaslog_file_key (const char *logfile)
{
  std::string expanded;
  std::string real;

  try
    {
      expanded = expand_env_path (logfile);
    }
  catch (const std::invalid_argument &)
    {
      expanded = logfile;
    }

  if (ut_get_real_path (expanded.c_str (), real))
    {
      return real;
    }
  return expanded;
}

/*
 * ts_analyzecaslog () - analyzecaslog: run broker_log_top over the CAS logs
 *   of logfilelist and answer its report.
 *
 *   logfilelist may hold at most ARG_LIMIT_ANALYZECASLOG_FILES log files, each
 *   at most ARG_LIMIT_PATH_LEN long, and the same file only once
 *   (CBRD-29004). argv[] is sized from that limit.
 */
int
ts_analyzecaslog (nvplist *cli_request, nvplist *cli_response,
		  char *diag_error)
{
  int retval, i, arg_index;
  int matched, sect, sect_len;
  char tmpfileQ[PATH_MAX], tmpfileRes[PATH_MAX], tmpfileT[PATH_MAX],
       tmpfileanalyzeresult[PATH_MAX];
  char *logfile, *option_t;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  char diag_err_file[PATH_MAX];
  /* broker_log_top, -t, the log files and the NULL at the end */
  const int argv_size = ARG_LIMIT_ANALYZECASLOG_FILES + 3;
  const char *argv[argv_size];
  std::set<std::string> logfile_keys;
  ARG_LIMIT_RESULT limit_result;
  char buf[1024], logbuf[2048];
  char qnum[16], max[32], min[32], avg[32], cnt[16], err[16];
  FILE *fdRes = NULL, *fdQ = NULL, *fdT = NULL, *fdAnalyzeResult = NULL;
#if defined(WINDOWS)
  DWORD th_id;
#else
  T_THREAD th_id;
#endif
  diag_err_file[0] = '\0';

  logfile = nv_get_val (cli_request, "logfile");
  option_t = nv_get_val (cli_request, "option_t");

  /* set prarameter with logfile and execute broker_log_top */
  /* execute at current directory and copy result to $CUBRID/tmp directory */
  snprintf (cmd_name, sizeof (cmd_name) - 1, "%s/bin/broker_log_top%s",
	    sco.szCubrid, DBMT_EXE_EXT);
  arg_index = 0;
  argv[arg_index++] = cmd_name;
  if (option_t &&!strcmp (option_t, "yes"))
    {
      argv[arg_index++] = "-t";
    }
  nv_locate (cli_request, "logfilelist", &sect, &sect_len);
  if (sect == -1)
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s", "logfilelist");
      return ERR_PARAM_MISSING;
    }
  limit_result = check_request_item_count ((size_t) sect_len, ARG_LIMIT_ANALYZECASLOG_FILES);
  if (limit_result != ARG_LIMIT_OK)
    {
      format_arg_limit_error (limit_result, "logfilelist", ARG_LIMIT_ANALYZECASLOG_FILES, diag_error,
			      DBMT_ERROR_MSG_SIZE);
      return ERR_WITH_MSG;
    }
  for (i = 0; i < sect_len; i++)
    {
      nv_lookup (cli_request, sect + i, NULL, &logfile);
      if (logfile)
	{
	  limit_result = check_request_value_length (logfile, ARG_LIMIT_PATH_LEN);
	  if (limit_result != ARG_LIMIT_OK)
	    {
	      format_arg_limit_error (limit_result, "logfile", ARG_LIMIT_PATH_LEN, diag_error, DBMT_ERROR_MSG_SIZE);
	      return ERR_WITH_MSG;
	    }
	  if (!is_authorized_filename (logfile, FOR_READ, diag_error))
	    {
	      return ERR_WITH_MSG;
	    }
	  if (!logfile_keys.insert (analyzecaslog_file_key (logfile)).second)
	    {
	      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s", "logfilelist has the same log file more than once.");
	      return ERR_WITH_MSG;
	    }
	  /* keep the last slot for the NULL; cannot fail after the count check above */
	  if (arg_index >= argv_size - 1)
	    {
	      format_arg_limit_error (ARG_LIMIT_TOO_MANY, "logfilelist", ARG_LIMIT_ANALYZECASLOG_FILES, diag_error,
				      DBMT_ERROR_MSG_SIZE);
	      return ERR_WITH_MSG;
	    }
	  argv[arg_index++] = logfile;
	}
    }
  argv[arg_index++] = NULL;
  gen_tempfile_path (diag_err_file, sco.dbmt_tmp_dir, "analyzecaslog_err", TS_ANALYZECASLOG, PATH_MAX);
  gen_tempfile_path (tmpfileT, sco.dbmt_tmp_dir, "log_top_t", TS_ANALYZECASLOG, PATH_MAX);
  gen_tempfile_path (tmpfileQ, sco.dbmt_tmp_dir, "log_top_q", TS_ANALYZECASLOG, PATH_MAX);
  gen_tempfile_path (tmpfileRes, sco.dbmt_tmp_dir, "log_top_res", TS_ANALYZECASLOG, PATH_MAX);

  {
    /* held until the fixed-name results are moved; see analyzecaslog_mutex () */
    mutex_scope lock (*analyzecaslog_mutex ());

    retval = run_child_env (argv, RUN_FOREGROUND, NULL, NULL, diag_err_file, NULL);    /* broker_log_top */
    if (read_error_file (diag_err_file, diag_error, DBMT_ERROR_MSG_SIZE) < 0)
      {
	if (access (diag_err_file, F_OK) == 0)
	  {
	    unlink (diag_err_file);
	  }
	return ERR_WITH_MSG;
      }

    if (access (diag_err_file, F_OK) == 0)
      {
	unlink (diag_err_file);
      }

    if (retval < 0)
      {
	if (diag_error)
	  {
	    strcpy (diag_error, argv[0]);
	  }
	return ERR_SYSTEM_CALL;
      }

    if ((option_t != NULL) && (strcmp (option_t, "yes") == 0))
      {
	rename ("./log_top.t", tmpfileT);
      }
    else
      {
	rename ("./log_top.q", tmpfileQ);
	rename ("./log_top.res", tmpfileRes);
      }
  }

  gen_tempfile_path (tmpfileanalyzeresult, sco.dbmt_tmp_dir, "analyzelog_res", TS_ANALYZECASLOG, PATH_MAX);
  fdAnalyzeResult = fopen (tmpfileanalyzeresult, "w+");
  if (fdAnalyzeResult == NULL)
    {
      if (diag_error)
	{
	  strcpy (diag_error, "Tmpfile");
	}
      unlink (tmpfileT);
      unlink (tmpfileQ);
      unlink (tmpfileRes);
      return ERR_FILE_OPEN_FAIL;
    }

  if ((option_t != NULL) && (strcmp (option_t, "yes") == 0))
    {
      int log_init_flag, log_index;

      fdT = fopen (tmpfileT, "r");
      if (fdT == NULL)
	{
	  if (diag_error)
	    {
	      strcpy (diag_error, "log_top.t");
	    }
	  fclose (fdAnalyzeResult);
	  return ERR_FILE_OPEN_FAIL;
	}

      log_index = 1;
      log_init_flag = 1;
#ifdef JSON_SUPPORT
      nv_add_nvp (cli_response, "open", "resultlist");
#else
      nv_add_nvp (cli_response, "resultlist", "start");
#endif
      while (fgets (buf, sizeof (buf), fdT))
	{
	  char *time_str = NULL;
	  const char *exec_time_tag = "*** elapsed time";

	  if (strlen (buf) == 1)
	    {
	      continue;
	    }

	  if (log_init_flag == 1)
	    {
#ifdef JSON_SUPPORT
	      nv_add_nvp (cli_response, "open", "result");
#else
	      nv_add_nvp (cli_response, "result", "start");
#endif
	      snprintf (qnum, sizeof (qnum) - 1, "[Q%d]", log_index);
	      fprintf (fdAnalyzeResult, "%s\n", qnum);
	      nv_add_nvp (cli_response, "qindex", qnum);
	      log_index++;
	      log_init_flag = 0;
	    }

	  if ((time_str = strstr (buf, exec_time_tag)) != NULL)
	    {
	      time_str += strlen (exec_time_tag);
	      ut_trim (time_str);

	      nv_add_nvp (cli_response, "exec_time", time_str);
#ifdef JSON_SUPPORT
	      nv_add_nvp (cli_response, "close", "result");
#else
	      nv_add_nvp (cli_response, "result", "end");
#endif
	      log_init_flag = 1;
	    }
	  else
	    {
	      fprintf (fdAnalyzeResult, "%s", buf);
	    }
	}
#ifdef JSON_SUPPORT
      nv_add_nvp (cli_response, "close", "resultlist");
#else
      nv_add_nvp (cli_response, "resultlist", "end");
#endif

      fclose (fdT);
      unlink (tmpfileT);
    }
  else
    {
#if defined(WINDOWS)
      th_id = GetCurrentThreadId ();
#else
      th_id = getpid ();
#endif
      fdQ = fopen (tmpfileQ, "r");
      if (fdQ == NULL)
	{
	  if (diag_error)
	    {
	      strcpy (diag_error, "log_top.q");
	    }
	  fclose (fdAnalyzeResult);
	  return ERR_FILE_OPEN_FAIL;
	}

      fdRes = fopen (tmpfileRes, "r");
      if (fdRes == NULL)
	{
	  if (diag_error)
	    {
	      strcpy (diag_error, "log_top.res");
	    }
	  fclose (fdAnalyzeResult);
	  fclose (fdQ);
	  return ERR_FILE_OPEN_FAIL;
	}

      memset (buf, '\0', sizeof (buf));
      memset (logbuf, '\0', sizeof (logbuf));
#ifdef JSON_SUPPORT
      nv_add_nvp (cli_response, "open", "resultlist");
#else
      nv_add_nvp (cli_response, "resultlist", "start");
#endif
      /* read result, log file and create msg with them */
      while (fgets (buf, sizeof (buf), fdRes))
	{
	  if (strlen (buf) == 1)
	    {
	      continue;
	    }

	  if (!strncmp (buf, "[Q", 2))
	    {
#ifdef JSON_SUPPORT
	      nv_add_nvp (cli_response, "open", "result");
#else
	      nv_add_nvp (cli_response, "result", "start");
#endif
	      matched =
		      sscanf (buf, "%15s %31s %31s %31s %15s %15s", qnum, max, min,
			      avg, cnt, err);
	      if (matched != 6)
		{
		  continue;
		}
	      nv_add_nvp (cli_response, "qindex", qnum);
	      nv_add_nvp (cli_response, "max", max);
	      nv_add_nvp (cli_response, "min", min);
	      nv_add_nvp (cli_response, "avg", avg);
	      nv_add_nvp (cli_response, "cnt", cnt);
	      if (strlen (err))
		{
		  err[strlen (err) - 1] = '\0';
		}
	      nv_add_nvp (cli_response, "err", err + 1);

	      fprintf (fdAnalyzeResult, "%s\n", qnum);

	      while (strncmp (logbuf, qnum, 4) != 0)
		{
		  if (fgets (logbuf, sizeof (logbuf), fdQ) == NULL)
		    {
		      if (diag_error)
			{
			  strcpy (diag_error,
				  "log_top.q file format is not valid");
			}
		      fclose (fdRes);
		      fclose (fdQ);
		      fclose (fdAnalyzeResult);
		      return ERR_WITH_MSG;
		    }
		}

	      while (fgets (logbuf, sizeof (logbuf), fdQ))
		{
		  if (!strncmp (logbuf, "[Q", 2))
		    {
		      break;
		    }
		  fprintf (fdAnalyzeResult, "%s", logbuf);
		}
#ifdef JSON_SUPPORT
	      nv_add_nvp (cli_response, "close", "result");
#else
	      nv_add_nvp (cli_response, "result", "end");
#endif
	    }
	}
#ifdef JSON_SUPPORT
      nv_add_nvp (cli_response, "close", "resultlist");
#else
      nv_add_nvp (cli_response, "resultlist", "end");
#endif

      fclose (fdRes);
      fclose (fdQ);

      unlink (tmpfileQ);
      unlink (tmpfileRes);
    }

  fclose (fdAnalyzeResult);
  nv_add_nvp (cli_response, "resultfile", tmpfileanalyzeresult);

  return ERR_NO_ERROR;
}

int
ts_executecasrunner (nvplist *cli_request, nvplist *cli_response,
		     char *diag_error)
{
  int i, sect, sect_len;
  char *log_string, *brokername, *username, *passwd;
  char *num_thread, *repeat_count, *show_queryresult;
  char *dbname, *casrunnerwithFile, *logfilename;
  char *show_queryplan;
  char bport[6], buf[1024];
  FILE *flogfile, *fresfile2;
  char tmplogfilename[PATH_MAX], resfile[PATH_MAX], resfile2[PATH_MAX];
  char log_converter_res[PATH_MAX];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[25];
  T_CM_BROKER_CONF uc_conf;
  char out_msg_file_env[COMPOSED_PATH_MAX];
  T_CM_ERROR error;
#if defined(WINDOWS)
  DWORD th_id;
#else
  T_THREAD th_id;
#endif
  char use_tmplogfile = FALSE;
  int status = EXIT_SUCCESS;
  int ret;

  brokername = nv_get_val (cli_request, "brokername");
  dbname = nv_get_val (cli_request, "dbname");
  username = nv_get_val (cli_request, "username");
  passwd = nv_get_val (cli_request, "passwd");
  num_thread = nv_get_val (cli_request, "num_thread");
  repeat_count = nv_get_val (cli_request, "repeat_count");
  show_queryresult = nv_get_val (cli_request, "show_queryresult");
  show_queryplan = nv_get_val (cli_request, "show_queryplan");
  casrunnerwithFile = nv_get_val (cli_request, "executelogfile");
  logfilename = nv_get_val (cli_request, "logfile");

  if (brokername == NULL)
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s", "brokername");
      return ERR_PARAM_MISSING;
    }

  if (dbname == NULL)
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s", "dbname");
      return ERR_PARAM_MISSING;
    }

  if (username == NULL)
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s", "username");
      return ERR_PARAM_MISSING;
    }

#if defined(WINDOWS)
  th_id = GetCurrentThreadId ();
#else
  th_id = getpid ();
#endif

  gen_tempfile_path (resfile, sco.dbmt_tmp_dir, "log_run_res", TS_EXECUTECASRUNNER, PATH_MAX);
  gen_tempfile_path (resfile2, sco.dbmt_tmp_dir, "log_run_res2", TS_EXECUTECASRUNNER, PATH_MAX);

  /* get right port number with broker name */
  if (cm_get_broker_conf (&uc_conf, NULL, &error) < 0)
    {
      strcpy (diag_error, error.err_msg);
      return ERR_WITH_MSG;
    }

  memset (bport, 0x0, sizeof (bport));
  for (i = 0; i < uc_conf.num_broker; i++)
    {
      char *confvalue = cm_br_conf_get_value (& (uc_conf.br_conf[i]), "%");

      if ((confvalue != NULL) && (strcmp (brokername, confvalue) == 0))
	{
	  confvalue =
		  cm_br_conf_get_value (& (uc_conf.br_conf[i]), "BROKER_PORT");
	  if (confvalue != NULL)
	    {
	      snprintf (bport, sizeof (bport) - 1, "%s", confvalue);
	    }
	  break;
	}
    }

  cm_broker_conf_free (&uc_conf);

  if ((casrunnerwithFile != NULL) && (strcmp (casrunnerwithFile, "yes") == 0)
      && (logfilename != NULL))
    {
      if (logfilename != NULL && !is_authorized_filename (logfilename, FOR_READ, diag_error))
	{
	  return ERR_WITH_MSG;
	}
      snprintf (tmplogfilename, PATH_MAX - 1, "%s", logfilename);
    }
  else
    {
      use_tmplogfile = TRUE;
      /* create logfile */
      snprintf (tmplogfilename, PATH_MAX - 1, "%s/cas_log_tmp_%lu.q",
		sco.dbmt_tmp_dir, th_id);

      flogfile = fopen (tmplogfilename, "w+");
      if (!flogfile)
	{
	  return ERR_FILE_OPEN_FAIL;
	}

      nv_locate (cli_request, "logstring", &sect, &sect_len);
      if (sect >= 0)
	{
	  for (i = 0; i < sect_len; ++i)
	    {
	      nv_lookup (cli_request, sect + i, NULL, &log_string);
	      fprintf (flogfile, "%s\n",
		       (log_string == NULL) ? " " : log_string);
	    }
	}
      fclose (flogfile);
    }

  /* execute broker_log_converter why logfile is created */
  snprintf (log_converter_res, PATH_MAX - 1, "%s/log_converted_%lu.q_res",
	    sco.dbmt_tmp_dir, th_id);
  snprintf (cmd_name, sizeof (cmd_name) - 1, "%s/bin/broker_log_converter%s",
	    sco.szCubrid, DBMT_EXE_EXT);

  i = 0;
  argv[i] = cmd_name;
  argv[++i] = tmplogfilename;
  argv[++i] = log_converter_res;
  argv[++i] = NULL;

  ret = run_child_env (argv, RUN_FOREGROUND, NULL, NULL, NULL, &status);
  /*
   * ut_child_exited_ok () replaces the previous raw "status !=
   * EXIT_SUCCESS" comparison
   */
  if (ret < 0 || !ut_child_exited_ok (status))
    {
      /* broker_log_converter */
      strcpy (diag_error, argv[0]);
      return ERR_SYSTEM_CALL;
    }

  /* execute broker_log_runner through logfile that converted */
  snprintf (cmd_name, sizeof (cmd_name) - 1, "%s/bin/broker_log_runner%s",
	    sco.szCubrid, DBMT_EXE_EXT);
  i = 0;
  argv[i] = cmd_name;
  argv[++i] = "-I";
  argv[++i] = "localhost";
  argv[++i] = "-P";
  argv[++i] = bport;
  argv[++i] = "-d";
  argv[++i] = dbname;
  argv[++i] = "-u";
  argv[++i] = username;
  if (passwd)
    {
      argv[++i] = "-p";
      argv[++i] = passwd;
    }
  argv[++i] = "-t";
  argv[++i] = num_thread;
  argv[++i] = "-r";
  argv[++i] = repeat_count;
  if (show_queryplan && !strcmp (show_queryplan, "yes"))
    {
      argv[++i] = "-Q";
    }
  argv[++i] = "-o";
  argv[++i] = resfile;
  argv[++i] = log_converter_res;
  argv[++i] = NULL;

  {
    const char *extra_envp[2];

    snprintf (out_msg_file_env, sizeof (out_msg_file_env) - 1,
	      "CUBRID_MANAGER_OUT_MSG_FILE=%s", resfile2);
    extra_envp[0] = out_msg_file_env;
    extra_envp[1] = NULL;

    ret = run_child_env (argv, RUN_FOREGROUND, NULL, NULL, NULL, &status, extra_envp);
  }

  if (ret < 0 || !ut_child_exited_ok (status))
    {
      /* broker_log_runner */
      return ERR_SYSTEM_CALL;
    }

  /* create message with read file's content */
#ifdef JSON_SUPPORT
  nv_add_nvp (cli_response, "open", "result_list");
#else
  nv_add_nvp (cli_response, "result_list", "start");
#endif

  fresfile2 = fopen (resfile2, "r");
  if (fresfile2)
    {
      while (fgets (buf, sizeof (buf), fresfile2))
	{
	  if (!strncmp (buf, "cas_ip", 6))
	    {
	      continue;
	    }
	  if (!strncmp (buf, "cas_port", 8))
	    {
	      continue;
	    }
	  if (!strncmp (buf, "num_thread", 10))
	    {
	      continue;
	    }
	  if (!strncmp (buf, "repeat", 6))
	    {
	      continue;
	    }
	  if (!strncmp (buf, "dbname", 6))
	    {
	      continue;
	    }
	  if (!strncmp (buf, "dbuser", 6))
	    {
	      continue;
	    }
	  if (!strncmp (buf, "dbpasswd", 6))
	    {
	      continue;
	    }
	  if (!strncmp (buf, "result_file", 11))
	    {
	      continue;
	    }

	  buf[strlen (buf) - 1] = '\0';    /* remove new line ch */
	  nv_add_nvp (cli_response, "result", buf);
	}
      fclose (fresfile2);
    }
#ifdef JSON_SUPPORT
  nv_add_nvp (cli_response, "close", "result_list");
#else
  nv_add_nvp (cli_response, "result_list", "end");
#endif
  nv_add_nvp (cli_response, "query_result_file", resfile);
  nv_add_nvp (cli_response, "query_result_file_num", num_thread);

  if ((show_queryresult != NULL) && !strcmp (show_queryresult, "no"))
    {
      /* remove query result file - resfile */
      int i, n = 0;
      char filename[COMPOSED_PATH_MAX];
      if (num_thread != NULL)
	{
	  n = atoi (num_thread);
	}

      for (i = 0; i < n && i < MAX_SERVER_THREAD_COUNT; i++)
	{
	  snprintf (filename, sizeof (filename), "%s.%d", resfile, i);
	  unlink (filename);
	}
    }

  unlink (log_converter_res);    /* broker_log_converter execute result */
  unlink (resfile2);        /* cas log execute result */

  if (use_tmplogfile == TRUE)
    {
      unlink (tmplogfilename);    /* temp logfile */
    }
  return ERR_NO_ERROR;
}

int
ts_removecasrunnertmpfile (nvplist *cli_request, nvplist *cli_response,
			   char *diag_error)
{
  char command[PATH_MAX];
  char filename[PATH_MAX];
  char cubrid_tmp_path[PATH_MAX];
  char *fullpath_with_filename = NULL;
  int ret = 0;

  const char *casrunnertmp_short[] =
  { "log_converted", "cas_log_tmp", "log_run" };
  unsigned int casrunnertmp_short_num =
	  sizeof (casrunnertmp_short) / sizeof (casrunnertmp_short[0]);
  unsigned int i = 0;
  int valid_casrunnertmpfile = 0;

  command[0] = '\0';
  filename[0] = '\0';
  cubrid_tmp_path[0] = '\0';

  fullpath_with_filename = nv_get_val (cli_request, "filename");
  if (fullpath_with_filename == NULL)
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s", "filename");
      return ERR_PARAM_MISSING;
    }

  if (!is_valid_filename (fullpath_with_filename) || !is_subpath (sco.dbmt_tmp_dir, fullpath_with_filename))
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "invalid filename or path not allowed: %s", fullpath_with_filename);
      return ERR_WITH_MSG;
    }

  if (ut_get_filename (fullpath_with_filename, 1, filename) != 0)
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s",
		fullpath_with_filename);
      return ERR_PERMISSION;
    }

  for (i = 0; i < casrunnertmp_short_num; i++)
    {
      if (strstr (filename, casrunnertmp_short[i]) != NULL)
	{
	  valid_casrunnertmpfile = 1;
	  break;
	}
    }

  if (valid_casrunnertmpfile == 0)
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s",
		fullpath_with_filename);
      return ERR_PERMISSION;
    }

  ret = UNLINK (fullpath_with_filename);

  if (ret != 0 && errno != ENOENT)
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s",
		fullpath_with_filename);
      return ERR_DIR_REMOVE_FAIL;
    }
  return ERR_NO_ERROR;
}

int
ts_getcaslogtopresult (nvplist *cli_request, nvplist *cli_response,
		       char *diag_error)
{
  char *filename, *qindex;
  FILE *fd;
  char buf[1024];
  int find_flag;

  filename = nv_get_val (cli_request, "filename");
  if (filename == NULL)
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s", "filename");
      return ERR_PARAM_MISSING;
    }

  if (!is_authorized_filename (filename, FOR_READ, diag_error))
    {
      return ERR_WITH_MSG;
    }

  qindex = nv_get_val (cli_request, "qindex");
  if (qindex == NULL)
    {
      snprintf (diag_error, DBMT_ERROR_MSG_SIZE, "%s", "qindex");
      return ERR_PARAM_MISSING;
    }

  fd = fopen (filename, "r");
  if (!fd)
    {
      return ERR_FILE_OPEN_FAIL;
    }

  find_flag = 0;
#ifndef JSON_SUPPORT
  nv_add_nvp (cli_response, "logstringlist", "start");
#endif
  while (fgets (buf, sizeof (buf), fd))
    {
      if (!strncmp (buf, "[Q", 2))
	{
	  if (find_flag == 1)
	    {
	      break;
	    }
	  if (!strncmp (buf, qindex, strlen (qindex)))
	    {
	      find_flag = 1;
	      continue;
	    }
	}

      if (find_flag == 1)
	{
	  buf[strlen (buf) - 1] = '\0';
#ifdef JSON_SUPPORT
	  nv_add_nvp (cli_response, "open", "logstringlist");
#endif
	  nv_add_nvp (cli_response, "logstring", buf);
#ifdef JSON_SUPPORT
	  nv_add_nvp (cli_response, "close", "logstringlist");
#endif
	}
    }
#ifndef JSON_SUPPORT
  nv_add_nvp (cli_response, "logstringlist", "end");
#endif
  fclose (fd);
  return ERR_NO_ERROR;
}

int
dbmt_user_is_dba (char *dbuser, const char *out_file)
{
  FILE *fp;
  char buf[1024];
  int res_flag = 0;
  int res = 0;

  buf[0] = '\0';

  if (out_file == NULL || dbuser == NULL)
    {
      return 0;
    }

  if (strcasecmp ("DBA", dbuser) == 0)
    {
      return 1;
    }

  fp = fopen (out_file, "r");
  if (fp == NULL)
    {
      return 0;
    }

  while (fgets (buf, sizeof (buf) - 1, fp))
    {
      ut_trim (buf);
      if (strncmp (buf, "=", 1) == 0)
	{
	  continue;
	}

      if (strstr (buf, "count(*)"))
	{
	  res_flag = 1;
	  continue;
	}

      if (res_flag)
	{
	  if (strstr (buf, "0"))
	    {
	      res = 0;
	      break;
	    }
	  else
	    {
	      res = 1;
	      break;
	    }
	}
    }
  fclose (fp);

  return res;
}

int
cmd_dbmt_user_login (nvplist *in, nvplist *out, char *_dbmt_error)
{
  int errcode;
  char *targetid, *dbname, *dbuser, *dbpasswd;
  int isdba = 0;
  char outfile[PATH_MAX];
  const char *statement = CUBRID_VERS (cubrid_version_major,cubrid_version_minor) < 1105 ?
			  "SELECT COUNT( * ) FROM db_user d WHERE {'DBA'} SUBSETEQ (SELECT SET{CURRENT_USER}+COALESCE(SUM(SET{t.g.name}), SET{}) from db_user u, TABLE(groups) AS t( g ) WHERE u.name = d.name) AND d.name=CURRENT_USER;" :
			  "SELECT COUNT( * ) FROM db_user d WHERE {'DBA'} SUBSETEQ (SELECT SET{CURRENT_USER}+COALESCE(SUM(SET{t.g}), SET{}) from db_user u, TABLE(groups) AS t( g ) WHERE u.name = d.name) AND d.name=CURRENT_USER;";

  targetid = nv_get_val (in, "targetid");
  dbname = nv_get_val (in, "dbname");
  dbuser = nv_get_val (in, "dbuser");
  dbpasswd = nv_get_val (in, "dbpasswd");

  if (dbname == NULL)
    {
      strcpy (_dbmt_error, "dbname");
      return ERR_PARAM_MISSING;
    }

  if (dbuser == NULL)
    {
      strcpy (_dbmt_error, "dbuser");
      return ERR_PARAM_MISSING;
    }

  nv_add_nvp (out, "targetid", targetid);
  nv_add_nvp (out, "dbname", dbname);

  gen_tempfile_path (outfile, sco.dbmt_tmp_dir, "DBMT_user_login", TS_DBMTUSERLOGIN, PATH_MAX);

  errcode =
	  run_csql_statement (statement, dbname, dbuser, dbpasswd, outfile, _dbmt_error);
  if (errcode != ERR_NO_ERROR)
    {
      return errcode;
    }

  isdba = dbmt_user_is_dba (dbuser, outfile);
  if (isdba)
    {
      nv_add_nvp (out, "authority", "isdba");
    }
  else
    {
      nv_add_nvp (out, "authority", "isnotdba");
    }
  _update_nvplist_name (out, "targetid", ENCRYPT_ARG ("targetid"));
  unlink (outfile);
  return ERR_NO_ERROR;
}



int
tsDBMTUserLogin (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int ret;
  char *dbname, *dbpasswd, *dbuser;
  char *token;

  ret = cmd_dbmt_user_login (req, res, _dbmt_error);
  if (ret != ERR_NO_ERROR)
    {
      return ret;
    }

  token = nv_get_val (req, "_TOKEN");
  dbname = nv_get_val (req, "dbname");
  dbpasswd = nv_get_val (req, "dbpasswd");
  dbuser = nv_get_val (req, "dbuser");

  if (dbpasswd != NULL && strlen (dbpasswd) > PASSWD_LENGTH)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"The input DB password is more than maximum password length %d.",
		PASSWD_LENGTH);
      return ERR_WITH_MSG;
    }

  /*
   * Store the DB login in the caller's session, not on disk.
   * It is keyed by dbname and used only for later requests of this same
   * session; conlist no longer carries DB credentials.
   */
  if (!dbmt_user_session_set_dblogin (token, dbname,
				      dbuser ? dbuser : "",
				      dbpasswd ? dbpasswd : ""))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"Failed to store the DB login in the session.");
      return ERR_WITH_MSG;
    }

  _update_nvplist_name (res, "targetid", ENCRYPT_ARG ("targetid"));

  return ERR_NO_ERROR;
}


int
ts_remove_log (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *path = NULL;
  FILE *output = NULL;
  int i = 0;
  int sect = -1;
  int sect_len = 0;
  int as_id = 0;
  char broker_name[PATH_MAX];
  char command[PATH_MAX];
  char full_path_buf[PATH_MAX];
  char buf[PATH_MAX];
  T_CM_ERROR error = { 0, {0} };

  broker_name[0] = '\0';
  command[0] = '\0';
  full_path_buf[0] = '\0';
  buf[0] = '\0';

  nv_locate (req, "files", &sect, &sect_len);
  if (sect < 0)
    {
      return ERR_REQUEST_FORMAT;
    }

  for (i = 0; i < sect_len; ++i)
    {
      nv_lookup (req, sect + i, NULL, &path);
#if defined(WINDOWS)
      path = nt_style_path (path, full_path_buf);
#endif
      /* removelog deletes the file: refuse $CUBRID/bin, lib, java as for any write */
      if (!is_authorized_filename (path, FOR_WRITE, _dbmt_error))
	{
	  return ERR_WITH_MSG;
	}

      if (access (path, F_OK) != 0)
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "No such file: %s",
		    path);
	  return ERR_WITH_MSG;
	}

      if (UNLINK (path) != 0)
	{
	  char errbuf[CM_STRERROR_BUF_LEN];
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "Cannot remove file '%s' (%s)", path,
		    STRERROR_R (errno, errbuf, sizeof (errbuf)));
	  return ERR_WITH_MSG;
	}
    }                /* end of for */

  return ERR_NO_ERROR;
}

int
ts_get_host_stat (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int retval = ERR_NO_ERROR;
  T_CMS_HOST_STAT stat;

  memset (&stat, 0, sizeof (T_CMS_HOST_STAT));

  retval = ut_get_host_stat (&stat, _dbmt_error);

  nv_add_nvp_int64 (res, "cpu_user", stat.cpu_user);
  nv_add_nvp_int64 (res, "cpu_kernel", stat.cpu_kernel);
  nv_add_nvp_int64 (res, "cpu_idle", stat.cpu_idle);
  nv_add_nvp_int64 (res, "cpu_iowait", stat.cpu_iowait);
  nv_add_nvp_int64 (res, "mem_phy_total", stat.mem_physical_total);
  nv_add_nvp_int64 (res, "mem_phy_free", stat.mem_physical_free);
  nv_add_nvp_int64 (res, "mem_swap_total", stat.mem_swap_total);
  nv_add_nvp_int64 (res, "mem_swap_free", stat.mem_swap_free);

  return retval;
}

int
ts_get_dbproc_stat (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname = NULL;
  T_CM_DB_PROC_STAT_ALL *db_stat_all = NULL;
  T_CM_DB_PROC_STAT db_stat;
  T_CM_ERROR error;
  int retval;
  int i = 0;

  memset (&db_stat, 0, sizeof (T_CM_DB_PROC_STAT));
  memset (&error, 0, sizeof (T_CM_ERROR));

  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      if ((db_stat_all = cms_get_db_proc_stat_all (&error)) == NULL)
	{
	  strcpy_limit (_dbmt_error, error.err_msg, DBMT_ERROR_MSG_SIZE);
	  retval = ERR_WITH_MSG;
	  goto error_return;
	}

      for (i = 0; i < db_stat_all->num_stat; i++)
	{
	  print_db_stat_to_res ((db_stat_all->db_stats + i), res);
	}

      cms_db_proc_stat_all_free (db_stat_all);
      retval = ERR_NO_ERROR;
    }
  else
    {
      if (cms_get_db_proc_stat (dbname, &db_stat, &error) < 0)
	{
	  strcpy_limit (_dbmt_error, error.err_msg, DBMT_ERROR_MSG_SIZE);
	  retval = ERR_WITH_MSG;
	  goto error_return;
	}
      print_db_stat_to_res (&db_stat, res);
      retval = ERR_NO_ERROR;
    }

  return retval;

error_return:
  print_db_stat_to_res (&db_stat, res);
  return retval;
}

static int
analyze_heartbeat_cmd_outfile (FILE *infile, char *_dbmt_error)
{
  char buf[1024];
  const char *headtag = "++";
  const char *failtag = "not running";
  char *p;

  while (fgets (buf, sizeof (buf), infile))
    {
      if (strncmp (buf, headtag, strlen (headtag)) == 0)
	{
	  if (strstr (buf, failtag) != NULL)
	    {
	      p = strchr (buf, '\n');
	      if (p)
		{
		  *p = '\0';
		}
	      /* copy begins with the 3rd charactor, ignore the "++" tag. */
	      strcpy_limit (_dbmt_error, &buf[2], DBMT_ERROR_MSG_SIZE);
	      return ERR_WITH_MSG;
	    }
	}
    }

  return ERR_NO_ERROR;
}

static char *
cub_admin_cmd_name (char *cmd_name, int buf_len)
{
  cmd_name[0] = '\0';
#if !defined (DO_NOT_USE_CUBRIDENV)
  snprintf (cmd_name, buf_len, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN,
	    UTIL_ADMIN_NAME);
#else
  sprintf (cmd_name, buf_len, "%s/%s", CUBRID_BINDIR, UTIL_ADMIN_NAME);
#endif
  return cmd_name;
}

static int
cmd_heartbeat_deact (char *_dbmt_error)
{
  int retval = ERR_NO_ERROR;
  const char *argv[8];
  int argc = 0;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  FILE *outputfile = NULL;
  char outputfilepath[PATH_MAX];
  char cubrid_err_file[PATH_MAX];

  cubrid_err_file[0] = '\0';
  outputfilepath[0] = '\0';

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "heartbeat_deact_err", TS_HEARTBEAT_DEACT, PATH_MAX);

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = PRINT_CMD_HEARTBEAT;
  argv[argc++] = PRINT_CMD_DEACT;
  argv[argc++] = NULL;

  gen_tempfile_path (outputfilepath, sco.dbmt_tmp_dir, "DBMT_task", TS_HEARTBEAT_DEACT, PATH_MAX);

  if (run_child_env (argv, RUN_FOREGROUND, NULL, outputfilepath, cubrid_err_file, NULL) < 0)
    {
      /* heartbeat deact */
      strcpy (_dbmt_error, argv[0]);
      retval = ERR_SYSTEM_CALL;
      goto rm_outputfile;
    }

  if (read_error_file (cubrid_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      retval = ERR_WITH_MSG;
      goto rm_outputfile;
    }

  /* open tmp file. */
  outputfile = fopen (outputfilepath, "r");
  if (outputfile == NULL)
    {
      retval = ERR_TMPFILE_OPEN_FAIL;
      goto rm_outputfile;
    }

  if ((retval =
	       analyze_heartbeat_cmd_outfile (outputfile, _dbmt_error)) != ERR_NO_ERROR)
    {
      fclose (outputfile);
      goto rm_outputfile;
    }

  /* close tmp file. */
  fclose (outputfile);

rm_outputfile:
  unlink (outputfilepath);
  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  return retval;
}

static int
cmd_heartbeat_act (char *_dbmt_error)
{
  int retval = ERR_NO_ERROR;
  const char *argv[8];
  int argc = 0;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  FILE *outputfile = NULL;
  char outputfilepath[PATH_MAX];
  char cubrid_err_file[PATH_MAX];

  outputfilepath[0] = '\0';
  cubrid_err_file[0] = '\0';

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "cmd_heartbeat_act_err", TS_HEARTBEAT_ACT, PATH_MAX);

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = PRINT_CMD_HEARTBEAT;
  argv[argc++] = PRINT_CMD_ACT;
  argv[argc++] = NULL;

  gen_tempfile_path (outputfilepath, sco.dbmt_tmp_dir, "DBMT_task", TS_HEARTBEAT_ACT, PATH_MAX);

  if (run_child_env (argv, RUN_FOREGROUND, NULL, outputfilepath, cubrid_err_file, NULL) < 0)
    {
      /* heartbeat act */
      strcpy (_dbmt_error, argv[0]);
      retval = ERR_SYSTEM_CALL;
      goto rm_outputfile;
    }

  if (read_error_file (cubrid_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      retval = ERR_WITH_MSG;
      goto rm_outputfile;
    }

  /* open tmp file. */
  outputfile = fopen (outputfilepath, "r");
  if (outputfile == NULL)
    {
      retval = ERR_TMPFILE_OPEN_FAIL;
      goto rm_outputfile;
    }

  if ((retval =
	       analyze_heartbeat_cmd_outfile (outputfile, _dbmt_error)) != ERR_NO_ERROR)
    {
      fclose (outputfile);
      goto rm_outputfile;
    }

  /* close tmp file. */
  fclose (outputfile);

rm_outputfile:
  unlink (outputfilepath);
  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  return retval;
}

static int
run_csql_statement (const char *sql_stat, char *dbname, char *dbuser,
		    char *dbpasswd, char *outfilepath, char *_dbmt_error)
{
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  char task_name[TASKNAME_LEN];
  const char *argv[15];

  int argc = 0;
  int retval = 0;
  int ha_mode = 0;

  T_DB_SERVICE_MODE db_mode;

  task_name[0] = '\0';
  dbname_at_hostname[0] = '\0';
  cmd_name[0] = '\0';

  snprintf (cmd_name, sizeof (cmd_name) - 1, "%s/%s%s", sco.szCubrid,
	    CUBRID_DIR_BIN, UTIL_CSQL_NAME);

  if (!_isRegisteredDB (dbname))
    {
      return ERR_DB_NONEXISTANT;
    }

  db_mode = cms_database_mode (dbname, &ha_mode);

  if (db_mode == DB_SERVICE_MODE_SA)
    {
      sprintf (_dbmt_error, "%s", dbname);
      return ERR_STANDALONE_MODE;
    }

  argv[argc++] = cmd_name;

  if (db_mode == DB_SERVICE_MODE_NONE)
    {
      argv[argc++] = "--" CSQL_SA_MODE_L;
    }
  else
    {
      argv[argc++] = "--" CSQL_CS_MODE_L;
    }

  if (dbuser != NULL)
    {
      argv[argc++] = "--" CSQL_USER_L;
      argv[argc++] = dbuser;

      argv[argc++] = "--" CSQL_PASSWORD_L;
      if (dbpasswd != NULL)
	{
	  argv[argc++] = dbpasswd;
	}
      else
	{
	  argv[argc++] = "";
	}
    }
  else
    {
      strcpy (_dbmt_error, "dbuser");
      return ERR_PARAM_MISSING;
    }

  argv[argc++] = "--" CSQL_COMMAND_L;
  argv[argc++] = sql_stat;

  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname,
			     sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = dbname;
    }

  argv[argc++] = NULL;

  strncpy (task_name, "csql", TASKNAME_LEN);
  {
    const char *extra_envp[] = TRANSACTION_NO_WAIT_MODE_ENVP;

    retval = run_child_with_msg (argv, 1, task_name, outfilepath, _dbmt_error, extra_envp);
  }

  return retval;
}

/*
 * write_db_user_sql_file () - write statements, each ended by ';', and a
 * COMMIT into the new file path, all on one line.
 *
 * csql runs a file line by line (single-line execution) and runs all the
 * statements a line completes as one buffer: it stops at the first error in
 * the buffer, so the COMMIT on the same line runs only when all the
 * statements before it succeed. Statements on lines of their own would each
 * run on their own, and csql would go on after one fails and run the COMMIT.
 * A control character, a line break included, is refused in a name or a
 * password (cm_db_user_sql.cpp), so a statement cannot break the line.
 *
 * The line starts with SET SYSTEM PARAMETERS 'commit_on_shutdown=no', so
 * that csql, stopping before the COMMIT, rolls the statements back when it
 * ends, whatever cubrid.conf sets.
 *
 * The file can hold the password of a database user, so it is created
 * readable and writable by this process' user only, and must not exist.
 *
 * return: ERR_NO_ERROR, or ERR_TMPFILE_OPEN_FAIL when the file cannot be
 *         created or written (it is removed then)
 */
static int
write_db_user_sql_file (const char *path, const std::vector<std::string> &statements)
{
  std::string script = "SET SYSTEM PARAMETERS 'commit_on_shutdown=no';";
  size_t done = 0;
  bool written = true;
  int fd;

  for (const std::string &statement : statements)
    {
      script += " " + statement + ";";
    }
  script += " COMMIT;\n";

#if defined (WINDOWS)
  fd = _open (path, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
#else
  fd = open (path, O_WRONLY | O_CREAT | O_EXCL, 0600);
#endif
  if (fd < 0)
    {
      return ERR_TMPFILE_OPEN_FAIL;
    }

  while (done < script.size ())
    {
#if defined (WINDOWS)
      int n = _write (fd, script.data () + done, (unsigned int) (script.size () - done));
#else
      ssize_t n = write (fd, script.data () + done, script.size () - done);
#endif

      if (n < 0 && errno == EINTR)
	{
	  continue;
	}
      if (n <= 0)
	{
	  written = false;
	  break;
	}
      done += (size_t) n;
    }

#if defined (WINDOWS)
  if (_close (fd) != 0)
#else
  if (close (fd) != 0)
#endif
    {
      written = false;
    }

  if (!written)
    {
      unlink (path);
      return ERR_TMPFILE_OPEN_FAIL;
    }
  return ERR_NO_ERROR;
}

/*
 * read_db_backslash_mode () - how csql reads a backslash in a string literal
 * on the database dbname: no_backslash_escapes of dbname in cubrid.conf,
 * read as ts_get_db_err_log_path () reads error_log. csql runs with the
 * environment and the cubrid.conf of this process.
 *
 * A file that cannot be read gives the default, a backslash that is a
 * backslash.
 */
static SQL_BACKSLASH_MODE
read_db_backslash_mode (const char *dbname)
{
  std::string value;

  if (dbname == NULL || dbname[0] == '\0')
    {
      return SQL_BACKSLASH_IS_LITERAL;
    }

#if !defined (DO_NOT_USE_CUBRIDENV)
  const std::string conf_file = std::string (sco.szCubrid) + "/conf/" + CUBRID_CUBRID_CONF;
#else
  const std::string conf_file = std::string (CUBRID_CONFDIR) + "/" + CUBRID_CUBRID_CONF;
#endif

  std::ifstream conf (conf_file.c_str ());
  if (conf)
    {
      ut_get_db_conf_param (conf, dbname, "no_backslash_escapes", value);
    }
  return sql_backslash_mode_of_conf_value (value);
}

/*
 * collect_nv_section_values () - append the values of the entries in the
 * section of req to values, such as the group names of
 * "groups":[{"group":"g1"},{"group":"g2"}]. Entries without a value are
 * skipped.
 */
static void
collect_nv_section_values (nvplist *req, const char *section, std::vector<std::string> &values)
{
  int sect, sect_len;

  nv_locate (req, section, &sect, &sect_len);
  for (int i = 0; sect >= 0 && i < sect_len; i++)
    {
      char *value;

      nv_lookup (req, sect + i, NULL, &value);
      if (value != NULL)
	{
	  values.push_back (value);
	}
    }
}

/*
 * contains_db_name () - whether names holds name, compared as the engine
 * compares user names: without case, for ASCII letters.
 */
static bool
contains_db_name (const std::vector<std::string> &names, const std::string &name)
{
  for (const std::string &n : names)
    {
      if (uStringEqualIgnoreCase (n.c_str (), name.c_str ()))
	{
	  return true;
	}
    }
  return false;
}

/*
 * read_db_user_state () - the direct groups of user and the classes it has
 * privileges on, from the answer of userinfo (cm_ts_userinfo ()):
 *
 *   open:user, name:<NAME>, id:..., open:groups, group:<g>..., close:groups,
 *   open:authorization, <class>:<value>..., close:authorization, close:user
 *
 * A class is listed once for each grantor; granted_classes holds it once.
 *
 * return: ERR_NO_ERROR, the error of cm_ts_userinfo (), or ERR_WITH_MSG when
 *         the user does not exist
 */
static int
read_db_user_state (nvplist *req, const char *user, db_user_state &state, char *_dbmt_error)
{
  nvplist *info = nv_create (5, NULL, "\n", ":", "\n");
  enum
  {
    OUTSIDE, IN_USER, IN_GROUPS, IN_AUTHORIZATION
  } where = OUTSIDE;
  bool is_target = false, found = false;
  int retval;

  if (info == NULL)
    {
      return ERR_MEM_ALLOC;
    }

  retval = cm_ts_userinfo (req, info, _dbmt_error);
  if (retval != ERR_NO_ERROR)
    {
      nv_destroy (info);
      return retval;
    }

  for (int i = 0; i < info->nvplist_leng; i++)
    {
      char *name, *value;

      nv_lookup (info, i, &name, &value);
      if (name == NULL || value == NULL)
	{
	  continue;
	}

      if (strcmp (name, "open") == 0)
	{
	  if (strcmp (value, "user") == 0)
	    {
	      where = IN_USER;
	      is_target = false;
	    }
	  else if (where == IN_USER && strcmp (value, "groups") == 0)
	    {
	      where = IN_GROUPS;
	    }
	  else if (where == IN_USER && strcmp (value, "authorization") == 0)
	    {
	      where = IN_AUTHORIZATION;
	    }
	}
      else if (strcmp (name, "close") == 0)
	{
	  where = (strcmp (value, "user") == 0) ? OUTSIDE : IN_USER;
	}
      else if (where == IN_USER && strcmp (name, "name") == 0)
	{
	  is_target = uStringEqualIgnoreCase (value, user);
	  found = found || is_target;
	}
      else if (is_target && where == IN_GROUPS && strcmp (name, "group") == 0)
	{
	  state.direct_groups.push_back (value);
	}
      else if (is_target && where == IN_AUTHORIZATION)
	{
	  state.granted_classes.insert (name);
	}
    }
  nv_destroy (info);

  if (!found)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "User \"%s\" does not exist.", user);
      return ERR_WITH_MSG;
    }
  return ERR_NO_ERROR;
}

/*
 * read_db_system_classes () - the names of the system classes of the
 * database, from the "systemclass" section of the answer of classinfo
 * (cm_ts_class_info ()). updateuser leaves the privileges on them alone, as
 * cm_ts_update_user () did.
 *
 * return: ERR_NO_ERROR, or the error of cm_ts_class_info ()
 */
static int
read_db_system_classes (nvplist *req, std::set<std::string> &system_classes, char *_dbmt_error)
{
  nvplist *info = nv_create (5, NULL, "\n", ":", "\n");
  bool in_system = false;
  int retval;

  if (info == NULL)
    {
      return ERR_MEM_ALLOC;
    }

  retval = cm_ts_class_info (req, info, _dbmt_error);
  if (retval != ERR_NO_ERROR)
    {
      nv_destroy (info);
      return retval;
    }

  for (int i = 0; i < info->nvplist_leng; i++)
    {
      char *name, *value;

      nv_lookup (info, i, &name, &value);
      if (name == NULL || value == NULL)
	{
	  continue;
	}
      if (strcmp (value, "systemclass") == 0 && (strcmp (name, "open") == 0 || strcmp (name, "close") == 0))
	{
	  in_system = (strcmp (name, "open") == 0);
	}
      else if (in_system && strcmp (name, "classname") == 0)
	{
	  system_classes.insert (value);
	}
    }
  nv_destroy (info);
  return ERR_NO_ERROR;
}

/*
 * request_has_partition_name () - whether a class of the authorization
 * section of req (sect, sect_len of nv_locate ()) could be a partition
 * (has_partition_name ()), so that the partitions are to be read.
 */
static bool
request_has_partition_name (nvplist *req, int sect, int sect_len)
{
  for (int i = 0; sect >= 0 && i < sect_len; i++)
    {
      char *class_name, *value;

      nv_lookup (req, sect + i, &class_name, &value);
      if (class_name != NULL && has_partition_name (class_name))
	{
	  return true;
	}
    }
  return false;
}

/*
 * read_db_partitions () - the partitions of the database the login user can
 * see, each with its partitioned class, by csql (SQL_SELECT_PARTITIONS).
 * The relation comes from the catalog, not from the names, as a class may
 * have a name like that of a partition. Before CUBRID 11.2 a class name has
 * no owner, and db_partition no owner_name, so the query has none either
 * (SQL_SELECT_PARTITIONS_WITHOUT_OWNER).
 *
 * return: ERR_NO_ERROR, or the error of csql
 */
static int
read_db_partitions (nvplist *req, std::map<std::string, std::string> &partition_of, char *_dbmt_error)
{
  char output_file[PATH_MAX];
  char line[LINE_MAX];
  std::string partition, partitioned_class;
  FILE *fp;
  int retval;

  if (gen_tempfile_path (output_file, sco.dbmt_tmp_dir, "dbmt_task", TS_UPDATEUSER, sizeof (output_file)) < 0)
    {
      return ERR_TMPFILE_OPEN_FAIL;
    }

  const char *sql = (CUBRID_VERS (cubrid_version_major, cubrid_version_minor) < 1102)
		    ? SQL_SELECT_PARTITIONS_WITHOUT_OWNER : SQL_SELECT_PARTITIONS;

  retval = run_csql_statement (sql, nv_get_val (req, "_DBNAME"), nv_get_val (req, "_DBID"),
			       nv_get_val (req, "_DBPASSWD"), output_file, _dbmt_error);
  if (retval == ERR_NO_ERROR)
    {
      fp = fopen (output_file, "r");
      if (fp == NULL)
	{
	  retval = ERR_TMPFILE_OPEN_FAIL;
	}
      else
	{
	  while (fgets (line, sizeof (line), fp) != NULL)
	    {
	      if (parse_partition_row (line, partition, partitioned_class))
		{
		  partition_of[partition] = partitioned_class;
		}
	    }
	  fclose (fp);
	}
    }

  unlink (output_file);
  return retval;
}

/*
 * report_invalid_db_user_sql () - the error of a name or password that a
 * statement of createuser or updateuser cannot hold (cm_db_user_sql.cpp).
 * The value is not written: a password must not be.
 *
 * return: ERR_WITH_MSG, with _dbmt_error set
 */
static int
report_invalid_db_user_sql (DB_USER_SQL_STATUS status, char *_dbmt_error)
{
  if (status == DB_USER_SQL_INVALID_PASSWORD)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "Invalid password: a control character is not allowed");
    }
  else
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s",
		"Invalid name: a user, group or class name must not be empty or have ']', a control character or,"
		" except between the owner and the class name, '.'");
    }
  return ERR_WITH_MSG;
}

/*
 * run_db_user_sql () - run statements that change database users (createuser,
 * updateuser, deleteuser) by csql, as one transaction, on the database of
 * the request, logged in as _DBID / _DBPASSWD.
 *
 * Run as SQL statements, the changes are replicated to the other nodes of an
 * HA database, which changes made through the C API of the engine are not.
 *   - the database must be running, as for cm_ts_*_user (): a server of
 *     another mode or no server is an error, csql is not run standalone.
 *   - an HA database is reached as <dbname>@127.0.0.1, the server of this
 *     node, as _op_db_login () did.
 *   - the statements are given in a file, not on the command line, so that a
 *     password in them is not seen in the process list. The file is removed
 *     when csql ends. If cub_manager stops before that (kill, crash, reboot),
 *     the file (dbmt_task_*, 0600, readable only by the account of CMS) is
 *     left in dbmt_tmp_dir with the statements, a new password among them,
 *     until cub_manager starts again and removes it
 *     (remove_left_task_files () of cm_httpd.cpp).
 *   - the password of the login user is given by --password, as every other
 *     csql run of CMS: csql takes a password only on its command line or
 *     from a terminal. csql overwrites it with '*' as soon as it reads its
 *     options (util_hide_password (), Linux only), so it can be seen in the
 *     process list only until then on Linux, and while csql runs on Windows.
 *     cm_ts_*_user () logged in through the C API in this process and did
 *     not show it. Giving it another way (logging in as PUBLIC and then
 *     CALL login () from the file) would fail on a database whose PUBLIC has
 *     a password; it is left to a separate issue for all csql runs of CMS.
 *   - csql runs them with --no-auto-commit, all on one line of the file, so
 *     they are committed only when all of them succeed
 *     (write_db_user_sql_file ()). csql keeps its default single-line
 *     execution: it parses each line as a buffer that keeps the text of the
 *     statements, which HA replicates. With --no-single-line it parses the
 *     file as a stream, keeps no text (sql_user_text), and
 *     do_replicate_statement () replicates nothing.
 *   - lock timeout and isolation are those of the other csql runs of CMS
 *     (TRANSACTION_NO_WAIT_MODE_ENVP), the ones _op_db_login () set.
 *
 * task_code (in) : TS_* of the task, for the name of the file
 *
 * return: ERR_NO_ERROR, or an ERR_* with _dbmt_error set; ERR_WITH_MSG with
 *         the message of csql when a statement fails
 */
static int
run_db_user_sql (nvplist *req, const std::vector<std::string> &statements, int task_code, char *_dbmt_error)
{
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  char input_file[PATH_MAX];
  char task_name[TASKNAME_LEN];
  const char *argv[15];
  char *dbname, *dbuser, *dbpasswd;
  int argc = 0;
  int ha_mode = 0;
  int retval;
  T_DB_SERVICE_MODE db_mode;

  dbname = nv_get_val (req, "_DBNAME");
  dbuser = nv_get_val (req, "_DBID");
  dbpasswd = nv_get_val (req, "_DBPASSWD");

  if (dbname == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbname");
      return ERR_PARAM_MISSING;
    }
  if (!_isRegisteredDB (dbname))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", dbname);
      return ERR_DB_NONEXISTANT;
    }

  /* the state of the database first, as cm_ts_*_user (): it tells more than a missing login */
  db_mode = cms_database_mode (dbname, &ha_mode);
  if (db_mode != DB_SERVICE_MODE_CS)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", dbname);
      return (db_mode == DB_SERVICE_MODE_SA) ? ERR_STANDALONE_MODE : ERR_DB_INACTIVE;
    }
  if (dbuser == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbuser");
      return ERR_PARAM_MISSING;
    }

  if (gen_tempfile_path (input_file, sco.dbmt_tmp_dir, "dbmt_task", task_code, sizeof (input_file)) < 0)
    {
      return ERR_TMPFILE_OPEN_FAIL;
    }
  retval = write_db_user_sql_file (input_file, statements);
  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }

  snprintf (cmd_name, sizeof (cmd_name), "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, UTIL_CSQL_NAME);
  argv[argc++] = cmd_name;
  argv[argc++] = "--" CSQL_CS_MODE_L;
  argv[argc++] = "--" CSQL_USER_L;
  argv[argc++] = dbuser;
  argv[argc++] = "--" CSQL_PASSWORD_L;
  argv[argc++] = (dbpasswd != NULL) ? dbpasswd : "";
  argv[argc++] = "--" CSQL_NO_AUTO_COMMIT_L;
  argv[argc++] = "--" CSQL_INPUT_FILE_L;
  argv[argc++] = input_file;
  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname, sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = dbname;
    }
  argv[argc++] = NULL;

  snprintf (task_name, sizeof (task_name), "%s", "csql");
  {
    const char *extra_envp[] = TRANSACTION_NO_WAIT_MODE_ENVP;

    retval = run_child_with_msg (argv, 1, task_name, NULL, _dbmt_error, extra_envp);
  }

  unlink (input_file);
  return retval;
}

/*
 * ts_user_verify () - userverify: check dbuser and dbpasswd against the
 *   database dbname by running a query with csql.
 *
 *   dbuser and dbpasswd become csql arguments, so a value longer than the
 *   engine accepts (ARG_LIMIT_DB_USER_LEN, ARG_LIMIT_DB_PASSWORD_LEN) is
 *   refused before csql runs (CBRD-29004).
 */
int
ts_user_verify (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname, *dbuser, *dbpasswd;
  int retval = ERR_NO_ERROR;
  ARG_LIMIT_RESULT limit_result;

  /* every user can access db_user table. */
  const char *sql_stat = "select 1 from db_root";

  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbname");
      return ERR_PARAM_MISSING;
    }

  if ((dbuser = nv_get_val (req, "dbuser")) != NULL)
    {
      dbpasswd = nv_get_val (req, "dbpasswd");
    }
  else
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbuser");
      return ERR_PARAM_MISSING;
    }

  /* both become csql arguments (CBRD-29004); no password is the empty one */
  limit_result = check_request_value_length (dbuser, ARG_LIMIT_DB_USER_LEN);
  if (limit_result != ARG_LIMIT_OK)
    {
      format_arg_limit_error (limit_result, "dbuser", ARG_LIMIT_DB_USER_LEN, _dbmt_error, DBMT_ERROR_MSG_SIZE);
      return ERR_WITH_MSG;
    }
  if (dbpasswd != NULL)
    {
      limit_result = check_request_value_length (dbpasswd, ARG_LIMIT_DB_PASSWORD_LEN);
      if (limit_result != ARG_LIMIT_OK)
	{
	  format_arg_limit_error (limit_result, "dbpasswd", ARG_LIMIT_DB_PASSWORD_LEN, _dbmt_error,
				  DBMT_ERROR_MSG_SIZE);
	  return ERR_WITH_MSG;
	}
    }

  /*
  * using csql to verify the user's password.
  */
  retval = run_csql_statement (sql_stat, dbname, dbuser, dbpasswd, NULL, _dbmt_error);    /* csql */

  return retval;
}

int
ts_get_standby_server_stat (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname, *dbuser, *dbpasswd;
  char output_file[PATH_MAX] = { 0 };
  int retval;
  T_STANDBY_SERVER_STAT stat;
  FILE *outfile = NULL;

  /*
  * get the record which contains the insert/delete/update/commit/fail counter,
  * if there is more than one records, the one with largest last_access_time
  * in db_ha_apply_info table is chosen.
  */
  const char *sql_stat =
	  "select "
	  "insert_counter, update_counter, delete_counter, commit_counter, fail_counter, "
	  "(last_access_time - log_record_time) "
	  "from db_ha_apply_info "
	  "where (last_access_time IN (select max (last_access_time) from db_ha_apply_info))";

  memset (&stat, 0, sizeof (stat));

  gen_tempfile_path (output_file, sco.dbmt_tmp_dir, "dbmt_task", TS_GET_STANDBY_SERVER_STAT, PATH_MAX);

  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbname");
      retval = ERR_PARAM_MISSING;
      goto func_return;
    }

  nv_add_nvp (res, "dbname", dbname);

  if ((dbuser = nv_get_val (req, "dbid")) != NULL)
    {
      dbpasswd = nv_get_val (req, "dbpasswd");
    }
  else
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbid");
      retval = ERR_PARAM_MISSING;
      goto func_return;
    }

  retval = run_csql_statement (sql_stat, dbname, dbuser, dbpasswd, output_file, _dbmt_error);    /* csql */

  if (retval != ERR_NO_ERROR)
    {
      goto func_return;
    }

  if ((outfile = fopen (output_file, "r")) == NULL)
    {
      retval = ERR_TMPFILE_OPEN_FAIL;
      goto func_return;
    }

  if ((retval =
	       parse_standby_server_stat (&stat, outfile, _dbmt_error)) != ERR_NO_ERROR)
    {
      fclose (outfile);
      goto func_return;
    }

  fclose (outfile);
  retval = ERR_NO_ERROR;

func_return:
  nv_add_nvp_int64 (res, "delay_time", stat.delay_time);
  nv_add_nvp_int64 (res, "insert_counter", stat.insert_counter);
  nv_add_nvp_int64 (res, "update_counter", stat.update_counter);
  nv_add_nvp_int64 (res, "delete_counter", stat.delete_counter);
  nv_add_nvp_int64 (res, "commit_counter", stat.commit_counter);
  nv_add_nvp_int64 (res, "fail_counter", stat.fail_counter);

  unlink (output_file);
  return retval;
}

static int
parse_standby_server_stat (T_STANDBY_SERVER_STAT *stat, FILE *outfile,
			   char *_dbmt_error)
{
  char buf[1024];
  char prefix[64] = { 0 };
  long long delay_time = 0;
  long long insert_counter = 0;
  long long update_counter = 0;
  long long delete_counter = 0;
  long long commit_counter = 0;
  long long fail_counter = 0;

  while (fgets (buf, sizeof (buf), outfile))
    {
      sscanf (buf, "%63s", prefix);

      /* the first charactor is the num of insert_counter, it should be digit. */
      if (isdigit (prefix[0]))
	{
	  /* break when found the result. */
	  if (sscanf
	      (buf, "%lld %lld %lld %lld %lld %lld",
	       &insert_counter, &update_counter, &delete_counter,
	       &commit_counter, &fail_counter, &delay_time) == 6)
	    {
	      break;
	    }
	}
    }

  stat->delay_time = delay_time;
  stat->insert_counter = insert_counter;
  stat->update_counter = update_counter;
  stat->delete_counter = delete_counter;
  stat->commit_counter = commit_counter;
  stat->fail_counter = fail_counter;

  return ERR_NO_ERROR;
}

static char *
get_mode_from_output_file (char *mode, int buf_len, FILE *outputfile,
			   char *_dbmt_error)
{
  char buf[1024];
  char server_mode[64] = { 0 };
  int scan_matched = 0;

  while (fgets (buf, sizeof (buf), outputfile))
    {
      if (strcmp (buf, "\n") == 0)
	{
	  continue;
	}

      scan_matched =
	      sscanf (buf, "%*s %*s %*s %*s %*s %*s %*s %*s %63s", server_mode);

      if (scan_matched != 1)
	{
	  strcpy_limit (_dbmt_error, "error occur when parsing output file.",
			DBMT_ERROR_MSG_SIZE);
	  return NULL;
	}

      /* remove '.' */
      if (strlen (server_mode) != 0)
	{
	  server_mode[strlen (server_mode) - 1] = '\0';
	}
      break;
    }
  strcpy_limit (mode, server_mode, buf_len);

  return mode;
}

static int
cmd_get_db_mode (T_DB_MODE_INFO *dbmodeinfo, char *dbname, char *_dbmt_error)
{
  int ha_mode = 0;
  T_DB_SERVICE_MODE dbmode;
  char server_mode[64] = "<unknown>";
  char server_msg[1024] = "none";
  int retval;

  strcpy_limit (dbmodeinfo->dbname, dbname, sizeof (dbmodeinfo->dbname));

  dbmode = cms_database_mode (dbname, &ha_mode);

  if (ha_mode == 0)
    {
      /* To CUBRID Client, the SA and NONE mode all means the database is stopped. */
      if (dbmode == DB_SERVICE_MODE_SA || dbmode == DB_SERVICE_MODE_NONE)
	{
	  strcpy_limit (server_mode, "stopped", sizeof (server_mode));
	}
      else
	{
	  strcpy_limit (server_mode, "CS-mode", sizeof (server_mode));
	}

      retval = ERR_NO_ERROR;
    }
  else
    {
      /*
      * The task is used for monitoring, the retval of changemode command is
      * not checked. The error message will be appended to the server_msg.
      */
      retval =
	      cmd_changemode (dbname, NULL, NULL, server_mode, sizeof (server_mode),
			      _dbmt_error);
      /* changemode */
    }

  /* record the error message to server_msg */
  if (retval != ERR_NO_ERROR)
    {
      strcpy_limit (server_msg, _dbmt_error, sizeof (server_msg));
    }

  strcpy_limit (dbmodeinfo->server_msg, server_msg,
		sizeof (dbmodeinfo->server_msg));
  strcpy_limit (dbmodeinfo->server_mode, server_mode,
		sizeof (dbmodeinfo->server_mode));

  return ERR_NO_ERROR;
}

int
ts_get_db_mode (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dblist, *dbname;
  char separator = ',';
  T_DB_MODE_INFO dbmode;

  if ((dblist = nv_get_val (req, "dblist")) == NULL)
    {
      strcpy_limit (_dbmt_error, "dblist", DBMT_ERROR_MSG_SIZE);
      return ERR_PARAM_MISSING;
    }

  while (dblist != NULL)
    {
      dbname = dblist;

      if ((dblist = strchr (dblist, separator)) != NULL)
	{
	  dblist[0] = '\0';
	  dblist++;
	}

      nv_add_nvp (res, "open", "dbserver");
      nv_add_nvp (res, "dbname", dbname);

      cmd_get_db_mode (&dbmode, dbname, _dbmt_error);
      nv_add_nvp (res, "server_mode", (&dbmode)->server_mode);
      nv_add_nvp (res, "server_msg", (&dbmode)->server_msg);

      nv_add_nvp (res, "close", "dbserver");
    }

  return ERR_NO_ERROR;
}

int
ts_changemode (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *dbname, *modify, *force;
  char server_mode[64];
  int retval;

  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      strcpy_limit (_dbmt_error, "dbname", DBMT_ERROR_MSG_SIZE);
      return ERR_PARAM_MISSING;
    }
  modify = nv_get_val (req, "modify");
  force = nv_get_val (req, "force");

  /* changemode */
  retval =
	  cmd_changemode (dbname, modify, force, server_mode, sizeof (server_mode),
			  _dbmt_error);

  if (retval != ERR_NO_ERROR)
    {
      return retval;
    }

  nv_add_nvp (res, "server_mode", server_mode);

  return ERR_NO_ERROR;
}

static int
cmd_changemode (char *dbname, char *modify, char *force,
		char *server_mode_out, int mode_len, char *_dbmt_error)
{
  char server_mode[64];
  const char *argv[10];
  int argc = 0;
  int ha_mode = 0;
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  T_DB_SERVICE_MODE dbmode;
  char cubrid_err_file[PATH_MAX];
  FILE *outputfile;
  char tmpfilepath[PATH_MAX];
  int retval = ERR_NO_ERROR;

  cubrid_err_file[0] = '\0';

  if (dbname == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "dbname");
      return ERR_PARAM_MISSING;
    }

  dbmode = cms_database_mode (dbname, &ha_mode);
  if (dbmode == DB_SERVICE_MODE_SA)
    {
      strcpy_limit (_dbmt_error, dbname, DBMT_ERROR_MSG_SIZE);
      return ERR_STANDALONE_MODE;
    }

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "changemode_err", TS_CHANGEMODE, PATH_MAX);
  gen_tempfile_path (tmpfilepath, sco.dbmt_tmp_dir, "DBMT_task", TS_CHANGEMODE, PATH_MAX);

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = UTIL_OPTION_CHANGEMODE;

  if (modify != NULL)
    {
      argv[argc++] = "--" CHANGEMODE_MODE_L;
      argv[argc++] = modify;

      if (uStringEqual (force, "y"))
	{
	  argv[argc++] = "--" CHANGEMODE_FORCE_L;
	}
    }

  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, dbname,
			     sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = dbname;
    }

  argv[argc++] = NULL;

  if (run_child_env (argv, RUN_FOREGROUND, NULL, tmpfilepath, cubrid_err_file, NULL) < 0)    /* changemode */
    {
      strcpy_limit (_dbmt_error, argv[0], DBMT_ERROR_MSG_SIZE);
      retval = ERR_SYSTEM_CALL;
      goto error_return;
    }

  if (read_error_file (cubrid_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      retval = ERR_WITH_MSG;
      goto error_return;
    }

  if ((outputfile = fopen (tmpfilepath, "r")) == NULL)
    {
      retval = ERR_TMPFILE_OPEN_FAIL;
      goto error_return;
    }

  if ((get_mode_from_output_file
       (server_mode, sizeof (server_mode), outputfile, _dbmt_error)) == NULL)
    {

      fclose (outputfile);
      strcpy_limit (server_mode_out, "<unknown>", mode_len);
      strcpy_limit (_dbmt_error, "unknown database mode.",
		    DBMT_ERROR_MSG_SIZE);
      retval = ERR_WITH_MSG;
      goto error_return;
    }

  strcpy_limit (server_mode_out, server_mode, mode_len);

  fclose (outputfile);
  unlink (tmpfilepath);
  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  return ERR_NO_ERROR;

error_return:
  unlink (tmpfilepath);
  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  return retval;
}

int
ts_role_change (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int i;
  int retval = ERR_NO_ERROR;
  char cmdfile[PATH_MAX];
  FILE *infile = NULL;
  char *tok[8];
  const char *cmd_argv[8];
  char cub_admin_cmd[CUBRID_CMD_NAME_LEN];
  char buf[2048] = { 0 };

  const char *argv[] =
  {
    "/bin/ps",
    "xo",
    "cmd",
    NULL,
  };

  gen_tempfile_path (cmdfile, sco.dbmt_tmp_dir, "DBMT_task", TS_ROLE_CHANGE, PATH_MAX);

  /* save the process info before heartbeat deact operation. */
  if (run_child_env (argv, RUN_FOREGROUND, NULL, cmdfile, NULL, NULL) < 0)
    {
      strcpy_limit (_dbmt_error, argv[0], DBMT_ERROR_MSG_SIZE);
      return ERR_SYSTEM_CALL;
    }

  /*
  * use heartbeat deact command to deact the heartbeat in Master node,
  * so that the slave node can change into a master node.
  */
  if ((retval = cmd_heartbeat_deact (_dbmt_error)) != ERR_NO_ERROR)    /* heartbeat deact */
    {
      goto error_return;
    }

  /*
  * sleep 6s to wait for the slave node change into master node.
  * the slave node needs about 4s to change itself into master node.
  */
  SLEEP_SEC (6);

  /* restart the heartbeat after the slave node changed into master node. */
  if ((retval = cmd_heartbeat_act (_dbmt_error)) != ERR_NO_ERROR)    /* heartbeat act */
    {
      goto error_return;
    }

  if ((infile = fopen (cmdfile, "r")) == NULL)
    {
      retval = ERR_TMPFILE_OPEN_FAIL;
      goto error_return;
    }

  /* restart the HA related processes recorded in cmdfile. */
  while (fgets (buf, sizeof (buf), infile))
    {
      char buf_t[2048] = { 0 };

      ut_trim (buf);
      to_lower_str (buf, buf_t);

      for (i = 0; i < 8; i++)
	{
	  tok[i] = NULL;
	  cmd_argv[i] = NULL;
	}

      if ((strstr (buf_t, " copylogdb") != NULL) ||
	  (strstr (buf_t, " applylogdb") != NULL))
	{
	  /* restart applylogdb & copylogdb processes. */
	  string_tokenize2 (buf, tok, 8, ' ');
	  cub_admin_cmd_name (cub_admin_cmd, sizeof (cub_admin_cmd));

	  cmd_argv[0] = cub_admin_cmd;

	  for (i = 1; tok[i] != NULL; i++)
	    {
	      cmd_argv[i] = tok[i];
	    }

	  if (run_child_env (cmd_argv, RUN_BACKGROUND, NULL, NULL, NULL, NULL) < 0)
	    {
	      retval = ERR_SYSTEM_CALL;
	      goto error_return;
	    }
	}
      else if (strstr (buf, "cub_server") != NULL)
	{
	  /* restart database server processes. */
	  string_tokenize2 (buf, tok, 3, ' ');

	  if (cmd_start_server (tok[1], _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
	    {
	      retval = ERR_WITH_MSG;
	      goto error_return;
	    }
	}
    }

  retval = ERR_NO_ERROR;

error_return:
  if (infile)
    {
      fclose (infile);
    }
  unlink (cmdfile);
  return retval;
}

static void
print_db_stat_to_res (T_CM_DB_PROC_STAT *db_stat, nvplist *res)
{
  nv_add_nvp (res, "open", "dbstat");
  nv_add_nvp (res, "dbname", db_stat->name);
  nv_add_nvp_int64 (res, "cpu_kernel", db_stat->stat.cpu_kernel);
  nv_add_nvp_int64 (res, "cpu_user", db_stat->stat.cpu_user);
  nv_add_nvp_int64 (res, "mem_physical", db_stat->stat.mem_physical);
  nv_add_nvp_int64 (res, "mem_virtual", db_stat->stat.mem_virtual);
  nv_add_nvp (res, "close", "dbstat");
}

int
ts_heartbeat_list (nvplist *req, nvplist *res, char *_dbmt_error)
{
  T_HA_SERVER_INFO_ALL *all_info = NULL;
  char *dbmodeall = NULL;
  char *dblist = NULL;
  int get_all_dbmode = 0;
  int retval = ERR_NO_ERROR;

  if ((dbmodeall = nv_get_val (req, "dbmodeall")) != NULL)
    {
      if (strcmp (dbmodeall, "y") == 0)
	{
	  get_all_dbmode = 1;
	}
      else
	{
	  get_all_dbmode = 0;
	  dblist = nv_get_val (req, "dblist");
	}
    }
  else
    {
      retval = ERR_PARAM_MISSING;
      strcpy_limit (_dbmt_error, "dbmodeall", DBMT_ERROR_MSG_SIZE);
      goto error_return;
    }

  all_info = (T_HA_SERVER_INFO_ALL *) MALLOC (sizeof (T_HA_SERVER_INFO_ALL));
  if (all_info == NULL)
    {
      return ERR_MEM_ALLOC;
    }

  memset (all_info, 0, sizeof (T_HA_SERVER_INFO_ALL));

  if ((retval =
	       cmd_heartbeat_list (&all_info, get_all_dbmode, dblist,
				   _dbmt_error)) != ERR_NO_ERROR)
    {
      goto error_return;
    }

  /*
  * get dbmode for every dbserver in the dbinfo list, the allocated space will be
  * freed in dbinfo_list_free function.
  */
  if ((retval =
	       fill_dbmode_into_dbinfo_list (&all_info, _dbmt_error)) != ERR_NO_ERROR)
    {
      goto error_return;
    }

  print_dbinfo_list_to_res (all_info, res);

error_return:
  dbinfo_list_free (all_info);
  return retval;
}

/*
 * ts_get_envvar_by_name () - returns the value of each "envvar" of the
 *   request. Every name is checked before any value is added, so a request
 *   with no "envvar" (ERR_PARAM_MISSING), or with a name that is empty or
 *   not queryable (is_queryable_env_var ()), fails with no value in the
 *   response. A queryable variable that is not set is returned as an empty
 *   string.
 */
int
ts_get_envvar_by_name (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int i;
  int envvar_count = 0;
  char *n, *v;

  for (i = 0; i < req->nvplist_leng; i++)
    {
      nv_lookup (req, i, &n, &v);
      if ((n == NULL) || (strcmp (n, "envvar") != 0))
	{
	  continue;
	}

      if (v == NULL || v[0] == '\0')
	{
	  strcpy_limit (_dbmt_error, "envvar is empty", DBMT_ERROR_MSG_SIZE);
	  return ERR_WITH_MSG;
	}

      if (!is_queryable_env_var (v))
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "this environment variable is not permitted: %s", v);
	  return ERR_WITH_MSG;
	}

      envvar_count++;
    }

  if (envvar_count == 0)
    {
      strcpy_limit (_dbmt_error, "envvar", DBMT_ERROR_MSG_SIZE);
      return ERR_PARAM_MISSING;
    }

  for (i = 0; i < req->nvplist_leng; i++)
    {
      nv_lookup (req, i, &n, &v);
      if ((n == NULL) || (strcmp (n, "envvar") != 0))
	{
	  continue;
	}

      char *envvar_t = getenv (v);

      nv_add_nvp (res, v, (envvar_t == NULL ? "" : envvar_t));
    }

  return ERR_NO_ERROR;
}

int
ts_copy_folder (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *src_dir;
  char *dest_dir;

  if ((src_dir = nv_get_val (req, "srcdir")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "srcdir");
      return ERR_PARAM_MISSING;
    }
  if ((dest_dir = nv_get_val (req, "destdir")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "destdir");
      return ERR_PARAM_MISSING;
    }

  if (!is_authorized_dirname (src_dir, FOR_READ, _dbmt_error)
      || !is_authorized_dirname (dest_dir, FOR_WRITE, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  /* folder_copy () gives the reason when it refuses to overwrite an executable file */
  _dbmt_error[0] = '\0';
  if (folder_copy (src_dir, dest_dir, _dbmt_error) < 0)
    {
      if (_dbmt_error[0] == '\0')
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE - 1,
		    "Failed when copying %s to %s.", src_dir, dest_dir);
	}
      return ERR_WITH_MSG;
    }

  return ERR_NO_ERROR;
}

int
ts_delete_folder (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *src_dir;
  int force_flag;

  if ((src_dir = nv_get_val (req, "srcdir")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "srcdir");
      return ERR_PARAM_MISSING;
    }

  /*
   * the whole tree is deleted: it must not hold a protected file, and must
   * not overlap $CUBRID/bin, lib or java
   */
  if (!is_authorized_dirname (src_dir, FOR_WRITE, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  force_flag = REMOVE_DIR_FORCED;

  if (uRemoveDir (src_dir, force_flag) != ERR_NO_ERROR)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE - 1,
		"Can't' delete the folder: %s.", src_dir);
      return ERR_WITH_MSG;
    }

  return ERR_NO_ERROR;
}

int
ts_write_and_save_conf (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *conf_path;
  char conf_backup_path[PATH_MAX];
  int retval;

  if ((conf_path = nv_get_val (req, "confpath")) == NULL)
    {
      strcpy_limit (_dbmt_error, "confpath", DBMT_ERROR_MSG_SIZE);
      return ERR_PARAM_MISSING;
    }

  if (!is_authorized_filename (conf_path, FOR_WRITE, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  /*
   * An executable file is refused before it is backed up, so that a refused
   * request does not touch <conf_path>.bak. _write_conf_to_file () checks the
   * file it opens again, as it can change in between.
   */
  if (ut_is_executable_file (conf_path, _dbmt_error, DBMT_ERROR_MSG_SIZE))
    {
      return ERR_WITH_MSG;
    }

  /* if conf_path exsit, backup it at the current path. */
  if (access (conf_path, F_OK) == 0)
    {
      snprintf (conf_backup_path, sizeof (conf_backup_path) - 1,
		"%s.bak", conf_path);

      /*
       * The backup is a file the task writes too, with contents an earlier
       * request may have written: under the same rules as conf_path, and
       * never into an executable file.
       */
      if (!is_authorized_filename (conf_backup_path, FOR_WRITE, _dbmt_error))
	{
	  return ERR_WITH_MSG;
	}

      switch (ut_copy_file (conf_path, conf_backup_path, _dbmt_error, DBMT_ERROR_MSG_SIZE))
	{
	case CONTENT_WRITE_OK:
	  break;
	case CONTENT_WRITE_EXECUTABLE:
	  return ERR_WITH_MSG;
	default:
	  strcpy_limit (_dbmt_error, "backup file error.",
			DBMT_ERROR_MSG_SIZE);
	  return ERR_WITH_MSG;
	}
    }

  /* create a new conf file from request. */
  retval = _write_conf_to_file (req, conf_path, _dbmt_error);
  if (retval == ERR_FILE_OPEN_FAIL)
    {
      strcpy_limit (_dbmt_error, "write config file error.",
		    DBMT_ERROR_MSG_SIZE);
      return ERR_WITH_MSG;
    }

  return retval;
}

int
ts_run_sql_statement (nvplist *req, nvplist *res, char *_dbmt_error)
{
  T_CUBRID_MODE mode;
  T_CSQL_RESULT *csql_res = NULL;
  int retval = ERR_NO_ERROR;
  char *dbname, *uid, *passwd;
  char *infile;
  char *command;
  char *error_continue;
  char raw_dbname[DB_NAME_LEN];
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  int ha_mode = 0;
  T_DB_SERVICE_MODE db_mode;

  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      strcpy_limit (_dbmt_error, "dbname", DBMT_ERROR_MSG_SIZE);
      return ERR_PARAM_MISSING;
    }

  infile = nv_get_val (req, "infile");
  if (infile != NULL && !is_authorized_filename (infile, FOR_READ, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  command = nv_get_val (req, "command");

  uid = nv_get_val (req, "uid");
  passwd = nv_get_val (req, "passwd");
  error_continue = nv_get_val (req, "error_continue");

  /* accept both "dbname" and "dbname@host"; the db is always the local one */
  if (strip_host_from_dbname (raw_dbname, dbname, sizeof (raw_dbname)) < 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "invalid dbname: %s", dbname);
      return ERR_WITH_MSG;
    }

  db_mode = cms_database_mode (raw_dbname, &ha_mode);
  mode = (db_mode == DB_SERVICE_MODE_NONE) ? CUBRID_MODE_SA : CUBRID_MODE_CS;

  /* HA multihost db needs "dbname@host" to be accessed in CS mode */
  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, raw_dbname, sizeof (dbname_at_hostname));
      csql_res = cmd_csql (dbname_at_hostname, uid, passwd, mode, infile, command, error_continue);    /* csql */
    }
  else
    {
      csql_res = cmd_csql (raw_dbname, uid, passwd, mode, infile, command, error_continue);    /* csql */
    }

  if (csql_res == NULL)
    {
      strcpy_limit (_dbmt_error, "Error occur when execurating csql.",
		    DBMT_ERROR_MSG_SIZE);
      return ERR_WITH_MSG;
    }

  if (strlen (csql_res->err_msg) != 0)
    {
      strcpy_limit (_dbmt_error, csql_res->err_msg, DBMT_ERROR_MSG_SIZE);
      retval = ERR_WITH_MSG;
    }
  free (csql_res);
  return retval;
}

int
ts_get_folders_with_keyword (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int retval;
  char *search_folder;
  char *keyword;
  FOLDER_KEYWORD_CHECK keyword_check;

  if ((search_folder = nv_get_val (req, "search_folder")) == NULL)
    {
      strcpy_limit (_dbmt_error, "search_folder", DBMT_ERROR_MSG_SIZE);
      return ERR_PARAM_MISSING;
    }

  if (!is_authorized_filename (search_folder, FOR_READ, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  if ((keyword = nv_get_val (req, "keyword")) == NULL)
    {
      strcpy_limit (_dbmt_error, "keyword", DBMT_ERROR_MSG_SIZE);
      return ERR_PARAM_MISSING;
    }

  keyword_check = check_folder_keyword (keyword);
  if (keyword_check != FOLDER_KEYWORD_VALID)
    {
      format_folder_keyword_error (keyword_check, _dbmt_error);
      return ERR_WITH_MSG;
    }

  retval =
	  _get_folders_with_keyword (search_folder, keyword, res, _dbmt_error);

  return retval;
}

#if !defined (NDEBUG)
/*
 * ts_run_script () - runscript, debug builds only
 *
 *   Runs a script as the user CMS runs as (root in the official docker
 *   image). Even limited to a script directly under $CUBRID/conf that only
 *   that user and root can change (ut_check_script_path ()), a remote request
 *   that runs a program on the server is not offered by release builds.
 */
int
ts_run_script (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int argc = 0;
  const char *argv[5];
  char *script_path;
  char outfile[PATH_MAX];
  char errfile[PATH_MAX];
  char *n, *v;
  int retval = ERR_NO_ERROR;
  int i;
  int status = EXIT_SUCCESS;
  int ret;
  int envc = 0;
  const char **extra_envp = NULL;
  char script_dir[PATH_MAX];
  std::string script_real_path;
  unsigned int cms_uid;

  if ((script_path = nv_get_val (req, "script_path")) == NULL)
    {
      strcpy_limit (_dbmt_error, "script_path", DBMT_ERROR_MSG_SIZE);
      return ERR_PARAM_MISSING;
    }

  gen_tempfile_path (outfile, sco.dbmt_tmp_dir, "DBMT_task_out", TS_RUN_SCRIPT, PATH_MAX);
  gen_tempfile_path (errfile, sco.dbmt_tmp_dir, "DBMT_task_err", TS_RUN_SCRIPT, PATH_MAX);

  if (!is_authorized_filename (script_path, FOR_READ, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  /*
   * Only a script directly under $CUBRID/conf that nobody but the user CMS
   * runs as and root can change (see ut_check_script_path ()). The script is
   * run by the path checked, with links resolved.
   */
#if !defined (DO_NOT_USE_CUBRIDENV)
  snprintf (script_dir, sizeof (script_dir), "%s/%s", sco.szCubrid, DBMT_CONF_DIR);
#else
  snprintf (script_dir, sizeof (script_dir), "%s", DBMT_CONF_DIR);
#endif
#if defined (WINDOWS)
  cms_uid = 0;
#else
  cms_uid = (unsigned int) geteuid ();
#endif
  if (!ut_check_script_path (script_path, script_dir, cms_uid, script_real_path, _dbmt_error,
			     DBMT_ERROR_MSG_SIZE))
    {
      return ERR_WITH_MSG;
    }

  /*
   * validate the environment variables the script needs to run.
   * they are passed only to the child process through extra_envp;
   * the environment of the CMS process itself is not changed.
   */
  for (i = 0; i < req->nvplist_leng; i++)
    {
      nv_lookup (req, i, &n, &v);
      if ((n == NULL) || (strcmp (n, "envvar") != 0))
	{
	  continue;
	}

      if (v == NULL || strlen (v) == 0 || !is_allowed_script_env (extract_env_name (v)))
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "setting this environment variable is not permitted: %s",
		    v ? v : "(NULL)");
	  return ERR_WITH_MSG;
	}

      envc++;
    }

  if (envc > 0)
    {
      extra_envp = (const char **) malloc (sizeof (const char *) * (envc + 1));
      if (extra_envp == NULL)
	{
	  strcpy_limit (_dbmt_error, "malloc", DBMT_ERROR_MSG_SIZE);
	  return ERR_SYSTEM_CALL;
	}

      envc = 0;
      for (i = 0; i < req->nvplist_leng; i++)
	{
	  nv_lookup (req, i, &n, &v);
	  if ((n != NULL) && (v != NULL) && (strcmp (n, "envvar") == 0))
	    {
	      extra_envp[envc++] = v;
	    }
	}
      extra_envp[envc] = NULL;
    }

  argv[argc++] = script_real_path.c_str ();
  argv[argc++] = NULL;

  ret = run_child_env (argv, RUN_FOREGROUND, NULL, outfile, errfile, &status, extra_envp);
  if (ret < 0 || !ut_child_exited_ok (status))
    {
      strcpy_limit (_dbmt_error, argv[0], DBMT_ERROR_MSG_SIZE);
      retval = ERR_SYSTEM_CALL;
    }

  if (extra_envp != NULL)
    {
      free (extra_envp);
    }

  unlink (outfile);
  unlink (errfile);

  return retval;
}
#endif

int
ts_get_file_total_line_num (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *filepath;
  FILE *fp = NULL;
  char buf[LINE_MAX];
  int total_num = 0;

  if ((filepath = nv_get_val (req, "filepath")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "filepath");
      return ERR_PARAM_MISSING;
    }

  if (!is_authorized_filename (filepath, FOR_READ, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  if ((fp = fopen (filepath, "r")) == NULL)
    {
      return ERR_TMPFILE_OPEN_FAIL;
    }

  while (fgets (buf, sizeof (buf), fp))
    {
      total_num++;
    }
  fclose (fp);

  nv_add_nvp_int (res, "totalnum", total_num);

  return ERR_NO_ERROR;
}

int
ts_error_trace (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *err_log_path;
  char *eid;
  char *err_time;
  FILE *fp;
  char buf[10 * 1024];

  if ((err_log_path = nv_get_val (req, "logpath")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "logpath");
      return ERR_PARAM_MISSING;
    }

  if (!is_authorized_filename (err_log_path, FOR_READ, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

  if ((eid = nv_get_val (req, "eid")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "eid");
      return ERR_PARAM_MISSING;
    }

  if ((err_time = nv_get_val (req, "errtime")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "errtime");
      return ERR_PARAM_MISSING;
    }

  memset (buf, 0, sizeof (buf));

  if ((fp = fopen (err_log_path, "r")) == NULL)
    {
      return ERR_FILE_OPEN_FAIL;
    }

  nv_add_nvp (res, "open", "errbloc");

  while (_get_block_from_log (fp, buf, sizeof (buf)) == 0)
    {
      char *line_start, *line_end;
      char eid_tok[64];
      char err_time_tok[64];

      snprintf (eid_tok, sizeof (eid_tok) - 1, "EID = %s", eid);
      snprintf (err_time_tok, sizeof (err_time_tok) - 1, "%s (", err_time);

      line_start = buf;
      if ((strstr (line_start, eid_tok) != NULL)
	  && (strstr (line_start, err_time_tok) != NULL))
	{
	  while ((line_end = strchr (line_start, '\n')) != NULL)
	    {
	      *line_end = '\0';
	      nv_add_nvp (res, "line", line_start);
	      line_end++;
	      line_start = line_end;
	    }
	}
    }

  nv_add_nvp (res, "close", "errbloc");
  fclose (fp);

  return ERR_NO_ERROR;
}

int
ts_remove_files (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *path = NULL;
  char fullpath[PATH_MAX];
  int i = 0;
  int sect = -1;
  int sect_len = -1;
  int path_len = -1;
  int found = -1;

  fullpath[0] = '\0';

  nv_locate (req, "files", &sect, &sect_len);
  if (sect >= 0)
    {
      for (i = 0; i < sect_len; ++i)
	{
	  found = nv_lookup (req, sect + i, NULL, &path);
	  if (found == -1)
	    {
	      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s",
			"The key [path] is missing or its value is not valid.");
	      return ERR_WITH_MSG;
	    }
	  if (path == NULL)
	    {
	      sprintf (_dbmt_error,
		       "Please inform file names to be deleted.");
	      return ERR_WITH_MSG;
	    }

	  path_len = (int) strlen (path);
	  if (path_len <= 2 || strstr (path, "..") || strstr (path, "/")
	      || strstr (path, "\\"))
	    {
	      sprintf (_dbmt_error, "Cannot be permitted to delete %s file",
		       path);
	      return ERR_WITH_MSG;
	    }
	  if (*path == '+' && * (path + 1) == 'T')   // for CUBRID/tmp
	    {
	      snprintf (fullpath, sizeof (fullpath), "%s/tmp/%s",
			sco.szCubrid, (path + 2));

	      /* deleted, but the name has no separator or "..", so it stays in $CUBRID/tmp; FOR_READ as before */
	      if (!is_authorized_filename (fullpath, FOR_READ, _dbmt_error))
		{
		  return ERR_WITH_MSG;
		}
	    }
	  else
	    {
	      sprintf (_dbmt_error, "Cannot be permitted to delete %s file",
		       path);
	      return ERR_WITH_MSG;
	    }
	  if ((unlink (fullpath) != 0) && (errno != ENOENT))
	    {
	      char errbuf[CM_STRERROR_BUF_LEN];
	      sprintf (_dbmt_error, "Cannot remove file '%s' (%s)", path,
		       STRERROR_R (errno, errbuf, sizeof (errbuf)));
	      return ERR_WITH_MSG;
	    }
	}            /* end of for */
      return ERR_NO_ERROR;
    }
  else
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s",
		"The key [files] is missing or its value is not valid.");
      return ERR_WITH_MSG;
    }
}


int
ts_login (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *value = NULL;
  int ret_val = ERR_NO_ERROR;

  if ((ret_val = ts_validate_user (req, res, _dbmt_error)) != ERR_NO_ERROR)
    {
      /* Authentication failed. Drop connection */
      /* because function ts_validate_user already add the err msg to res */
      return ret_val;
    }

  if (ts_check_client_version (req, res) == 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "Version-mismatched");

      /* because function ts_validate_user already add the err msg to res */
      return ERR_WITH_MSG;
    }

  /* generate token and record new connection to file */
  value = nv_get_val (req, "id");
  /* set _ID token for ut_error_log & ut_access_log.  */
  nv_add_nvp (req, "_ID", value);

  if ((ret_val = _accept_connection (req, res, _dbmt_error)) != ERR_NO_ERROR)
    {
      return ret_val;
    }

  ut_access_log (req, "connected");

  return ERR_NO_ERROR;
}

int
ts_logout (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *token = NULL;

  ut_access_log (req, "disconnected");

  nv_update_val (res, "status", "success");
  nv_update_val (res, "note", "");

  token = nv_get_val (req, "_TOKEN");

  /*
   * unlinks AND frees the node as one step under its own lock now.
   */
  if (!dbmt_user_delete_token_info_by_token (token))
    {
      return ERR_INVALID_TOKEN;
    }

  return ERR_NO_ERROR;
}

static const char *
get_processor_architecture ()
{
#ifdef WINDOWS
  SYSTEM_INFO siSysInfo;
  GetSystemInfo (&siSysInfo);
  switch (siSysInfo.wProcessorArchitecture)
    {
    case PROCESSOR_ARCHITECTURE_AMD64:
    case PROCESSOR_ARCHITECTURE_IA64:
      return "x64";
    case PROCESSOR_ARCHITECTURE_INTEL:
      return "x86";
    default:
      break;
    }
  return "unknown";
#else
  struct utsname u_name;
  if (uname (&u_name) < 0)
    {
      return "unknown";
    }

  if (!strcmp (u_name.machine, "x86_64"))
    {
      return "x64";
    }
  else
    {
      return "x86";
    }
#endif
}

int
ts_get_cms_env (nvplist *req, nvplist *res, char *_dbmt_error)
{
  ts_get_server_version (req, res);
  nv_add_nvp (res, "PLATFORM", get_processor_architecture ());
  nv_add_nvp (res, "CMS_VER", makestring (BUILD_NUMBER));

  nv_add_nvp_int (res, "cm_port", sco.iCMS_port);

  /*
   * yes: the key pair checked at startup is one an earlier version shipped
   * (its private key is public), accepted with ssl_cert_auto_generate=NO
   */
  nv_add_nvp (res, "is_default_cert", cm_ssl_cert_shipped_key_in_use ()? "yes" : "no");

  return ERR_NO_ERROR;
}

int
ts_keepalive (nvplist *req, nvplist *res, char *_dbmt_error)
{
  SLEEP_SEC (10);
  nv_update_val (res, "status", "success");
  nv_update_val (res, "note", "");
  return ERR_NO_ERROR;
}

static int
_get_block_from_log (FILE *fp, char *block_buf, int len)
{
  int retval = -1;
  int space_left = len - 1;
  char buf[2048];
  char *buf_t = block_buf;

  while (fgets (buf, sizeof (buf), fp))
    {
      if (space_left <= 0)
	{
	  return 0;
	}

      if (strcmp (buf, "\n") == 0)
	{
	  break;
	}

      strcpy_limit (buf_t, buf, space_left);
      space_left -= (int) strlen (buf);
      buf_t += strlen (buf);
      retval = 0;
    }

  if (strlen (block_buf))
    {
      block_buf[strlen (block_buf) - 1] = '\0';
    }
  return retval;
}

static int
cmd_heartbeat_list (T_HA_SERVER_INFO_ALL **all_info, int get_all_dbmode,
		    char *dblist, char *_dbmt_error)
{
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[6];
  int argc = 0;
  char cubrid_err_file[PATH_MAX];
  char outputfilepath[PATH_MAX];
  int retval = ERR_NO_ERROR;
  FILE *tmpfile = NULL;

  cubrid_err_file[0] = '\0';

  cubrid_cmd_name (cmd_name);
  argv[argc++] = cmd_name;
  argv[argc++] = PRINT_CMD_HEARTBEAT;
  argv[argc++] = PRINT_CMD_LIST;
  argv[argc++] = NULL;

  gen_tempfile_path (cubrid_err_file, sco.dbmt_tmp_dir, "heartbeat_list_err", TS_HEARTBEAT_LIST, PATH_MAX);
  gen_tempfile_path (outputfilepath, sco.dbmt_tmp_dir, "DBMT_task", TS_HEARTBEAT_LIST, PATH_MAX);

  if (run_child_env (argv, RUN_FOREGROUND, NULL, outputfilepath, cubrid_err_file, NULL) < 0)
    {
      /* heartbeat list */
      strcpy (_dbmt_error, argv[0]);
      retval = ERR_SYSTEM_CALL;
      goto rm_tmpfile;
    }

  if (read_error_file (cubrid_err_file, _dbmt_error, DBMT_ERROR_MSG_SIZE) < 0)
    {
      retval = ERR_WITH_MSG;
      goto rm_tmpfile;
    }

  /* open tmp file. */
  tmpfile = fopen (outputfilepath, "r");
  if (tmpfile == NULL)
    {
      retval = ERR_TMPFILE_OPEN_FAIL;
      goto rm_tmpfile;
    }

  if ((retval =
	       record_ha_topology_to_struct (tmpfile, get_all_dbmode, dblist,
		   _dbmt_error, all_info)) != ERR_NO_ERROR)
    {
      fclose (tmpfile);
      goto rm_tmpfile;
    }

  /* close tmp file. */
  fclose (tmpfile);

rm_tmpfile:
  unlink (outputfilepath);
  if (access (cubrid_err_file, F_OK) == 0)
    {
      unlink (cubrid_err_file);
    }
  return retval;
}

static int
dbname_exist_in_dbinfo_list (int nitem, char *dbname,
			     T_HA_SERVER_INFO_ALL *all_info)
{
  int i;
  T_HA_DBSERVER_INFO *db_info_t = NULL;

  for (i = 0; i < nitem; i++)
    {
      db_info_t = & (all_info->db_info[i]);
      if (strcmp (dbname, db_info_t->dbname) == 0)
	{
	  return i;
	}
    }
  return -1;
}

static void
print_ha_proc_info (T_HA_LOG_PROC_INFO *ha_log_proc, int elem_num,
		    int is_copylogdb, nvplist *res)
{
  int i;

  for (i = 0; i < elem_num; i++)
    {
      nv_add_nvp (res, "open", "element");
      nv_add_nvp (res, "hostname", ha_log_proc[i].hostname);
      nv_add_nvp (res, "dbname", ha_log_proc[i].dbname);
      nv_add_nvp (res, "state", ha_log_proc[i].state);
      nv_add_nvp (res, "logpath", ha_log_proc[i].logpath);
      nv_add_nvp_int (res, "pid", ha_log_proc[i].pid);
      if (is_copylogdb != 0)
	{
	  nv_add_nvp (res, "mode", ha_log_proc[i].mode);
	}
      nv_add_nvp (res, "close", "element");
    }
}

static void
print_dbinfo_list_to_res (T_HA_SERVER_INFO_ALL *all_info, nvplist *res)
{
  int i;
  T_DB_MODE_INFO *dbmode_info_t = NULL;
  T_HA_DB_PROC_INFO *dbproc_info_t = NULL;
  T_HA_LOG_PROC_INFO *applylogdb_info_t = NULL;
  T_HA_LOG_PROC_INFO *copylogdb_info_t = NULL;
  T_HA_NODE_INFO *node_info_t = NULL;

  nv_add_nvp (res, "currentnode", all_info->current_node);
  nv_add_nvp (res, "currentnodestate", all_info->current_node_state);

  nv_add_nvp (res, "open", "hanodelist");

  for (i = 0; i < all_info->num_nodeinfo; i++)
    {
      nv_add_nvp (res, "open", "node");
      if ((node_info_t = & (all_info->node_info[i])) != NULL)
	{
	  nv_add_nvp (res, "hostname", node_info_t->hostname);
	  nv_add_nvp (res, "ip", node_info_t->ip);
	  nv_add_nvp_int (res, "priority", node_info_t->priority);
	  nv_add_nvp (res, "state", node_info_t->state);
	}
      nv_add_nvp (res, "close", "node");
    }
  nv_add_nvp (res, "close", "hanodelist");

  nv_add_nvp (res, "open", "hadbinfolist");

  for (i = 0; i < all_info->num_dbinfo; i++)
    {
      nv_add_nvp (res, "open", "server");

      /* add db mode info */
      nv_add_nvp (res, "open", "dbmode");
      if ((dbmode_info_t = all_info->db_info[i].dbmode_info) != NULL)
	{
	  nv_add_nvp (res, "dbname", dbmode_info_t->dbname);
	  nv_add_nvp (res, "server_mode", dbmode_info_t->server_mode);
	  nv_add_nvp (res, "server_msg", dbmode_info_t->server_msg);
	}
      nv_add_nvp (res, "close", "dbmode");

      nv_add_nvp (res, "open", "dbprocinfo");
      if ((dbproc_info_t = all_info->db_info[i].dbproc_info) != NULL)
	{
	  nv_add_nvp (res, "dbname", dbproc_info_t->dbname);
	  nv_add_nvp_int (res, "pid", dbproc_info_t->pid);
	  nv_add_nvp (res, "state", dbproc_info_t->state);
	}
      nv_add_nvp (res, "close", "dbprocinfo");

      nv_add_nvp (res, "open", "applylogdb");
      if ((applylogdb_info_t = all_info->db_info[i].applylogdb_info) != NULL)
	{
	  print_ha_proc_info (applylogdb_info_t, all_info->db_info[i].num_ap,
			      0, res);
	}
      nv_add_nvp (res, "close", "applylogdb");

      nv_add_nvp (res, "open", "copylogdb");
      if ((copylogdb_info_t = all_info->db_info[i].copylogdb_info) != NULL)
	{
	  print_ha_proc_info (copylogdb_info_t, all_info->db_info[i].num_cp,
			      1, res);
	}
      nv_add_nvp (res, "close", "copylogdb");

      nv_add_nvp (res, "close", "server");
    }
  nv_add_nvp (res, "close", "hadbinfolist");
}

static void
dbinfo_list_free (T_HA_SERVER_INFO_ALL *all_info)
{
  int i;

  if (all_info == NULL)
    {
      return;
    }

  for (i = 0; i < all_info->num_dbinfo; i++)
    {
      if (&all_info->db_info[i] == NULL)
	{
	  continue;
	}

      FREE_MEM ((&all_info->db_info[i])->dbmode_info);
      FREE_MEM ((&all_info->db_info[i])->dbproc_info);
      FREE_MEM ((&all_info->db_info[i])->applylogdb_info);
      FREE_MEM ((&all_info->db_info[i])->copylogdb_info);
    }

  FREE_MEM (all_info->db_info);
  FREE_MEM (all_info->node_info);
  FREE_MEM (all_info);
}

static char *
get_ip_from_hostname (char *hostname, char *ipaddr, int ip_len)
{
  char ip[INET_ADDRSTRLEN];
  char last_ip[INET_ADDRSTRLEN];
  int found_non_loopback = 0;
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  struct addrinfo *cur;

  last_ip[0] = '\0';

  memset (&hints, 0, sizeof (hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;

  if (getaddrinfo (hostname, NULL, &hints, &res) != 0 || res == NULL)
    {
      ipaddr = NULL;
    }
  else
    {
      for (cur = res; cur != NULL; cur = cur->ai_next)
	{
	  struct sockaddr_in *sin = (struct sockaddr_in *) cur->ai_addr;

	  if (inet_ntop (AF_INET, &sin->sin_addr, ip, sizeof (ip)) == NULL)
	    {
	      continue;
	    }
	  strcpy_limit (last_ip, ip, sizeof (last_ip));

	  /* ignore the 127.0.0.1 */
	  if (strcmp (ip, "127.0.0.1") == 0)
	    {
	      continue;
	    }
	  found_non_loopback = 1;
	  break;
	}
      freeaddrinfo (res);

      if (found_non_loopback || last_ip[0] != '\0')
	{
	  strcpy_limit (ipaddr, found_non_loopback ? ip : last_ip, ip_len);
	}
    }

  return ipaddr;
}

static int
is_name_in_list (char *name, char *list)
{
  int first_name_len = 0;
  char *name_start_p = NULL;
  char *name_end_p = NULL;
  char name_t[1024] = { 0 };

  name_start_p = list;
  name_end_p = strchr (name_start_p, ',');

  while (name_end_p != NULL)
    {
      /* copy name from list and trim it. */
      first_name_len = (int) (name_end_p - name_start_p);

      if (first_name_len > (int) sizeof (name_t))
	{
	  return -1;
	}

      strcpy_limit (name_t, name_start_p, first_name_len + 1);

      ut_trim (name_t);

      if (strcmp (name_t, name) == 0)
	{
	  return 1;
	}

      name_start_p = name_end_p + 1;
      name_end_p = strchr (name_start_p, ',');
    }

  /*
  * when name_end_p is NULL, it indicates the end of list is met.
  * check the last name in the list.
  */

  strcpy_limit (name_t, name_start_p, sizeof (name_t));
  ut_trim (name_t);

  if (strcmp (name_t, name) == 0)
    {
      return 1;
    }

  return 0;
}

static void
set_copylogdb_mode (T_HA_LOG_PROC_INFO *copylogdb)
{
  FILE *cmd_fp = NULL;
  int cmd_len = 0;
  char buf[2048] = { 0 };
  char cmd_file[PATH_MAX];
  char *buf_t = NULL;

  memset (buf, 0, sizeof (buf));

  snprintf (cmd_file, PATH_MAX - 1, "/proc/%d/cmdline", copylogdb->pid);
  cmd_fp = fopen (cmd_file, "r");

  if (cmd_fp == NULL)
    {
      strcpy_limit (copylogdb->mode, "<unknown>", sizeof (copylogdb->mode));
      return;
    }

  cmd_len = (int) fread (buf, sizeof (char), sizeof (buf) - 1, cmd_fp);
  buf_t = buf;

  while (buf_t[0] != 0 && ((int) (buf_t - buf)) < cmd_len)
    {
      int s_len = 0;

      s_len = (int) strlen (buf_t);

      if (uStringEqual (buf_t, "-m") || uStringEqual (buf_t, "--mode"))
	{
	  /* if the arg is "-m" or "--mode", then the next arg is the mode. */
	  buf_t = &buf_t[s_len + 1];
	  break;
	}
      else if (strncmp (buf_t, "--mode=", strlen ("--mode=")) == 0)
	{
	  /* if the arg is "--mode", the mode is right behind the '='. */
	  buf_t += strlen ("--mode=");
	  break;
	}

      buf_t = &buf_t[ (s_len + 1)];
    }

  /* if the "-m" & "--mode" args are not exist, the default "sync" mode is used. */
  if (buf_t[0] == 0)
    {
      strcpy_limit (copylogdb->mode, "sync", sizeof (copylogdb->mode));
      goto func_return;
    }
  else
    {
      if (uStringEqual (buf_t, "3") || uStringEqualIgnoreCase (buf_t, "sync"))
	{
	  strcpy_limit (copylogdb->mode, "sync", sizeof (copylogdb->mode));
	}
      else if (uStringEqual (buf_t, "2") ||
	       uStringEqualIgnoreCase (buf_t, "semisync"))
	{
	  strcpy_limit (copylogdb->mode, "semisync",
			sizeof (copylogdb->mode));
	}
      else if (uStringEqual (buf_t, "1") ||
	       uStringEqualIgnoreCase (buf_t, "async"))
	{
	  strcpy_limit (copylogdb->mode, "async", sizeof (copylogdb->mode));
	}
      else
	{
	  strcpy_limit (copylogdb->mode, "<unknown>",
			sizeof (copylogdb->mode));
	}
      goto func_return;
    }

func_return:
  fclose (cmd_fp);
  return;
}

static int
parse_ha_proc_msg_to_all_info_array (char *buf, char *_dbmt_error,
				     T_HA_SERVER_INFO_ALL **all_info,
				     int *nitem, int *nalloc,
				     int *nproc_alloc, int get_all_dbmode,
				     char *dblist)
{
  char tmpbuf[1280] = { 0 };
  char pid[32] = { 0 };
  char elem_name[64] = { 0 };
  char state[64] = { 0 };
  char dbname[DB_NAME_LEN] = { 0 };
  char logpath[1024] = { 0 };
  char hostname[MAXHOSTNAMELEN] = { 0 };
  int dbinfo_index = 0;
  int retval = ERR_NO_ERROR;
  T_HA_LOG_PROC_INFO *applylogdb_info = NULL;
  T_HA_LOG_PROC_INFO *copylogdb_info = NULL;

  if (sscanf (buf, "%63s %1279s %*s %31[^,] , %*s %63[^)]",
	      elem_name, tmpbuf, pid, state) != 4)
    {
      retval = ERR_NO_ERROR;
      goto func_return;
    }
  else
    {
      T_HA_DBSERVER_INFO *db_info_t = NULL;

      if (strcmp (elem_name, "Server") == 0)
	{
	  T_HA_DB_PROC_INFO *dbproc_info = NULL;

	  if ((get_all_dbmode == 0)
	      && (is_name_in_list (tmpbuf, dblist) == 0))
	    {
	      retval = ERR_NO_ERROR;
	      goto func_return;
	    }

	  dbproc_info =
		  (T_HA_DB_PROC_INFO *) MALLOC (sizeof (T_HA_DB_PROC_INFO));

	  if (dbproc_info == NULL)
	    {
	      retval = ERR_MEM_ALLOC;
	      goto func_return;
	    }

	  /* create a T_HA_DB_PROC_INFO element */
	  strcpy_limit (dbproc_info->dbname, tmpbuf,
			sizeof (dbproc_info->dbname));
	  strcpy_limit (dbproc_info->state, state,
			sizeof (dbproc_info->state));
	  dbproc_info->pid = atoi (pid);

	  /*
	  * if the dbname is already exist in dbinfo list, add the server proc
	  * info to the node with the dbname.
	  */
	  if ((dbinfo_index =
		       dbname_exist_in_dbinfo_list ((*nitem),
			   dbproc_info->dbname,
			   *all_info)) >= 0)
	    {
	      (*all_info)->db_info[dbinfo_index].dbproc_info = dbproc_info;
	    }
	  else
	    {
	      /*
	      * Else add a new dbnode, and add the server proc info to the node.
	      */
	      if ((*nitem) >= (*nalloc))
		{
		  (*nalloc) *= 2;

		  (*all_info)->db_info =
			  (T_HA_DBSERVER_INFO *) realloc ((*all_info)->db_info,
							  (*nalloc) * sizeof (T_HA_DBSERVER_INFO));

		  if ((*all_info)->db_info == NULL)
		    {
		      retval = ERR_MEM_ALLOC;
		      goto func_return;
		    }
		}

	      /* create two node list for applylogdb and copylogdb process of the server. */
	      copylogdb_info =
		      (T_HA_LOG_PROC_INFO *) MALLOC ((*nproc_alloc) *
						     sizeof (T_HA_LOG_PROC_INFO));
	      applylogdb_info =
		      (T_HA_LOG_PROC_INFO *) MALLOC ((*nproc_alloc) *
						     sizeof (T_HA_LOG_PROC_INFO));

	      if (copylogdb_info == NULL || applylogdb_info == NULL)
		{
		  FREE_MEM (copylogdb_info);
		  FREE_MEM (applylogdb_info);
		  retval = ERR_MEM_ALLOC;
		  goto func_return;
		}

	      db_info_t = & ((*all_info)->db_info[ (*nitem)]);

	      strcpy_limit (db_info_t->dbname,
			    dbproc_info->dbname, sizeof (db_info_t->dbname));
	      db_info_t->dbproc_info = dbproc_info;
	      db_info_t->applylogdb_info = applylogdb_info;
	      db_info_t->copylogdb_info = copylogdb_info;
	      db_info_t->num_ap = 0;
	      db_info_t->num_cp = 0;
	      (*nitem)++;
	    }
	}
      else
	{
	  /*
	  * if the elem_name is 'Applylogdb' or 'Copylogdb'.
	  */

	  /* create a tmp T_HA_LOG_PROC_INFO element for later copy. */
	  T_HA_DBSERVER_INFO *db_info_t = NULL;
	  T_HA_LOG_PROC_INFO p_proc_info;
	  memset (&p_proc_info, 0, sizeof (T_HA_LOG_PROC_INFO));
	  if (sscanf (tmpbuf, "%63[^@] @ %63[^:] : %1023s", dbname,
		      hostname, logpath) != 3)
	    {
	      retval = ERR_NO_ERROR;
	      goto func_return;
	    }

	  if ((get_all_dbmode == 0)
	      && (is_name_in_list (dbname, dblist) == 0))
	    {
	      retval = ERR_NO_ERROR;
	      goto func_return;
	    }

	  strcpy_limit (p_proc_info.dbname, dbname,
			sizeof (p_proc_info.dbname));
	  strcpy_limit (p_proc_info.hostname, hostname,
			sizeof (p_proc_info.hostname));
	  strcpy_limit (p_proc_info.logpath, logpath,
			sizeof (p_proc_info.logpath));
	  strcpy_limit (p_proc_info.state, state, sizeof (p_proc_info.state));
	  p_proc_info.pid = atoi (pid);

	  /*
	  * if the node already exist in the dbinfo list, then add
	  * the Applylogdb or Copylogdb proc info to the node with the
	  * dbname.
	  */
	  if ((dbinfo_index =
		       dbname_exist_in_dbinfo_list ((*nitem),
			   p_proc_info.dbname,
			   *all_info)) >= 0)
	    {
	      db_info_t = & ((*all_info)->db_info[dbinfo_index]);

	      if (db_info_t->num_ap >= (*nproc_alloc))
		{
		  (*nproc_alloc) *= 2;
		  db_info_t->applylogdb_info =
			  (T_HA_LOG_PROC_INFO *) realloc (db_info_t->applylogdb_info,
							  (*nproc_alloc) * sizeof (T_HA_LOG_PROC_INFO));
		  db_info_t->copylogdb_info =
			  (T_HA_LOG_PROC_INFO *) realloc (db_info_t->copylogdb_info,
							  (*nproc_alloc) * sizeof (T_HA_LOG_PROC_INFO));

		  if ((db_info_t->applylogdb_info == NULL) ||
		      (db_info_t->copylogdb_info == NULL))
		    {
		      retval = ERR_MEM_ALLOC;
		      goto func_return;
		    }
		}

	      if (strcmp (elem_name, "Applylogdb") == 0)
		{
		  memmove (& (db_info_t->applylogdb_info[db_info_t->num_ap]),
			   &p_proc_info, sizeof (T_HA_LOG_PROC_INFO));
		  db_info_t->num_ap++;
		}
	      else
		{
		  /* set the copylogdb mode. */
		  set_copylogdb_mode (&p_proc_info);

		  memmove (& (db_info_t->copylogdb_info[db_info_t->num_cp]),
			   &p_proc_info, sizeof (T_HA_LOG_PROC_INFO));
		  db_info_t->num_cp++;
		}
	    }
	  else
	    {
	      /*
	      * if the node does not exist in the dbinfo list,
	      * add a new node with the dbname, and add Applylogdb and
	      * Copylogdb to the node.
	      */

	      if ((*nitem) >= (*nalloc))
		{
		  (*nalloc) *= 2;

		  (*all_info)->db_info =
			  (T_HA_DBSERVER_INFO *) realloc ((*all_info)->db_info,
							  (*nalloc) * sizeof (T_HA_DBSERVER_INFO));
		  if ((*all_info)->db_info == NULL)
		    {
		      retval = ERR_MEM_ALLOC;
		      goto func_return;
		    }
		}

	      /* create two node list for applylogdb and copylogdb process of the server. */
	      copylogdb_info =
		      (T_HA_LOG_PROC_INFO *) MALLOC ((*nproc_alloc) *
						     sizeof (T_HA_LOG_PROC_INFO));
	      applylogdb_info =
		      (T_HA_LOG_PROC_INFO *) MALLOC ((*nproc_alloc) *
						     sizeof (T_HA_LOG_PROC_INFO));

	      if (copylogdb_info == NULL || applylogdb_info == NULL)
		{
		  FREE_MEM (copylogdb_info);
		  FREE_MEM (applylogdb_info);
		  retval = ERR_MEM_ALLOC;
		  goto func_return;
		}

	      db_info_t = & ((*all_info)->db_info[ (*nitem)]);
	      strcpy_limit (db_info_t->dbname,
			    p_proc_info.dbname, sizeof (db_info_t->dbname));
	      db_info_t->dbproc_info = NULL;
	      db_info_t->copylogdb_info = copylogdb_info;
	      db_info_t->applylogdb_info = applylogdb_info;
	      db_info_t->num_ap = 0;
	      db_info_t->num_cp = 0;

	      if (strcmp (elem_name, "Applylogdb") == 0)
		{
		  memmove (& (db_info_t->applylogdb_info[db_info_t->num_ap]),
			   &p_proc_info, sizeof (T_HA_LOG_PROC_INFO));
		  db_info_t->num_ap++;
		}
	      if (strcmp (elem_name, "Copylogdb") == 0)
		{
		  /* set the copylogdb mode. */
		  set_copylogdb_mode (&p_proc_info);

		  memmove (& (db_info_t->copylogdb_info[db_info_t->num_cp]),
			   &p_proc_info, sizeof (T_HA_LOG_PROC_INFO));
		  db_info_t->num_cp++;
		}
	      (*nitem)++;
	    }
	}
    }

func_return:
  return retval;
}

static int
parse_ha_node_to_all_info_array (char *buf, T_HA_SERVER_INFO_ALL **all_info,
				 int *node_alloc, char *_dbmt_error)
{
  char tok[4][64] = { {0}, {0}, {0}, {0} };
  char ipaddr[64] = { 0 };
  T_HA_NODE_INFO *node_info_t = NULL;

  if (((*all_info)->num_nodeinfo) >= (*node_alloc))
    {
      (*node_alloc) *= 2;

      (*all_info)->node_info =
	      (T_HA_NODE_INFO *) realloc ((*all_info)->node_info,
					  (*node_alloc) * sizeof (T_HA_NODE_INFO));

      if ((*all_info)->node_info == NULL)
	{
	  return ERR_MEM_ALLOC;
	}
    }

  node_info_t = & ((*all_info)->node_info[ (*all_info)->num_nodeinfo]);

  if (sscanf (buf, "%63s %63s %*s %63[^,] , %*s %63[^)]",
	      tok[0], tok[1], tok[2], tok[3]) != 4)
    {
      return ERR_NO_ERROR;
    }

  strcpy_limit (node_info_t->hostname, tok[1],
		sizeof (node_info_t->hostname));

  get_ip_from_hostname (tok[1], ipaddr, sizeof (ipaddr));

  if (ipaddr == NULL)
    {
      strcpy_limit (_dbmt_error, "can't get ip addr from hostname",
		    DBMT_ERROR_MSG_SIZE);
      return ERR_WITH_MSG;
    }

  strcpy_limit (node_info_t->ip, ipaddr, sizeof (node_info_t->ip));

  node_info_t->priority = atoi (tok[2]);

  strcpy_limit (node_info_t->state, tok[3], sizeof (node_info_t->state));

  (*all_info)->num_nodeinfo++;
  return ERR_NO_ERROR;
}

static int
record_ha_topology_to_struct (FILE *infile, int get_all_dbmode, char *dblist,
			      char *_dbmt_error,
			      T_HA_SERVER_INFO_ALL **all_info)
{
  char buf[2048] = { 0 };
  char ha_elem_name[64] = { 0 };
  T_HA_DBSERVER_INFO *dbserver_p = NULL;
  T_HA_NODE_INFO *node_p = NULL;

  int nitem = 0;
  int nalloc = 15;
  int nproc_alloc = 20;
  int node_alloc = 10;
  int retval = ERR_NO_ERROR;

  /* Create a dbproc info list which contains all the info about the HA-Process. */
  dbserver_p =
	  (T_HA_DBSERVER_INFO *) MALLOC (nalloc * sizeof (T_HA_DBSERVER_INFO));
  node_p = (T_HA_NODE_INFO *) MALLOC (node_alloc * sizeof (T_HA_NODE_INFO));

  if (dbserver_p == NULL || node_p == NULL)
    {
      FREE_MEM (dbserver_p);
      FREE_MEM (node_p);
      return ERR_MEM_ALLOC;
    }

  (*all_info)->db_info = dbserver_p;
  (*all_info)->node_info = node_p;
  (*all_info)->num_dbinfo = 0;
  (*all_info)->num_nodeinfo = 0;

  while (fgets (buf, sizeof (buf), infile))
    {
      sscanf (buf, "%63s", ha_elem_name);
      if (strcmp (ha_elem_name, "HA-Node") == 0)
	{
	  char tok[4][64] = { {0}, {0}, {0}, {0} };

	  if (sscanf (buf, "%63s %63s %*s %63[^,] , %*s %63[^)]",
		      tok[0], tok[1], tok[2], tok[3]) != 4)
	    {
	      continue;
	    }
	  if (strcmp (tok[0], "HA-Node") == 0)
	    {
	      strcpy_limit ((*all_info)->current_node, tok[2],
			    sizeof ((*all_info)->current_node));
	      strcpy_limit ((*all_info)->current_node_state, tok[3],
			    sizeof ((*all_info)->current_node_state));
	    }
	}
      else if (strcmp (ha_elem_name, "Node") == 0)
	{
	  parse_ha_node_to_all_info_array (buf, all_info, &node_alloc,
					   _dbmt_error);
	}
      else if (strcmp (ha_elem_name, "Applylogdb") == 0 ||
	       strcmp (ha_elem_name, "Copylogdb") == 0 ||
	       strcmp (ha_elem_name, "Server") == 0)
	{
	  if (get_all_dbmode == 0 && dblist == NULL)
	    {
	      continue;
	    }
	  if ((retval =
		       parse_ha_proc_msg_to_all_info_array
		       (buf, _dbmt_error, all_info, &nitem, &nalloc,
			&nproc_alloc, get_all_dbmode, dblist)) != ERR_NO_ERROR)
	    {
	      goto func_return;
	    }
	}
      else if ((strcmp (ha_elem_name, "++") == 0))
	{
	  /* delete the '\n' at the end of buf. */
	  ut_trim (buf);

	  /* ignore the "++" tag. */
	  strcpy_limit (_dbmt_error, &buf[2], DBMT_ERROR_MSG_SIZE);
	  retval = ERR_WITH_MSG;
	  goto func_return;
	}
    }

  retval = ERR_NO_ERROR;

func_return:
  (*all_info)->num_dbinfo = nitem;
  return retval;
}

static int
fill_dbmode_into_dbinfo_list (T_HA_SERVER_INFO_ALL **all_info,
			      char *_dbmt_error)
{
  int i;
  T_HA_DBSERVER_INFO *dbserver_info_t = NULL;
  T_DB_MODE_INFO *dbmode_info_p = NULL;

  for (i = 0; i < (*all_info)->num_dbinfo; i++)
    {
      dbmode_info_p = (T_DB_MODE_INFO *) MALLOC (sizeof (T_DB_MODE_INFO));
      dbserver_info_t = & (*all_info)->db_info[i];

      if (dbmode_info_p == NULL)
	{
	  return ERR_MEM_ALLOC;
	}

      cmd_get_db_mode (dbmode_info_p, dbserver_info_t->dbname, _dbmt_error);
      dbserver_info_t->dbmode_info = dbmode_info_p;
    }

  return ERR_NO_ERROR;
}

/*
 * get port info from brokers config, that located by <broker_name>
 */
static const char *
_op_get_port_from_config (T_CM_BROKER_CONF *uc_conf, char *broker_name)
{
  int pos;
  char *name;
  for (pos = 0; pos < uc_conf->num_broker; pos++)
    {
      name = cm_br_conf_get_value (& (uc_conf->br_conf[pos]), "%");
      if (name != NULL && strcasecmp (broker_name, name) == 0)
	{
	  return cm_br_conf_get_value (& (uc_conf->br_conf[pos]),
				       "BROKER_PORT");
	}
    }

  /* not found. in this case returns zero value, it is means unknown port. */
  return "0";
}

/*
 * Append the CMS user list to nvplist. It never carries a password: neither
 * the plain text nor the stored (reversibly encrypted) form.
 */
static void
_tsAppendDBMTUserList (nvplist *res, T_DBMT_USER *dbmt_user,
		       char *_dbmt_error)
{
  const char *unicas_auth, *dbcreate = NULL;
  int i, j;

  nv_add_nvp (res, "open", "userlist");
  for (i = 0; i < dbmt_user->num_dbmt_user; i++)
    {
      if (dbmt_user->user_info[i].user_name[0] == '\0')
	{
	  continue;
	}
      nv_add_nvp (res, "open", "user");
      nv_add_nvp (res, ENCRYPT_ARG ("id"), dbmt_user->user_info[i].user_name);

      nv_add_nvp (res, "open", "dbauth");
      unicas_auth = NULL;
      /* add dbinfo */
      for (j = 0; j < dbmt_user->user_info[i].num_dbinfo; j++)
	{
	  if (dbmt_user->user_info[i].dbinfo[j].dbname[0] == '\0')
	    {
	      continue;
	    }
#ifdef JSON_SUPPORT
	  nv_add_nvp (res, "open", "auth_info");
#endif
	  nv_add_nvp (res, "dbname",
		      dbmt_user->user_info[i].dbinfo[j].dbname);
	  nv_add_nvp (res, ENCRYPT_ARG ("dbid"),
		      dbmt_user->user_info[i].dbinfo[j].uid);
	  nv_add_nvp (res, "dbbrokeraddress",
		      dbmt_user->user_info[i].dbinfo[j].broker_address);
#ifdef JSON_SUPPORT
	  nv_add_nvp (res, "close", "auth_info");
#endif
	}
      nv_add_nvp (res, "close", "dbauth");

      /* add auth info */
      for (j = 0; j < dbmt_user->user_info[i].num_authinfo; j++)
	{
	  if (dbmt_user->user_info[i].authinfo[j].domain[0] == '\0')
	    {
	      continue;
	    }
	  if (strcmp (dbmt_user->user_info[i].authinfo[j].domain, "unicas") == 0)
	    {
	      unicas_auth = dbmt_user->user_info[i].authinfo[j].auth;
	      nv_add_nvp (res, "casauth",
			  dbmt_user->user_info[i].authinfo[j].auth);
	      continue;
	    }
	  else if (strcmp
		   (dbmt_user->user_info[i].authinfo[j].domain, "dbcreate") == 0)
	    {
	      dbcreate = dbmt_user->user_info[i].authinfo[j].auth;
	      nv_add_nvp (res, "dbcreate",
			  dbmt_user->user_info[i].authinfo[j].auth);
	      continue;
	    }
	  else if (strcmp (dbmt_user->user_info[i].authinfo[j].domain,
			   "statusmonitorauth") == 0)
	    {
	      nv_add_nvp (res, "statusmonitorauth",
			  dbmt_user->user_info[i].authinfo[j].auth);
	      continue;
	    }
	}
      if (unicas_auth == NULL)
	{
	  nv_add_nvp (res, "casauth", "none");
	}

      if (dbcreate == NULL)
	{
	  nv_add_nvp (res, "dbcreate", "none");
	}
      nv_add_nvp (res, "close", "user");
    }
  nv_add_nvp (res, "close", "userlist");
}

static char *
get_user_name (int uid, char *name_buf)
{
#if defined(WINDOWS)
  strcpy (name_buf, "");
#else
  struct passwd *pwd;

  pwd = getpwuid (uid);
  if (pwd->pw_name)
    {
      strcpy (name_buf, pwd->pw_name);
    }
  else
    {
      name_buf[0] = '\0';
    }
#endif

  return name_buf;
}

static int
uca_conf_write (T_CM_BROKER_CONF *uc_conf, char *del_broker,
		char *_dbmt_error)
{
  char buf[512];
  FILE *fp;
  int i, j;
  struct stat statbuf;

  for (i = 0; i < uc_conf->num_header; i++)
    {
      if (uc_conf->header_conf[i].name == NULL ||
	  uc_conf->header_conf[i].value == NULL)
	{
	  return ERR_MEM_ALLOC;
	}
    }
  for (i = 0; i < uc_conf->num_broker; i++)
    {
      for (j = 0; j < uc_conf->br_conf[i].num; j++)
	{
	  if (uc_conf->br_conf[i].item[j].name == NULL ||
	      uc_conf->br_conf[i].item[j].value == NULL)
	    {
	      return ERR_MEM_ALLOC;
	    }
	}
    }

  cm_get_broker_file (UC_FID_CUBRID_BROKER_CONF, buf);

  if (stat (buf, &statbuf) < 0)
    {
      cm_get_broker_file (UC_FID_CUBRID_CAS_CONF, buf);
      if (stat (buf, &statbuf) < 0)
	{
	  cm_get_broker_file (UC_FID_UNICAS_CONF, buf);
	  if (stat (buf, &statbuf) < 0)
	    {
	      cm_get_broker_file (UC_FID_CUBRID_BROKER_CONF, buf);
	    }
	}
    }

  if ((fp = fopen (buf, "w")) == NULL)
    {
      strcpy (_dbmt_error, buf);
      return ERR_FILE_OPEN_FAIL;
    }
  fprintf (fp, "[broker]\n");
  for (i = 0; i < uc_conf->num_header; i++)
    {
      fprintf (fp, "%-25s =%s\n",
	       uc_conf->header_conf[i].name, uc_conf->header_conf[i].value);
    }
  fprintf (fp, "\n");
  for (i = 0; i < uc_conf->num_broker; i++)
    {
      if ((del_broker != NULL) &&
	  (strcmp (uc_conf->br_conf[i].item[0].value, del_broker) == 0))
	{
	  continue;
	}
      fprintf (fp, "[%s%s]\n", uc_conf->br_conf[i].item[0].name,
	       to_upper_str (uc_conf->br_conf[i].item[0].value, buf));
      for (j = 1; j < uc_conf->br_conf[i].num; j++)
	{
	  if (uc_conf->br_conf[i].item[j].value[0] == '\0')
	    {
	      continue;
	    }
	  fprintf (fp, "%-25s =%s\n", uc_conf->br_conf[i].item[j].name,
		   uc_conf->br_conf[i].item[j].value);
	}
      fprintf (fp, "\n");
    }
  fclose (fp);
  return ERR_NO_ERROR;
}

static int
_tsParseSpacedb (nvplist *req, nvplist *res, char *dbname,
		 char *_dbmt_error, GeneralSpacedbResult *cmd_res)
{
  int pagesize, logpagesize;
  char dbdir[PATH_MAX];
#if defined(WINDOWS)
  WIN32_FIND_DATA data;
  char find_file[PATH_MAX];
  HANDLE handle;
  int found;
#else
  DIR *dirp = NULL;
  struct dirent *dp = NULL;
#endif

  cmd_res->create_result (res);
  pagesize = cmd_res->get_page_size();
  logpagesize = cmd_res->get_log_page_size();


  if (uRetrieveDBLogDirectory (dbname, dbdir) != ERR_NO_ERROR)
    {
      strcpy (_dbmt_error, dbname);
      return ERR_DBDIRNAME_NULL;
    }

  /* read entries in the directory and generate result */
#if defined(WINDOWS)
  snprintf (find_file, PATH_MAX - 1, "%s/*", dbdir);
  if ((handle = FindFirstFile (find_file, &data)) == INVALID_HANDLE_VALUE)
#else
  if ((dirp = opendir (dbdir)) == NULL)
#endif
    {
      sprintf (_dbmt_error, "%s", dbdir);
      return ERR_DIROPENFAIL;
    }

#if defined(WINDOWS)
  for (found = 1; found; found = FindNextFile (handle, &data))
#else
  while ((dp = readdir (dirp)) != NULL)
#endif
    {
      int baselen;
      char *fname;

#if defined(WINDOWS)
      fname = data.cFileName;
#else
      fname = dp->d_name;
#endif
      baselen = (int) strlen (dbname);

      if (strncmp (fname, dbname, baselen) == 0)
	{
	  if (!strcmp (fname + baselen, CUBRID_ACT_LOG_EXT))
	    {
	      _ts_gen_spaceinfo (res, fname, dbdir, "Active_log",
				 logpagesize);
	    }
	  else if (!strncmp (fname + baselen, CUBRID_ARC_LOG_EXT,
			     CUBRID_ARC_LOG_EXT_LEN))
	    {
	      _ts_gen_spaceinfo (res, fname, dbdir, "Archive_log",
				 logpagesize);
	    }
#if 0
	  else if (strncmp (fname + baselen, "_lginf", 6) == 0)
	    {
	      _ts_gen_spaceinfo (res, fname, dbdir, "Generic_log",
				 logpagesize);
	    }
#endif

	}
    }
#if defined(WINDOWS)
  FindClose (handle);
#else
  closedir (dirp);
#endif

  if (uRetrieveDBDirectory (dbname, dbdir) == ERR_NO_ERROR)
    {
      nv_add_nvp_int (res, "freespace", ut_disk_free_space (dbdir));
    }
  else
    {
      nv_add_nvp_int (res, "freespace", -1);
    }

  return ERR_NO_ERROR;
}

static void
_ts_gen_spaceinfo (nvplist *res, const char *filename,
		   const char *dbinstalldir, const char *type, int pagesize)
{
  char volfile[PATH_MAX];
  struct stat statbuf;

  nv_add_nvp (res, "open", "spaceinfo");
  nv_add_nvp (res, "spacename", filename);
  nv_add_nvp (res, "type", type);
  nv_add_nvp (res, "location", dbinstalldir);

  snprintf (volfile, PATH_MAX - 1, "%s/%s", dbinstalldir, filename);
  stat (volfile, &statbuf);

  nv_add_nvp_int (res, "totalpage",
		  pagesize ? statbuf.st_size / pagesize : 0);
  nv_add_nvp (res, "freepage", " ");

  ts_add_nvp_time (res, "date", statbuf.st_mtime, "%04d%02d%02d", NV_ADD_DATE);

  nv_add_nvp (res, "close", "spaceinfo");
  return;
}

static int
_ts_lockdb_parse_us (nvplist *res, FILE *infile)
{
  char buf[1024], s[256], s1[256], s2[256], s3[256], s4[256];
  char *temp, *temp2;
  char *timeout_val;
  int scan_matched;
  int flag = 0;
  int flag_lot_tag = 0;
  int has_index_name = 0;

  nv_add_nvp (res, "open", "lockinfo");
  while (fgets (buf, sizeof (buf), infile))
    {
      sscanf (buf, "%255s", s);

      if (flag == 0 && !strcmp (s, "***"))
	{
	  fgets (buf, sizeof (buf), infile);
	  scan_matched =
		  sscanf (buf, "%*s %*s %*s %*s %255s %*s %*s %*s %*s %255s", s1, s2);

	  if (scan_matched != 2)
	    {
	      return -1;
	    }
	  if (strlen (s1) > 0)
	    {
	      s1[strlen (s1) - 1] = '\0';
	    }
	  nv_add_nvp (res, "esc", s1);
	  nv_add_nvp (res, "dinterval", s2);
	  flag = 1;
	}
      else if (flag == 1)
	{
	  if (strcmp (s, "Transaction") == 0)
	    {
	      scan_matched =
		      sscanf (buf, "%*s %*s %255s %255s %255s", s1, s2, s3);

	      if (scan_matched != 3)
		{
		  return -1;
		}

	      s1[strlen (s1) - 1] = '\0';
	      s2[strlen (s2) - 1] = '\0';
	      s3[strlen (s3) - 1] = '\0';

	      nv_add_nvp (res, "open", "transaction");
	      nv_add_nvp (res, "index", s1);
	      nv_add_nvp (res, "pname", s2);

	      temp = strchr (s3, '@');
	      if (temp != NULL)
		{
		  strncpy (buf, s3, (int) (temp - s3));
		  buf[ (int) (temp - s3)] = '\0';
		  nv_add_nvp (res, ENCRYPT_ARG ("uid"), buf);
		}

	      temp2 = strrchr (s3, '|');
	      if (temp2 != NULL)
		{
		  strncpy (buf, temp + 1, (int) (temp2 - temp - 1));
		  buf[ (int) (temp2 - temp) - 1] = '\0';
		  nv_add_nvp (res, "host", buf);

		  nv_add_nvp (res, "pid", temp2 + 1);    /* moved from below to avoid seg. fault */
		}

	      fgets (buf, sizeof (buf), infile);
	      buf[strlen (buf) - 1] = '\0';
	      nv_add_nvp (res, "isolevel", buf + strlen ("Isolation "));

	      fgets (buf, sizeof (buf), infile);
	      if (strncmp (buf, "State", strlen ("State")) == 0)
		{
		  fgets (buf, sizeof (buf), infile);
		}

	      /* Since CUBRIDSUS-8915 (2012) the engine prints
	       * "Timeout_period : <value>", where the value may be more than one
	       * word ("No wait", "Infinite wait"). Older engines printed
	       * "Timeout_period <seconds>". Keep everything after the label and
	       * the optional ':'. */
	      timeout_val = buf + strspn (buf, " \t");
	      timeout_val += strcspn (timeout_val, " \t\r\n");
	      timeout_val += strspn (timeout_val, " \t");
	      if (*timeout_val == ':')
		{
		  timeout_val++;
		  timeout_val += strspn (timeout_val, " \t");
		}
	      timeout_val[strcspn (timeout_val, "\r\n")] = '\0';
	      if (*timeout_val == '\0')
		{
		  return -1;
		}
	      nv_add_nvp (res, "timeout", timeout_val);
	      nv_add_nvp (res, "close", "transaction");
	    }
	  else if (strcmp (s, "Object") == 0)
	    {
	      fgets (buf, sizeof (buf), infile);
	      scan_matched =
		      sscanf (buf, "%*s %*s %*s %*s %*s %*s %*s %*s %255s", s1);
	      if (scan_matched != 1)
		{
		  return -1;
		}
	      nv_add_nvp (res, "open", "lot");
	      flag_lot_tag = 1;
	      nv_add_nvp (res, "numlocked", s1);

	      fgets (buf, sizeof (buf), infile);
	      if (CUBRID_VERS (cubrid_version_major,cubrid_version_minor) < 1104)
		{
		  scan_matched =
			  sscanf (buf, "%*s %*s %*s %*s %*s %*s %*s %*s %*s %255s", s2);
		  if (scan_matched != 1)
		    {
		      return -1;
		    }
		  nv_add_nvp (res, "maxnumlock", s2);
		}
	      else
		{
		  scan_matched =
			  sscanf (buf, "%*s %*s %*s %*s %*s %*s %*s %*s %255s", s2);
		  if (scan_matched != 1)
		    {
		      return -1;
		    }
		  nv_add_nvp (res, "numallocated", s2);

		  fgets (buf, sizeof (buf), infile);
		  scan_matched =
			  sscanf (buf, "%*s %*s %*s %*s %*s %*s %*s %*s %255s", s2);
		  if (scan_matched != 1)
		    {
		      return -1;
		    }
		  nv_add_nvp (res, "sizelock", s2);
		  nv_add_nvp (res, "maxnumlock", "-1");
		}
	      flag = 2;
	    }
	}            /* end of if (flag == 1) */
      else if (flag == 2)
	{
	  char value[1024];

	  while (!strcmp (s, "OID"))
	    {
	      int num_holders, num_b_holders, num_waiters, scan_matched;

	      scan_matched =
		      sscanf (buf, "%*s %*s  %255[^|] %*[|] %255[^|] %*[|] %255s", s1, s2, s3);
	      if (scan_matched != 3)
		{
		  return -1;
		}

	      snprintf (value, sizeof (value) - 1, "%s|%s|%s", s1, s2, s3);

	      nv_add_nvp (res, "open", "entry");
	      nv_add_nvp (res, "oid", value);

	      fgets (buf, sizeof (buf), infile);
	      sscanf (buf, "%*s %*s %255s", s);

	      s1[0] = s2[0] = s3[0] = '\0';
	      scan_matched = 0;
	      if ((strcmp (s, "Class") == 0) || (strcmp (s, "Instance") == 0)
		  || (strcmp (s, "Index") == 0))
		{
		  char *p;
		  p = strchr (buf, ':');
		  if (strlen (buf) > 1)
		    {
		      buf[strlen (buf) - 1] = '\0';
		      if (buf[strlen (buf) - 1] == '.')
			{
			  buf[strlen (buf) - 1] = '\0';
			}
		    }
		  nv_add_nvp (res, "ob_type", p + 2);
		  if (strcmp (s, "Index") == 0)
		    {
		      has_index_name = 1;
		    }
		  fgets (buf, sizeof (buf), infile);
		}
	      else if (strcmp (s, "Root") == 0)
		{
		  nv_add_nvp (res, "ob_type", "Root class");
		  fgets (buf, sizeof (buf), infile);
		}
	      else
		{
		  /* Current test is not 'OID = ...' and if 'Total mode of holders ...' then */
		  if (has_index_name == 1)
		    {
		      fgets (buf, sizeof (buf), infile);
		    }
		  scan_matched =
			  sscanf (buf,
				  "%*s %*s %255s %*s %*s %255s %*s %*s %255s", s1, s2, s3);
		  if ((strncmp (s1, "of", 2) == 0)
		      && (strncmp (s3, "of", 2) == 0))
		    {
		      nv_add_nvp (res, "ob_type", "None");
		    }
		  else
		    {
		      return -1;
		    }
		}

	      if (has_index_name == 1)
		{
		  fgets (buf, sizeof (buf), infile);
		}

	      if (strncmp (buf, "MVCC", 4) == 0)
		{
		  fgets (buf, sizeof (buf), infile);
		}
	      /* already get  scan_matched value, don't sscanf */
	      if (scan_matched == 0)
		scan_matched =
			sscanf (buf, "%*s %*s %255s %*s %*s %255s %*s %*s %255s", s1, s2, s3);

	      if ((strncmp (s1, "of", 2) == 0)
		  && (strncmp (s3, "of", 2) == 0))
		{
		  /* ignore UnixWare's 'Total mode of ...' text */
		  fgets (buf, sizeof (buf), infile);
		  scan_matched =
			  sscanf (buf, "%*s %*s %255s %*s %*s %255s %*s %*s %255s", s1, s2, s3);
		}

	      if (scan_matched != 3)
		{
		  return -1;
		}
	      s1[strlen (s1) - 1] = '\0';
	      s2[strlen (s2) - 1] = '\0';

	      num_holders = atoi (s1);
	      num_b_holders = atoi (s2);
	      num_waiters = atoi (s3);

	      if (num_waiters < 0 || num_waiters >= INT_MAX)
		{
		  return -1;
		}

	      nv_add_nvp (res, "num_holders", s1);
	      nv_add_nvp (res, "num_b_holders", s2);
	      nv_add_nvp (res, "num_waiters", s3);

	      while (fgets (buf, sizeof (buf), infile))
		{
		  sscanf (buf, "%255s", s);
		  if (strcmp (s, "NON_2PL_RELEASED:") == 0)
		    {
		      fgets (buf, sizeof (buf), infile);
		      while (sscanf (buf, "%255s", s))
			{
			  if (strcmp (s, "Tran_index") != 0)
			    {
			      break;
			    }
			  else
			    {
			      if (fgets (buf, sizeof (buf), infile) == NULL)
				{
				  break;
				}
			    }
			}
		      break;
		    }        /* ignore NON_2PL_RELEASED information */

		  sscanf (buf, "%*s %255s", s);
		  if (strcmp (s, "HOLDERS:") == 0)
		    {
		      int index;

		      for (index = 0; index < num_holders; index++)
			{
			  /* make lock holders information */

			  fgets (buf, sizeof (buf), infile);
			  scan_matched =
				  sscanf (buf,
					  "%*s %*s %255s %*s %*s %255s %*s %*s %255s %*s %*s %255s",
					  s1, s2, s3, s4);

			  /* parshing error */
			  if (scan_matched < 3)
			    {
			      return -1;
			    }
			  if (scan_matched == 4)
			    {
			      /* nsubgranules is existed */
			      s3[strlen (s3) - 1] = '\0';
			    }

			  s1[strlen (s1) - 1] = '\0';
			  s2[strlen (s2) - 1] = '\0';

			  nv_add_nvp (res, "open", "lock_holders");
			  nv_add_nvp (res, "tran_index", s1);
			  nv_add_nvp (res, "granted_mode", s2);
			  nv_add_nvp (res, "count", s3);
			  if (scan_matched == 4)
			    {
			      nv_add_nvp (res, "nsubgranules", s4);
			    }
			  nv_add_nvp (res, "close", "lock_holders");
			}

		      if ((num_b_holders == 0) && (num_waiters == 0))
			{
			  break;
			}
		    }
		  else if (strcmp (s, "LOCK") == 0)
		    {
		      int index;
		      char *p;

		      for (index = 0; index < num_b_holders; index++)
			{
			  /* make blocked lock holders */
			  int scan_matched;
			  fgets (buf, sizeof (buf), infile);
			  scan_matched =
				  sscanf (buf,
					  "%*s %*s %255s %*s %*s %255s %*s %*s %255s %*s %*s %255s",
					  s1, s2, s3, s4);

			  /* parshing error */
			  if (scan_matched < 3)
			    {
			      return -1;
			    }
			  if (scan_matched == 4)
			    {
			      /* nsubgranules is existed */
			      s3[strlen (s3) - 1] = '\0';
			    }

			  s1[strlen (s1) - 1] = '\0';
			  s2[strlen (s2) - 1] = '\0';

			  nv_add_nvp (res, "open", "b_holders");
			  nv_add_nvp (res, "tran_index", s1);
			  nv_add_nvp (res, "granted_mode", s2);
			  nv_add_nvp (res, "count", s3);

			  if (scan_matched == 4)
			    {
			      nv_add_nvp (res, "nsubgranules", s4);
			    }
			  fgets (buf, sizeof (buf), infile);
			  sscanf (buf, "%*s %*s %255s", s1);
			  nv_add_nvp (res, "b_mode", s1);

			  fgets (buf, sizeof (buf), infile);
			  p = strchr (buf, '=');
			  buf[strlen (buf) - 1] = '\0';
			  nv_add_nvp (res, "start_at", p + 2);

			  fgets (buf, sizeof (buf), infile);
			  sscanf (buf, "%*s %*s %255s", s1);
			  nv_add_nvp (res, "waitfornsec", s1);

			  nv_add_nvp (res, "close", "b_holders");
			}

		      if (num_waiters == 0)
			{
			  break;
			}
		    }
		  else if (strcmp (s, "WAITERS:") == 0)
		    {
		      int index;

		      for (index = 0; index < num_waiters; index++)
			{
			  /* make lock waiters */
			  char *p;

			  fgets (buf, sizeof (buf), infile);
			  sscanf (buf, "%*s %*s %255s %*s %*s %255s", s1, s2);
			  s1[strlen (s1) - 1] = '\0';

			  nv_add_nvp (res, "open", "waiters");
			  nv_add_nvp (res, "tran_index", s1);
			  nv_add_nvp (res, "b_mode", s2);

			  fgets (buf, sizeof (buf), infile);
			  p = strchr (buf, '=');
			  buf[strlen (buf) - 1] = '\0';
			  nv_add_nvp (res, "start_at", p + 2);

			  fgets (buf, sizeof (buf), infile);
			  sscanf (buf, "%*s %*s %255s", s1);
			  nv_add_nvp (res, "waitfornsec", s1);

			  nv_add_nvp (res, "close", "waiters");
			}
		      break;
		    }
		}        /* end of while - for just one object */
	      nv_add_nvp (res, "close", "entry");
	    }            /* end of while(OID) */
	}
    }
  if (flag_lot_tag != 0)
    {
      nv_add_nvp (res, "close", "lot");
    }
  nv_add_nvp (res, "close", "lockinfo");
  return 0;
}

static char *
to_lower_str (char *str, char *buf)
{
  char *p;

  strcpy (buf, str);
  for (p = buf; *p; p++)
    {
      if (*p >= 'A' && *p <= 'Z')
	{
	  *p = *p - 'A' + 'a';
	}
    }
  return buf;
}

static char *
to_upper_str (char *str, char *buf)
{
  char *p;

  strcpy (buf, str);
  for (p = buf; *p; p++)
    {
      if (*p >= 'a' && *p <= 'z')
	{
	  *p = *p - 'a' + 'A';
	}
    }
  return buf;
}

static int
op_make_triggerinput_file_add (nvplist *req, char *input_filename)
{
  char *name, *status, *cond_source, *priority;
  char *event_target, *event_type, *event_time, *actiontime, *action;
  FILE *input_file;

  if (input_filename == NULL)
    {
      return 0;
    }

  input_file = fopen (input_filename, "w+");
  if (input_file == NULL)
    {
      return 0;
    }

  name = nv_get_val (req, "triggername");
  status = nv_get_val (req, "status");
  event_type = nv_get_val (req, "eventtype");
  event_target = nv_get_val (req, "eventtarget");
  event_time = nv_get_val (req, "conditiontime");
  cond_source = nv_get_val (req, "condition");
  actiontime = nv_get_val (req, "actiontime");
  action = nv_get_val (req, "action");
  priority = nv_get_val (req, "priority");
  /*            fprintf(input_file, ";autocommit off\n"); */
  fprintf (input_file, "create trigger\t%s\n", name);

  if (status)
    {
      fprintf (input_file, "status\t%s\n", status);
    }
  if (priority)
    {
      fprintf (input_file, "priority\t%s\n", priority);
    }
  fprintf (input_file, "%s\t%s\t", event_time, event_type);

  if (event_target)
    {
      fprintf (input_file, "ON\t%s\n", event_target);
    }
  if (cond_source)
    {
      fprintf (input_file, "if\t%s\n", cond_source);
    }
  fprintf (input_file, "execute\t");

  if (actiontime)
    {
      fprintf (input_file, "%s\t", actiontime);
    }
  fprintf (input_file, "%s\n", action);
  fprintf (input_file, "\n\ncommit;\n\n");

  fclose (input_file);

  return 1;
}

static int
op_make_triggerinput_file_drop (nvplist *req, char *input_filename)
{
  char *trigger_name;
  FILE *input_file;

  if (input_filename == NULL)
    {
      return 0;
    }

  input_file = fopen (input_filename, "w+");
  if (input_file == NULL)
    {
      return 0;
    }

  trigger_name = nv_get_val (req, "triggername");
  /*            fprintf(input_file, ";autocommit off\n"); */
  fprintf (input_file, "drop trigger\t%s\n", trigger_name);
  fprintf (input_file, "\n\n\ncommit;\n\n");

  fclose (input_file);

  return 1;
}

static int
op_make_triggerinput_file_alter (nvplist *req, char *input_filename)
{
  char *trigger_name, *status, *priority;
  FILE *input_file;

  if (input_filename == NULL)
    {
      return 0;
    }

  input_file = fopen (input_filename, "w+");
  if (input_file == NULL)
    {
      return 0;
    }

  trigger_name = nv_get_val (req, "triggername");
  status = nv_get_val (req, "status");
  priority = nv_get_val (req, "priority");
  /*            fprintf(input_file, ";autocommit off\n"); */
  if (status)
    {
      fprintf (input_file, "alter trigger\t%s\t", trigger_name);
      fprintf (input_file, "status %s\t", status);
    }

  if (priority)
    {
      fprintf (input_file, "alter trigger\t%s\t", trigger_name);
      fprintf (input_file, "priority %s\t", priority);
    }

  fprintf (input_file, "\n\n\ncommit;\n\n");
  fclose (input_file);

  return 1;
}

static int
get_broker_info_from_filename (char *path, char *br_name, int *as_id)
{
#if defined(WINDOWS)
  const char *sql_log_ext = ".sql.log";
  int sql_log_ext_len = (int) strlen (sql_log_ext);
  int path_len;
  char *p;

  if (path == NULL)
    {
      return -1;
    }
  path_len = (int) strlen (path);
  if (strncmp (path, sco.szCubrid, strlen (sco.szCubrid)) != 0 ||
      path_len <= sql_log_ext_len ||
      strcmp (path + (path_len - sql_log_ext_len), sql_log_ext) != 0)
    {
      return -1;
    }

  for (p = path + path_len - 1; p >= path; p--)
    {
      if (*p == '/' || *p == '\\')
	{
	  break;
	}
    }
  path = p + 1;
  path_len = (int) strlen (path);

  * (path + path_len - sql_log_ext_len) = '\0';
  p = strrchr (path, '_');

  *as_id = atoi (p + 1);
  if (*as_id <= 0)
    {
      return -1;
    }
  strncpy (br_name, path, p - path);
  * (br_name + (p - path)) = '\0';

  return 0;
#else
  return -1;
#endif
}

/*
 * check if dir path contains white space character,
 * and if path contains '\', substitute it with '/'
 */
static int
check_dbpath (char *dir, char *_dbmt_error)
{
  if (dir == NULL || *dir == '\0')
    {
      strcpy (_dbmt_error, "Path is NULL!");
      return ERR_WITH_MSG;
    }

  while (*dir != '\0')
    {
      if (isspace (*dir))
	{
	  strcpy (_dbmt_error, "Path contains white space!");
	  return ERR_WITH_MSG;
	}
      else if (*dir == '\\')
	{
	  *dir = '/';
	}
      dir++;
    }

  return ERR_NO_ERROR;
}

static int
get_dbitemdir (char *item_dir, size_t item_dir_size, char *dbname,
	       char *err_buf, int itemtype)
{
  FILE *databases_txt;
  char *envpath;
  char db_txt[PATH_MAX];
  char cbuf[2048];
  char itemname[1024];
  char scan_format[128];
  char pattern[64];
  const char *patternVol = "%%%lus %%%lus %%*s %%*s";
  const char *patternLog = "%%%lus %%*s %%*s %%%lus";

  if (item_dir == NULL || dbname == NULL)
    {
      return -1;
    }
#if !defined (DO_NOT_USE_CUBRIDENV)
  envpath = sco.szCubrid_databases;
#else
  envpath = CUBRID_VARDIR;
#endif
  if ((envpath == NULL) || (strlen (envpath) == 0))
    {
      return -1;
    }
  snprintf (db_txt, sizeof (db_txt) - 1, "%s/%s", envpath,
	    CUBRID_DATABASE_TXT);
  databases_txt = fopen (db_txt, "r");

  /*set the patten to get dir from databases.txt. */
  if (databases_txt == NULL)
    {
      return -1;
    }

  if (itemtype == PATTERN_VOL)
    {
      strcpy_limit (pattern, patternVol, sizeof (pattern));
    }
  else if (itemtype == PATTERN_LOG)
    {
      strcpy_limit (pattern, patternLog, sizeof (pattern));
    }
  else
    {
      fclose (databases_txt);
      return -1;
    }

  snprintf (scan_format, sizeof (scan_format) - 1, pattern,
	    (unsigned long) sizeof (itemname) - 1,
	    (unsigned long) item_dir_size - 1);

  while (fgets (cbuf, sizeof (cbuf), databases_txt) != NULL)
    {
      if (sscanf (cbuf, scan_format, itemname, item_dir) < 2)
	{
	  continue;
	}
      if (strcmp (itemname, dbname) == 0)
	{
	  fclose (databases_txt);
	  return 1;
	}
    }

  fclose (databases_txt);
  return 1;
}

static int
get_dblogdir (char *log_dir, size_t log_dir_size, char *dbname, char *err_buf)
{
  int retVal =
	  get_dbitemdir (log_dir, log_dir_size, dbname, err_buf, PATTERN_LOG);
  return retVal;
}

static int
get_dbvoldir (char *vol_dir, size_t vol_dir_size, char *dbname, char *err_buf)
{
  int retVal =
	  get_dbitemdir (vol_dir, vol_dir_size, dbname, err_buf, PATTERN_VOL);
  return retVal;
}

static char *
cm_get_abs_file_path (const char *filename, char *buf, size_t len)
{
  snprintf (buf, len, "%s", filename);

  if (buf[0] == '/')
    {
      return buf;
    }
#if defined(WINDOWS)
  if (buf[2] == '/' || buf[2] == '\\')
    {
      return buf;
    }
#endif
  snprintf (buf, len, "%s/%s", getenv ("CUBRID"), filename);
  return buf;
}

static int
file_to_nvpairs (char *filepath, nvplist *res)
{
  FILE *infile;
  char buf[1024];

  /* return error if the input file is NULL. */
  if ((infile = fopen (filepath, "r")) == NULL)
    {
      return -1;
    }

  /* get all file content into response. */
  while (fgets (buf, sizeof (buf), infile))
    {
      uRemoveCRLF (buf);
      nv_add_nvp (res, "line", buf);
    }

  fclose (infile);
  return 0;
}

static int
file_to_nvp_by_separator (FILE *fp, nvplist *res, char separator)
{
  char buf[1024];
  char *p, *q, *next;
  int clientexist = 0;
  const char *comparestr = "System parameters";

  while (fgets (buf, sizeof (buf), fp) != NULL)
    {
      if (strncmp (buf, comparestr, strlen (comparestr)) == 0)
	{
	  /* check if the sentences contains "client" or "server" or "standalone". */
	  if (strstr (buf, "client") != NULL)
	    {
	      clientexist = 1;
	      nv_add_nvp (res, "open", "client");
	    }
	  else if (strstr (buf, "server") != NULL)
	    {
	      /* if it is "server" then check if there is need to close "client". */
	      if (clientexist != 0)
		{
		  nv_add_nvp (res, "close", "client");
		}
	      nv_add_nvp (res, "open", "server");
	    }
	  else if (strstr (buf, "standalone") != NULL)
	    {
	      /* if it is "standalone" then there should return only server paramdump. */
	      nv_add_nvp (res, "open", "server");
	    }
	  else
	    {
	      return -1;
	    }
	}

      /*
      * ignore the lines that start with "#", empty lines,
      * and lines with out separator.
      */
      if ('#' == buf[0] || '\n' == buf[0] || strchr (buf, separator) == NULL)
	{
	  continue;
	}
      p = buf;
      next = strchr (p, '\n');
      if (next != NULL)
	{
	  *next = '\0';
	}
      q = strchr (p, '=');
      if (q != NULL)
	{
	  *q = '\0';
	  q++;
	}
      nv_add_nvp (res, p, q);
    }
  nv_add_nvp (res, "close", "server");
  return 0;
}

/* check if autoexecquery.conf version < 8.3.0 */
static int
obsolete_version_autoexecquery_conf (const char *conf_line)
{
  char conf_item_buf[80];

  if (conf_line == NULL)
    {
      return -1;
    }

  conf_item_buf[0] = '\0';
  sscanf (conf_line, "%*s %*s %*s %79s", conf_item_buf);
  if (strcmp (conf_item_buf, "ONE") == 0
      || strcmp (conf_item_buf, "DAY") == 0
      || strcmp (conf_item_buf, "WEEK") == 0
      || strcmp (conf_item_buf, "MONTH") == 0)
    {
      return 1;
    }
  else
    {
      return 0;
    }
}

/*
 * dblocation_file_mutex () - serializes the read-modify-write of
 *   databases.txt in alter_dblocation ().
 *
 *   Tasks run outside cm_mutex, so restoredb requests for different
 *   databases can rewrite the file at the same time. Each one reads the whole
 *   file, changes its own line and replaces the file, so without this lock
 *   the last one to finish would drop the change of the other.
 */
static mutex_t *
dblocation_file_mutex (void)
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

static int
alter_dblocation (const char *dbname, const char *new_dbpath, char *_dbmt_error)
{
  int retval = ERR_NO_ERROR;
  FILE *dblocation_info, *tmpfile;
  char dblocation_info_path[PATH_MAX];
  char tmpfile_path[PATH_MAX];
  char *strbuf;
  int buf_len, get_len;
  int db_existant = 0;
  char *tok[4];

  snprintf (dblocation_info_path, PATH_MAX - 1, "%s/%s",
	    sco.szCubrid_databases, CUBRID_DATABASE_TXT);
  gen_tempfile_path (tmpfile_path, sco.dbmt_tmp_dir, "DBMT_util_dblocation", TS_ALTER_DB_LOC, PATH_MAX);

  /* held from the read of databases.txt until it is replaced */
  mutex_lock (*dblocation_file_mutex ());

  dblocation_info = fopen (dblocation_info_path, "r");
  tmpfile = fopen (tmpfile_path, "w");
  if (dblocation_info == NULL || tmpfile == NULL)
    {
      if (dblocation_info != NULL)
	{
	  fclose (dblocation_info);
	}
      if (tmpfile != NULL)
	{
	  fclose (tmpfile);
	  unlink (tmpfile_path);
	}
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s",
		dblocation_info == NULL ? dblocation_info_path : tmpfile_path);
      retval = ERR_FILE_OPEN_FAIL;
    }
  else
    {
      strbuf = NULL;
      buf_len = get_len = 0;
      while ((get_len =
		      ut_getline (&strbuf, &buf_len, dblocation_info)) != -1)
	{
	  ut_trim (strbuf);
	  if (strbuf[0] == '#')
	    {
	      fprintf (tmpfile, "%s\n", strbuf);
	      continue;
	    }

	  string_tokenize (strbuf, tok, 4);
	  if (uStringEqual (dbname, tok[0]))
	    {
	      db_existant = 1;
	      fprintf (tmpfile, "%s\t\t%s\t%s\t%s\n", tok[0], new_dbpath,
		       tok[2], new_dbpath);
	    }
	  else
	    {
	      fprintf (tmpfile, "%s\t\t%s\t%s\t%s\n", tok[0], tok[1],
		       tok[2], tok[3]);
	    }
	  FREE_MEM (strbuf);
	  buf_len = 0;
	}

      if (strbuf != NULL)
	{
	  FREE_MEM (strbuf);
	}

      fclose (dblocation_info);

      /* a short write (e.g. a full disk) must not replace databases.txt */
      bool write_failed = (ferror (tmpfile) != 0);
      if (fclose (tmpfile) != 0)
	{
	  write_failed = true;
	}

      if (write_failed)
	{
	  unlink (tmpfile_path);
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "cannot write the new %s to %s",
		    CUBRID_DATABASE_TXT, tmpfile_path);
	  retval = ERR_WITH_MSG;
	}
      else if (!db_existant)
	{
	  /* nothing changed: leave databases.txt as it is */
	  unlink (tmpfile_path);
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", dbname);
	  retval = ERR_DB_NONEXISTANT;
	}
      else if (move_file (tmpfile_path, dblocation_info_path) != 0)
	{
	  /*
	   * keep tmpfile_path: across filesystems move_file () falls back to
	   * file_copy (), which truncates databases.txt first and removes it
	   * on a failed write, so the temp file may be the only complete copy
	   */
	  /* the precisions keep the message within DBMT_ERROR_MSG_SIZE (-Wformat-truncation) */
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "cannot replace %.2400s; the new content is kept in %.2400s",
		    dblocation_info_path, tmpfile_path);
	  retval = ERR_WITH_MSG;
	}
    }

  mutex_unlock (*dblocation_file_mutex ());

  return retval;
}

/*
 * check_folder_keyword () - check the keyword of getfolderswithkeyword
 *   return: FOLDER_KEYWORD_VALID if the keyword is a pattern of a folder
 *           name only, or the reason why it is not
 *   keyword(in): the "keyword" of the request, not NULL
 *
 * The keyword is joined to the search folder as the last component of the
 * search path, so it must not name anything outside the search folder:
 *   - a path separator ('/', '\\') or a drive or a stream (':')
 *   - the parent directory ("..")
 * It must also not contain the characters that Windows does not allow in a
 * file name ('<', '>', '"', '|' and the control characters). Windows treats
 * '<', '>' and '"' as wildcards in FindFirstFile (), while fnmatch () on
 * Linux treats them as plain characters, so they are refused on every
 * platform to keep the results the same. The wildcards '*' and '?' (and '['
 * of fnmatch ()) are allowed.
 */
static FOLDER_KEYWORD_CHECK
check_folder_keyword (const char *keyword)
{
  size_t len;
  const char *p;

  len = strnlen (keyword, FOLDER_KEYWORD_MAX_LEN + 1);
  if (len == 0)
    {
      return FOLDER_KEYWORD_EMPTY;
    }
  if (len > FOLDER_KEYWORD_MAX_LEN)
    {
      return FOLDER_KEYWORD_TOO_LONG;
    }

  for (p = keyword; *p != '\0'; p++)
    {
      unsigned char c = (unsigned char) *p;

      if (c == '/' || c == '\\' || c == ':')
	{
	  return FOLDER_KEYWORD_PATH_CHAR;
	}
      if (c == '<' || c == '>' || c == '"' || c == '|' || c < 0x20)
	{
	  return FOLDER_KEYWORD_INVALID_CHAR;
	}
    }

  if (strstr (keyword, "..") != NULL)
    {
      return FOLDER_KEYWORD_PARENT_DIR;
    }

  return FOLDER_KEYWORD_VALID;
}

/*
 * format_folder_keyword_error () - write the error message of a keyword that
 *                                  check_folder_keyword () refused
 *   return: none
 *   result(in): the result of check_folder_keyword (), not FOLDER_KEYWORD_VALID
 *   _dbmt_error(out): the error message, DBMT_ERROR_MSG_SIZE bytes
 *
 * The keyword itself is not written, as it can be long or hold control
 * characters.
 */
static void
format_folder_keyword_error (FOLDER_KEYWORD_CHECK result, char *_dbmt_error)
{
  switch (result)
    {
    case FOLDER_KEYWORD_EMPTY:
      strcpy_limit (_dbmt_error, "keyword is empty.", DBMT_ERROR_MSG_SIZE);
      break;
    case FOLDER_KEYWORD_TOO_LONG:
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "keyword is longer than %d bytes.",
		FOLDER_KEYWORD_MAX_LEN);
      break;
    case FOLDER_KEYWORD_PATH_CHAR:
      strcpy_limit (_dbmt_error, "keyword must not contain '/', '\\' or ':'.",
		    DBMT_ERROR_MSG_SIZE);
      break;
    case FOLDER_KEYWORD_PARENT_DIR:
      strcpy_limit (_dbmt_error, "keyword must not contain \"..\".", DBMT_ERROR_MSG_SIZE);
      break;
    case FOLDER_KEYWORD_INVALID_CHAR:
      strcpy_limit (_dbmt_error,
		    "keyword must not contain '<', '>', '\"', '|' or a control character.",
		    DBMT_ERROR_MSG_SIZE);
      break;
    default:
      strcpy_limit (_dbmt_error, "keyword is not valid.", DBMT_ERROR_MSG_SIZE);
      break;
    }
}

/*
 * add_folder_to_list () - add a folder name to the "folders" list of the
 *                         response
 *   return: none
 *   res(out): the response
 *   folder_name(in): the name of the folder
 *
 * Each folder is put in an "open"/"close" pair of its own. nv_to_json ()
 * appends every pair to the "folders" array of the JSON response, while
 * several "foldername" in one pair would overwrite each other and leave only
 * the last one. One folder gives "folders": [{"foldername": ...}], the same
 * as before.
 */
static void
add_folder_to_list (nvplist *res, const char *folder_name)
{
  nv_add_nvp (res, "open", "folders");
  nv_add_nvp (res, "foldername", folder_name);
  nv_add_nvp (res, "close", "folders");
}

/*
 * add_empty_folder_list () - add the "folders" list of no folder to the
 *                            response
 *   return: none
 *   res(out): the response
 *
 * An empty "open"/"close" pair, which nv_to_json () turns into
 * "folders": null, as before.
 */
static void
add_empty_folder_list (nvplist *res)
{
  nv_add_nvp (res, "open", "folders");
  nv_add_nvp (res, "close", "folders");
}

static int
_get_folders_with_keyword (char *search_folder_path, const char *keyword,
			   nvplist *res, char *_dbmt_error)
{
  int folder_count = 0;
#if defined(WINDOWS)
  WIN32_FIND_DATA data;
  char find_file[PATH_MAX];
  HANDLE handle;
  int found;
  int n;

  /*
   * snprintf () is _snprintf () on Windows, which returns -1 and leaves the
   * buffer without NUL when the result does not fit. Do not search with a
   * cut search path: it would be another pattern, or another folder.
   */
  n = snprintf (find_file, sizeof (find_file), "%s/%s", search_folder_path, keyword);
  if (n < 0 || (size_t) n >= sizeof (find_file))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE - 1,
		"The search path is longer than %d bytes.", PATH_MAX - 1);
      return ERR_WITH_MSG;
    }

  handle = FindFirstFile (find_file, &data);
  if (handle == INVALID_HANDLE_VALUE)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE - 1,
		"Folder with keyword: %s does not exist.", keyword);
      return ERR_WITH_MSG;
    }

  for (found = 1; found; found = FindNextFile (handle, &data))
    {
      if (strcmp (data.cFileName, ".") == 0
	  || strcmp (data.cFileName, "..") == 0)
	{
	  continue;
	}

      /* a folder can have other attributes too: read-only, hidden, ... */
      if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
	{
	  add_folder_to_list (res, data.cFileName);
	  folder_count++;
	}
    }                /* end of while and for */

  FindClose (handle);
#else
  struct dirent *dirp;
  struct stat statbuf;
  DIR *dp;

  dp = opendir (search_folder_path);
  if (dp == NULL)
    {
      strcpy_limit (_dbmt_error, "Could not open the search folder.",
		    DBMT_ERROR_MSG_SIZE);
      return ERR_WITH_MSG;
    }

  while ((dirp = readdir (dp)) != NULL)
    {
      char dir[PATH_MAX] = { 0 };

      snprintf (dir, sizeof (dir) - 1, "%s/%s", search_folder_path,
		dirp->d_name);
      stat (dir, &statbuf);

      if (strcmp (dirp->d_name, ".") == 0 || strcmp (dirp->d_name, "..") == 0)
	{
	  continue;
	}

      if (S_ISDIR (statbuf.st_mode) &&
	  (fnmatch (keyword, dirp->d_name, 0) == 0))
	{
	  add_folder_to_list (res, dirp->d_name);
	  folder_count++;
	}
    }                /* end of while and for */

  closedir (dp);
#endif

  if (folder_count == 0)
    {
      add_empty_folder_list (res);
    }

  return ERR_NO_ERROR;
}

static int
_update_nvplist_name (nvplist *ref, const char *name, const char *value)
{
  int i;
  char *name_buf;
  nvpair *nvp;

  if ((ref == NULL) || (name == NULL) || (value == NULL))
    {
      return -1;
    }

  for (i = 0; i < ref->nvplist_leng; i++)
    {
      if ((nvp = ref->nvpairs[i]) == NULL)
	{
	  return -1;
	}

      name_buf = dst_buffer (nvp->name);
      if (uStringEqual (name_buf, name))
	{
	  dst_reset (nvp->name);
	  dst_append (nvp->name, value, (int) strlen (value));
	}
    }

  return 0;
}

static int
read_shard_info_output (nvplist *res, char *stdout_file, char *stderr_file,
			char *_dbmt_error)
{
  int num_shard = 0, rtn = ERR_NO_ERROR;
  int len = 0;
  char str_buf[512];
  char scan_buf[21][64];
  char *num[2] = { NULL, NULL };
  FILE *fp;

  if (access (stderr_file, F_OK) == 0)
    {
      fp = fopen (stderr_file, "r");
      if (fp != NULL)
	{
	  while (fgets (str_buf, sizeof (str_buf), fp) != NULL)
	    {
	      ut_trim (str_buf);
	      if (strncmp (str_buf, "++", 2) == 0)
		{
		  continue;
		}
	      len += (int) strlen (str_buf);
	      if (len < (DBMT_ERROR_MSG_SIZE - 1))
		{
		  strcpy (_dbmt_error, str_buf);
		  _dbmt_error += len;
		}
	      else
		{
		  strcpy_limit (_dbmt_error, str_buf, DBMT_ERROR_MSG_SIZE);
		  strcpy_limit (_dbmt_error + DBMT_ERROR_MSG_SIZE - 4, "...", 4);
		  break;
		}
	    }
	  fclose (fp);
	  if (len != 0)
	    {
	      return ERR_WITH_MSG;
	    }
	}
    }


  fp = fopen (stdout_file, "r");
  if (fp == NULL)
    {
      strcpy (_dbmt_error, stdout_file);
      return ERR_FILE_OPEN_FAIL;
    }

  while (fgets (str_buf, sizeof (str_buf), fp))
    {
      if (strstr (str_buf, "++") != NULL)
	{
	  strcpy (_dbmt_error, str_buf);
	  rtn = ERR_WITH_MSG;
	  break;
	}

      if (strstr (str_buf, "*") == NULL)
	{
	  continue;
	}

      /* *  NAME PID  PSIZE  PORT  Active-P  Active-C      REQ  TPS  QPS  K-QPS (H-KEY   H-ID H-ALL) NK-QPS    LONG-T    LONG-Q  ERR-Q  CANCELED  ACCESS_MODE  SQL_LOG */
      if (sscanf (str_buf,
		  "%63s %63s %63s %63s %63s %63s %63s %63s %63s %63s %63s %63s %63s %63s %63s %63s %63s %63s %63s %63s %63s ",
		  scan_buf[0], scan_buf[1], scan_buf[2], scan_buf[3],
		  scan_buf[4], scan_buf[5], scan_buf[6], scan_buf[7],
		  scan_buf[8], scan_buf[9], scan_buf[10], scan_buf[11],
		  scan_buf[12], scan_buf[13], scan_buf[14], scan_buf[15],
		  scan_buf[16], scan_buf[17], scan_buf[18], scan_buf[19],
		  scan_buf[20]) < 21)
	{
	  continue;
	}

      num_shard++;
      nv_add_nvp (res, "open", "shard");
      nv_add_nvp (res, "name", scan_buf[1]);
      nv_add_nvp (res, "pid", scan_buf[2]);
      nv_add_nvp (res, "psize", scan_buf[3]);
      nv_add_nvp (res, "port", scan_buf[4]);
      nv_add_nvp (res, "active-p", scan_buf[5]);
      nv_add_nvp (res, "active-c", scan_buf[6]);
      nv_add_nvp (res, "req", scan_buf[7]);

      nv_add_nvp (res, "tps", scan_buf[8]);
      nv_add_nvp (res, "qps", scan_buf[9]);
      nv_add_nvp (res, "k-qps", scan_buf[10]);
      nv_add_nvp (res, "h-key", scan_buf[11]);
      nv_add_nvp (res, "h-id", scan_buf[12]);
      nv_add_nvp (res, "h-all", scan_buf[13]);
      nv_add_nvp (res, "nk-qps", scan_buf[14]);

      string_tokenize2 (scan_buf[15], num, 2, '/');
      nv_add_nvp (res, "long_tran", num[0]);
      nv_add_nvp (res, "long_tran_time", num[1]);

      string_tokenize2 (scan_buf[16], num, 2, '/');
      nv_add_nvp (res, "long_query", num[0]);
      nv_add_nvp (res, "long_query_time", num[1]);

      nv_add_nvp (res, "error_query", scan_buf[17]);
      nv_add_nvp (res, "canceled", scan_buf[18]);
      nv_add_nvp (res, "access_mode", scan_buf[19]);
      nv_add_nvp (res, "sqll", scan_buf[20]);
      nv_add_nvp (res, "state", "ON");
      nv_add_nvp (res, "close", "shard");
    }
  fclose (fp);
  return rtn;
}

int
ts_get_shard_info (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char stdout_log_file[512];
  char stderr_log_file[512];
  int pid, argc = 0;
  int ret_val;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[6];

  gen_tempfile_path (stdout_log_file, sco.dbmt_tmp_dir, "cmshardinfo", TS_GET_SHARD_INFO, PATH_MAX);
  gen_tempfile_path (stderr_log_file, sco.dbmt_tmp_dir, "cmshardinfo2", TS_GET_SHARD_INFO, PATH_MAX);

  cmd_name[0] = '\0';
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (cmd_name, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, UTIL_CUBRID);
#else
  sprintf (cmd_name, "%s/%s", CUBRID_BINDIR, UTIL_CUBRID);
#endif

  argv[argc++] = cmd_name;
  argv[argc++] = PRINT_CMD_SHARD;
  argv[argc++] = PRINT_CMD_STATUS;
  argv[argc++] = "-b";
  argv[argc++] = "-f";
  argv[argc++] = NULL;

  pid = run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, NULL);    /* start shard */

  if (pid < 0)
    {
      if (_dbmt_error)
	{
	  sprintf (_dbmt_error, "system error : %s shard status", cmd_name);
	}
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return ERR_WITH_MSG;
    }

  ret_val =
	  read_shard_info_output (res, stdout_log_file, stderr_log_file,
				  _dbmt_error);
  unlink (stdout_log_file);
  unlink (stderr_log_file);

  return ret_val;
}


static int
read_shard_status_output (nvplist *res, char *stdout_file, char *stderr_file,
			  char *_dbmt_error)
{
  int rtn = ERR_NO_ERROR;
  int len = 0;
  char str_buf[512];
  char scan_buf[8][64];
  FILE *fp;

  if (access (stderr_file, F_OK) == 0)
    {
      fp = fopen (stderr_file, "r");
      if (fp != NULL)
	{
	  while (fgets (str_buf, sizeof (str_buf), fp) != NULL)
	    {
	      ut_trim (str_buf);
	      if (strncmp (str_buf, "++", 2) == 0)
		{
		  continue;
		}
	      len += (int) strlen (str_buf);
	      if (len < (DBMT_ERROR_MSG_SIZE - 1))
		{
		  strcpy (_dbmt_error, str_buf);
		  _dbmt_error += len;
		}
	      else
		{
		  strcpy_limit (_dbmt_error, str_buf, DBMT_ERROR_MSG_SIZE);
		  strcpy_limit (_dbmt_error + DBMT_ERROR_MSG_SIZE - 4, "...", 4);
		  break;
		}
	    }
	  fclose (fp);
	  if (len != 0)
	    {
	      return ERR_WITH_MSG;
	    }
	}
    }


  fp = fopen (stdout_file, "r");
  if (fp == NULL)
    {
      strcpy (_dbmt_error, stdout_file);
      return ERR_FILE_OPEN_FAIL;
    }

  while (fgets (str_buf, sizeof (str_buf), fp))
    {
      if (strstr (str_buf, "++") != NULL)
	{
	  strcpy (_dbmt_error, str_buf);
	  rtn = ERR_WITH_MSG;
	  break;
	}

      if (strstr (str_buf, "PROXY_ID") == NULL)
	{
	  continue;
	}

      /*ingore ------------ */
      fgets (str_buf, sizeof (str_buf), fp);
      while (fgets (str_buf, sizeof (str_buf), fp))
	{
	  /* PROXY_ID SHARD_ID   CAS_ID   PID   QPS   LQS PSIZE STATUS  */
	  if (sscanf (str_buf, "%63s %63s %63s %63s %63s %63s %63s %63s",
		      scan_buf[0], scan_buf[1], scan_buf[2], scan_buf[3],
		      scan_buf[4], scan_buf[5], scan_buf[6], scan_buf[7]) < 8)
	    {
	      continue;
	    }

	  nv_add_nvp (res, "open", "shard");
	  nv_add_nvp (res, "proxy_id", scan_buf[0]);
	  nv_add_nvp (res, "shard_id", scan_buf[1]);
	  nv_add_nvp (res, "cas_id", scan_buf[2]);
	  nv_add_nvp (res, "pid", scan_buf[3]);
	  nv_add_nvp (res, "qps", scan_buf[4]);
	  nv_add_nvp (res, "lqs", scan_buf[5]);
	  nv_add_nvp (res, "psize", scan_buf[6]);
	  nv_add_nvp (res, "status", scan_buf[7]);
	  nv_add_nvp (res, "close", "shard");
	}
    }
  fclose (fp);
  return rtn;
}


int
ts_get_shard_status (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char stdout_log_file[512];
  char stderr_log_file[512];
  int pid, argc = 0;
  int ret_val;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[6];
  char *sname;

  if ((sname = nv_get_val (req, "shardname")) == NULL)
    {
      strcpy (_dbmt_error, "shard name");
      return ERR_PARAM_MISSING;
    }

  gen_tempfile_path (stdout_log_file, sco.dbmt_tmp_dir, "cmshardstatus", TS_GET_SHARD_STATUS, PATH_MAX);
  gen_tempfile_path (stderr_log_file, sco.dbmt_tmp_dir, "cmshardstatus2", TS_GET_SHARD_STATUS, PATH_MAX);

  cmd_name[0] = '\0';
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (cmd_name, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, UTIL_CUBRID);
#else
  sprintf (cmd_name, "%s/%s", CUBRID_BINDIR, UTIL_CUBRID);
#endif

  argv[argc++] = cmd_name;
  argv[argc++] = PRINT_CMD_SHARD;
  argv[argc++] = PRINT_CMD_STATUS;
  argv[argc++] = sname;
  argv[argc++] = NULL;

  pid = run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, NULL);    /* start shard */

  if (pid < 0)
    {
      if (_dbmt_error)
	{
	  sprintf (_dbmt_error, "system error : %s shard status %s", cmd_name, sname);
	}
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return ERR_WITH_MSG;
    }

  nv_add_nvp (res, "name", sname);
  ret_val =
	  read_shard_status_output (res, stdout_log_file, stderr_log_file, _dbmt_error);
  unlink (stdout_log_file);
  unlink (stderr_log_file);

  return ret_val;
}


static int
read_start_shard_output (char *stdout_file, char *stderr_file,
			 char *_dbmt_error)
{
  FILE *fp, *fp2;
  char buf[1024];
  char *strp;
  int retval = 0;

  if (access (stdout_file, F_OK) == 0)
    {
      fp = fopen (stdout_file, "r");
      if (fp != NULL)
	{
	  while (fgets (buf, sizeof (buf), fp) != NULL)
	    {
	      ut_trim (buf);
	      if (strncmp (buf, "@", 1) == 0)
		{
		  continue;
		}
	      if (strncmp (buf, "++", 2) == 0)
		{
		  if ((strp = strchr (buf, ':')) && strstr (strp, "fail"))
		    {
		      retval = -1;
		      break;
		    }
		}
	      strcpy (_dbmt_error, buf);
	      if (strstr (buf, "Cannot"))
		{
		  retval = -1;
		  break;
		}
	    }
	  fclose (fp);
	}
    }

  if (access (stderr_file, F_OK) == 0)
    {
      fp2 = fopen (stderr_file, "r");
      if (fp2 != NULL)
	{
	  int len = 0;
	  while (fgets (buf, sizeof (buf), fp2) != NULL)
	    {
	      ut_trim (buf);
	      if (strncmp (buf, "++", 2) == 0 || strncmp (buf, "@", 1) == 0)
		{
		  continue;
		}
	      len += (int) strlen (buf);
	      if (len < (DBMT_ERROR_MSG_SIZE - 1))
		{
		  strcpy (_dbmt_error, buf);
		  _dbmt_error += len;
		}
	      else
		{
		  strcpy_limit (_dbmt_error, buf, DBMT_ERROR_MSG_SIZE);
		  strcpy_limit (_dbmt_error + DBMT_ERROR_MSG_SIZE - 4, "...", 4);
		  break;
		}
	    }

	  if (len != 0 && retval != -1)
	    {
	      retval = 1;
	    }
	  fclose (fp2);
	}
    }

  return retval;
}


int
ts_shard_start (nvplist *req, nvplist *res, char *err_buf)
{
  char stdout_log_file[PATH_MAX];
  char stderr_log_file[PATH_MAX];
  int pid, argc = 0;
  int ret_val;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[5];
  char *sname = NULL;

  sname = nv_get_val (req, "shardname");

  gen_tempfile_path (stdout_log_file, sco.dbmt_tmp_dir, "cmshardstart_err", TS_SHARD_START, PATH_MAX);
  gen_tempfile_path (stderr_log_file, sco.dbmt_tmp_dir, "cmshardstart2_err", TS_SHARD_START, PATH_MAX);

  cmd_name[0] = '\0';
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (cmd_name, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, UTIL_CUBRID);
#else
  sprintf (cmd_name, "%s/%s", CUBRID_BINDIR, UTIL_CUBRID);
#endif

  argv[argc++] = cmd_name;
  argv[argc++] = PRINT_CMD_SHARD;
  if (sname == NULL)
    {
      argv[argc++] = PRINT_CMD_START;
    }
  else
    {
      argv[argc++] = PRINT_CMD_ON;
      argv[argc++] = sname;
    }

  argv[argc++] = NULL;

  pid = run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, NULL);    /* start shard */

  if (pid < 0)
    {
      if (err_buf)
	{
	  sprintf (err_buf, "system error : %s start shard", cmd_name);
	}
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return ERR_WITH_MSG;
    }

  ret_val =
	  read_start_shard_output (stdout_log_file, stderr_log_file, err_buf);
  unlink (stdout_log_file);
  unlink (stderr_log_file);

  if (ret_val != 0)
    {
      return ERR_WITH_MSG;
    }

  return ERR_NO_ERROR;
}


int
ts_shard_stop (nvplist *req, nvplist *res, char *err_buf)
{
  char stdout_log_file[PATH_MAX];
  char stderr_log_file[PATH_MAX];
  int pid, argc = 0;
  int ret_val;
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[5];
  char *sname = NULL;

  sname = nv_get_val (req, "shardname");

  gen_tempfile_path (stdout_log_file, sco.dbmt_tmp_dir, "cmshardstop_err", TS_SHARD_STOP, PATH_MAX);
  gen_tempfile_path (stderr_log_file, sco.dbmt_tmp_dir, "cmshardstop2_err", TS_SHARD_STOP, PATH_MAX);

  cmd_name[0] = '\0';
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (cmd_name, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, UTIL_CUBRID);
#else
  sprintf (cmd_name, "%s/%s", CUBRID_BINDIR, UTIL_CUBRID);
#endif

  argv[argc++] = cmd_name;
  argv[argc++] = PRINT_CMD_SHARD;
  if (sname == NULL)
    {
      argv[argc++] = PRINT_CMD_STOP;
    }
  else
    {
      argv[argc++] = PRINT_CMD_OFF;
      argv[argc++] = sname;
    }

  argv[argc++] = NULL;

  pid = run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, NULL);    /* start shard */

  if (pid < 0)
    {
      if (err_buf)
	{
	  sprintf (err_buf, "system error : %s stop shard", cmd_name);
	}
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return -1;
    }

  ret_val =
	  read_start_shard_output (stdout_log_file, stderr_log_file, err_buf);
  unlink (stdout_log_file);
  unlink (stderr_log_file);
  if (ret_val != 0)
    {
      return ERR_WITH_MSG;
    }

  return ERR_NO_ERROR;
}

static int
read_broker_changer_output (char *stdout_file, char *stderr_file,
			    char *_dbmt_error)
{
  FILE *fp;
  char buf[1024];
  int len = 0;

  strcpy (buf, "");

  if (access (stdout_file, F_OK) == 0)
    {
      fp = fopen (stdout_file, "r");
      if (fp != NULL)
	{
	  while (fgets (buf, sizeof (buf), fp) != NULL)
	    {
	      if (strncmp (buf, "OK", 2) == 0)
		{
		  fclose (fp);
		  return ERR_NO_ERROR;
		}
	      ut_trim (buf);
	      len += (int) strlen (buf);
	      if (len < DBMT_ERROR_MSG_SIZE - len - 1)
		{
		  strcpy (_dbmt_error, buf);
		  _dbmt_error += len;
		}
	      else
		{
		  strcpy_limit (_dbmt_error, buf, DBMT_ERROR_MSG_SIZE - len);
		  strcpy_limit (_dbmt_error + DBMT_ERROR_MSG_SIZE - len - 4,
				"...", 4);
		  break;
		}
	    }
	  fclose (fp);
	}
    }

  if (access (stderr_file, F_OK) == 0)
    {
      fp = fopen (stderr_file, "r");
      if (fp != NULL)
	{
	  while (fgets (buf, sizeof (buf), fp) != NULL)
	    {
	      ut_trim (buf);
	      len += (int) strlen (buf);
	      if (len < DBMT_ERROR_MSG_SIZE - len - 1)
		{
		  strcpy (_dbmt_error, buf);
		  _dbmt_error += len;
		}
	      else
		{
		  strcpy_limit (_dbmt_error, buf, DBMT_ERROR_MSG_SIZE - len);
		  strcpy_limit (_dbmt_error + DBMT_ERROR_MSG_SIZE - len - 4,
				"...", 4);
		  break;
		}
	    }

	  fclose (fp);
	}
    }

  return ERR_SYSTEM_CALL;
}

int
ts_broker_changer (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char stdout_log_file[PATH_MAX];
  char stderr_log_file[PATH_MAX];

  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[6];

  char *bname = NULL;
  char *casnum = NULL;
  char *confname = NULL;
  char *confvalue = NULL;

  int argc = 0;
  int pid;
  int ret_val;

  if ((bname = nv_get_val (req, "bname")) == NULL)
    {
      sprintf (_dbmt_error, "bname");
      return ERR_PARAM_MISSING;
    }

  // casnum is optional.
  casnum = nv_get_val (req, "casnum");

  if ((confname = nv_get_val (req, "confname")) == NULL)
    {
      sprintf (_dbmt_error, "confname");
      return ERR_PARAM_MISSING;
    }

  if ((confvalue = nv_get_val (req, "confvalue")) == NULL)
    {
      sprintf (_dbmt_error, "confvalue");
      return ERR_PARAM_MISSING;
    }

  gen_tempfile_path (stdout_log_file, sco.dbmt_tmp_dir, "cmbrokerchanger_out", TS_BROKER_CHANGER, PATH_MAX);
  gen_tempfile_path (stderr_log_file, sco.dbmt_tmp_dir, "cmbrokerchanger_err", TS_BROKER_CHANGER, PATH_MAX);

  cmd_name[0] = '\0';
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (cmd_name, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN,
	   UTIL_BROKER_CHANGER);
#else
  sprintf (cmd_name, "%s/%s", CUBRID_BINDIR, UTIL_BROKER_CHANGER);
#endif

  argv[argc++] = cmd_name;
  argv[argc++] = bname;

  // casnum is optional.
  if (casnum != NULL)
    {
      argv[argc++] = casnum;
    }
  argv[argc++] = confname;
  argv[argc++] = confvalue;
  argv[argc] = NULL;

  // run "broker_changer"
  pid = run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, NULL);

  if (pid < 0)
    {
      if (_dbmt_error)
	{
	  sprintf (_dbmt_error, "%s : system error, fork failed!", cmd_name);
	}
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return ERR_SYSTEM_CALL;
    }

  ret_val =
	  read_broker_changer_output (stdout_log_file, stderr_log_file,
				      _dbmt_error);

  unlink (stdout_log_file);
  unlink (stderr_log_file);

  return ret_val;

}

static int
read_ha_cmd_output (char *stdout_file, char *stderr_file, char *_dbmt_error)
{
  FILE *fp;
  char buf[1024];
  int len = 0;
  int len_tmp = 0;
  int ret_val = ERR_NO_ERROR;

  if (access (stderr_file, F_OK) == 0)
    {
      fp = fopen (stderr_file, "r");
      if (fp != NULL)
	{
	  while (fgets (buf, sizeof (buf), fp) != NULL)
	    {
	      ut_trim (buf);
	      len_tmp = (int) strlen (buf);

	      if (len_tmp < DBMT_ERROR_MSG_SIZE - len - 1)
		{
		  strcpy (_dbmt_error, buf);
		  _dbmt_error += len_tmp;
		  len += len_tmp;
		}
	      else
		{
		  strcpy_limit (_dbmt_error, buf, DBMT_ERROR_MSG_SIZE - len);
		  strcpy_limit (_dbmt_error + DBMT_ERROR_MSG_SIZE - len - 4,
				"...", 4);
		}

	      ret_val = ERR_SYSTEM_CALL;
	    }
	  fclose (fp);
	}
    }

  if (access (stdout_file, F_OK) == 0 && ret_val == ERR_NO_ERROR)
    {
      fp = fopen (stdout_file, "r");
      if (fp != NULL)
	{
	  while (fgets (buf, sizeof (buf), fp) != NULL)
	    {
	      ut_trim (buf);
	      len_tmp = (int) strlen (buf);

	      if (len_tmp < DBMT_ERROR_MSG_SIZE - len - 1)
		{
		  strcpy (_dbmt_error, buf);
		  _dbmt_error += len_tmp;
		  len += len_tmp;
		}
	      else
		{
		  strcpy_limit (_dbmt_error, buf, DBMT_ERROR_MSG_SIZE - len);
		  strcpy_limit (_dbmt_error + DBMT_ERROR_MSG_SIZE - len - 4,
				"...", 4);
		}
	    }
	  fclose (fp);
	}
    }

  return ret_val;
}

#define NUM_NODES 10

static int
handle_ha_status_output (nvplist *res, char *_dbmt_error)
{
  char *iter1 = NULL;
  char *iter2 = NULL;
  char *applydb_pos = NULL;
  char *copydb_pos = NULL;
  char *db_names[1000];
  char value[1024];
  int len_tmp;
  int num_dbs = 0;
  int i;
  int ret = ERR_NO_ERROR;
  static char node_index [NUM_NODES] = {'A', 'B', 'C', 'E', 'F', 'G', 'H', 'I', 'J', 'K'};

  // "current_node"
  iter1 = strstr (_dbmt_error, "current");
  if (iter1 == NULL)
    {
      return ERR_WITH_MSG;
    }

  iter2 = strstr (iter1, "state");
  if (iter2 == NULL)
    {
      return ERR_WITH_MSG;
    }

  len_tmp = (int) (iter2 - iter1 - 10);

  strncpy (value, iter1 + 8, len_tmp);
  value[len_tmp] = '\0';
  nv_add_nvp (res, "current_node", value);

  // "current_node_state"
  iter1 = strstr (iter2, ")");
  if (iter1 == NULL)
    {
      return ERR_WITH_MSG;
    }

  len_tmp = (int) (iter1 - iter2 - 6);
  strncpy (value, iter2 + 6, len_tmp);
  value[len_tmp] = '\0';
  nv_add_nvp (res, "current_node_state", value);

  for (i = 0; i < NUM_NODES; i++)
    {
      char buf[32];
      const char *buf_p = (const char *) buf;

      iter1 = strstr (iter1, "Node");
      if (iter1 == NULL)
	{
	  break;
	}

      iter2 = strstr (iter1, "(");
      if (iter2 == NULL)
	{
	  ret = ERR_WITH_MSG;
	  break;
	}

      len_tmp = (int) (iter2 - iter1 - 6);
      strncpy (value, iter1 + 5, len_tmp);
      value[len_tmp] = '\0';
      snprintf (buf, sizeof (buf), "node%c", node_index[i]);
      nv_add_nvp (res, buf_p, value);

      iter1 = strstr (iter2, "state");
      if (iter1 == NULL)
	{
	  ret = ERR_WITH_MSG;
	  break;
	}

      iter2 = strstr (iter1, ")");
      if (iter2 == NULL)
	{
	  ret = ERR_WITH_MSG;
	  break;
	}

      len_tmp = (int) (iter2 - iter1 - 6);
      strncpy (value, iter1 + 6, len_tmp);
      value[len_tmp] = '\0';
      snprintf (buf, sizeof (buf), "node%c_state", node_index[i]);
      nv_add_nvp (res, buf_p, value);
    }

  if (i < 2 || ret != ERR_NO_ERROR)
    {
      return ret;
    }

  // count dbs

  iter1 = strstr (iter2, "Applylogdb");
  if (iter1 == NULL)
    {
      return ERR_WITH_MSG;
    }

  while (iter1 != NULL)
    {
      char *iter3 = NULL;

      iter3 = strstr (iter1, "@");
      if (iter3 == NULL)
	{
	  return ERR_WITH_MSG;
	}

      strncpy (value, iter1 + 11, iter3 - iter1 - 11);
      value[iter3 - iter1 - 11] = '\0';

      db_names[num_dbs] = (char *) malloc (iter3 - iter1 - 10);
      strcpy (db_names[num_dbs], value);
      num_dbs++;

      iter1 = strstr (iter3, "Applylogdb");
    }

  applydb_pos = strstr (iter2, "Applylogdb");
  if (applydb_pos == NULL)
    {
      return ERR_WITH_MSG;
    }

  copydb_pos = strstr (iter2, "Copylogdb");
  if (copydb_pos == NULL)
    {
      return ERR_WITH_MSG;
    }

  i = 0;
  while (i < num_dbs)
    {
      // for each db, create an array to store "applylogdb" and "copylogdb"
      nv_add_nvp (res, "open", "ha_info");

      nv_add_nvp (res, "dbname", db_names[i]);

      if (applydb_pos != NULL)
	{
	  // "applylogdb"
	  iter1 = applydb_pos;
	  iter2 = strstr (iter1, "(");
	  if (iter2 == NULL)
	    {
	      return ERR_WITH_MSG;
	    }

	  len_tmp = (int) (iter2 - iter1 - 12);
	  strncpy (value, iter1 + 11, len_tmp);
	  value[len_tmp] = '\0';
	  nv_add_nvp (res, "applylogdb", value);

	  // "applylogdb_pid"
	  iter1 = strstr (iter2, "pid");
	  if (iter1 == NULL)
	    {
	      return ERR_WITH_MSG;
	    }

	  iter2 = strstr (iter1, "state");
	  if (iter2 == NULL)
	    {
	      return ERR_WITH_MSG;
	    }

	  len_tmp = (int) (iter2 - iter1 - 6);
	  strncpy (value, iter1 + 4, len_tmp);
	  value[len_tmp] = '\0';
	  nv_add_nvp (res, "applylogdb_pid", value);

	  // "applylogdb_state"
	  iter1 = strstr (iter2, ")");
	  if (iter1 == NULL)
	    {
	      return ERR_WITH_MSG;
	    }

	  len_tmp = (int) (iter1 - iter2 - 6);
	  strncpy (value, iter2 + 6, len_tmp);
	  value[len_tmp] = '\0';
	  nv_add_nvp (res, "applylogdb_state", value);

	  // for next loop
	  applydb_pos = strstr (iter1, "Applylogdb");
	}

      if (copydb_pos != NULL)
	{
	  // "copylogdb"
	  iter1 = copydb_pos;
	  iter2 = strstr (iter1, "(");
	  if (iter2 == NULL)
	    {
	      return ERR_WITH_MSG;
	    }

	  len_tmp = (int) (iter2 - iter1 - 11);
	  strncpy (value, iter1 + 10, len_tmp);
	  value[len_tmp] = '\0';
	  nv_add_nvp (res, "copylogdb", value);

	  // "copylogdb_pid"
	  iter1 = strstr (iter2, "pid");
	  if (iter1 == NULL)
	    {
	      return ERR_WITH_MSG;
	    }

	  iter2 = strstr (iter1, "state");
	  if (iter2 == NULL)
	    {
	      return ERR_WITH_MSG;
	    }

	  len_tmp = (int) (iter2 - iter1 - 6);
	  strncpy (value, iter1 + 4, len_tmp);
	  value[len_tmp] = '\0';
	  nv_add_nvp (res, "copylogdb_pid", value);

	  // "copylogdb_state"
	  iter1 = strstr (iter2, ")");
	  if (iter1 == NULL)
	    {
	      return ERR_WITH_MSG;
	    }

	  len_tmp = (int) (iter1 - iter2 - 6);
	  strncpy (value, iter2 + 6, len_tmp);
	  value[len_tmp] = '\0';
	  nv_add_nvp (res, "copylogdb_state", value);

	  // for next loop
	  copydb_pos = strstr (iter1, "Copylogdb");
	}

      // finish filling array
      nv_add_nvp (res, "close", "ha_info");

      // release the string after storing it to nvplist
      free (db_names[i]);

      i++;
    }

  return ERR_NO_ERROR;
}

int
ts_ha_start (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char stdout_log_file[512];
  char stderr_log_file[512];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[6];
  char *dbname = NULL;

  int argc = 0;
  int pid;
  int ret_val;

  // dbname is optional.
  dbname = nv_get_val (req, "dbname");

  gen_tempfile_path (stdout_log_file, sco.dbmt_tmp_dir, "cmhastart_out", TS_HA_START, PATH_MAX);
  gen_tempfile_path (stderr_log_file, sco.dbmt_tmp_dir, "cmhastart_err", TS_HA_START, PATH_MAX);

  cmd_name[0] = '\0';
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (cmd_name, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, UTIL_CUBRID);
#else
  sprintf (cmd_name, "%s/%s", CUBRID_BINDIR, UTIL_CUBRID);
#endif

  argv[argc++] = cmd_name;
  argv[argc++] = PRINT_CMD_HEARTBEAT;
  argv[argc++] = PRINT_CMD_START;

  // casnum is optional.
  if (dbname != NULL)
    {
      argv[argc++] = dbname;
    }
  argv[argc] = NULL;

  // run "cubrid heartbeat start [dbname]"
  pid = run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, NULL);

  if (pid < 0)
    {
      if (_dbmt_error)
	{
	  sprintf (_dbmt_error, "%s : system error, fork failed!", cmd_name);
	}
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return ERR_SYSTEM_CALL;
    }

  ret_val =
	  read_ha_cmd_output (stdout_log_file, stderr_log_file, _dbmt_error);

  unlink (stdout_log_file);
  unlink (stderr_log_file);

  return ret_val;
}

int
ts_ha_stop (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char stdout_log_file[PATH_MAX];
  char stderr_log_file[PATH_MAX];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[6];
  char *dbname = NULL;

  int argc = 0;
  int pid;
  int ret_val;


  // dbname is optional.
  dbname = nv_get_val (req, "dbname");

  gen_tempfile_path (stdout_log_file, sco.dbmt_tmp_dir, "cmhastop_out", TS_HA_STOP, PATH_MAX);
  gen_tempfile_path (stderr_log_file, sco.dbmt_tmp_dir, "cmhastop_err", TS_HA_STOP, PATH_MAX);

  cmd_name[0] = '\0';
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (cmd_name, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, UTIL_CUBRID);
#else
  sprintf (cmd_name, "%s/%s", CUBRID_BINDIR, UTIL_CUBRID);
#endif

  argv[argc++] = cmd_name;
  argv[argc++] = PRINT_CMD_HEARTBEAT;
  argv[argc++] = PRINT_CMD_STOP;

  // dbname is optional.
  if (dbname != NULL)
    {
      argv[argc++] = dbname;
    }
  argv[argc] = NULL;

  // run "cubrid heartbeat stop [dbname]"
  pid = run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, NULL);

  if (pid < 0)
    {
      if (_dbmt_error)
	{
	  sprintf (_dbmt_error, "%s : system error, fork failed!", cmd_name);
	}
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return ERR_SYSTEM_CALL;
    }

  ret_val =
	  read_ha_cmd_output (stdout_log_file, stderr_log_file, _dbmt_error);

  unlink (stdout_log_file);
  unlink (stderr_log_file);

  return ret_val;
}

int
ts_ha_status (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char stdout_log_file[PATH_MAX];
  char stderr_log_file[PATH_MAX];
  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[6];
  int argc = 0;
  int pid;
  int ret_val;


  gen_tempfile_path (stdout_log_file, sco.dbmt_tmp_dir, "cmhastatus_out", TS_HA_STATUS, PATH_MAX);
  gen_tempfile_path (stderr_log_file, sco.dbmt_tmp_dir, "cmhastatus_err", TS_HA_STATUS, PATH_MAX);

  cmd_name[0] = '\0';
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (cmd_name, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, UTIL_CUBRID);
#else
  sprintf (cmd_name, "%s/%s", CUBRID_BINDIR, UTIL_CUBRID);
#endif

  argv[argc++] = cmd_name;
  argv[argc++] = PRINT_CMD_HEARTBEAT;
  argv[argc++] = PRINT_CMD_STATUS;
  argv[argc] = NULL;

  // run "cubrid heartbeat status"
  pid = run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, NULL);

  if (pid < 0)
    {
      if (_dbmt_error)
	{
	  sprintf (_dbmt_error, "%s : system error, fork failed!", cmd_name);
	}
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return ERR_SYSTEM_CALL;
    }

  if ((ret_val =
	       read_ha_cmd_output (stdout_log_file, stderr_log_file,
				   _dbmt_error)) != ERR_NO_ERROR)
    {

      unlink (stdout_log_file);
      unlink (stderr_log_file);

      return ret_val;
    }

  unlink (stdout_log_file);
  unlink (stderr_log_file);

  // handle the response
  if ((ret_val = handle_ha_status_output (res, _dbmt_error)) != ERR_NO_ERROR)
    {
      return ret_val;
    }

  return ret_val;
}

int
ts_ha_reload (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char stdout_log_file[PATH_MAX];
  char stderr_log_file[PATH_MAX];

  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[6];

  int argc = 0;
  int pid;
  int ret_val;


  gen_tempfile_path (stdout_log_file, sco.dbmt_tmp_dir, "cmhareload_out", TS_HA_RELOAD, PATH_MAX);
  gen_tempfile_path (stderr_log_file, sco.dbmt_tmp_dir, "cmhareload_err", TS_HA_RELOAD, PATH_MAX);

  cmd_name[0] = '\0';
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (cmd_name, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, UTIL_CUBRID);
#else
  sprintf (cmd_name, "%s/%s", CUBRID_BINDIR, UTIL_CUBRID);
#endif

  argv[argc++] = cmd_name;
  argv[argc++] = PRINT_CMD_HEARTBEAT;
  argv[argc++] = PRINT_CMD_RELOAD;
  argv[argc] = NULL;

  // run "cubrid heartbeat reload"
  pid = run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, NULL);

  if (pid < 0)
    {
      if (_dbmt_error)
	{
	  sprintf (_dbmt_error, "%s : system error, fork failed!", cmd_name);
	}
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return ERR_SYSTEM_CALL;
    }

  ret_val =
	  read_ha_cmd_output (stdout_log_file, stderr_log_file, _dbmt_error);

  unlink (stdout_log_file);
  unlink (stderr_log_file);

  return ret_val;

}

int
ts_ha_copylogdb (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char stdout_log_file[PATH_MAX];
  char stderr_log_file[PATH_MAX];

  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[7];

  char *dbname = NULL;
  char *on_off = NULL;
  char *peer_node = NULL;

  int argc = 0;
  int pid = -1;
  int ret_val = 0;
  int status = EXIT_SUCCESS;


  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      sprintf (_dbmt_error, "dbname");
      return ERR_PARAM_MISSING;
    }

  // on_off should be "start" or "stop".
  if ((on_off = nv_get_val (req, "on_off")) == NULL)
    {
      sprintf (_dbmt_error, "on_off");
      return ERR_PARAM_MISSING;
    }
  else if (strcmp (on_off, "start") && strcmp (on_off, "stop"))
    {
      return ERR_REQUEST_FORMAT;
    }

  if ((peer_node = nv_get_val (req, "peer_node")) == NULL)
    {
      sprintf (_dbmt_error, "peer_node");
      return ERR_PARAM_MISSING;
    }

  gen_tempfile_path (stdout_log_file, sco.dbmt_tmp_dir, "cmhacopylogdb_out", TS_HA_COPYLOGDB, PATH_MAX);
  gen_tempfile_path (stderr_log_file, sco.dbmt_tmp_dir, "cmhacopylogdb_err", TS_HA_COPYLOGDB, PATH_MAX);

  cmd_name[0] = '\0';
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (cmd_name, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, UTIL_CUBRID);
#else
  sprintf (cmd_name, "%s/%s", CUBRID_BINDIR, UTIL_CUBRID);
#endif

  argv[argc++] = cmd_name;
  argv[argc++] = PRINT_CMD_HEARTBEAT;
  argv[argc++] = UTIL_OPTION_COPYLOGDB;
  argv[argc++] = on_off;
  argv[argc++] = dbname;
  argv[argc++] = peer_node;
  argv[argc] = NULL;

  // run "cubrid heartbeat copylogdb <start|stop> dbname peer_node"
#if defined (WINDOWS)
  pid = run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, NULL);
#else
  pid = run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, &status);
#endif

  if (pid < 0)
    {
      if (_dbmt_error)
	{
	  sprintf (_dbmt_error, "%s : system error, fork failed!", cmd_name);
	}
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return ERR_SYSTEM_CALL;
    }

  //ret_val = read_broker_changer_output(stdout_log_file, stderr_log_file, _dbmt_error);

  unlink (stdout_log_file);
  unlink (stderr_log_file);

  if (status != EXIT_SUCCESS)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "heartbeat command failed.");
      ret_val = ERR_WITH_MSG;
    }

  return ret_val;

}

int
ts_ha_applylogdb (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char stdout_log_file[PATH_MAX];
  char stderr_log_file[PATH_MAX];

  char cmd_name[CUBRID_CMD_NAME_LEN];
  const char *argv[7];

  char *dbname = NULL;
  char *on_off = NULL;
  char *peer_node = NULL;

  int argc = 0;
  int pid = -1;
  int ret_val = 0;
  int status = EXIT_SUCCESS;


  if ((dbname = nv_get_val (req, "dbname")) == NULL)
    {
      sprintf (_dbmt_error, "dbname");
      return ERR_PARAM_MISSING;
    }

  // on_off should be "start" or "stop".
  if ((on_off = nv_get_val (req, "on_off")) == NULL)
    {
      sprintf (_dbmt_error, "on_off");
      return ERR_PARAM_MISSING;
    }
  else if (strcmp (on_off, "start") && strcmp (on_off, "stop"))
    {
      return ERR_REQUEST_FORMAT;
    }

  if ((peer_node = nv_get_val (req, "peer_node")) == NULL)
    {
      sprintf (_dbmt_error, "peer_node");
      return ERR_PARAM_MISSING;
    }

  gen_tempfile_path (stdout_log_file, sco.dbmt_tmp_dir, "cmhacopylogdb_out", TS_HA_COPYLOGDB, PATH_MAX);
  gen_tempfile_path (stderr_log_file, sco.dbmt_tmp_dir, "cmhacopylogdb_err", TS_HA_COPYLOGDB, PATH_MAX);

  cmd_name[0] = '\0';
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (cmd_name, "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, UTIL_CUBRID);
#else
  sprintf (cmd_name, "%s/%s", CUBRID_BINDIR, UTIL_CUBRID);
#endif

  argv[argc++] = cmd_name;
  argv[argc++] = PRINT_CMD_HEARTBEAT;
  argv[argc++] = UTIL_OPTION_APPLYLOGDB;
  argv[argc++] = on_off;
  argv[argc++] = dbname;
  argv[argc++] = peer_node;
  argv[argc] = NULL;

  // run "cubrid heartbeat applylogdb <start|stop> dbname peer_node"
#if defined (WINDOWS)
  pid = run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, NULL);
#else
  pid = run_child_env (argv, RUN_FOREGROUND, NULL, stdout_log_file, stderr_log_file, &status);
#endif

  if (pid < 0)
    {
      if (_dbmt_error)
	{
	  sprintf (_dbmt_error, "%s : system error, fork failed!", cmd_name);
	}
      unlink (stdout_log_file);
      unlink (stderr_log_file);
      return ERR_SYSTEM_CALL;
    }

  //ret_val = read_broker_changer_output(stdout_log_file, stderr_log_file, _dbmt_error);

  unlink (stdout_log_file);
  unlink (stderr_log_file);

  if (status != EXIT_SUCCESS)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "applylogdb failed.");
      ret_val = ERR_WITH_MSG;
    }

  return ret_val;

}

/*static int _get_update_url(char *url)
{
    char cm_conf_file[PATH_MAX];
    char line_buf[MAX_JOB_CONFIG_FILE_LINE_LENGTH];

    char *iter = NULL;

    FILE *fin;

#if !defined (DO_NOT_USE_CUBRIDENV)
    snprintf (cm_conf_file, PATH_MAX - 1, "%s/conf/%s", sco.szCubrid, CUBRID_DBMT_CONF);
#else
    snprintf (cm_conf_file, PATH_MAX - 1, "%s/%s", CUBRID_CONFDIR, CUBRID_DBMT_CONF);
#endif

    fin = fopen(cm_conf_file, "r");
    if (fin == NULL)
    {
        return ERR_FILE_OPEN_FAIL;
    }

    while (fgets(&line_buf, MAX_JOB_CONFIG_FILE_LINE_LENGTH, fin) != NULL)
    {
       iter = strstr(line_buf, "patch_url");
       if( iter == NULL)
       {
           continue;
       }

       iter = strstr(line_buf, "=");
       strcpy (url, iter+2);

       break;
    }

    fclose(fin);

    return ERR_NO_ERROR;
}*/

static char *
_get_format_time ()
{
  char *buff = (char *) malloc (sizeof (char) * LINE_MAX);
  time_t lt;
  struct tm ltm = {};
  struct tm *t;

  if (buff == NULL)
    {
      return NULL;
    }

  buff[0] = '\0';

  time (&lt);
  t = LOCALTIME_R (&lt, &ltm);

  if (t)
    {
      strftime (buff, LINE_MAX, "%Y%m%d %H:%M:%S", t);
    }

  return buff;
}

static void
_write_auto_update_log (char *line_buf, int is_success)
{
  char *log_time;
  const char *log_time_str;

  char log_path[PATH_MAX];

  FILE *fin = NULL;

  sprintf (log_path, "%s/log/manager/cms.update.log", sco.szCubrid);

  fin = fopen (log_path, "a");
  if (fin == NULL)
    {
      return;
    }

  log_time = _get_format_time ();
  log_time_str = (log_time != NULL) ? log_time : "unknown";

  if (is_success)
    {
      fprintf (fin, "[%s] %s, update to %s.\n", log_time_str, line_buf,
	       sco.szCMSVersion);
    }
  else
    {
      fprintf (fin, "[%s] CMS update error: %s\n", log_time_str, line_buf);
    }

  free (log_time);
  fclose (fin);

}

int
ts_is_update_success (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char err_log[PATH_MAX];
  char output_log[PATH_MAX];
  char line_buf[LINE_MAX];

  FILE *fin = NULL;

  sprintf (err_log, "%s/cms_auto_update.err", sco.dbmt_tmp_dir);
  sprintf (output_log, "%s/cms_auto_update.log", sco.dbmt_tmp_dir);

  fin = fopen (output_log, "r");
  if (fin == NULL)
    {
      sprintf (_dbmt_error, "%s", output_log);
      return ERR_FILE_OPEN_FAIL;
    }

  while (fgets (line_buf, LINE_MAX, fin) != NULL)
    {
      if (strstr (line_buf, "CUBRID Manager Server is updated.") != NULL)
	{
	  nv_add_nvp (res, "autoupdate_success", "success");

	  _write_auto_update_log (line_buf, TRUE);
	  fclose (fin);
	  return ERR_NO_ERROR;
	}

    }
  fclose (fin);

  nv_add_nvp (res, "autoupdate_result", "failure");

  fin = fopen (err_log, "r");
  if (fin == NULL)
    {
      sprintf (_dbmt_error, "%s", err_log);
      return ERR_FILE_OPEN_FAIL;
    }

  while (fgets (line_buf, LINE_MAX, fin) != NULL)
    {
      _write_auto_update_log (line_buf, FALSE);
    }
  fclose (fin);


  return ERR_NO_ERROR;
}

int
ts_auto_update (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *patch_name = NULL;

  char path[PATH_MAX];
  char shell_name[PATH_MAX];
  char err_log[PATH_MAX];
  char output_log[PATH_MAX];
#ifndef WINDOWS
  char cmd[PATH_MAX];
#endif
  char *argv[2];

  int ret_val = 0;

#ifndef WINDOWS
  pid_t pid = 0;
#endif

  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "We do not support autoupdate anymore");
  return ERR_WITH_MSG;
}

int
ts_list_dir (nvplist *req, nvplist *res, char *_dbmt_error)
{
  char *nvp_path = NULL;
  char path[PATH_MAX];
  char full_path[2 * PATH_MAX];

  path[0] = 0;
  full_path[0] = 0;

  if (NULL == (nvp_path = nv_get_val (req, "path")))
    {
      strcpy (_dbmt_error, "missing path parameter");
      return ERR_PARAM_MISSING;
    }

  if (0 == strncmp (nvp_path, "../", strlen ("../")))
    {
      strcpy (_dbmt_error, "path parameter includes invalid dirctories!");
      return ERR_WITH_MSG;
    }
  if (NULL != strstr (nvp_path, "../"))
    {
      strcpy (_dbmt_error, "path parameter includes invalid dirctories!");
      return ERR_WITH_MSG;
    }
  if ('/' == nvp_path[strlen (nvp_path) - 3]
      && '.' == nvp_path[strlen (nvp_path) - 2]
      && '.' == nvp_path[strlen (nvp_path) - 1])
    {
      strcpy (_dbmt_error, "path parameter includes invalid dirctories!");
      return ERR_WITH_MSG;
    }

  snprintf (path, sizeof (path), "%s", nvp_path);
  if (path[strlen (path) - 1] != '/')
    {
      snprintf (path, sizeof (path), "%s/", nvp_path);
    }
  nv_add_nvp (res, "path", path);

#if !defined (DO_NOT_USE_CUBRIDENV)
  snprintf (full_path, sizeof (full_path), "%s/%s/", sco.szCubrid, path);
#else
  sprintf (full_path, "%s/%s/", CUBRID, path);
#endif

  if (!is_authorized_filename (full_path, FOR_READ, _dbmt_error))
    {
      return ERR_WITH_MSG;
    }

#if defined(WINDOWS)
  {
    HANDLE handle;
    WIN32_FIND_DATA ffd;
    char find_path[PATH_MAX];
    snprintf (find_path, PATH_MAX - 1, "%s/*", full_path);

    nv_add_nvp (res, "open", "dir");
    handle = FindFirstFile (find_path, &ffd);
    if (handle == INVALID_HANDLE_VALUE)
      {
	sprintf (_dbmt_error, "open directory %s failed!", path);
	return ERR_WITH_MSG;
      }
    while (FindNextFile (handle, &ffd))
      {
	if (ffd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN
	    || ffd.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM)
	  {
	    continue;
	  }
	else if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
	  {
	    if (0 != strcmp (ffd.cFileName, ".")
		&& 0 != strcmp (ffd.cFileName, ".."))
	      {
		nv_add_nvp (res, "group", ffd.cFileName);
	      }
	  }
      }
    FindClose (handle);
    nv_add_nvp (res, "close", "dir");

    nv_add_nvp (res, "open", "file");
    handle = FindFirstFile (find_path, &ffd);
    if (handle == INVALID_HANDLE_VALUE)
      {
	sprintf (_dbmt_error, "open directory %s failed!", path);
	return ERR_WITH_MSG;
      }
    while (FindNextFile (handle, &ffd))
      {
	if (ffd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN
	    || ffd.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM)
	  {
	    continue;
	  }
	else if (! (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
	  {
	    if (0 == strcmp (ffd.cFileName, "cm.pass")
		|| 0 == strcmp (ffd.cFileName, "cmdb.pass"))
	      {
		continue;
	      }
	    nv_add_nvp (res, "group", ffd.cFileName);
	  }
      }
    FindClose (handle);
    nv_add_nvp (res, "close", "file");
  }

#else
  {
    char name_temp[sizeof (full_path) + NAME_MAX + 1];
    DIR *dirptr = NULL;
    struct dirent *entry;

    nv_add_nvp (res, "open", "dir");
    if ((dirptr = opendir (full_path)) == NULL)
      {
	sprintf (_dbmt_error, "open directory %s failed!", path);
	return ERR_WITH_MSG;
      }
    else
      {
	while ((entry = readdir (dirptr)) != NULL)
	  {
	    struct stat stat_file;
	    if (entry->d_name[0] == '.')
	      {
		continue;
	      }
	    snprintf (name_temp, sizeof (name_temp), "%s%s", full_path, entry->d_name);

	    stat (name_temp, &stat_file);
	    if (S_ISDIR (stat_file.st_mode))
	      {
		nv_add_nvp (res, "group", entry->d_name);
	      }
	  }
      }
    closedir (dirptr);
    nv_add_nvp (res, "close", "dir");

    nv_add_nvp (res, "open", "file");
    if ((dirptr = opendir (full_path)) == NULL)
      {
	sprintf (_dbmt_error, "open directory %s failed!", path);
	return ERR_WITH_MSG;
      }
    else
      {
	while ((entry = readdir (dirptr)) != NULL)
	  {
	    struct stat stat_file;
	    if (entry->d_name[0] == '.')
	      {
		continue;
	      }
	    snprintf (name_temp, sizeof (name_temp), "%s%s", full_path, entry->d_name);

	    stat (name_temp, &stat_file);
	    if (! (S_ISDIR (stat_file.st_mode)))
	      {
		if (0 == strcmp (entry->d_name, "cm.pass")
		    || 0 == strcmp (entry->d_name, "cmdb.pass"))
		  {
		    continue;
		  }
		nv_add_nvp (res, "group", entry->d_name);
	      }
	  }
      }
    closedir (dirptr);
    nv_add_nvp (res, "close", "file");
  }
#endif

  return ERR_NO_ERROR;
}

int
ts_monitor_process (nvplist *req, nvplist *res, char *_dbmt_error)
{
  // processes need monitoring
  const char process_name[][PATH_MAX] = {"cub_master", 0};
  char exist[15];
  int i = 0;

#ifdef WINDOWS

  PROCESSENTRY32 pe32;
  HANDLE process_snap = 0;
  pe32.dwSize = sizeof (pe32);

  process_snap = CreateToolhelp32Snapshot (TH32CS_SNAPPROCESS, 0);
  if (process_snap == INVALID_HANDLE_VALUE)
    {
      strcpy (_dbmt_error, "create process snapshot failed!");
      return ERR_SYSTEM_CALL;
    }

  i = 0;
  while (process_name[i][0] != 0)
    {
      strcpy (exist, "don't exist");
      if (!Process32First (process_snap, &pe32))
	{
	  strcpy (_dbmt_error, "get process info failed!");
	  return ERR_SYSTEM_CALL;
	}

      do
	{
	  if (!strncmp
	      (process_name[i], pe32.szExeFile, strlen (process_name[i])))
	    {
	      strcpy (exist, "exist");
	      break;
	    }

	}
      while (Process32Next (process_snap, &pe32));

      nv_add_nvp (res, process_name[i], exist);
      i++;
    }

#else
  uid_t my_uid = geteuid ();

  DIR *proc_dir;
  struct dirent *entry;

  while (process_name[i][0] != 0)
    {
      std::string proc = process_name[i];

      snprintf (exist, sizeof (exist), "don't exist");
      if ((proc_dir = opendir ("/proc")) == nullptr)
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "cannot open /proc");
	  return ERR_WITH_MSG;
	}

      while ((entry = readdir (proc_dir)) != nullptr)
	{
	  std::string name (entry->d_name);

	  if (!is_pid_dir (name))
	    {
	      continue;
	    }

	  uid_t proc_uid;

	  if (!get_proc_uid (name, proc_uid) || proc_uid != my_uid)
	    {
	      continue;
	    }

	  std::string comm;

	  if (!get_proc_comm (name, comm))
	    {
	      continue;
	    }

	  if (comm == proc)
	    {
	      snprintf (exist, sizeof (exist), "exist");
	    }
	}

      closedir (proc_dir);
      nv_add_nvp (res, process_name[i], exist);
      i++;
    }
#endif

  return ERR_NO_ERROR;
}

#if !defined (NDEBUG)
/*
 * ts_generate_cert () - generatecert, debug builds only
 *
 *   Replacing the key pair from a remote request changes the identity of the
 *   server without the server administrator knowing, and the fingerprint
 *   clients pinned. Release builds do not offer it: the administrator
 *   regenerates on the server (stop, remove both files, start with
 *   ssl_cert_auto_generate=YES).
 */
int
ts_generate_cert (nvplist *req, nvplist *res, char *_dbmt_error)
{
  T_CM_SSL_CERT_OPTS opts;
  const char *requester;
  const char *client_ip;
  char *days;

  memset (&opts, 0, sizeof (opts));
  opts.country = nv_get_val (req, "cname");
  opts.state = nv_get_val (req, "stname");
  opts.locality = nv_get_val (req, "loname");
  opts.organization = nv_get_val (req, "orgname");
  opts.org_unit = nv_get_val (req, "orgutname");
  opts.common_name = nv_get_val (req, "comname");
  opts.email = nv_get_val (req, "email");

  days = nv_get_val (req, "days");
  if (days == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "days");
      return ERR_PARAM_MISSING;
    }
  /* as before: a value that is not a positive number means 365 days */
  opts.days = atoi (days);
  if (opts.days <= 0)
    {
      opts.days = 365;
    }
  opts.extra_san = sco.szSSLCertSan;

  /*
   * Same certificate as the one generated at startup, written to the
   * cm.conf paths. The files are replaced (no .bak); the running server keeps
   * the certificate it loaded, the new one is used after a restart.
   */
  if (cm_ssl_cert_generate (sco.szSSLCertificate, sco.szSSLKey, &opts, _dbmt_error, DBMT_ERROR_MSG_SIZE) != 0)
    {
      return ERR_WITH_MSG;
    }

  requester = nv_get_val (req, "_ID");
  client_ip = nv_get_val (req, "_CLIENTIP");
  LOG_WARN ("generatecert by %s from %s replaced the SSL key pair %s, %s. "
	    "cub_manager uses the new certificate after a restart; clients will see a new fingerprint.",
	    requester != NULL ? requester : "(unknown)", client_ip != NULL ? client_ip : "(unknown)",
	    sco.szSSLCertificate, sco.szSSLKey);

  return ERR_NO_ERROR;
}
#endif

/*
 * _statdumpd_mutex () - the lock guarding statdump_daemon (insertion,
 * lookup, and every field of every entry).
 */
static mutex_t *
_statdumpd_mutex (void)
{
  struct statdumpd_mutex_holder
  {
    mutex_t m;

    statdumpd_mutex_holder (void)
    {
      mutex_init (m);
    }
    ~statdumpd_mutex_holder (void)
    {
      /*
       * deliberately empty
       */
    }
  };
  static statdumpd_mutex_holder holder;

  return &holder.m;
}

#if defined (WINDOWS)
/*
 * _find_statdumpd_worker_pid () - find dispatcher_pid's first child (the
 * actual "cubrid statdump" worker
 */
static int
_find_statdumpd_worker_pid (int dispatcher_pid)
{
  int tries;

  for (tries = 0; tries < MAX_TRIES_FIND_CHILD_PID; tries++)
    {
      HANDLE snap = CreateToolhelp32Snapshot (TH32CS_SNAPPROCESS, 0);
      if (snap != INVALID_HANDLE_VALUE)
	{
	  PROCESSENTRY32 pe32;
	  pe32.dwSize = sizeof (pe32);
	  if (Process32First (snap, &pe32))
	    {
	      do
		{
		  if ((int) pe32.th32ParentProcessID == dispatcher_pid)
		    {
		      int child_pid = (int) pe32.th32ProcessID;
		      CloseHandle (snap);
		      return child_pid;
		    }
		}
	      while (Process32Next (snap, &pe32));
	    }
	  CloseHandle (snap);
	}
      Sleep (100);
    }

  return -1;
}

/*
 * _get_proc_start_time () - pid's process creation time, as a 64-bit
 *   FILETIME value, or -1 if pid doesn't exist
 */
static long long
_get_proc_start_time (int pid)
{
  HANDLE h;
  FILETIME creation, exit_time, kernel, user;
  long long start_time = -1;

  h = OpenProcess (PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD) pid);
  if (h == NULL)
    {
      return -1;
    }

  if (GetProcessTimes (h, &creation, &exit_time, &kernel, &user))
    {
      ULARGE_INTEGER uli;
      uli.LowPart = creation.dwLowDateTime;
      uli.HighPart = creation.dwHighDateTime;
      start_time = (long long) uli.QuadPart;
    }

  CloseHandle (h);
  return start_time;
}

/*
 * _statdump_pid_is_alive () - true if pid is still a live process AND
 *   (when expected_start_time is >= 0) is still the same process we
 *   recorded
 */
static int
_statdump_pid_is_alive (int pid, long long expected_start_time)
{
  HANDLE h;
  DWORD exit_code;
  int alive;

  if (pid <= 0)
    {
      return 0;
    }

  h = OpenProcess (PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD) pid);
  if (h == NULL)
    {
      return 0;    /* no such process */
    }

  if (expected_start_time >= 0)
    {
      FILETIME creation, exit_time, kernel, user;

      if (GetProcessTimes (h, &creation, &exit_time, &kernel, &user))
	{
	  ULARGE_INTEGER uli;
	  uli.LowPart = creation.dwLowDateTime;
	  uli.HighPart = creation.dwHighDateTime;
	  if ((long long) uli.QuadPart != expected_start_time)
	    {
	      /* a different process now occupies this pid number */
	      CloseHandle (h);
	      return 0;
	    }
	}
    }

  alive = (GetExitCodeProcess (h, &exit_code) && exit_code == STILL_ACTIVE);
  CloseHandle (h);
  return alive;
}

/*
 * _win_kill_process_tree () - terminate root_pid and every descendant of
 *   it (recursively), replacing "taskkill /T /F /PID <root_pid>"
 *
 *   returns 0 if every process found in the tree was terminated
 *          -1 if any of them could not be terminated.
 */
static int
_win_kill_process_tree (int root_pid)
{
  HANDLE snap;
  PROCESSENTRY32 pe32;
  vector <DWORD> pids;
  size_t i;
  int ret = 0;

  snap = CreateToolhelp32Snapshot (TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE)
    {
      return -1;
    }

  pe32.dwSize = sizeof (pe32);
  pids.push_back ((DWORD) root_pid);

  /*
   * one snapshot, scanned once per pid already found (BFS): pids grows
   * in place as descendants are discovered, so a pid appended by an
   * earlier iteration is itself scanned for its own children later in
   * this same loop.
   */
  for (i = 0; i < pids.size (); i++)
    {
      if (!Process32First (snap, &pe32))
	{
	  break;
	}
      do
	{
	  if (pe32.th32ParentProcessID == pids[i]
	      && find (pids.begin (), pids.end (), pe32.th32ProcessID) == pids.end ())
	    {
	      pids.push_back (pe32.th32ProcessID);
	    }
	}
      while (Process32Next (snap, &pe32));
    }

  CloseHandle (snap);

  /* terminate descendants before root_pid; harmless either order, but
   * avoids a brief window where a to-be-killed child looks re-parented */
  for (i = pids.size (); i > 0; i--)
    {
      HANDLE h = OpenProcess (PROCESS_TERMINATE, FALSE, pids[i - 1]);
      if (h == NULL)
	{
	  /* already gone (typical: ERROR_INVALID_PARAMETER) is fine; */
	  if (GetLastError () != ERROR_INVALID_PARAMETER)
	    {
	      ret = -1;
	    }
	  continue;
	}
      if (!TerminateProcess (h, 1))
	{
	  ret = -1;
	}
      CloseHandle (h);
    }

  return ret;
}
#else
static int
_read_first_child_pid_from_proc_children (int parent_pid)
{
  char path[PATH_MAX];
  FILE *fp;
  int child_pid = -1;

  snprintf (path, sizeof (path), "/proc/%d/task/%d/children", parent_pid, parent_pid);
  fp = fopen (path, "r");
  if (fp == NULL)
    {
      return -1;
    }
  if (fscanf (fp, "%d", &child_pid) != 1)
    {
      child_pid = -1;
    }
  fclose (fp);
  return child_pid;
}

/*
 * _find_first_child_pid_by_proc_scan ()
 * scan /proc/<pid>/stat for every numeric entry directly under /proc
 * and return the first one whose ppid field is parent_pid.
 */
static int
_find_first_child_pid_by_proc_scan (int parent_pid)
{
  DIR *dp;
  struct dirent *entry;
  int found_pid = -1;

  dp = opendir ("/proc");
  if (dp == NULL)
    {
      return -1;
    }

  while (found_pid < 0 && (entry = readdir (dp)) != NULL)
    {
      int candidate_pid;
      char path[PATH_MAX];
      char buf[SIZE_BUFFER_MAX];
      FILE *fp;

      if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
	{
	  continue;
	}
      candidate_pid = atoi (entry->d_name);
      if (candidate_pid <= 0)
	{
	  continue;
	}

      snprintf (path, sizeof (path), "/proc/%d/stat", candidate_pid);
      fp = fopen (path, "r");
      if (fp == NULL)
	{
	  continue;
	}

      if (fgets (buf, sizeof (buf), fp) != NULL)
	{
	  char *rparen = strrchr (buf, ')');
	  if (rparen != NULL)
	    {
	      int ppid = -1;

	      if (sscanf (rparen + 2, "%*c %d", &ppid) == 1 && ppid == parent_pid)
		{
		  found_pid = candidate_pid;
		}
	    }
	}
      fclose (fp);
    }

  closedir (dp);
  return found_pid;
}

/*
 * _find_child_pid () - parent_pid's first child pid, or -1 if it has
 * none right now.
 */
static int
_find_child_pid (int parent_pid)
{
  int child_pid = _read_first_child_pid_from_proc_children (parent_pid);

  if (child_pid <= 0)
    {
      child_pid = _find_first_child_pid_by_proc_scan (parent_pid);
    }
  return child_pid;
}

static int
_find_statdumpd_worker_pid (int dispatcher_pid)
{
  int tries;

  for (tries = 0; tries < MAX_TRIES_FIND_CHILD_PID; tries++)
    {
      int child_pid = _find_child_pid (dispatcher_pid);

      if (child_pid > 0)
	{
	  return child_pid;
	}
      usleep (100 * 1000);
    }

  return -1;
}

/*
 * _read_proc_stat_fields () - parse /proc/<pid>/stat and hand back its
 *   state character and/or starttime.
 *   returns 0 on success, -1 if the file doesn't exist or couldn't be
 *   parsed.
 *
 *   A thin wrapper over ut_get_proc_stat_fields () (cm_server_util.cpp):
 *   both fields now come from a single read of the file, rather than
 *   this function reading state itself and separately calling
 *   ut_get_proc_start_time () (which used to re-open the file for
 *   starttime).
 */
static int
_read_proc_stat_fields (int pid, char *state_out, long long *start_time_out)
{
  return ut_get_proc_stat_fields ((pid_t) pid, state_out, start_time_out);
}

/*
 * _get_proc_start_time () - pid's starttime
 */
static long long
_get_proc_start_time (int pid)
{
  long long start_time;

  if (_read_proc_stat_fields (pid, NULL, &start_time) != 0)
    {
      return -1;
    }
  return start_time;
}

/*
 * _statdump_pid_is_alive () - true if pid still exists as a live
 */
static int
_statdump_pid_is_alive (int pid, long long expected_start_time)
{
  char state = '\0';
  long long current_start_time = -1;

  if (pid <= 0)
    {
      return 0;
    }

  if (_read_proc_stat_fields (pid, &state, &current_start_time) == 0)
    {
      if (expected_start_time >= 0 && current_start_time != expected_start_time)
	{
	  /* a different process now occupies this pid number */
	  return 0;
	}
      return (state != 'Z');
    }

  /*
   * /proc/<pid>/stat unreadable
   */
  if (kill ((pid_t) pid, 0) == 0)
    {
      return 1;
    }
  return (errno == EPERM) ? 1 : 0;
}
#endif

/*
 * _reap_dead_statdump_entries () - drop any statdump_daemon entry whose
 * *worker* process has died out-of-band
 */
static void
_reap_dead_statdump_entries (void)
{
  map <string, T_STATDUMP_STAT>::iterator itor = statdump_daemon.begin ();

  while (itor != statdump_daemon.end ())
    {
      if (itor->second.status == STATD_RUNNING)
	{
	  bool have_worker = itor->second.worker_pid > 0;
	  int check_pid = have_worker ? itor->second.worker_pid : itor->second.pid;
	  long long check_start_time = have_worker
				       ? itor->second.worker_start_time
				       : itor->second.dispatcher_start_time;

	  if (!_statdump_pid_is_alive (check_pid, check_start_time))
	    {
	      map <string, T_STATDUMP_STAT>::iterator to_erase = itor;
	      ++itor;
	      statdump_daemon.erase (to_erase);
	      continue;
	    }
	}
      ++itor;
    }
}

/*
 * _is_valid_statdump_interval () - true if interval_str is an interval
 *   start_statdump takes: 1 to MAX_STATDUMP_INTERVAL_DIGITS digits only.
 *
 *   The same check decides whether a running statdump is restored after
 *   a cub_manager restart (its "-i" argument), so every statdump
 *   start_statdump runs can be restored. A value the engine would also
 *   take, such as " 5", is refused here for that reason.
 */
static bool
_is_valid_statdump_interval (const char *interval_str)
{
  size_t len = strlen (interval_str);

  return len > 0 && len <= MAX_STATDUMP_INTERVAL_DIGITS && strspn (interval_str, "0123456789") == len;
}

/*
 * _set_start_statdump_success () - fill the success response of
 *   start_statdump; the same keys are set whether the statdump was just
 *   launched or was already running.
 *
 *   note(in): kept as before for compatibility: the dbname for a new
 *             statdump, "already running" for an existing one
 *   dbname(in): the dbname without "@host" (the statdump_daemon key)
 *   pid(in): the worker pid, or the dispatcher pid if the worker was not
 *            found
 *   interval(in): the interval the statdump is running with, which may
 *                 differ from the requested one for an existing statdump
 *   launch(in): STATDUMP_LAUNCH_NEW or STATDUMP_LAUNCH_EXISTING
 */
static void
_set_start_statdump_success (nvplist *res, const char *note, const char *dbname, int pid, int interval,
			     const char *launch)
{
  nv_update_val (res, "note", note);
  nv_update_val (res, "status", "success");
  nv_add_nvp_int (res, "pid", pid);
  nv_add_nvp (res, "dbname", dbname);
  nv_add_nvp_int (res, "interval", interval);
  nv_add_nvp (res, "launch", launch);
}

/*
 * _set_start_statdump_failure () - fill the failure response of
 *   start_statdump with note as the reason
 */
static void
_set_start_statdump_failure (nvplist *res, const char *note)
{
  nv_update_val (res, "note", note);
  nv_update_val (res, "status", "failure");
}

int
ts_start_statdump (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int ret_val = ERR_NO_ERROR;
  char *db_name, *interval_str;
  int interval = 0;
  const char *argv[10];
  char path [512];
  int argc = 0;
  char note [20];
  char raw_dbname[DB_NAME_LEN];
  char dbname_at_hostname[MAXHOSTNAMELEN + DB_NAME_LEN];
  int ha_mode = 0;
  T_DB_SERVICE_MODE db_mode;

  db_name = nv_get_val (req, "dbname");

  interval_str = nv_get_val (req, "interval");
  if (!interval_str || !db_name)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "dbname or interval was not specified.");
      return ERR_WITH_MSG;
    }

  if (!_is_valid_statdump_interval (interval_str))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "invalid interval: \"%s\" (digits only)", interval_str);
      return ERR_WITH_MSG;
    }

  /*
   * accept both "dbname" and "dbname@host"; the db is always the local one.
   * raw_dbname is used for the status check and the statdump_daemon key so
   * that start and stop find the same entry whichever form they were given.
   */
  if (strip_host_from_dbname (raw_dbname, db_name, sizeof (raw_dbname)) < 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "invalid dbname: %s", db_name);
      return ERR_WITH_MSG;
    }

  db_mode = cms_database_mode (raw_dbname, &ha_mode);
  if (db_mode != DB_SERVICE_MODE_CS)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", raw_dbname);
      return ERR_DB_INACTIVE;
    }

  interval = atoi (interval_str);

  /*
   * statdump_daemon is only touched under mutex_scope: a std::bad_alloc from
   * the map (or from the string key) must not leave _statdumpd_mutex held,
   * since getserverstatus waits for it while holding cm_mutex.
   */
  bool too_many = false;
  bool found = false;
  T_STATDUMP_STAT existing = T_STATDUMP_STAT ();
  {
    mutex_scope lock (*_statdumpd_mutex ());

    _reap_dead_statdump_entries ();

    /*
     * look for this db's entry before checking MAX_STATDUMP_PROC, so that
     * a db that already has a statdump is answered as such even when the
     * map is full
     */
    map <string, T_STATDUMP_STAT>::iterator itor = statdump_daemon.find (raw_dbname);
    if (itor != statdump_daemon.end ())
      {
	found = true;
	existing = itor->second;
      }
    else if (statdump_daemon.size () >= MAX_STATDUMP_PROC)
      {
	too_many = true;
      }
    else
      {
	T_STATDUMP_STAT reserved;
	reserved.status = STATD_STARTING;
	reserved.pid = -1;
	reserved.interval = interval;
	reserved.started = 0;
	reserved.worker_pid = -1;
	reserved.dispatcher_start_time = -1;
	reserved.worker_start_time = -1;
	statdump_daemon.insert (make_pair (string (raw_dbname), reserved));
      }
  }

  if (found)
    {
      if (existing.status == STATD_STARTING)
	{
	  /* another start_statdump of this db has not finished yet */
	  _set_start_statdump_failure (res, "statdump is starting");
	  return -1;
	}
      if (existing.status == STATD_STOPPING)
	{
	  /* a stop_statdump of this db is killing it right now */
	  _set_start_statdump_failure (res, "statdump is stopping");
	  return -1;
	}

      _set_start_statdump_success (res, "already running", raw_dbname,
				   (existing.worker_pid > 0) ? existing.worker_pid : existing.pid,
				   existing.interval, STATDUMP_LAUNCH_EXISTING);
      return 0;
    }

  if (too_many)
    {
      _set_start_statdump_failure (res, "too many concurrent statdump processes");
      return -1;
    }

  cubrid_cmd_name (path);

  argv[argc++] = path;
  argv[argc++] = "statdump";
  argv[argc++] = "-i";
  argv[argc++] = interval_str;
  /* HA multihost db needs "dbname@host" to be accessed in CS mode */
  if (ha_mode != 0)
    {
      append_host_to_dbname (dbname_at_hostname, raw_dbname, sizeof (dbname_at_hostname));
      argv[argc++] = dbname_at_hostname;
    }
  else
    {
      argv[argc++] = raw_dbname;
    }
  argv[argc++] = NULL;

  long long dispatcher_start_time = -1;
  const char *statdump_envp[] = { STATDUMP_OWNER_ENV, NULL };

#if defined (WINDOWS)
  ret_val = run_child_env (argv, RUN_BACKGROUND, NULL, NULL, NULL, NULL, statdump_envp);
  if (ret_val >= 0)
    {
      dispatcher_start_time = _get_proc_start_time (ret_val);
    }
#else
  {
    /*
     * run_child_env ()'s stdout_file/stderr_file are char *, so a
     * string literal can't be passed directly here.
     */
    char devnull_out[] = "/dev/null";
    char devnull_err[] = "/dev/null";

    /*
     * Pass dispatcher_start_time through run_child_env ()'s
     * out_start_time so it is read in the parent before the pid can be
     * reaped by run_child_env ()'s own background reaper thread, rather
     * than reading it here after the call returns
     */
    ret_val = run_child_env (argv, RUN_BACKGROUND, NULL, devnull_out, devnull_err, NULL, statdump_envp,
			     &dispatcher_start_time);
  }
#endif

  {
    mutex_scope lock (*_statdumpd_mutex ());

    if (ret_val < 0)
      {
	/*
	 * give the reserved entry back; nobody else could have touched
	 * it while it was STATD_STARTING
	 */
	statdump_daemon.erase (raw_dbname);
      }
    else
      {
	T_STATDUMP_STAT &entry = statdump_daemon[raw_dbname];

	entry.status = STATD_RUNNING;
	entry.pid = ret_val;
	entry.started = time (NULL);
	entry.dispatcher_start_time = dispatcher_start_time;
      }
  }

  if (ret_val < 0)
    {
      _set_start_statdump_failure (res, "could not execute statdump");
      return -1;
    }

  {
    int worker_pid = _find_statdumpd_worker_pid (ret_val);
    long long worker_start_time = (worker_pid > 0) ? _get_proc_start_time (worker_pid) : -1;

    {
      mutex_scope lock (*_statdumpd_mutex ());

      map <string, T_STATDUMP_STAT>::iterator worker_itor = statdump_daemon.find (raw_dbname);
      if (worker_itor != statdump_daemon.end () && worker_itor->second.pid == ret_val)
	{
	  worker_itor->second.worker_pid = worker_pid;
	  worker_itor->second.worker_start_time = worker_start_time;
	}
    }

    _set_start_statdump_success (res, raw_dbname, raw_dbname, (worker_pid > 0) ? worker_pid : ret_val,
				 interval, STATDUMP_LAUNCH_NEW);
  }

  return 0;
}

extern int errno;

int
ts_stop_statdump (nvplist *req, nvplist *res, char *_dbmt_error)
{
  int ret_val = ERR_NO_ERROR;
  char *db_name;
  int pid;
  int worker_pid;
  long long dispatcher_start_time;
  long long worker_start_time;
  char raw_dbname[DB_NAME_LEN];
  T_DB_SERVICE_MODE db_mode;

  db_name = nv_get_val (req, "dbname");
  if (db_name == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "dbname was not specified.");
      return ERR_WITH_MSG;
    }

  /* same normalization as ts_start_statdump () so the key matches */
  if (strip_host_from_dbname (raw_dbname, db_name, sizeof (raw_dbname)) < 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "invalid dbname: %s", db_name);
      return ERR_WITH_MSG;
    }

  db_mode = cms_database_mode (raw_dbname, NULL);
  if (db_mode != DB_SERVICE_MODE_CS)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", raw_dbname);
      return ERR_DB_INACTIVE;
    }

  bool found = false;
  {
    mutex_scope lock (*_statdumpd_mutex ());

    map <string, T_STATDUMP_STAT>::iterator itor = statdump_daemon.find (raw_dbname);
    if (itor != statdump_daemon.end () && itor->second.status == STATD_RUNNING)
      {
	found = true;
	pid = itor->second.pid;
	worker_pid = itor->second.worker_pid;
	dispatcher_start_time = itor->second.dispatcher_start_time;
	worker_start_time = itor->second.worker_start_time;
	itor->second.status = STATD_STOPPING;
      }
  }

  if (!found)
    {
      nv_update_val (res, "note", "no statdump running");
      nv_update_val (res, "status", "failure");
      return -1;
    }

  nv_update_val (res, "note", raw_dbname);

#if defined (WINDOWS)
  /*
   * kills pid's whole process tree (worker included) natively
   */
  ret_val = _statdump_pid_is_alive (pid, dispatcher_start_time)
	    ? _win_kill_process_tree (pid) : 0;
#else
  if (worker_pid > 0)
    {
      ret_val = _statdump_pid_is_alive (worker_pid, worker_start_time)
		? ((kill ((pid_t) worker_pid, SIGTERM) == 0 || errno == ESRCH) ? 0 : -1)
		: 0;
    }
  else if (_statdump_pid_is_alive (pid, dispatcher_start_time))
    {
      /*
       * worker_pid was never discovered
       */
      int discovered = _find_child_pid (pid);

      if (discovered <= 0)
	{
	  ret_val = 0;    /* nothing found to kill */
	}
      else
	{
	  ret_val = (kill ((pid_t) discovered, SIGTERM) == 0 || errno == ESRCH) ? 0 : -1;
	}
    }
  else
    {
      /* dispatcher pid is gone, or already recycled to a different
       * process: nothing of ours left to signal. */
      ret_val = 0;
    }

  /*
   * Double check if the process is still running.
   */
  if (ret_val < 0)
    {
      int still_running = (kill ((pid_t) pid, 0) == 0);
      int check_errno = errno;

      if (still_running)
	{
	  nv_add_nvp (res, "Linux_error", "process still running");
	}
      else if (check_errno == EPERM)
	{
	  char errbuf[CM_STRERROR_BUF_LEN];
	  nv_add_nvp (res, "Linux_error", STRERROR_R (check_errno, errbuf, sizeof (errbuf)));
	}
      else
	{
	  /* pid is gone (ESRCH or similar): nothing to worry about */
	  ret_val = 0;
	}
    }

  if (ret_val >= 0 && _statdump_pid_is_alive (pid, dispatcher_start_time))
    {
      kill (pid, SIGKILL);
    }
#endif

  {
    mutex_scope lock (*_statdumpd_mutex ());

    map <string, T_STATDUMP_STAT>::iterator itor = statdump_daemon.find (raw_dbname);

    if (itor != statdump_daemon.end ())
      {
	if (ret_val < 0)
	  {
	    /*
	     * kill failed: put the entry back to STATD_RUNNING (instead of
	     * leaving it stuck in STATD_STOPPING) so a retry can find it
	     */
	    itor->second.status = STATD_RUNNING;
	  }
	else
	  {
	    statdump_daemon.erase (itor);
	  }
      }
  }

  if (ret_val < 0)
    {
      nv_add_nvp_int (res, "pid", pid);
      nv_update_val (res, "status", "failure");
      return ret_val;
    }

  nv_update_val (res, "status", "success");
  return ret_val;
}

vector <T_STATDUMPD_INFO>
get_statdump_daemon_list (void)
{
  vector <T_STATDUMPD_INFO> result;

  /*
   * reserve (), the strings and push_back () can throw std::bad_alloc;
   * mutex_scope releases _statdumpd_mutex then too. The caller
   * (getserverstatus) holds cm_mutex while waiting for it.
   */
  mutex_scope lock (*_statdumpd_mutex ());

  _reap_dead_statdump_entries ();

  result.reserve (statdump_daemon.size ());
  for (map <string, T_STATDUMP_STAT>::const_iterator itor = statdump_daemon.begin ();
       itor != statdump_daemon.end (); ++itor)
    {
      T_STATDUMPD_INFO info;
      info.db_name = itor->first;
      info.interval = itor->second.interval;
      info.pid = (itor->second.worker_pid > 0) ? itor->second.worker_pid : itor->second.pid;
      switch (itor->second.status)
	{
	case STATD_STARTING:
	  info.status = "starting";
	  break;
	case STATD_RUNNING:
	  info.status = "running";
	  break;
	case STATD_STOPPING:
	  info.status = "stopping";
	  break;
	default:
	  info.status = "unknown";
	  break;
	}
      if (itor->second.started > 0)
	{
	  char started_buf[64];
	  time_to_str (itor->second.started, "%04d-%02d-%02d %02d:%02d:%02d",
		       started_buf, TIME_STR_FMT_DATE_TIME);
	  info.started = started_buf;
	}
      else
	{
	  info.started = "";
	}
      result.push_back (info);
    }

  return result;
}

#if defined (WINDOWS)
#if defined (_WIN64)
/*
 * The command line and the environment of another process are read from
 * its PEB (Process Environment Block). Windows has no documented API for
 * the environment of another process, so the offsets below are the x64
 * layout of PEB and RTL_USER_PROCESS_PARAMETERS, unchanged since Windows
 * Vista: PEB.ProcessParameters, and CommandLine, Environment and
 * EnvironmentSize of RTL_USER_PROCESS_PARAMETERS (the first two up to
 * CommandLine are also in winternl.h). CUBRID is built for 64-bit only,
 * and this is meant to go away with the native Windows build.
 */
#define PEB_PROCESS_PARAMETERS_OFFSET              0x20
#define PROCESS_PARAMETERS_COMMAND_LINE_OFFSET     0x70
#define PROCESS_PARAMETERS_ENVIRONMENT_OFFSET      0x80
#define PROCESS_PARAMETERS_ENVIRONMENT_SIZE_OFFSET 0x3F0

/* an environment larger than this is not read */
#define MAX_REMOTE_ENVIRONMENT_SIZE                (1024 * 1024)

/* FILETIME of 1970-01-01 00:00:00 UTC, and its ticks (100 ns) per second */
#define FILETIME_UNIX_EPOCH                        116444736000000000LL
#define FILETIME_TICKS_PER_SECOND                  10000000LL

typedef LONG (WINAPI *T_NT_QUERY_INFORMATION_PROCESS) (HANDLE, ULONG, PVOID, ULONG, PULONG);

/* PROCESS_BASIC_INFORMATION of NtQueryInformationProcess (ProcessBasicInformation) */
typedef struct
{
  PVOID reserved1;
  PVOID peb_base_address;
  PVOID reserved2[2];
  ULONG_PTR unique_process_id;
  PVOID reserved3;
} T_PROCESS_BASIC_INFORMATION;

/* UNICODE_STRING of a 64-bit process */
typedef struct
{
  USHORT length;              /* in bytes, without the terminating NUL */
  USHORT maximum_length;
  ULONG padding;
  ULONGLONG buffer;
} T_REMOTE_UNICODE_STRING;

typedef struct
{
  int pid;
  int ppid;
  string exe_name;
} T_WIN_PROC_ENTRY;

/*
 * _read_remote_memory () - read size bytes at address of the process h
 *
 *   return: true if all of them were read
 */
static bool
_read_remote_memory (HANDLE h, ULONGLONG address, void *buf, SIZE_T size)
{
  SIZE_T read_size = 0;

  return ReadProcessMemory (h, (LPCVOID) (ULONG_PTR) address, buf, size, &read_size) && read_size == size;
}

/*
 * _read_remote_cmdline_and_env () - read the command line and the
 *   environment block of the process h from its PEB
 *
 *   cmdline(out): the command line
 *   env(out): the environment block, "KEY=VALUE" strings each ended by NUL
 *
 *   return: true if both were read
 */
static bool
_read_remote_cmdline_and_env (HANDLE h, wstring &cmdline, wstring &env)
{
  static T_NT_QUERY_INFORMATION_PROCESS nt_query_information_process = NULL;
  T_PROCESS_BASIC_INFORMATION pbi;
  ULONG returned = 0;
  ULONGLONG params = 0;
  ULONGLONG env_address = 0;
  ULONGLONG env_size = 0;
  T_REMOTE_UNICODE_STRING remote_cmdline;

  if (nt_query_information_process == NULL)
    {
      HMODULE ntdll = GetModuleHandleA ("ntdll.dll");

      if (ntdll == NULL)
	{
	  return false;
	}
      nt_query_information_process =
	      (T_NT_QUERY_INFORMATION_PROCESS) GetProcAddress (ntdll, "NtQueryInformationProcess");
      if (nt_query_information_process == NULL)
	{
	  return false;
	}
    }

  /* 0: ProcessBasicInformation */
  if (nt_query_information_process (h, 0, &pbi, sizeof (pbi), &returned) != 0 || pbi.peb_base_address == NULL)
    {
      return false;
    }

  if (!_read_remote_memory (h, (ULONGLONG) (ULONG_PTR) pbi.peb_base_address + PEB_PROCESS_PARAMETERS_OFFSET,
			    &params, sizeof (params))
      || params == 0)
    {
      return false;
    }

  if (!_read_remote_memory (h, params + PROCESS_PARAMETERS_COMMAND_LINE_OFFSET, &remote_cmdline,
			    sizeof (remote_cmdline))
      || !_read_remote_memory (h, params + PROCESS_PARAMETERS_ENVIRONMENT_OFFSET, &env_address,
			       sizeof (env_address))
      || !_read_remote_memory (h, params + PROCESS_PARAMETERS_ENVIRONMENT_SIZE_OFFSET, &env_size,
			       sizeof (env_size)))
    {
      return false;
    }

  if (remote_cmdline.buffer == 0 || remote_cmdline.length == 0 || env_address == 0 || env_size == 0
      || env_size > MAX_REMOTE_ENVIRONMENT_SIZE)
    {
      return false;
    }

  cmdline.assign (remote_cmdline.length / sizeof (wchar_t), L'\0');
  env.assign ((size_t) (env_size / sizeof (wchar_t)), L'\0');
  if (!_read_remote_memory (h, remote_cmdline.buffer, &cmdline[0], remote_cmdline.length)
      || !_read_remote_memory (h, env_address, &env[0], (SIZE_T) (env.size () * sizeof (wchar_t))))
    {
      return false;
    }

  return true;
}

/*
 * _env_block_has_entry () - true if the environment block env has entry
 *   ("KEY=VALUE", ASCII) exactly
 */
static bool
_env_block_has_entry (const wstring &env, const char *entry)
{
  wstring wide_entry (entry, entry + strlen (entry));
  size_t begin = 0;

  while (begin < env.size () && env[begin] != L'\0')
    {
      size_t end = env.find (L'\0', begin);

      if (end == wstring::npos)
	{
	  end = env.size ();
	}
      if (env.compare (begin, end - begin, wide_entry) == 0)
	{
	  return true;
	}
      begin = end + 1;
    }

  return false;
}

/*
 * _split_cmdline () - split a command line run_child_env () made into its
 *   arguments: each argument is in double quotes, or ends at a space
 */
static void
_split_cmdline (const wstring &cmdline, vector <string> &args)
{
  size_t pos = 0;

  args.clear ();
  while (pos < cmdline.size ())
    {
      wstring arg;
      char buf[PATH_MAX];
      int len;

      while (pos < cmdline.size () && cmdline[pos] == L' ')
	{
	  pos++;
	}
      if (pos >= cmdline.size ())
	{
	  break;
	}

      if (cmdline[pos] == L'"')
	{
	  size_t end = cmdline.find (L'"', pos + 1);

	  if (end == wstring::npos)
	    {
	      end = cmdline.size ();
	    }
	  arg = cmdline.substr (pos + 1, end - pos - 1);
	  pos = end + 1;
	}
      else
	{
	  size_t end = cmdline.find (L' ', pos);

	  if (end == wstring::npos)
	    {
	      end = cmdline.size ();
	    }
	  arg = cmdline.substr (pos, end - pos);
	  pos = end;
	}

      /* the paths cub_manager compares with are in the ANSI code page */
      len = WideCharToMultiByte (CP_ACP, 0, arg.c_str (), (int) arg.size (), buf, sizeof (buf) - 1, NULL, NULL);
      if (len < 0)
	{
	  len = 0;
	}
      buf[len] = '\0';
      args.push_back (buf);
    }
}

/*
 * _is_proc_of_current_user () - true if the process h runs as the user
 *   cub_manager runs as
 */
static bool
_is_proc_of_current_user (HANDLE h)
{
  HANDLE own_token = NULL;
  HANDLE proc_token = NULL;
  char own_buf[256];
  char proc_buf[256];
  DWORD size;
  bool same = false;

  if (OpenProcessToken (GetCurrentProcess (), TOKEN_QUERY, &own_token)
      && OpenProcessToken (h, TOKEN_QUERY, &proc_token)
      && GetTokenInformation (own_token, TokenUser, own_buf, sizeof (own_buf), &size)
      && GetTokenInformation (proc_token, TokenUser, proc_buf, sizeof (proc_buf), &size))
    {
      same = EqualSid (((TOKEN_USER *) own_buf)->User.Sid, ((TOKEN_USER *) proc_buf)->User.Sid) != FALSE;
    }

  if (own_token != NULL)
    {
      CloseHandle (own_token);
    }
  if (proc_token != NULL)
    {
      CloseHandle (proc_token);
    }

  return same;
}

/*
 * _get_file_identity () - the volume serial number and the file index of
 *   path, which name the same file whatever path text points to it (case,
 *   '/' or '\\', a trailing separator, 8.3 names, links)
 *
 *   return: true if the file was found
 */
static bool
_get_file_identity (const char *path, BY_HANDLE_FILE_INFORMATION &info)
{
  HANDLE h;
  bool found;

  h = CreateFileA (path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
		   FILE_FLAG_BACKUP_SEMANTICS, NULL);
  if (h == INVALID_HANDLE_VALUE)
    {
      return false;
    }

  found = GetFileInformationByHandle (h, &info) != FALSE;
  CloseHandle (h);

  return found;
}

/*
 * _is_proc_of_image () - true if the process h runs the executable whose
 *   identity (_get_file_identity ()) is expected
 */
static bool
_is_proc_of_image (HANDLE h, const BY_HANDLE_FILE_INFORMATION &expected)
{
  char image[PATH_MAX];
  DWORD size = sizeof (image);
  BY_HANDLE_FILE_INFORMATION info;

  if (!QueryFullProcessImageNameA (h, 0, image, &size) || !_get_file_identity (image, info))
    {
      return false;
    }

  return info.dwVolumeSerialNumber == expected.dwVolumeSerialNumber
	 && info.nFileIndexHigh == expected.nFileIndexHigh && info.nFileIndexLow == expected.nFileIndexLow;
}

/*
 * _match_statdump_dispatcher () - check whether pid is the dispatcher of a
 *   statdump a cub_manager of this CUBRID started, and fill candidate if
 *   it is
 *
 *   On Windows the dispatcher (cubrid.exe) keeps its arguments
 *   (hide_cmd_line_args () of the engine wipes them on Linux only), so the
 *   dispatcher is matched, and its cub_admin.exe child is the worker.
 *   argv[0] is not compared: it is the text of %CUBRID% when the statdump
 *   was started, which may differ now for the same installation, while
 *   the executable is checked instead.
 *
 *   procs(in): the processes of one snapshot, to find the worker in
 *   cubrid_identity(in): the identity of cubrid.exe of this CUBRID
 *
 *   return: STATDUMP_PROC_MATCHED, STATDUMP_PROC_NOT_OURS or
 *           STATDUMP_PROC_UNREADABLE
 */
static T_STATDUMP_PROC_MATCH
_match_statdump_dispatcher (int pid, const vector <T_WIN_PROC_ENTRY> &procs,
			    const BY_HANDLE_FILE_INFORMATION &cubrid_identity, T_STATDUMP_CANDIDATE &candidate)
{
  HANDLE h;
  wstring cmdline;
  wstring env;
  vector <string> args;
  char raw_dbname[DB_NAME_LEN];
  long long dispatcher_start_time;
  int worker_pid = -1;
  long long worker_start_time = -1;
  size_t i;

  h = OpenProcess (PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, (DWORD) pid);
  if (h == NULL)
    {
      return STATDUMP_PROC_UNREADABLE;
    }

  if (!_is_proc_of_current_user (h) || !_is_proc_of_image (h, cubrid_identity))
    {
      CloseHandle (h);
      return STATDUMP_PROC_NOT_OURS;
    }
  if (!_read_remote_cmdline_and_env (h, cmdline, env))
    {
      CloseHandle (h);
      return STATDUMP_PROC_UNREADABLE;
    }
  CloseHandle (h);

  _split_cmdline (cmdline, args);

  /* what ts_start_statdump () runs: <cubrid> statdump -i <n> <db> */
  if (args.size () != 5 || args[1] != "statdump" || args[2] != "-i"
      || !_is_valid_statdump_interval (args[3].c_str ()))
    {
      return STATDUMP_PROC_NOT_OURS;
    }
  if (strip_host_from_dbname (raw_dbname, args[4].c_str (), sizeof (raw_dbname)) < 0)
    {
      return STATDUMP_PROC_NOT_OURS;
    }
  if (!_env_block_has_entry (env, STATDUMP_OWNER_ENV))
    {
      return STATDUMP_PROC_NOT_OURS;
    }

  dispatcher_start_time = _get_proc_start_time (pid);
  if (dispatcher_start_time < 0 || !_statdump_pid_is_alive (pid, dispatcher_start_time))
    {
      return STATDUMP_PROC_UNREADABLE;
    }

  /*
   * the worker: a cub_admin.exe child of the dispatcher. A Windows parent
   * pid is not cleared when the parent exits, so a child created before
   * the dispatcher is another process's.
   */
  for (i = 0; i < procs.size (); i++)
    {
      long long start_time;

      if (procs[i].ppid != pid || _stricmp (procs[i].exe_name.c_str (), UTIL_ADMIN_NAME) != 0)
	{
	  continue;
	}
      start_time = _get_proc_start_time (procs[i].pid);
      if (start_time >= dispatcher_start_time)
	{
	  worker_pid = procs[i].pid;
	  worker_start_time = start_time;
	  break;
	}
    }

  candidate.dbname = raw_dbname;
  candidate.interval = atoi (args[3].c_str ());
  candidate.dispatcher_pid = pid;
  candidate.dispatcher_start_time = dispatcher_start_time;
  candidate.worker_pid = worker_pid;
  candidate.worker_start_time = worker_start_time;
  candidate.started = (time_t) ((dispatcher_start_time - FILETIME_UNIX_EPOCH) / FILETIME_TICKS_PER_SECOND);

  return STATDUMP_PROC_MATCHED;
}

/*
 * _collect_cms_statdump_procs () - find the running statdump processes
 *   that carry STATDUMP_OWNER_ENV and fill candidates with one entry per
 *   process found; more than one entry may have the same dbname.
 *
 *   Windows: take one snapshot of the processes and match every
 *   cubrid.exe in it (see _match_statdump_dispatcher ()).
 *
 *   return: COLLECT_STATDUMP_OK, COLLECT_STATDUMP_UNSUPPORTED or
 *           COLLECT_STATDUMP_FAILED
 */
static T_COLLECT_STATDUMP_RESULT
_collect_cms_statdump_procs (vector <T_STATDUMP_CANDIDATE> &candidates)
{
  char cubrid_path[PATH_MAX];
  BY_HANDLE_FILE_INFORMATION cubrid_identity;
  vector <T_WIN_PROC_ENTRY> procs;
  HANDLE snap;
  PROCESSENTRY32 pe32;
  size_t i;

  candidates.clear ();

  cubrid_cmd_name (cubrid_path);
  if (!_get_file_identity (cubrid_path, cubrid_identity))
    {
      return COLLECT_STATDUMP_FAILED;
    }

  snap = CreateToolhelp32Snapshot (TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE)
    {
      return COLLECT_STATDUMP_FAILED;
    }

  try
    {
      pe32.dwSize = sizeof (pe32);
      if (Process32First (snap, &pe32))
	{
	  do
	    {
	      T_WIN_PROC_ENTRY proc;

	      proc.pid = (int) pe32.th32ProcessID;
	      proc.ppid = (int) pe32.th32ParentProcessID;
	      proc.exe_name = pe32.szExeFile;
	      procs.push_back (proc);
	    }
	  while (Process32Next (snap, &pe32));
	}
    }
  catch (...)
    {
      CloseHandle (snap);
      throw;
    }
  CloseHandle (snap);

  for (i = 0; i < procs.size (); i++)
    {
      T_STATDUMP_CANDIDATE candidate;

      if (_stricmp (procs[i].exe_name.c_str (), UTIL_CUBRID) != 0)
	{
	  continue;
	}
      if (_match_statdump_dispatcher (procs[i].pid, procs, cubrid_identity, candidate) == STATDUMP_PROC_MATCHED)
	{
	  candidates.push_back (candidate);
	}
    }

  return COLLECT_STATDUMP_OK;
}
#else
/*
 * _collect_cms_statdump_procs () - find the running statdump processes
 *   that carry STATDUMP_OWNER_ENV and fill candidates with one entry per
 *   process found; more than one entry may have the same dbname.
 *
 *   32-bit Windows: not supported (the PEB offsets are for x64 only).
 *
 *   return: COLLECT_STATDUMP_OK, COLLECT_STATDUMP_UNSUPPORTED or
 *           COLLECT_STATDUMP_FAILED
 */
static T_COLLECT_STATDUMP_RESULT
_collect_cms_statdump_procs (vector <T_STATDUMP_CANDIDATE> &candidates)
{
  candidates.clear ();

  return COLLECT_STATDUMP_UNSUPPORTED;
}
#endif /* _WIN64 */
#else
/*
 * _read_proc_file () - read the whole /proc/<pid>/<name> into content
 *
 *   return: true if the file was read, false if it could not be opened
 *           (the process is gone or not readable)
 */
static bool
_read_proc_file (int pid, const char *name, string &content)
{
  char path[PATH_MAX];
  char buf[4096];
  FILE *fp;
  size_t n;

  snprintf (path, sizeof (path), "/proc/%d/%s", pid, name);
  fp = fopen (path, "r");
  if (fp == NULL)
    {
      return false;
    }

  content.clear ();
  while ((n = fread (buf, 1, sizeof (buf), fp)) > 0)
    {
      content.append (buf, n);
    }
  fclose (fp);

  return true;
}

/*
 * _split_nul_separated () - split the content of /proc/<pid>/cmdline or
 *   /proc/<pid>/environ into its NUL-terminated strings
 */
static void
_split_nul_separated (const string &content, vector <string> &items)
{
  size_t begin = 0;

  items.clear ();
  while (begin < content.size ())
    {
      size_t end = content.find ('\0', begin);

      if (end == string::npos)
	{
	  end = content.size ();
	}
      items.push_back (content.substr (begin, end - begin));
      begin = end + 1;
    }
}

/*
 * _proc_has_env_entry () - true if the environment of pid has entry
 *   ("KEY=VALUE") exactly
 */
static bool
_proc_has_env_entry (int pid, const char *entry)
{
  string content;
  vector <string> env;

  if (!_read_proc_file (pid, "environ", content))
    {
      return false;
    }

  _split_nul_separated (content, env);

  return find (env.begin (), env.end (), string (entry)) != env.end ();
}

/*
 * _read_proc_ppid () - the parent pid of pid from /proc/<pid>/stat, or -1
 *   if it could not be read
 */
static int
_read_proc_ppid (int pid)
{
  string content;
  int ppid = -1;
  size_t rparen;

  if (!_read_proc_file (pid, "stat", content))
    {
      return -1;
    }

  /* "pid (comm) state ppid ...": comm may hold spaces and ')' */
  rparen = content.rfind (')');
  if (rparen == string::npos || sscanf (content.c_str () + rparen + 1, " %*c %d", &ppid) != 1)
    {
      return -1;
    }

  return ppid;
}

/*
 * _is_proc_of_exe () - true if pid is run by the effective uid uid from
 *   the executable exe_real (a path resolved by realpath ())
 */
static bool
_is_proc_of_exe (int pid, uid_t uid, const char *exe_real)
{
  char path[PATH_MAX];
  char exe[PATH_MAX];
  struct stat st;
  ssize_t len;

  snprintf (path, sizeof (path), "/proc/%d", pid);
  if (stat (path, &st) != 0 || st.st_uid != uid)
    {
      return false;
    }

  snprintf (path, sizeof (path), "/proc/%d/exe", pid);
  len = readlink (path, exe, sizeof (exe) - 1);
  if (len < 0)
    {
      return false;
    }
  exe[len] = '\0';

  return strcmp (exe, exe_real) == 0;
}

/*
 * _match_statdump_worker () - check whether pid is the worker of a
 *   statdump a cub_manager of this CUBRID started, and fill candidate if
 *   it is
 *
 *   The dispatcher (cubrid) wipes its own arguments after it forks the
 *   worker (hide_cmd_line_args () of the engine), so only the worker
 *   (cub_admin) still shows "statdump -i <interval> <db>". argv[0] is not
 *   compared: it is the text of $CUBRID when the statdump was started,
 *   which may differ now for the same installation (e.g. a trailing '/'),
 *   while the executables of both processes are checked instead.
 *
 *   uid(in): the effective uid of this cub_manager
 *   cubrid_real(in): the path of cubrid resolved by realpath ()
 *   cub_admin_real(in): the path of cub_admin resolved by realpath ()
 *
 *   return: STATDUMP_PROC_MATCHED, STATDUMP_PROC_NOT_OURS or
 *           STATDUMP_PROC_UNREADABLE
 */
static T_STATDUMP_PROC_MATCH
_match_statdump_worker (int pid, uid_t uid, const char *cubrid_real, const char *cub_admin_real,
			T_STATDUMP_CANDIDATE &candidate)
{
  string content;
  vector <string> args;
  char raw_dbname[DB_NAME_LEN];
  int dispatcher_pid;
  long long worker_start_time;
  long long dispatcher_start_time;

  if (!_is_proc_of_exe (pid, uid, cub_admin_real))
    {
      return STATDUMP_PROC_NOT_OURS;
    }

  if (!_read_proc_file (pid, "cmdline", content))
    {
      return STATDUMP_PROC_UNREADABLE;
    }
  _split_nul_separated (content, args);

  /* what ts_start_statdump () runs: <cubrid> statdump -i <n> <db> */
  if (args.size () != 5 || args[1] != "statdump" || args[2] != "-i"
      || !_is_valid_statdump_interval (args[3].c_str ()))
    {
      return STATDUMP_PROC_NOT_OURS;
    }
  if (strip_host_from_dbname (raw_dbname, args[4].c_str (), sizeof (raw_dbname)) < 0)
    {
      return STATDUMP_PROC_NOT_OURS;
    }

  if (!_proc_has_env_entry (pid, STATDUMP_OWNER_ENV))
    {
      return STATDUMP_PROC_NOT_OURS;
    }

  /*
   * the dispatcher waits for the worker, so it is the parent. A worker
   * whose dispatcher is gone is not restored: it was reparented and
   * nothing of the statdump start_statdump ran is left but the worker.
   */
  dispatcher_pid = _read_proc_ppid (pid);
  if (dispatcher_pid <= 1)
    {
      return STATDUMP_PROC_NOT_OURS;
    }
  if (!_is_proc_of_exe (dispatcher_pid, uid, cubrid_real)
      || !_proc_has_env_entry (dispatcher_pid, STATDUMP_OWNER_ENV))
    {
      return STATDUMP_PROC_NOT_OURS;
    }

  worker_start_time = _get_proc_start_time (pid);
  dispatcher_start_time = _get_proc_start_time (dispatcher_pid);
  if (worker_start_time < 0 || dispatcher_start_time < 0
      || !_statdump_pid_is_alive (pid, worker_start_time)
      || !_statdump_pid_is_alive (dispatcher_pid, dispatcher_start_time))
    {
      return STATDUMP_PROC_UNREADABLE;
    }

  candidate.dbname = raw_dbname;
  candidate.interval = atoi (args[3].c_str ());
  candidate.dispatcher_pid = dispatcher_pid;
  candidate.dispatcher_start_time = dispatcher_start_time;
  candidate.worker_pid = pid;
  candidate.worker_start_time = worker_start_time;
  candidate.started = 0;

  return STATDUMP_PROC_MATCHED;
}

/*
 * _read_boot_time () - the boot time of the system ("btime" of /proc/stat)
 *
 *   return: true if it was read
 */
static bool
_read_boot_time (time_t &boot_time)
{
  FILE *fp;
  char line[256];
  long long btime;
  bool found = false;

  fp = fopen ("/proc/stat", "r");
  if (fp == NULL)
    {
      return false;
    }

  while (fgets (line, sizeof (line), fp) != NULL)
    {
      if (sscanf (line, "btime %lld", &btime) == 1)
	{
	  boot_time = (time_t) btime;
	  found = true;
	  break;
	}
    }
  fclose (fp);

  return found;
}

/*
 * _collect_cms_statdump_procs () - find the running statdump processes
 *   that carry STATDUMP_OWNER_ENV and fill candidates with one entry per
 *   process found; more than one entry may have the same dbname.
 *
 *   Linux: scan /proc for the statdump workers (see
 *   _match_statdump_worker ()).
 *
 *   return: COLLECT_STATDUMP_OK, COLLECT_STATDUMP_UNSUPPORTED or
 *           COLLECT_STATDUMP_FAILED
 */
static T_COLLECT_STATDUMP_RESULT
_collect_cms_statdump_procs (vector <T_STATDUMP_CANDIDATE> &candidates)
{
  char cubrid_path[PATH_MAX];
  char cub_admin_path[PATH_MAX];
  char cubrid_real[PATH_MAX];
  char cub_admin_real[PATH_MAX];
  uid_t uid = geteuid ();
  time_t boot_time = 0;
  long clock_ticks = sysconf (_SC_CLK_TCK);
  bool have_boot_time;
  DIR *dp;
  struct dirent *entry;

  candidates.clear ();

  cubrid_cmd_name (cubrid_path);
  cub_admin_cmd_name (cub_admin_path, sizeof (cub_admin_path));
  if (realpath (cubrid_path, cubrid_real) == NULL || realpath (cub_admin_path, cub_admin_real) == NULL)
    {
      return COLLECT_STATDUMP_FAILED;
    }

  have_boot_time = _read_boot_time (boot_time) && clock_ticks > 0;

  dp = opendir ("/proc");
  if (dp == NULL)
    {
      return COLLECT_STATDUMP_FAILED;
    }

  try
    {
      while ((entry = readdir (dp)) != NULL)
	{
	  T_STATDUMP_CANDIDATE candidate;
	  int pid;

	  if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
	    {
	      continue;
	    }
	  pid = atoi (entry->d_name);
	  if (pid <= 0)
	    {
	      continue;
	    }

	  if (_match_statdump_worker (pid, uid, cubrid_real, cub_admin_real, candidate) != STATDUMP_PROC_MATCHED)
	    {
	      continue;
	    }

	  /*
	   * "started" of the statdump_daemon entry is when start_statdump ran
	   * the dispatcher; the start time of /proc is in clock ticks since
	   * boot
	   */
	  candidate.started = have_boot_time
			      ? boot_time + (time_t) (candidate.dispatcher_start_time / clock_ticks)
			      : time (NULL);
	  candidates.push_back (candidate);
	}
    }
  catch (...)
    {
      closedir (dp);
      throw;
    }

  closedir (dp);

  return COLLECT_STATDUMP_OK;
}
#endif

/*
 * _log_unrestored_statdump () - record a statdump that is left running
 *   but is not put in statdump_daemon, with the reason. It is not killed:
 *   it may still be collecting statistics for someone.
 */
static void
_log_unrestored_statdump (const T_STATDUMP_CANDIDATE &candidate, const char *reason)
{
  LOG_WARN ("statdump of %s (pid %d, dispatcher pid %d) is left running but not restored: %s",
	    candidate.dbname.c_str (), candidate.worker_pid, candidate.dispatcher_pid, reason);
}

/*
 * restore_statdump_entries () - put the statdump processes a previous
 *   cub_manager started back in statdump_daemon, so that start_statdump
 *   answers them as "existing", stop_statdump can stop them and
 *   getserverstatus lists them.
 *
 *   Called once from main () at startup, before any request is served.
 *   Only a statdump that carries STATDUMP_OWNER_ENV is restored; one run
 *   from a terminal, with nohup or by another CUBRID installation is not.
 *   If a db has more than one, the most recently started is restored. No
 *   more than MAX_STATDUMP_PROC are restored. A statdump that is not
 *   restored is left running and logged.
 */
void
restore_statdump_entries (void)
{
  try
    {
      vector <T_STATDUMP_CANDIDATE> candidates;
      map <string, T_STATDUMP_CANDIDATE> newest;
      T_COLLECT_STATDUMP_RESULT result;
      size_t i;

      result = _collect_cms_statdump_procs (candidates);
      if (result == COLLECT_STATDUMP_UNSUPPORTED)
	{
	  LOG_INFO ("restoring the statdump processes of a previous cub_manager is not supported on this platform");
	  return;
	}
      if (result == COLLECT_STATDUMP_FAILED)
	{
	  LOG_WARN ("could not look for the statdump processes of a previous cub_manager");
	  return;
	}

      /* one statdump per db: the most recently started one */
      for (i = 0; i < candidates.size (); i++)
	{
	  map <string, T_STATDUMP_CANDIDATE>::iterator itor = newest.find (candidates[i].dbname);

	  if (itor == newest.end ())
	    {
	      newest.insert (make_pair (candidates[i].dbname, candidates[i]));
	    }
	  else if (candidates[i].dispatcher_start_time > itor->second.dispatcher_start_time)
	    {
	      _log_unrestored_statdump (itor->second, "a more recently started statdump of the same db is restored");
	      itor->second = candidates[i];
	    }
	  else
	    {
	      _log_unrestored_statdump (candidates[i], "a more recently started statdump of the same db is restored");
	    }
	}

      mutex_scope lock (*_statdumpd_mutex ());

      for (map <string, T_STATDUMP_CANDIDATE>::const_iterator itor = newest.begin (); itor != newest.end (); ++itor)
	{
	  const T_STATDUMP_CANDIDATE &candidate = itor->second;

	  if (statdump_daemon.find (candidate.dbname) != statdump_daemon.end ())
	    {
	      _log_unrestored_statdump (candidate, "the db already has a statdump entry");
	      continue;
	    }
	  if (statdump_daemon.size () >= MAX_STATDUMP_PROC)
	    {
	      _log_unrestored_statdump (candidate, "too many concurrent statdump processes");
	      continue;
	    }

	  T_STATDUMP_STAT entry;
	  entry.status = STATD_RUNNING;
	  entry.pid = candidate.dispatcher_pid;
	  entry.interval = candidate.interval;
	  entry.started = candidate.started;
	  entry.worker_pid = candidate.worker_pid;
	  entry.dispatcher_start_time = candidate.dispatcher_start_time;
	  entry.worker_start_time = candidate.worker_start_time;
	  statdump_daemon.insert (make_pair (candidate.dbname, entry));

	  LOG_INFO ("restored the statdump of %s (pid %d, dispatcher pid %d, interval %d)",
		    candidate.dbname.c_str (), candidate.worker_pid, candidate.dispatcher_pid, candidate.interval);
	}
    }
  catch (std::bad_alloc &)
    {
      /* cub_manager still starts; only the restore is given up */
      LOG_ERROR ("out of memory while restoring the statdump processes of a previous cub_manager");
    }
}

static int
file_not_exist (char *path, char *skip_code, char *_dbmt_error)
{
  char buf[PATH_MAX];
  char new_path[PATH_MAX];
  char *p = NULL;
  int ret = 0;
  int not_allowed = 1;
  int i;


  if (path == NULL || (skip_code != NULL && strcmp (path, skip_code) == 0))
    {
      return 0;
    }

  if (path[0] != '$')
    {
      ret = access (path, F_OK) != 0 ? 1 : 0;
    }
  else
    {
      snprintf (buf, PATH_MAX, "%s", path);
      p = strchr (buf, '/');

      if (p)
	{
	  *p = '\0';
	}
      for (i = 0; i < allowed_env_len; i++)
	{
	  if (strcmp (buf, allowed_env[i]) == 0)
	    {
	      not_allowed = 0;
	      break;
	    }
	}

      if (not_allowed)
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "env variable not allowed: %s", buf);
	  return 1;
	}

      char *env_value = getenv (buf + 1);
      if (env_value == NULL)
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "file does not exists: %s", path);
	  return 1;
	}

      if (p)
	{
	  snprintf (new_path, PATH_MAX, "%s/%s", env_value, p + 1);
	}
      else
	{
	  snprintf (new_path, PATH_MAX, "%s", env_value);
	}

      ret = access (new_path, F_OK) != 0 ? 1 : 0;
    }

  if (ret == 1)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "file does not exists: %s", path);
    }

  return ret;
}

static int
schema_file_not_exist (const char *schema_list_file, char *_dbmt_error)
{
  FILE *fp;
  char *p, filename[PATH_MAX] = { 0, };
  char path_name[PATH_MAX*2];
  char path[PATH_MAX];
  char full_filename[PATH_MAX];

  if (schema_list_file == NULL || strcmp (schema_list_file, "none") == 0)
    {
      return 0;
    }

  if (expand_path (schema_list_file, full_filename, PATH_MAX) || (fp = fopen (full_filename, "r")) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "file does not exists: %s", schema_list_file);
      return 1;
    }

#if defined (WINDOWS)
  {
    char drive[_MAX_DRIVE];
    char dir[PATH_MAX];

    if (_splitpath_s (schema_list_file, drive, _MAX_DRIVE, dir, PATH_MAX, NULL, 0, NULL, 0) == 0)
      {
	snprintf (path, PATH_MAX, "%s%s", drive, dir);
      }
    else
      {
	snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "file does not exists: %s", schema_list_file);
	fclose (fp);
	return 1;
      }
  }
#else
  snprintf (path, PATH_MAX, "%s", schema_list_file);
  if (dirname (path) == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "file does not exists: %s", schema_list_file);
      fclose (fp);
      return 1;
    }
#endif

  while (fgets (filename, PATH_MAX, fp))
    {
      p = strchr (filename, '\n');
      if (p)
	{
	  *p = '\0';
	}
      snprintf (path_name, sizeof (path_name), "%s/%s", path, filename);

      if (file_not_exist (path_name, NULL, _dbmt_error))
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "file does not exists: %s", path_name);
	  fclose (fp);
	  return 1;
	}
    }

  fclose (fp);
  return 0;
}

static int
expand_path (const char *src, char *dst, int dest_len)
{
  int i;
  int env_num = -1;
  char buf[PATH_MAX];
  char *p;

  if (src == NULL || dst == NULL || dest_len <= 0)
    {
      return 0;
    }

  if (src[0] == '$')
    {
      snprintf (buf, PATH_MAX, "%s", src);
      p = strchr (buf, '/');
      if (p)
	{
	  *p = '\0';
	}

      for (i = 0; i < allowed_env_len; i++)
	{
	  if (strcmp (buf, allowed_env[i]) == 0)
	    {
	      env_num = i;
	      break;
	    }
	}

      if (env_num < 0)
	{
	  return 1;
	}

      if (p)
	{
	  *p = '/';
	}
      if (p)
	{
	  snprintf (dst, dest_len, "%s/%s", env_num == 0 ? sco.szCubrid : sco.szCubrid_databases, p + 1);
	}
      else
	{
	  snprintf (dst, dest_len, "%s", buf);
	}
    }
  else
    {
      snprintf (dst, dest_len, "%s", src);
    }

  return 0;
}

#define	NUM_WORDS_EXPECTED 6
#define	MSG_HA_MASTER_AND_ACTIVE "registered_and_active)"

static int
is_ha_updates_disabled (char *dbname, char *_dbmt_error)
{
  char outfile[PATH_MAX];
  char cmd_name[PATH_MAX];
  char *argv [4];
  int argc = 0;
  int exit_code = 0;

  snprintf (cmd_name, sizeof (cmd_name), "%s/%s%s", sco.szCubrid, CUBRID_DIR_BIN, "cubrid");
  gen_tempfile_path (outfile, sco.dbmt_tmp_dir, "DBMT_task", TS_COMPACTDB, PATH_MAX);

  argv[argc++] = cmd_name;
  argv[argc++] = "heartbeat";
  argv[argc++] = "status";
  argv[argc++] = NULL;

  if (run_child_env (argv, RUN_FOREGROUND, NULL, outfile, NULL, &exit_code) < 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "command failed: cubrid heartbeat status");
      unlink (outfile);
      return 1;
    }

  if (exit_code != 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "HA heartbeat daemon is not running");
      unlink (outfile);
      return 1;
    }

  ifstream file (outfile);
  if (!file.is_open ())
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "cannot open temporary file: %s", outfile);
      unlink (outfile);
      return 1;
    }

  string line;

  while (getline (file, line))
    {
      stringstream ss (line);
      string word;
      vector <string> words;

      while (ss >> word)
	{
	  words.push_back (word);
	}

      if (words.size () == NUM_WORDS_EXPECTED && words[0] == "Server" && words[1] == dbname
	  && words[5] == MSG_HA_MASTER_AND_ACTIVE)
	{
	  file.close ();
	  unlink (outfile);
	  return 0;
	}
    }

  file.close ();
  unlink (outfile);
  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "database updates are disabled: %s", dbname);

  return 1;
}
