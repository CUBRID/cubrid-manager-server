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
 * cm_server_util.cpp -
 */

#ifndef __STDC_FORMAT_MACROS
#define __STDC_FORMAT_MACROS
#endif

#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <ctype.h>            /* isalpha()        */
#include <inttypes.h>         /* SCNu64           */

#include <iostream>
#include <cctype>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <algorithm>
#include <unordered_set>

#if defined(WINDOWS)
#include <process.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <psapi.h>
#include <sys/locking.h>
#include <Tlhelp32.h>
#include <sys/timeb.h>
#include <winternl.h>
#include <aclapi.h>           /* Get/SetNamedSecurityInfo () - move_file () ACL preservation */
#include <windows.h>
#include <shellapi.h>
#include <tchar.h>
#else
#include <sys/types.h>        /* umask()          */
#include <sys/stat.h>         /* umask(), stat()  */
#include <unistd.h>
#include <poll.h>
#include <dirent.h>           /* opendir() ...    */
#include <pwd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/statvfs.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <wordexp.h>
#include <cstdlib>
#if defined(LINUX)
#include <sys/wait.h>
#endif /* LINUX */
#if !defined(HPUX)
#include <sys/procfs.h>
#endif
#include <sys/file.h>
#endif

#if defined(AIX)
#include <libperfstat.h>
#endif

#include "cm_log.h"
#include "cm_connect_info.h"
#include "cm_porting.h"
#include "cm_server_util.h"
#include "cm_task_file.h"
#include "cm_dep.h"
#include "cm_config.h"
#include "cm_job_task.h"
#include "cm_cmd_exec.h"
#include "cm_text_encryption.h"
#include "cm_stat.h"
#include "cm_user.h"
#include "cm_win_command_line.h"

#include "openssl/rand.h"

#include <assert.h>

#ifdef FSERVER_SLAVE
#define DEF_TASK_FUNC(TASK_FUNC_PTR)    TASK_FUNC_PTR
#else
#define DEF_TASK_FUNC(TASK_FUNC_PTR)    NULL
#endif

/*
 * cm_cmdb_pass_mutex ()/cm_cmdbinfo_temp_mutex ()/cm_conn_list_mutex () -
 * see cm_server_util.h. Function-local static holders, same pattern as
 * _statdumpd_mutex () in cm_job_task.cpp: each holder's constructor runs
 * exactly once, the first time this function is called by any thread of
 * this process (C++11 guarantees the init itself is thread-safe), so
 * there is no separate init/destroy call for cub_cm_init_env () (or any
 * other binary's startup) to remember to make.
 *
 * Each holder's destructor is deliberately empty: process exit runs
 * these destructors on the main thread while other threads (a detached
 * _reap_child_async () reaper, for instance) may still be running and
 * could still call mutex_lock ()/mutex_unlock () on this same mutex, so
 * destroying it here would race with them. Leaking it at exit is
 * harmless; running its destructor while a live thread might still
 * touch it is not.
 */
mutex_t *
cm_cmdb_pass_mutex (void)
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

mutex_t *
cm_cmdbinfo_temp_mutex (void)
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

mutex_t *
cm_conn_list_mutex (void)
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

mutex_t *
cm_auto_conf_mutex (void)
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
 * cm_auto_jobs_mutex () - guards autojobs.conf (FID_AUTO_JOBS_CONF), a
 * separate file from the four auto*.conf files cm_auto_conf_mutex ()
 * above already covers.
 */
mutex_t *
cm_auto_jobs_mutex (void)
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

/* for ut_getdelim */
#define MAX_LINE ((int)(10*1024*1024))
#define MIN_CHUNK 4096

namespace
{
  const std::unordered_set <std::string> &allowed_script_env_names ()
  {
    static const std::unordered_set <std::string> kAllowed =
    {
      "LANG",
      "TZ",
      "CUBRID_TMP",
    };

    return kAllowed;
  }

  /*
   * queryable_env_var_names () - the environment variables getenvvarbyname
   *   returns. Kept apart from every other list of environment variables,
   *   so that widening one does not open the other.
   */
  const std::unordered_set <std::string> &queryable_env_var_names ()
  {
    static const std::unordered_set <std::string> kQueryable =
    {
      "CUBRID",
      "CUBRID_DATABASES",
    };

    return kQueryable;
  }
}

static T_FSERVER_TASK_INFO task_info[] =
{
  {"startinfo", TS_STARTINFO, 0, DEF_TASK_FUNC (ts_startinfo), FSVR_SA, AU_ANY},
  {"userinfo", TS_USERINFO, 0, DEF_TASK_FUNC (ts_userinfo), FSVR_CS, AU_ANY},
  {"createuser", TS_CREATEUSER, 1, DEF_TASK_FUNC (ts_create_user), FSVR_CS, AU_DBC | AU_DBO},
  {"deleteuser", TS_DELETEUSER, 1, DEF_TASK_FUNC (ts_delete_user), FSVR_CS, AU_DBC | AU_DBO},
  {"updateuser", TS_UPDATEUSER, 1, DEF_TASK_FUNC (ts_update_user), FSVR_CS, AU_DBC | AU_DBO},
  {"createdb", TS_CREATEDB, 1, DEF_TASK_FUNC (tsCreateDB), FSVR_SA, AU_DBC},
  {"deletedb", TS_DELETEDB, 1, DEF_TASK_FUNC (tsDeleteDB), FSVR_SA, AU_DBC},
  {"renamedb", TS_RENAMEDB, 1, DEF_TASK_FUNC (tsRenameDB), FSVR_SA, AU_DBC},
  {"startdb", TS_STARTDB, 0, DEF_TASK_FUNC (tsStartDB), FSVR_NONE, AU_DBC | AU_DBO},
  {"stopdb", TS_STOPDB, 0, DEF_TASK_FUNC (tsStopDB), FSVR_CS,AU_DBC | AU_DBO},
  {"dbspaceinfo", TS_DBSPACEINFO, 0, DEF_TASK_FUNC (tsDbspaceInfo), FSVR_SA_CS, AU_ANY},
  {"classinfo", TS_CLASSINFO, 0, DEF_TASK_FUNC (ts_class_info), FSVR_SA_CS, AU_ANY},
  {"class", TS_CLASS, 0, DEF_TASK_FUNC (ts_class), FSVR_CS, AU_ANY},
  {"setsysparam", TS_SETSYSPARAM, 1, DEF_TASK_FUNC (ts_set_sysparam), FSVR_NONE, AU_DBC | AU_DBO},
  {"getallsysparam", TS_GETALLSYSPARAM, 0, DEF_TASK_FUNC (ts_get_all_sysparam), FSVR_NONE, AU_ANY},
  {"addvoldb", TS_ADDVOLDB, 1, DEF_TASK_FUNC (tsRunAddvoldb), FSVR_SA_CS, AU_DBC | AU_DBO},
  {"getloginfo", TS_GETLOGINFO, 0, DEF_TASK_FUNC (ts_get_log_info), FSVR_NONE, AU_ANY},
  {"viewlog", TS_VIEWLOG, 0, DEF_TASK_FUNC (ts_view_log), FSVR_NONE, AU_ANY},
  {"viewlog2", TS_VIEWLOG, 0, DEF_TASK_FUNC (ts_view_log), FSVR_NONE, AU_ANY},
  {"resetlog", TS_RESETLOG, 0, DEF_TASK_FUNC (ts_reset_log), FSVR_NONE, AU_DBC | AU_DBO},
  {"getenv", TS_GETENV, 0, DEF_TASK_FUNC (tsGetEnvironment), FSVR_SA_UC, AU_ANY},
  {"updateattribute", TS_UPDATEATTRIBUTE, 1, DEF_TASK_FUNC (ts_update_attribute), FSVR_CS, AU_DBC | AU_DBO},
  {"kill_process", TS_KILL_PROCESS, 1, DEF_TASK_FUNC (ts_kill_process), FSVR_NONE, AU_ADMIN},
  {"copydb", TS_COPYDB, 1, DEF_TASK_FUNC (ts_copydb), FSVR_SA, AU_DBC},
  {"optimizedb", TS_OPTIMIZEDB, 1, DEF_TASK_FUNC (ts_optimizedb), FSVR_SA_CS, AU_DBC | AU_DBO},
  {"plandump", TS_PLANDUMP, 1, DEF_TASK_FUNC (ts_plandump), FSVR_CS, AU_ANY},
  {"paramdump", TS_PARAMDUMP, 1, DEF_TASK_FUNC (ts_paramdump), FSVR_SA_CS, AU_ANY},
  {"statdump", TS_STATDUMP, 0, DEF_TASK_FUNC (ts_statdump), FSVR_CS, AU_ANY},
  {"checkdb", TS_CHECKDB, 0, DEF_TASK_FUNC (ts_checkdb), FSVR_SA_CS, AU_DBC | AU_DBO},
  {"compactdb", TS_COMPACTDB, 1, DEF_TASK_FUNC (ts_compactdb), FSVR_SA, AU_DBC | AU_DBO},
  {"backupdbinfo", TS_BACKUPDBINFO, 0, DEF_TASK_FUNC (ts_backupdb_info), FSVR_NONE, AU_ANY},
  {"backupdb", TS_BACKUPDB, 0, DEF_TASK_FUNC (ts_backupdb), FSVR_SA_CS, AU_DBC | AU_DBO},
  {"unloaddb", TS_UNLOADDB, 1, DEF_TASK_FUNC (ts_unloaddb), FSVR_SA, AU_DBC | AU_DBO},
  {"unloadinfo", TS_UNLOADDBINFO, 0, DEF_TASK_FUNC (ts_unloaddb_info), FSVR_NONE, AU_ANY},
  {"loaddb", TS_LOADDB, 1, DEF_TASK_FUNC (ts_loaddb), FSVR_SA, AU_DBC | AU_DBO},
  {"gettransactioninfo", TS_GETTRANINFO, 0, DEF_TASK_FUNC (ts_get_tran_info), FSVR_CS, AU_ANY},
  {"killtransaction", TS_KILLTRAN, 1, DEF_TASK_FUNC (ts_killtran), FSVR_CS, AU_DBC | AU_DBO},
  {"lockdb", TS_LOCKDB, 0, DEF_TASK_FUNC (ts_lockdb), FSVR_CS, AU_ANY},
  {"getbackuplist", TS_GETBACKUPLIST, 0, DEF_TASK_FUNC (ts_get_backup_list), FSVR_NONE, AU_ANY},
  {"restoredb", TS_RESTOREDB, 1, DEF_TASK_FUNC (ts_restoredb), FSVR_SA, AU_DBC | AU_DBO},
  {"backupvolinfo", TS_BACKUPVOLINFO, 0, DEF_TASK_FUNC (ts_backup_vol_info), FSVR_SA, AU_ANY},
  {"getdbsize", TS_GETDBSIZE, 0, DEF_TASK_FUNC (ts_get_dbsize), FSVR_SA_CS, AU_ANY},
  {"getbackupinfo", TS_GETBACKUPINFO, 0, DEF_TASK_FUNC (ts_get_backup_info), FSVR_NONE, AU_ANY},
  {"addbackupinfo", TS_ADDBACKUPINFO, 1, DEF_TASK_FUNC (ts_add_backup_info), FSVR_NONE, AU_DBC | AU_DBO | AU_JOB},
  {
    "deletebackupinfo", TS_DELETEBACKUPINFO, 1, DEF_TASK_FUNC (ts_delete_backup_info),
    FSVR_NONE, AU_DBC | AU_DBO | AU_JOB
  },
  {"setbackupinfo", TS_SETBACKUPINFO, 0, DEF_TASK_FUNC (ts_set_backup_info), FSVR_NONE, AU_DBC | AU_DBO | AU_JOB},
  {"getautoaddvol", TS_GETAUTOADDVOL, 0, DEF_TASK_FUNC (ts_get_auto_add_vol), FSVR_NONE, AU_ANY},
  {"setautoaddvol", TS_SETAUTOADDVOL, 1, DEF_TASK_FUNC (ts_set_auto_add_vol), FSVR_NONE, AU_DBC | AU_DBO | AU_JOB},
  {"checkdir", TS_CHECKDIR, 0, DEF_TASK_FUNC (ts_check_dir), FSVR_NONE, AU_ANY},
  {
    "getautobackupdberrlog", TS_AUTOBACKUPDBERRLOG, 0, DEF_TASK_FUNC (ts_get_autobackupdb_error_log),
    FSVR_NONE, AU_ANY
  },
  {
    "getautoexecqueryerrlog", TS_AUTOEXECQUERYERRLOG, 0, DEF_TASK_FUNC (ts_get_autoexecquery_error_log),
    FSVR_NONE, AU_ANY
  },
  {
    "getdbmtuserinfo", TS_GETDBMTUSERINFO, 0, DEF_TASK_FUNC (tsGetDBMTUserInfo),
    FSVR_NONE, AU_ANY
  },
  {"deletedbmtuser", TS_DELETEDBMTUSER, 1, DEF_TASK_FUNC (tsDeleteDBMTUser), FSVR_NONE, AU_ADMIN},
  {"updatedbmtuser", TS_UPDATEDBMTUSER, 1, DEF_TASK_FUNC (tsUpdateDBMTUser), FSVR_NONE, AU_ADMIN},
  {"setdbmtpasswd", TS_SETDBMTPASSWD, 1,DEF_TASK_FUNC (tsChangeDBMTUserPasswd), FSVR_NONE, AU_ANY},
  {"adddbmtuser", TS_ADDDBMTUSER, 1, DEF_TASK_FUNC (tsCreateDBMTUser), FSVR_NONE, AU_ADMIN},
  {"getaddvolstatus", TS_GETADDVOLSTATUS, 0, DEF_TASK_FUNC (ts_get_addvol_status), FSVR_NONE, AU_ANY},
  {"getautoaddvollog", TS_GETAUTOADDVOLLOG, 0, DEF_TASK_FUNC (tsGetAutoaddvolLog), FSVR_UC, AU_ANY},
  {"getinitbrokersinfo", TS2_GETINITUNICASINFO, 0, DEF_TASK_FUNC (ts2_get_unicas_info), FSVR_UC, AU_ANY},
  {"getbrokersinfo", TS2_GETUNICASINFO, 0, DEF_TASK_FUNC (ts2_get_unicas_info), FSVR_UC, AU_ANY},
  {"startbroker", TS2_STARTUNICAS, 0, DEF_TASK_FUNC (ts2_start_unicas), FSVR_UC, AU_BRK},
  {"stopbroker", TS2_STOPUNICAS, 0, DEF_TASK_FUNC (ts2_stop_unicas), FSVR_UC, AU_BRK},
  {"getadminloginfo", TS2_GETADMINLOGINFO, 0, DEF_TASK_FUNC (ts2_get_admin_log_info), FSVR_UC, AU_ANY},
  {"getlogfileinfo", TS2_GETLOGFILEINFO, 0, DEF_TASK_FUNC (ts2_get_logfile_info), FSVR_UC, AU_ANY},
  {"getaddbrokerinfo", TS2_GETADDBROKERINFO, 0, DEF_TASK_FUNC (ts2_get_add_broker_info), FSVR_UC, AU_ANY},
  {"deletebroker", TS2_DELETEBROKER, 1, DEF_TASK_FUNC (ts2_delete_broker), FSVR_UC, AU_BRK},
  {"getbrokerstatus", TS2_GETBROKERSTATUS, 0, DEF_TASK_FUNC (ts2_get_broker_status), FSVR_UC, AU_ANY},
  {"broker_setparam", TS2_SETBROKERCONF, 1, DEF_TASK_FUNC (ts2_set_broker_conf), FSVR_UC, AU_BRK},
  {"broker_start", TS2_STARTBROKER, 0, DEF_TASK_FUNC (ts2_start_broker), FSVR_UC, AU_BRK},
  {"broker_stop", TS2_STOPBROKER, 0, DEF_TASK_FUNC (ts2_stop_broker), FSVR_UC, AU_BRK},
  {
    "broker_restart", TS2_RESTARTBROKERAS, 0, DEF_TASK_FUNC (ts2_restart_broker_as),
    FSVR_UC, AU_BRK
  },
  {"checkfile", TS_CHECKFILE, 0, DEF_TASK_FUNC (ts_check_file), FSVR_NONE, AU_ANY},
  {"loadaccesslog", TS_LOADACCESSLOG, 0, DEF_TASK_FUNC (ts_load_access_log), FSVR_NONE, AU_ANY},
  {"getaccesslogfiles", TS_GETACCESSLOGFILES, 0, DEF_TASK_FUNC (ts_get_access_log_files), FSVR_NONE, AU_ANY},
  {"geterrorlogfiles", TS_GETERRORLOGFILES, 0, DEF_TASK_FUNC (ts_get_error_log_files), FSVR_NONE, AU_ANY},
  {"addtrigger", TS_ADDNEWTRIGGER, 1, DEF_TASK_FUNC (ts_trigger_operation), FSVR_SA_CS, AU_DBC | AU_DBO},
  {"altertrigger", TS_ALTERTRIGGER, 1, DEF_TASK_FUNC (ts_trigger_operation), FSVR_SA_CS, AU_DBC | AU_DBO},
  {"droptrigger", TS_DROPTRIGGER, 1, DEF_TASK_FUNC (ts_trigger_operation), FSVR_SA_CS, AU_DBC | AU_DBO},
  {"gettriggerinfo", TS_GETTRIGGERINFO, 0, DEF_TASK_FUNC (ts_get_triggerinfo), FSVR_SA_CS, AU_ANY},
  {"getautoexecquery", TS_GETAUTOEXECQUERY, 0, DEF_TASK_FUNC (ts_get_autoexec_query), FSVR_SA_CS, AU_ANY},
  {
    "setautoexecquery", TS_SETAUTOEXECQUERY, 1, DEF_TASK_FUNC (ts_set_autoexec_query),
    FSVR_SA_CS, AU_DBC | AU_DBO | AU_JOB
  },
  {"getdiagdata", TS_GET_DIAGDATA, 0, DEF_TASK_FUNC (ts_get_diagdata), FSVR_NONE, AU_ANY},
  {"getbrokerdiagdata", TS_GET_BROKER_DIAGDATA, 0, DEF_TASK_FUNC (ts_get_broker_diagdata), FSVR_NONE, AU_ANY},
  {
    "addstatustemplate", TS_ADDSTATUSTEMPLATE, 0, DEF_TASK_FUNC (ts_addstatustemplate),
    FSVR_NONE, AU_DBC | AU_DBO | AU_MON
  },
  {
    "updatestatustemplate", TS_UPDATESTATUSTEMPLATE, 0, DEF_TASK_FUNC (ts_updatestatustemplate),
    FSVR_NONE, AU_DBC | AU_DBO | AU_MON
  },
  {
    "removestatustemplate", TS_REMOVESTATUSTEMPLATE, 0, DEF_TASK_FUNC (ts_removestatustemplate),
    FSVR_NONE, AU_DBC | AU_DBO | AU_MON
  },
  {"getstatustemplate", TS_GETSTATUSTEMPLATE, 0, DEF_TASK_FUNC (ts_getstatustemplate), FSVR_NONE, AU_ANY},
  {"analyzecaslog", TS_ANALYZECASLOG, 0, DEF_TASK_FUNC (ts_analyzecaslog), FSVR_NONE, AU_ANY},
  {
    "executecasrunner", TS_EXECUTECASRUNNER, 0, DEF_TASK_FUNC (ts_executecasrunner),
    FSVR_NONE, AU_DBC | AU_DBO
  },
  {
    "removecasrunnertmpfile", TS_REMOVECASRUNNERTMPFILE, 0, DEF_TASK_FUNC (ts_removecasrunnertmpfile),
    FSVR_NONE, AU_DBC | AU_DBO
  },
  {"getcaslogtopresult", TS_GETCASLOGTOPRESULT, 0, DEF_TASK_FUNC (ts_getcaslogtopresult), FSVR_NONE, AU_ANY},
  {"dbmtuserlogin", TS_DBMTUSERLOGIN, 0, DEF_TASK_FUNC (tsDBMTUserLogin), FSVR_NONE, AU_ANY},
  {"removelog", TS_REMOVE_LOG, 0, DEF_TASK_FUNC (ts_remove_log), FSVR_NONE, AU_DBC | AU_DBO},
  {"getdbprocstat", TS_GETDBPROCSTAT, 0, DEF_TASK_FUNC (ts_get_dbproc_stat), FSVR_SA_CS, AU_ANY},
  {"gethoststat", TS_GETHOSTSTAT, 0, DEF_TASK_FUNC (ts_get_host_stat), FSVR_SA_CS, AU_ANY},
  {"heartbeatlist", TS_HEARTBEAT_LIST, 0, DEF_TASK_FUNC (ts_heartbeat_list), FSVR_SA_CS, AU_ANY},
  {"changemode", TS_CHANGEMODE, 0, DEF_TASK_FUNC (ts_changemode), FSVR_CS, AU_DBC | AU_DBO},
  {"getdbmode", TS_GETDBMODE, 0, DEF_TASK_FUNC (ts_get_db_mode), FSVR_SA_CS, AU_ANY},
  {
    "getstandbyserverstat", TS_GET_STANDBY_SERVER_STAT, 0, DEF_TASK_FUNC (ts_get_standby_server_stat),
    FSVR_SA_CS, AU_ANY
  },
  {"rolechange", TS_ROLE_CHANGE, 0, DEF_TASK_FUNC (ts_role_change), FSVR_CS, AU_DBC | AU_DBO},
  {"userverify", TS_USER_VERIFY, 0, DEF_TASK_FUNC (ts_user_verify), FSVR_SA_CS, AU_ANY},
  {"runsqlstatement", TS_RUN_SQL_STATEMENT, 0, DEF_TASK_FUNC (ts_run_sql_statement), FSVR_SA_CS, AU_DBC | AU_DBO},
  {"writeandsaveconf", TS_WRITE_AND_SAVE_CONF, 0, DEF_TASK_FUNC (ts_write_and_save_conf), FSVR_SA_CS, AU_DBC | AU_DBO},
  {"getfiletotallinenum", TS_GET_FILE_TOTAL_LINE_NUM, 0, DEF_TASK_FUNC (ts_get_file_total_line_num), FSVR_SA_CS, AU_ANY},
  {"copyfolder", TS_COPY_FOLDER, 0, DEF_TASK_FUNC (ts_copy_folder), FSVR_SA_CS, AU_DBC | AU_DBO},
  {"deletefolder", TS_DELETE_FOLDER, 0, DEF_TASK_FUNC (ts_delete_folder), FSVR_SA_CS, AU_DBC | AU_DBO},
  {
    "getfolderswithkeyword", TS_GET_FOLDERS_WITH_KEYWORD, 0,DEF_TASK_FUNC (ts_get_folders_with_keyword),
    FSVR_SA_CS, AU_ANY
  },
  {"getenvvarbyname", TS_GET_ENVVAR_BY_NAME, 0, DEF_TASK_FUNC (ts_get_envvar_by_name), FSVR_SA_CS, AU_ADMIN},
  {"errortrace", TS_ERROR_TRACE, 0, DEF_TASK_FUNC (ts_error_trace), FSVR_SA_CS, AU_ANY},
  {"login", TS_LOGIN, 0, DEF_TASK_FUNC (ts_login), FSVR_SA_CS, AU_ANY},
  {"logout", TS_LOGOUT, 0, DEF_TASK_FUNC (ts_logout), FSVR_SA_CS, AU_ANY},
  {"getcmsenv", TS_GET_CMS_ENV, 0, DEF_TASK_FUNC (ts_get_cms_env), FSVR_SA_CS, AU_ANY},
  {"keepalive", TS_KEEPALIVE, 0, DEF_TASK_FUNC (ts_keepalive), FSVR_CS, AU_ANY},
  {"removefiles", TS_REMOVE_FILES, 0, DEF_TASK_FUNC (ts_remove_files), FSVR_NONE, AU_DBC | AU_DBO},
  {"dbspace", TS_DB_SPACE_INFO, 0, DEF_TASK_FUNC (ts_dbs_spaceInfo), FSVR_NONE, AU_ANY},
  {"shard_start", TS_SHARD_START, 0, DEF_TASK_FUNC (ts_shard_start), FSVR_NONE, AU_BRK},
  {"shard_stop", TS_SHARD_STOP, 0, DEF_TASK_FUNC (ts_shard_stop), FSVR_NONE, AU_BRK},
  {"getshardinfo", TS_GET_SHARD_INFO, 0, DEF_TASK_FUNC (ts_get_shard_info), FSVR_NONE, AU_ANY},
  {"getshardstatus", TS_GET_SHARD_STATUS, 0, DEF_TASK_FUNC (ts_get_shard_status), FSVR_NONE, AU_ANY},
  {"broker_changer", TS_BROKER_CHANGER, 0, DEF_TASK_FUNC (ts_broker_changer), FSVR_NONE, AU_BRK},
  {"ha_start", TS_HA_START, 0, DEF_TASK_FUNC (ts_ha_start), FSVR_NONE, AU_DBC | AU_DBO},
  {"ha_stop", TS_HA_STOP, 0, DEF_TASK_FUNC (ts_ha_stop), FSVR_NONE, AU_DBC | AU_DBO},
  {"ha_status", TS_HA_STATUS, 0, DEF_TASK_FUNC (ts_ha_status), FSVR_NONE, AU_ANY},
  {"ha_copylogdb", TS_HA_COPYLOGDB, 0, DEF_TASK_FUNC (ts_ha_copylogdb), FSVR_NONE, AU_DBC | AU_DBO},
  {"ha_applylogdb", TS_HA_APPLYLOGDB, 0, DEF_TASK_FUNC (ts_ha_applylogdb), FSVR_NONE, AU_DBC | AU_DBO},
  {"ha_reload", TS_HA_RELOAD, 0, DEF_TASK_FUNC (ts_ha_reload), FSVR_NONE, AU_DBC | AU_DBO},
  {"list_dir", TS_LIST_DIR, 0, DEF_TASK_FUNC (ts_list_dir), FSVR_NONE, AU_ANY},
  {"autoupdate", TS_AUTO_UPDATE, 0, DEF_TASK_FUNC (ts_auto_update), FSVR_NONE, AU_ADMIN},
  {"isupdatesuccess", TS_IS_UPDATE_SUCCESS, 0, DEF_TASK_FUNC (ts_is_update_success), FSVR_NONE, AU_ADMIN},
  {"monitorprocess", TS_MONITOR_PROCESS, 0, DEF_TASK_FUNC (ts_monitor_process), FSVR_NONE, AU_ANY},
#if !defined (NDEBUG)
  {"runscript", TS_RUN_SCRIPT, 0, DEF_TASK_FUNC (ts_run_script), FSVR_SA_CS, AU_ADMIN},
  {"generatecert", TS_GENERATE_CERT, 0, DEF_TASK_FUNC (ts_generate_cert), FSVR_NONE, AU_ADMIN},
#endif
  {"start_statdump", TS_START_STATDUMP, 0, DEF_TASK_FUNC (ts_start_statdump), FSVR_CS, AU_DBC | AU_DBO | AU_MON},
  {"stop_statdump", TS_STOP_STATDUMP, 0, DEF_TASK_FUNC (ts_stop_statdump), FSVR_CS, AU_DBC | AU_DBO | AU_MON},
  {NULL, TS_UNDEFINED, 0, NULL, FSVR_NONE, 0}
};

#if defined(WINDOWS)

typedef BOOL (WINAPI *GET_SYSTEM_TIMES) (LPFILETIME, LPFILETIME, LPFILETIME);
typedef NTSTATUS (WINAPI *NT_QUERY_SYSTEM_INFORMATION) (SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);

/*
 * 0 - init_state.
 * 1 - load GetSystemTime.
 * 2 - load NtQuerySystemInformation.
 * 3 - error state.
 */
static volatile int s_symbol_loaded = 0;
static volatile GET_SYSTEM_TIMES s_pfnGetSystemTimes = NULL;
static volatile NT_QUERY_SYSTEM_INFORMATION s_pfnNtQuerySystemInformation = NULL;
#endif

static int _maybe_ip_addr (char *hostname);
static int _ip_equal_addrinfo (struct addrinfo *ai, char *token);
static int get_short_filename (char *ret_name, int ret_name_len,
			       char *short_filename);
static bool delete_directory (const std::string &path);
bool attempt_to_access_parent_dir (const char *path);

/*
 * We allow $CUBRID on Linux and %CUBRID% on Windows.
 */

#if defined (WINDOWS)
const std::string FORBIDDEN_CHARS = "` \t$&(|)><\n\r*;{}[]";
#else
const std::string FORBIDDEN_CHARS = "` \t%&(|)><\n\r;*{}[]";
#endif

int
_op_check_is_localhost (char *token, char *hname)
{
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  int ret = -1;

  memset (&hints, 0, sizeof (hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;

  /* if token is an ip address. */
  if (_maybe_ip_addr (token) > 0)
    {
      /* if token equal 127.0.0.1 or the ip is in the list of hname. */
      if (getaddrinfo (hname, NULL, &hints, &res) != 0 || res == NULL)
	{
	  return -1;
	}

      if ((strcmp (token, "127.0.0.1") == 0)
	  || _ip_equal_addrinfo (res, token) == 0)
	{
	  ret = 0;
	}
    }
  else
    {
      /*
      * if token is not an ip address,
      * then compare it with the hostname ignore case.
      */
      if ((strcasecmp (token, hname) == 0)
	  || (strcasecmp (token, "localhost") == 0))
	{
	  ret = 0;
	}
    }

  if (res != NULL)
    {
      freeaddrinfo (res);
    }

  return ret;
}

static int
_maybe_ip_addr (char *hostname)
{
  if (hostname == NULL)
    {
      return 0;
    }
  return (isdigit (hostname[0]) ? 1 : 0);
}

static int
_ip_equal_addrinfo (struct addrinfo *ai, char *token)
{
  struct addrinfo *cur;
  int retval = -1;
  char tmpstr[INET_ADDRSTRLEN];

  if (ai == NULL)
    {
      return retval;
    }

  for (cur = ai; cur != NULL; cur = cur->ai_next)
    {
      struct sockaddr_in *sin = (struct sockaddr_in *) cur->ai_addr;

      /* change ip address of hname to string. */
      if (inet_ntop (AF_INET, &sin->sin_addr, tmpstr, sizeof (tmpstr)) == NULL)
	{
	  continue;
	}

      /* compare the ip string with token. */
      if (strcmp (token, tmpstr) == 0)
	{
	  retval = 0;
	  break;
	}
    }
  return retval;
}

void
append_host_to_dbname (char *name_buf, const char *dbname, int buf_len)
{
  snprintf (name_buf, buf_len, "%s@127.0.0.1", dbname);
}

/*
 * strip_host_from_dbname () - copy dbname into name_buf without the
 * "@host" part, so "demodb" and "demodb@127.0.0.1" both name the local db
 *   return: 0 on success, -1 if the name part is empty or does not fit
 */
int
strip_host_from_dbname (char *name_buf, const char *dbname, int buf_len)
{
  const char *at;
  size_t len;

  if (name_buf == NULL || dbname == NULL || buf_len <= 0)
    {
      return -1;
    }

  at = strchr (dbname, '@');
  len = (at != NULL) ? (size_t) (at - dbname) : strlen (dbname);
  if (len == 0 || len >= (size_t) buf_len)
    {
      return -1;
    }

  memcpy (name_buf, dbname, len);
  name_buf[len] = '\0';
  return 0;
}

void *
increase_capacity (void *ptr, int block_size, int old_count, int new_count)
{
  if (new_count <= old_count || new_count <= 0)
    {
      return NULL;
    }

  if (ptr == NULL)
    {
      if ((ptr = MALLOC (block_size * new_count)) == NULL)
	{
	  return NULL;
	}
      memset (ptr, 0, block_size * new_count);
    }
  else
    {
      void *new_ptr = realloc (ptr, block_size * new_count);
      if (new_ptr == NULL)
	{
	  free (ptr);
	  return NULL;
	}
      ptr = new_ptr;
      memset ((char *) ptr + old_count * block_size, 0,
	      block_size * (new_count - old_count));
    }

  return ptr;
}

char *
strcpy_limit (char *dest, const char *src, int buf_len)
{
  strncpy (dest, src, buf_len - 1);
  dest[buf_len - 1] = '\0';
  return dest;
}

int
ut_getdelim (char **lineptr, int *n, int delimiter, FILE *fp)
{
  int result = -1;
  int cur_len = 0;
  int c;

  if (lineptr == NULL || n == NULL || fp == NULL)
    {
      return -1;
    }

  if (*lineptr == NULL || *n == 0)
    {
      char *new_lineptr;
      *n = MIN_CHUNK;
      new_lineptr = (char *) realloc (*lineptr, *n);

      if (new_lineptr == NULL)
	{
	  return -1;
	}
      *lineptr = new_lineptr;
    }

  for (;;)
    {
      c = getc (fp);
      if (c == EOF)
	{
	  result = -1;
	  break;
	}

      /* Make enough space for len+1 (for final NUL) bytes. */
      if (cur_len + 1 >= *n)
	{
	  int line_len = 2 * *n + 1;
	  char *new_lineptr;

	  if (line_len > MAX_LINE)
	    {
	      line_len = MAX_LINE;
	    }
	  if (cur_len + 1 >= line_len)
	    {
	      return -1;
	    }

	  new_lineptr = (char *) realloc (*lineptr, line_len);
	  if (new_lineptr == NULL)
	    {
	      return -1;
	    }

	  *lineptr = new_lineptr;
	  *n = line_len;
	}
      (*lineptr)[cur_len] = c;
      cur_len++;

      if (c == delimiter)
	{
	  break;
	}
    }
  (*lineptr)[cur_len] = '\0';
  result = cur_len ? cur_len : result;

  return result;
}

int
ut_getline (char **lineptr, int *n, FILE *fp)
{
  return ut_getdelim (lineptr, n, '\n', fp);
}

void
uRemoveCRLF (char *str)
{
  size_t len;

  if (str == NULL)
    {
      return;
    }

  len = strlen (str);
  while (len > 0 && (str[len - 1] == 10 || str[len - 1] == 13))
    {
      str[--len] = '\0';
    }
}

char *
time_to_str (time_t t, const char *fmt, char *buf, int type)
{
  struct tm ltm = {};
  struct tm *tm_p;

  tm_p = LOCALTIME_R (&t, &ltm);
  if (tm_p == NULL)
    {
      *buf = '\0';
      return buf;
    }

  if (type == TIME_STR_FMT_DATE)
    {
      sprintf (buf, fmt, ltm.tm_year + 1900, ltm.tm_mon + 1, ltm.tm_mday);
    }
  else if (type == TIME_STR_FMT_TIME)
    {
      sprintf (buf, fmt, ltm.tm_hour, ltm.tm_min, ltm.tm_sec);
    }
  else                /* TIME_STR_FMT_DATE_TIME */
    sprintf (buf, fmt, ltm.tm_year + 1900, ltm.tm_mon + 1, ltm.tm_mday,
	     ltm.tm_hour, ltm.tm_min, ltm.tm_sec);
  return buf;
}

int
uStringEqual (const char *str1, const char *str2)
{
  if (str1 == NULL || str2 == NULL)
    {
      return 0;
    }
  if (strcmp (str1, str2) == 0)
    {
      return 1;
    }
  return 0;
}

int
uStringEqualIgnoreCase (const char *str1, const char *str2)
{
  if (str1 == NULL || str2 == NULL)
    {
      return 0;
    }
  if (strcasecmp (str1, str2) == 0)
    {
      return 1;
    }
  return 0;
}

void
write_manager_error_log (const char *protocol_str, const char *msg)
{
  char message[DBMT_ERROR_MSG_SIZE];

  snprintf (message, DBMT_ERROR_MSG_SIZE, "%s %s", protocol_str, msg);

  LOG_ERROR ("%s", message);
}

/*
 * ut_log_msg_with_login_ip () - the message part of an access or error log
 *   line, with the session's login IP appended when the request came from
 *   another address.
 *
 *   _IP is the IP the session logged in from (set by token validation) and
 *   _CLIENTIP the address this request came from; both are in the form of
 *   ut_normalize_ip (). When they differ, " login_ip=<_IP>" is appended to
 *   msg, at the end so that the fields before it keep their positions
 *   (loadaccesslog reads them by position). A request without a validated
 *   token (login) has no _IP and gets msg unchanged.
 *
 *   The log writers cut "<head> <msg>" at DBMT_ERROR_MSG_SIZE; msg is cut
 *   here instead so that login_ip is kept.
 *
 *   return: msg, or buf holding msg with login_ip
 *   req(in): request
 *   head(in): the part of the line before msg
 *   msg(in): message
 *   buf(out): buffer for msg with login_ip
 *   buf_size(in): size of buf
 */
static const char *
ut_log_msg_with_login_ip (nvplist *req, const char *head, const char *msg,
			  char *buf, size_t buf_size)
{
  const char *login_ip, *client_ip;
  char suffix[sizeof (" login_ip=") + DBMT_USER_IP_LEN];
  int room;

  login_ip = nv_get_val (req, "_IP");
  client_ip = nv_get_val (req, "_CLIENTIP");
  if (login_ip == NULL || login_ip[0] == '\0'
      || (client_ip != NULL && strcmp (login_ip, client_ip) == 0))
    {
      return msg;
    }

  snprintf (suffix, sizeof (suffix), "%slogin_ip=%s",
	    (msg[0] != '\0') ? " " : "", login_ip);

  /* DBMT_ERROR_MSG_SIZE - NUL - head - ' ' - suffix */
  room = DBMT_ERROR_MSG_SIZE - 1 - (int) strlen (head) - 1 - (int) strlen (suffix);
  if (room < 0)
    {
      room = 0;
    }

  snprintf (buf, buf_size, "%.*s%s", room, msg, suffix);

  return buf;
}

void
ut_error_log (nvplist *req, const char *errmsg)
{
  const char *id, *addr, *task;
  char strbuf[512];
  char msgbuf[DBMT_ERROR_MSG_SIZE];

  /* _TASK is the task that runs (cub_cm_request_handler ()) */
  if ((task = nv_get_val (req, "_TASK")) == NULL
      && (task = nv_get_val (req, "task")) == NULL)
    {
      task = "-";
    }
  if ((addr = nv_get_val (req, "_CLIENTIP")) == NULL)
    {
      addr = "-";
    }
  if ((id = nv_get_val (req, "_ID")) == NULL)
    {
      id = "-";
    }
  if (errmsg == NULL)
    {
      errmsg = "-";
    }

  snprintf (strbuf, sizeof (strbuf), "%s %s %s %s", ACCESS_ERR, id, addr, task);

  write_manager_error_log (strbuf,
			   ut_log_msg_with_login_ip (req, strbuf, errmsg,
			       msgbuf, sizeof (msgbuf)));
}

void
write_manager_access_log (const char *protocol_str, const char *msg)
{
  char message[DBMT_ERROR_MSG_SIZE];

  snprintf (message, DBMT_ERROR_MSG_SIZE, "%s %s", protocol_str, msg);

  LOG_INFO ("%s", message);
}

void
ut_access_log (nvplist *req, const char *msg)
{
  const char *id, *cli_addr, *task;
  char strbuf[512];
  char msgbuf[DBMT_ERROR_MSG_SIZE];

  strbuf[0] = '\0';

  /* _TASK is the task that runs (cub_cm_request_handler ()) */
  if ((task = nv_get_val (req, "_TASK")) == NULL
      && (task = nv_get_val (req, "task")) == NULL)
    {
      task = "-";
    }
  if ((cli_addr = nv_get_val (req, "_CLIENTIP")) == NULL)
    {
      cli_addr = "-";
    }
  if ((id = nv_get_val (req, "_ID")) == NULL)
    {
      id = "-";
    }
  if (msg == NULL)
    {
      msg = "";
    }

  snprintf (strbuf, sizeof (strbuf), "%s %s %s %s", ACCESS_LOG, id, cli_addr, task);

  write_manager_access_log (strbuf,
			    ut_log_msg_with_login_ip (req, strbuf, msg,
				msgbuf, sizeof (msgbuf)));
}

/* the session keeps a normalized address in user_ip (DBMT_USER_IP_LEN) */
static_assert (DBMT_USER_IP_LEN >= INET6_ADDRSTRLEN,
	       "DBMT_USER_IP_LEN is smaller than INET6_ADDRSTRLEN");

int
ut_get_task_info (const char *task, char *access_log_flag,
		  T_TASK_FUNC *task_func, T_USER_AUTH *auth)
{
  int i;

  for (i = 0; task_info[i].task_str != NULL; i++)
    {
      if (uStringEqual (task, task_info[i].task_str))
	{
	  if (access_log_flag)
	    {
	      *access_log_flag = task_info[i].access_log_flag;
	    }
	  if (task_func)
	    {
	      *task_func = task_info[i].task_func;
	    }

	  if (auth)
	    {
	      *auth = task_info[i].user_auth;
	    }
	  return task_info[i].task_code;
	}
    }

  return TS_UNDEFINED;
}

int
ut_send_response (SOCKET fd, nvplist *res)
{
  int i;

  if (res == NULL)
    {
      return -1;
    }

  for (i = 0; i < res->nvplist_size; ++i)
    {
      if (res->nvpairs[i] == NULL)
	{
	  continue;
	}
      write_to_socket (fd, dst_buffer (res->nvpairs[i]->name),
		       dst_length (res->nvpairs[i]->name));
      write_to_socket (fd, dst_buffer (res->delimiter), res->delimiter->dlen);

      if (strncmp (res->nvpairs[i]->name->dbuf, ENCRYPT_SIGN,
		   strlen (ENCRYPT_SIGN)) == 0)
	{
	  int str_len;
	  char *encrypt_buf;

	  str_len = dst_length (res->nvpairs[i]->value);
	  str_len = MAX (str_len, MIN_ENCRYPT_LEN);

	  /* make the len to be multiple of 8. */
	  str_len = MAKE_MUTIPLE_EIGHT (str_len);

	  if ((encrypt_buf = (char *) MALLOC (str_len * 2 + 1)) == NULL)
	    {
	      return -1;
	    }

	  uEncrypt (str_len, dst_buffer (res->nvpairs[i]->value),
		    encrypt_buf);
	  write_to_socket (fd, encrypt_buf, (int) strlen (encrypt_buf));

	  FREE_MEM (encrypt_buf);
	}
      else
	{
	  write_to_socket (fd, dst_buffer (res->nvpairs[i]->value),
			   dst_length (res->nvpairs[i]->value));
	}
      write_to_socket (fd, dst_buffer (res->endmarker), res->endmarker->dlen);
    }
  write_to_socket (fd, dst_buffer (res->listcloser), res->listcloser->dlen);

  return 0;
}

/*
 *  read incoming data and construct name-value pair list of request
 */
int
ut_receive_request (SOCKET fd, nvplist *req)
{
  int rc;
  char c;
  dstring *linebuf = NULL;
  char *p;

  linebuf = dst_create ();

  while ((rc = read_from_socket (fd, &c, 1)) == 1)
    {
      char *dstbuf;

      if (c == '\n')
	{
	  /* if null string, stop parsing */
	  if (dst_length (linebuf) == 0)
	    {
	      dst_destroy (linebuf);
	      return 0;
	    }

	  dstbuf = dst_buffer (linebuf);
	  if (dstbuf != NULL)
	    {
	      p = strchr (dstbuf, ':');
	      if (p)
		{
		  *p = '\0';
		  p++;
		  if (strncmp (dstbuf, ENCRYPT_SIGN, strlen (ENCRYPT_SIGN)) == 0)
		    {
		      int len;
		      char *decrypt_buf;

		      len = (int) strlen (p);
		      if (len % 2)
			{
			  goto error_return;
			}

		      len /= 2;
		      if ((decrypt_buf = (char *) MALLOC (len + 1)) == NULL)
			{
			  goto error_return;
			}

		      /* decrypt the value. */
		      uDecrypt (len, p, decrypt_buf);
		      nv_add_nvp (req, dstbuf + strlen (ENCRYPT_SIGN),
				  decrypt_buf);
		      free (decrypt_buf);
		    }
		  else
		    {
		      nv_add_nvp (req, dst_buffer (linebuf), p);
		    }
		}
	    }
	  dst_reset (linebuf);
	}
      else
	{
	  if (c != '\r')
	    {
	      dst_append (linebuf, &c, 1);
	    }
	}
    }

error_return:
  dst_destroy (linebuf);
  return -1;
}

#if !defined (WINDOWS)
#if !defined (UT_DAEMON_START_TIMEOUT_SEC)
#define UT_DAEMON_START_TIMEOUT_SEC     60
#endif

/*
 * wait_daemon_started () - in the parent of ut_daemon_start (), wait for the
 *   daemon to report its start on the pipe
 *
 *   return: the exit code of the parent: 0 if the daemon reported that it
 *           started, 1 if it ended without reporting (it printed why), or
 *           did not report within UT_DAEMON_START_TIMEOUT_SEC
 *   fd(in): read end of the pipe
 *   child(in): pid of the daemon, for the message
 */
static int
wait_daemon_started (int fd, int child)
{
  struct pollfd pfd;
  time_t deadline = time (NULL) + UT_DAEMON_START_TIMEOUT_SEC;
  char c;

  for (;;)
    {
      time_t now = time (NULL);
      int r;
      ssize_t n;

      if (now >= deadline)
	{
	  char msg[DBMT_ERROR_MSG_SIZE];

	  snprintf (msg, sizeof (msg),
		    "CUBRID Manager Server : the server process (pid %d) did not report its start within %d "
		    "seconds; see %s.\n", child, UT_DAEMON_START_TIMEOUT_SEC, sco.szErrorLog);
	  ut_record_cubrid_utility_log_stderr (msg);
	  return 1;
	}
      pfd.fd = fd;
      pfd.events = POLLIN;
      pfd.revents = 0;
      r = poll (&pfd, 1, (int) (deadline - now) * 1000);
      if (r < 0 && errno == EINTR)
	{
	  continue;
	}
      if (r <= 0)
	{
	  continue;		/* timed out: the deadline check above reports it */
	}
      n = read (fd, &c, 1);
      if (n < 0 && errno == EINTR)
	{
	  continue;
	}
      /* 'S': started; EOF: the daemon ended before starting, after printing why */
      return (n == 1 && c == 'S') ? 0 : 1;
    }
}
#endif

/*
 * ut_daemon_start () - detach from the terminal and continue in a child
 *
 *   The parent does not return: it waits until the child reports its start
 *   with ut_daemon_started () and exits with 0, or exits with 1 when the child
 *   ends without reporting (a failed start, which the child prints on stderr
 *   before it exits) or does not report in time. So the program that runs
 *   "cub_manager start" gets the result of the start, after its messages.
 *   Nothing is done on Windows.
 *
 *   ready_fd(out): in the child, the write end of the pipe to report on
 *                  (close on exec, so that the programs tasks run do not keep
 *                  it); -1 when there is none
 */
void
ut_daemon_start (int *ready_fd)
{
  *ready_fd = -1;
#if defined(WINDOWS)
  return;
#else
  int childpid;
  int fds[2];
  bool have_pipe;

  have_pipe = (pipe (fds) == 0);
  if (have_pipe)
    {
      (void) fcntl (fds[0], F_SETFD, FD_CLOEXEC);
      (void) fcntl (fds[1], F_SETFD, FD_CLOEXEC);
    }

  /* Ignore the terminal stop signals */
  signal (SIGTTOU, SIG_IGN);
  signal (SIGTTIN, SIG_IGN);
  signal (SIGTSTP, SIG_IGN);

  /* setpgrp(); */
  setsid ();			/* become process group leader and  */
  /* disconnect from control terminal */

  signal (SIGHUP, SIG_IGN);
  childpid = PROC_FORK ();	/* to prevent from reaquiring control terminal */
  if (childpid > 0)
    {
      if (!have_pipe)
	{
	  exit (0);		/* kill parent */
	}
      close (fds[1]);
      exit (wait_daemon_started (fds[0], childpid));
    }

  if (have_pipe)
    {
      close (fds[0]);
      *ready_fd = fds[1];
    }
#endif /* ifndef WINDOWS */
}

/*
 * ut_daemon_started () - in the child of ut_daemon_start (), report that the
 *   server has started, so that the parent exits with 0, and close the pipe
 *
 *   ready_fd(in/out): the write end from ut_daemon_start (); set to -1
 */
void
ut_daemon_started (int *ready_fd)
{
#if !defined(WINDOWS)
  if (*ready_fd >= 0)
    {
      char c = 'S';

      /* SIGPIPE is ignored: if the parent gave up waiting, this fails with EPIPE */
      while (write (*ready_fd, &c, 1) < 0 && errno == EINTR)
	{
	  ;
	}
      close (*ready_fd);
    }
#endif
  *ready_fd = -1;
}

int
ut_write_pid (char *pid_file)
{
  FILE *pidfp;

  pidfp = fopen (pid_file, "w");
  if (pidfp == NULL)
    {
      perror ("fopen");
      return -1;
    }
  fprintf (pidfp, "%d\n", (int) getpid ());
  fclose (pidfp);
  return 0;
}

void
server_fd_clear (fd_set srv_fds)
{
#if !defined(WINDOWS)
  SOCKET i;
  int fd;

  for (i = 3; i < 1024; i++)
    {
      if (!FD_ISSET (i, &srv_fds))
	{
	  close (i);
	}
    }

  fd = open ("/dev/null", O_RDWR);
#ifndef DIAG_DEBUG
  dup2 (fd, 1);
#endif
  dup2 (fd, 2);
#endif /* !WINDOWS */
}

int
uRetrieveDBDirectory (const char *dbname, char *target)
{
  int ret_val = ERR_NO_ERROR;
#ifdef    WINDOWS
  char temp_name[512];
#endif

  ret_val = uReadDBtxtFile (dbname, 1, target);
#ifdef    WINDOWS
  if (ret_val == ERR_NO_ERROR)
    {
      strcpy (temp_name, target);
      memset (target, '\0', strlen (target));
      if (GetLongPathName (temp_name, target, PATH_MAX) == 0)
	{
	  strcpy (target, temp_name);
	}
    }
#endif

  return ret_val;
}

int
_isRegisteredDB (char *dn)
{
  if (uReadDBtxtFile (dn, 0, NULL) == ERR_NO_ERROR)
    {
      return 1;
    }

  return 0;
}

#if 0
/* dblist should have enough space  */
/* db names are delimited by '\0' for ease of using it */
int
uReadDBnfo (char *dblist)
{
  int retval = 0;
  char strbuf[512];
  char *p;
  FILE *infp;
  int lock_fd;

  lock_fd =
	  uCreateLockFile (conf_get_dbmt_file (FID_LOCK_PSVR_DBINFO, strbuf));
  if (lock_fd < 0)
    {
      return -1;
    }

  infp = fopen (conf_get_dbmt_file (FID_PSVR_DBINFO_TEMP, strbuf), "r");
  if (infp == NULL)
    {
      retval = -1;
    }
  else
    {
      fgets (strbuf, sizeof (strbuf), infp);
      retval = atoi (strbuf);

      p = dblist;
      while (fgets (strbuf, sizeof (strbuf), infp))
	{
	  ut_trim (strbuf);
	  strcpy (p, strbuf);
	  p += (strlen (p) + 1);
	}
      fclose (infp);
    }

  uRemoveLockFile (lock_fd);

  return retval;
}
#endif
void
uWriteDBnfo (void)
{
  T_SERVER_STATUS_RESULT *cmd_res;

  cmd_res = cmd_cms_server_status ();
  uWriteDBnfo2 (cmd_res);
  cmd_cms_result_free (cmd_res);
}

void
uWriteDBnfo2 (T_SERVER_STATUS_RESULT *cmd_res)
{
  int i;
  int dbcnt;
  char strbuf[1024];
  int dbvect[MAX_INSTALLED_DB] = { 0 };
  FILE *outfp;
  T_SERVER_STATUS_INFO *info;

  file_resource_guard guard (*cm_cmdbinfo_temp_mutex (), FID_LOCK_PSVR_DBINFO);
  if (!guard.ok ())
    {
      return;
    }

  outfp = fopen (conf_get_dbmt_file (FID_PSVR_DBINFO_TEMP, strbuf), "w");
  if (outfp != NULL)
    {
      dbcnt = 0;
      if (cmd_res == NULL)
	{
	  fprintf (outfp, "%d\n", dbcnt);
	}
      else
	{
	  info = (T_SERVER_STATUS_INFO *) cmd_res->result;
	  for (i = 0; i < cmd_res->num_result && dbcnt < MAX_INSTALLED_DB; i++)
	    {
	      if (dbcnt >= MAX_INSTALLED_DB)
		{
		  break;
		}

	      if (_isRegisteredDB (info[i].db_name))
		{
		  dbvect[dbcnt] = i;
		  ++dbcnt;
		}
	    }
	  fprintf (outfp, "%d\n", dbcnt);
	  info = (T_SERVER_STATUS_INFO *) cmd_res->result;
	  for (i = 0; i < dbcnt; i++)
	    {
	      fprintf (outfp, "%s\n", info[dbvect[i]].db_name);
	    }
	}
      fclose (outfp);
    }
}

/*
 * _host_is_resolvable () - thread-safe replacement for the gethostbyname (name) == NULL
 */
static int
_host_is_resolvable (const char *name)
{
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  int ok;

  memset (&hints, 0, sizeof (hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;

  ok = (getaddrinfo (name, NULL, &hints, &res) == 0 && res != NULL);
  if (res != NULL)
    {
      freeaddrinfo (res);
    }
  return ok;
}

int
ut_get_dblist (nvplist *res, char dbdir_flag)
{
  FILE *infile;
  char *dbinfo[4];
  char strbuf[1024], file[PATH_MAX];
  char hname[128];
  char *token = NULL;
  char *saveptr;

  snprintf (file, PATH_MAX - 1, "%s/%s", sco.szCubrid_databases,
	    CUBRID_DATABASE_TXT);
  if ((infile = fopen (file, "rt")) == NULL)
    {
      return ERR_DATABASETXT_OPEN;
    }

  memset (hname, 0, sizeof (hname));
  gethostname (hname, sizeof (hname));
  if (!_host_is_resolvable (hname))
    {
      fclose (infile);
      return ERR_NO_ERROR;
    }

  nv_add_nvp (res, "open", "dblist");
  while (fgets (strbuf, sizeof (strbuf), infile))
    {
      ut_trim (strbuf);

      if ((strbuf[0] == '#') || (string_tokenize (strbuf, dbinfo, 4) < 0))
	{
	  continue;
	}

      for (token = STRTOK (dbinfo[2], ":", &saveptr); token != NULL;
	   token = STRTOK (NULL, ":", &saveptr))
	{
	  if (!_host_is_resolvable (token))
	    {
	      continue;
	    }

	  if (_op_check_is_localhost (token, hname) >= 0)
	    {
#ifdef JSON_SUPPORT
	      nv_add_nvp (res, "open", "dbs");
#endif
	      nv_add_nvp (res, "dbname", dbinfo[0]);

	      if (dbdir_flag)
		{
		  nv_add_nvp (res, "dbdir", dbinfo[1]);
		}
#ifdef JSON_SUPPORT
	      nv_add_nvp (res, "close", "dbs");
#endif
	      break;
	    }
	}
    }
  nv_add_nvp (res, "close", "dblist");
  fclose (infile);
  return ERR_NO_ERROR;
}

int
uCreateLockFile (char *lockfile, int timeout_ms)
{
  int outfd;
#if !defined(WINDOWS)
  struct flock lock;
#endif
  /*
   * How long to keep retrying a contended lock before giving up.
   */
#if defined(WINDOWS)
  const int retry_interval_ms = 100;    /* poll cadence: ~100ms on Windows */
#else
  const int retry_interval_ms = 10;     /* poll cadence: ~10ms on POSIX */
#endif
  int max_lock_retry;
  int lock_retry;

  if (timeout_ms < 0)
    {
      timeout_ms = 0;
    }
  max_lock_retry = timeout_ms / retry_interval_ms;

  outfd = open (lockfile, O_WRONLY | O_CREAT | O_TRUNC, 0666);

  if (outfd < 0)
    {
      return outfd;
    }

#if defined(WINDOWS)
  for (lock_retry = 0; _locking (outfd, _LK_NBLCK, 1) < 0; lock_retry++)
    {
      if (lock_retry >= max_lock_retry)
	{
	  /*
	   * give up: close the fd we opened above before reporting
	   * failure.
	   */
	  close (outfd);
	  return -1;
	}
      Sleep (retry_interval_ms);
    }
#else
  lock.l_type = F_WRLCK;
  lock.l_start = 0;
  lock.l_whence = SEEK_SET;
  lock.l_len = 0;

  for (lock_retry = 0; fcntl (outfd, F_SETLK, &lock) < 0; lock_retry++)
    {
      if (lock_retry >= max_lock_retry)
	{
	  close (outfd);
	  return -1;
	}
      SLEEP_MILISEC (0, retry_interval_ms);
    }
#endif

  return outfd;
}

void
uRemoveLockFile (int outfd)
{
#if !defined(WINDOWS)
  struct flock lock;

  lock.l_type = F_UNLCK;
  lock.l_start = 0;
  lock.l_whence = SEEK_SET;
  lock.l_len = 0;
#endif

#if defined(WINDOWS)
  _locking (outfd, _LK_UNLCK, 1);
#else
  fcntl (outfd, F_SETLK, &lock);
#endif
  close (outfd);
}

int
uRemoveDir (char *dir, int remove_file_in_dir)
{
  if (dir == NULL)
    {
      return ERR_DIR_REMOVE_FAIL;
    }

  if (access (dir, F_OK) != 0)
    {
      return ERR_NO_ERROR;
    }

  return delete_directory (dir) ? ERR_NO_ERROR  : ERR_DIR_REMOVE_FAIL;
}

#if defined(WINDOWS)
/*
 * folder_copy () does not follow links inside the tree. is_authorized_dirname
 * () checked only the top source and destination directories, so a link
 * below them must not lead the copy to a protected file (read) or under
 * a program directory ($CUBRID/bin, lib, java) (write).
 *
 * win_is_link_entry () - the entry found by FindFirstFile ()/FindNextFile ()
 *   is a symbolic link or a junction. Other reparse points (deduplicated or
 *   cloud files) are ordinary files and are copied.
 */
static bool
win_is_link_entry (const WIN32_FIND_DATA *data)
{
  return (data->dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
	 && (data->dwReserved0 == IO_REPARSE_TAG_SYMLINK
	     || data->dwReserved0 == IO_REPARSE_TAG_MOUNT_POINT);
}

/* `path` exists and is a reparse point (link, junction, ...) */
static bool
win_is_reparse_point (const char *path)
{
  DWORD attrs = GetFileAttributes (path);

  return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT);
}

/*
 * folder_copy () - copy the tree `src_folder` into `dest_folder`, creating
 *   it if needed, for copyfolder.
 *
 *   Each file is copied with ut_copy_file (): a file that already exists in
 *   the destination and is executable is not overwritten, and the copy fails
 *   with the reason in _dbmt_error; a new file is created without execute
 *   bits. On any other failure _dbmt_error is not changed. Files copied
 *   before a failure stay; dest_folder is removed only if this call created
 *   it.
 *
 *   return: 0, or -1 on failure
 */
int
folder_copy (const char *src_folder, const char *dest_folder, char *_dbmt_error)
{
  WIN32_FIND_DATA FileData;
  HANDLE hSearch = INVALID_HANDLE_VALUE;
  DWORD dwAttrs;
  char src_dir[PATH_MAX];
  char dest_dir[PATH_MAX];
  char search_file[PATH_MAX];
  int retval = 0;
  bool dest_created = false;

  if (src_folder == NULL || dest_folder == NULL)
    {
      goto err_return;
    }

  strcpy_limit (src_dir, src_folder, sizeof (src_dir));
  strcpy_limit (dest_dir, dest_folder, sizeof (dest_dir));
  ut_trim (src_dir);
  ut_trim (dest_dir);

  /* create a new directory. */
  if (access (dest_dir, F_OK) != 0)
    {
      if (uCreateDir (dest_dir) != ERR_NO_ERROR)
	{
	  goto err_return;
	}
      dest_created = true;
    }

  if (access (src_dir, F_OK) != 0 || access (dest_dir, F_OK) != 0)
    {
      goto err_clean_return;
    }

  unix_style_path (src_dir);
  unix_style_path (dest_dir);

  /* Start searching for text files in the current directory. */
  snprintf (search_file, sizeof (search_file), "%s/*", src_dir);
  hSearch = FindFirstFile (search_file, &FileData);

  if (hSearch == INVALID_HANDLE_VALUE)
    {
      goto err_clean_return;
    }

  /*
   * FindFirstFile () already returned the first entry, which is not always
   * ".", so it is handled before FindNextFile () is called
   */
  do
    {
      char src_path[PATH_MAX];
      char dest_path[PATH_MAX];

      snprintf (src_path, PATH_MAX - 1, "%s/%s", src_dir, FileData.cFileName);
      snprintf (dest_path, PATH_MAX - 1, "%s/%s", dest_dir,
		FileData.cFileName);

      if (strcmp (FileData.cFileName, ".") == 0
	  || strcmp (FileData.cFileName, "..") == 0)
	{
	  continue;
	}

      /*
       * Do not follow links (see win_is_link_entry ()): a link or junction in
       * the source fails the copy (creating one needs a privilege CMS may
       * not have), and nothing is written through one in the destination.
       */
      if (win_is_link_entry (&FileData) || win_is_reparse_point (dest_path))
	{
	  goto err_clean_return;
	}

      /* a directory may carry other attributes too (read-only, hidden, ...) */
      if (FileData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
	{

	  if (folder_copy (src_path, dest_path, _dbmt_error) < 0)
	    {
	      goto err_clean_return;
	    }
	  continue;
	}

      /* never into an executable file, see ut_copy_file () */
      if (ut_copy_file (src_path, dest_path, _dbmt_error, DBMT_ERROR_MSG_SIZE) == CONTENT_WRITE_OK)
	{
	  dwAttrs = GetFileAttributes (dest_path);
	  if (dwAttrs == INVALID_FILE_ATTRIBUTES)
	    {
	      goto err_clean_return;
	    }
	}
      else
	{
	  goto err_clean_return;
	}
    }
  while (FindNextFile (hSearch, &FileData));

  /* Close the search handle. */
  FindClose (hSearch);

  return 0;

err_clean_return:
  /* close the search handle first, so that dest_dir can be removed */
  if (hSearch != INVALID_HANDLE_VALUE)
    {
      FindClose (hSearch);
      hSearch = INVALID_HANDLE_VALUE;
    }
  /*
   * remove dest_dir only when this call created it: an existing directory may
   * hold files that have nothing to do with this copy
   */
  if (dest_created)
    {
      uRemoveDir (dest_dir, REMOVE_DIR_FORCED);
    }
err_return:
  if (hSearch != INVALID_HANDLE_VALUE)
    {
      FindClose (hSearch);
    }
  return -1;
}
#else
/* folder_copy () - see the Windows version above */
int
folder_copy (const char *src_folder, const char *dest_folder, char *_dbmt_error)
{
  char src_dir[PATH_MAX];
  char dest_dir[PATH_MAX];
  struct dirent *dirp;
  struct stat statbuf;
  DIR *dp = NULL;
  bool dest_created = false;

  if (src_folder == NULL || dest_folder == NULL)
    {
      goto err_return;
    }

  strcpy_limit (src_dir, src_folder, sizeof (src_dir));
  strcpy_limit (dest_dir, dest_folder, sizeof (dest_dir));
  ut_trim (src_dir);
  ut_trim (dest_dir);

  if (access (dest_dir, F_OK) != 0)
    {
      if (uCreateDir (dest_dir) != ERR_NO_ERROR)
	{
	  goto err_return;
	}
      dest_created = true;
    }

  if (access (src_dir, F_OK) != 0 || access (dest_dir, F_OK) != 0)
    {
      goto err_clean_return;
    }

  stat (src_dir, &statbuf);
  chmod (dest_dir, statbuf.st_mode);

  /* copy all the files that in src_path to dest_path. */
  dp = opendir (src_dir);
  if (dp == NULL)
    {
      goto err_clean_return;
    }

  while ((dirp = readdir (dp)) != NULL)
    {
      char src_path[COMPOSED_PATH_MAX];
      char dest_path[COMPOSED_PATH_MAX];

      struct stat dest_stat;

      if (uStringEqual (dirp->d_name, ".")
	  || uStringEqual (dirp->d_name, ".."))
	{
	  continue;
	}

      snprintf (src_path, sizeof (src_path), "%s/%s", src_dir,
		dirp->d_name);
      snprintf (dest_path, sizeof (dest_path), "%s/%s", dest_dir,
		dirp->d_name);

      /*
       * Do not follow symbolic links. is_authorized_dirname () checked only
       * the top source and destination directories, so a link below them
       * must not lead the copy to a protected file (read) or under a
       * program directory ($CUBRID/bin, lib, java) (write): lstat (), not
       * stat (), and never write through a link already in the destination.
       */
      if (lstat (src_path, &statbuf) != 0)
	{
	  goto err_clean_return;
	}
      if (lstat (dest_path, &dest_stat) == 0 && S_ISLNK (dest_stat.st_mode))
	{
	  goto err_clean_return;
	}

      if (S_ISLNK (statbuf.st_mode))
	{
	  /*
	   * copy the link itself, as "cp -P" does; its target is not read. A
	   * later file task on the copy resolves the link and is checked
	   * against the protected files and the program directories as usual.
	   */
	  char target[PATH_MAX];
	  ssize_t len = readlink (src_path, target, sizeof (target) - 1);

	  if (len < 0)
	    {
	      goto err_clean_return;
	    }
	  target[len] = '\0';
	  if (lstat (dest_path, &dest_stat) == 0)
	    {
	      if (S_ISDIR (dest_stat.st_mode) || unlink (dest_path) != 0)
		{
		  goto err_clean_return;
		}
	    }
	  if (symlink (target, dest_path) != 0)
	    {
	      goto err_clean_return;
	    }
	}
      else if (S_ISDIR (statbuf.st_mode))
	{
	  if (folder_copy (src_path, dest_path, _dbmt_error) < 0)
	    {
	      goto err_clean_return;
	    }
	}
      else
	{
	  /* never into an executable file, see ut_copy_file () */
	  if (ut_copy_file (src_path, dest_path, _dbmt_error, DBMT_ERROR_MSG_SIZE) != CONTENT_WRITE_OK)
	    {
	      goto err_clean_return;
	    }
	}
    }

  closedir (dp);

  return 0;

err_clean_return:
  if (dp != NULL)
    {
      closedir (dp);
      dp = NULL;
    }
  /*
   * remove dest_dir only when this call created it: an existing directory may
   * hold files that have nothing to do with this copy
   */
  if (dest_created)
    {
      uRemoveDir (dest_dir, REMOVE_DIR_FORCED);
    }
err_return:
  if (dp != NULL)
    {
      closedir (dp);
    }
  return -1;
}
#endif

int
uCreateDir (char *new_dir)
{
  char *p, path[COMPOSED_PATH_MAX];

  /* a path that does not fit fails: a cut one is not the directory the caller checked */
  if (new_dir == NULL || strlen (new_dir) >= sizeof (path))
    {
      return ERR_DIR_CREATE_FAIL;
    }
  memset (path, 0, sizeof (path));
  strncpy (path, new_dir, sizeof (path) - 1);
  ut_trim (path);

#if defined(WINDOWS)
  unix_style_path (path);
#endif

#if defined(WINDOWS)
  if (path[0] == '/')
    {
      p = path + 1;
    }
  else if (strlen (path) > 3 && path[2] == '/')
    {
      p = path + 3;
    }
  else
    {
      return ERR_DIR_CREATE_FAIL;
    }
#else
  if (path[0] != '/')
    {
      return ERR_DIR_CREATE_FAIL;
    }
  p = path + 1;
#endif

  while (p != NULL)
    {
      p = strchr (p, '/');
      if (p != NULL)
	{
	  *p = '\0';
	}
      if (access (path, F_OK) < 0)
	{
	  if (mkdir (path, 0700) < 0)
	    {
	      return ERR_DIR_CREATE_FAIL;
	    }
	}
      if (p != NULL)
	{
	  *p = '/';
	  p++;
	}
    }
  return ERR_NO_ERROR;
}

void
close_all_fds (int init_fd)
{
  int i;

  for (i = init_fd; i < 1024; i++)
    {
      close (i);
    }
}

char *
ut_trim (char *str)
{
  char *p;
  char *s;

  if (str == NULL)
    {
      return (str);
    }

  for (s = str;
       *s != '\0' && (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r');
       s++)
    ;
  if (*s == '\0')
    {
      *str = '\0';
      return (str);
    }

  /* *s must be a non-white char */
  for (p = s; *p != '\0'; p++)
    ;
  for (p--; *p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'; p--)
    ;
  *++p = '\0';

  if (s != str)
    {
      memmove (str, s, strlen (s) + 1);
    }

  return (str);
}

#if defined(WINDOWS)
int
ut_disk_free_space (char *path)
{
  char buf[1024];
  DWORD a, b, c, d;

  strcpy (buf, path);
  ut_trim (buf);
  if (buf[1] == ':')
    {
      strcpy (buf + 2, "/");
    }
  else
    {
      strcpy (buf, "c:/");
    }

  if (GetDiskFreeSpace (buf, &a, &b, &c, &d) == 0)
    {
      return 0;
    }

  return ((c >> 10) * ((b * a) >> 10));
}
#else
int
ut_disk_free_space (char *path)
{
  struct statvfs sv;

  if (statvfs (path, &sv) < 0)
    {
      return 0;
    }

  return ((((sv.f_bavail) >> 10) * sv.f_frsize) >> 10);
}
#endif

char *
ip2str (unsigned char *ip, char *ip_str)
{
  sprintf (ip_str, "%d.%d.%d.%d", (unsigned char) ip[0],
	   (unsigned char) ip[1],
	   (unsigned char) ip[2], (unsigned char) ip[3]);
  return ip_str;
}

int
string_tokenize_accept_laststring_space (char *str, char *tok[], int num_tok)
{
  int i;
  char *p;

  tok[0] = str;
  for (i = 1; i < num_tok; i++)
    {
      tok[i] = strpbrk (tok[i - 1], " \t");
      if (tok[i] == NULL)
	{
	  return -1;
	}
      * (tok[i]) = '\0';
      p = (tok[i]) + 1;
      for (; *p && (*p == ' ' || *p == '\t'); p++)
	;
      if (*p == '\0')
	{
	  return -1;
	}
      tok[i] = p;
    }

  return 0;
}

int
string_tokenize (char *str, char *tok[], int num_tok)
{
  int i;
  char *p;

  tok[0] = str;
  for (i = 1; i < num_tok; i++)
    {
      tok[i] = strpbrk (tok[i - 1], " \t");
      if (tok[i] == NULL)
	{
	  return -1;
	}
      * (tok[i]) = '\0';
      p = (tok[i]) + 1;
      for (; *p && (*p == ' ' || *p == '\t'); p++)
	;
      if (*p == '\0')
	{
	  return -1;
	}
      tok[i] = p;
    }
  p = strpbrk (tok[num_tok - 1], " \t");
  if (p)
    {
      *p = '\0';
    }

  return 0;
}

int
string_tokenize2 (char *str, char *tok[], int num_tok, int c)
{
  int i;
  char *p;

  for (i = 0; i < num_tok; i++)
    {
      tok[i] = NULL;
    }

  if (str == NULL)
    {
      return -1;
    }

  tok[0] = str;
  for (i = 1; i < num_tok; i++)
    {
      tok[i] = strchr (tok[i - 1], c);
      if (tok[i] == NULL)
	{
	  return -1;
	}
      * (tok[i]) = '\0';
      (tok[i])++;
    }
  p = strchr (tok[num_tok - 1], c);
  if (p)
    {
      *p = '\0';
    }

  return 0;
}

int
string_tokenize3 (char *str, char *tok[], int num_tok, int has_comma[])
{
  int i;
  char *p;
  char *ptr, *ptr2;

  tok[0] = str;
  for (i = 1; i < num_tok; i++)
    {
      ptr = strpbrk (tok[i - 1], " \t");
      if (ptr == NULL)
	{
	  return -1;
	}

      if (has_comma[i - 1] && (ptr != str) && * (ptr - 1) == ',')
	{
	  for (;;)
	    {
	      ptr++;
	      ptr2 = strpbrk (ptr, " \t");

	      if (ptr2 == NULL)
		{
		  return -1;
		}

	      if (* (ptr2 - 1) == ',')
		{
		  ptr = ptr2;
		}
	      else
		{
		  break;
		}
	    }

	  *ptr2 = '\0';
	  tok[i] = ptr2;
	}
      else
	{
	  tok[i] = ptr;
	  * (tok[i]) = '\0';
	}

      p = (tok[i]) + 1;
      for (; *p && (*p == ' ' || *p == '\t'); p++)
	{
	  ;
	}
      if (*p == '\0')
	{
	  return -1;
	}
      tok[i] = p;
    }
  p = strpbrk (tok[num_tok - 1], " \t");
  if (p != NULL)
    {
      *p = '\0';
    }

  return 0;
}

int
read_from_socket (SOCKET sock_fd, char *buf, int size)
{
  int read_len;
  fd_set read_mask;
  int nfound;
  int maxfd;

  FD_ZERO (&read_mask);
  FD_SET (sock_fd, (fd_set *) & read_mask);
  maxfd = (int) sock_fd + 1;
again:
  nfound = select (maxfd, &read_mask, (fd_set *) 0, (fd_set *) 0, NULL);
  if (nfound < 0)
    {
      goto again;        /* interrupted by a signal */
    }

  if (FD_ISSET (sock_fd, (fd_set *) & read_mask))
    {
      read_len = recv (sock_fd, buf, size, 0);
    }
  else
    {
      return -1;
    }

  return read_len;
}

int
write_to_socket (SOCKET sock_fd, const char *buf, int size)
{
  int write_len;
  fd_set write_mask;
  int nfound;
  int maxfd;

  if (IS_INVALID_SOCKET (sock_fd))
    {
      return -1;
    }

  FD_ZERO (&write_mask);
  FD_SET (sock_fd, (fd_set *) & write_mask);
  maxfd = (int) sock_fd + 1;
again:
  nfound = select (maxfd, (fd_set *) 0, &write_mask, (fd_set *) 0, NULL);
  if (nfound < 0)
    {
      goto again;        /* interrupted by a signal */
    }

  if (FD_ISSET (sock_fd, (fd_set *) & write_mask))
    {
      write_len = send (sock_fd, buf, size, 0);
    }
  else
    {
      return -1;
    }

  return write_len;
}

#if defined(WINDOWS)
int
kill (int pid, int signo)
{
  HANDLE phandle;

  phandle = OpenProcess (PROCESS_TERMINATE, FALSE, pid);
  if (phandle == NULL)
    {
      int error = GetLastError ();
      if (error == ERROR_ACCESS_DENIED)
	{
	  errno = EPERM;
	}
      else
	{
	  errno = ESRCH;
	}
      return -1;
    }

  if (signo == SIGTERM)
    {
      TerminateProcess (phandle, 0);
    }

  CloseHandle (phandle);
  return 0;
}
#endif

#if defined(WINDOWS)
void
unix_style_path (char *path)
{
  char *p;
  for (p = path; *p; p++)
    {
      if (*p == '\\')
	{
	  *p = '/';
	}
    }
}

char *
nt_style_path (char *path, char *new_path_buf)
{
  char *p;
  char *q;
  char tmp_path_buf[1024];

  if (path == new_path_buf)
    {
      strcpy (tmp_path_buf, path);
      q = tmp_path_buf;
    }
  else
    {
      q = new_path_buf;
    }
  if (strlen (path) < 2 || path[1] != ':')
    {
      *q++ = _getdrive () + 'A' - 1;
      *q++ = ':';
      *q++ = '\\';
    }

  for (p = path; *p; p++, q++)
    {
      if (*p == '/')
	{
	  *q = '\\';
	}
      else
	{
	  *q = *p;
	}
    }
  *q = '\0';
  for (q--; q != new_path_buf; q--)
    {
      if (*q == '\\')
	{
	  *q = '\0';
	}
      else
	{
	  break;
	}
    }
  if (*q == ':')
    {
      q++;
      *q++ = '\\';
      *q++ = '\\';
      *q = '\0';
    }
  if (path == new_path_buf)
    {
      strcpy (new_path_buf, tmp_path_buf);
    }
  return new_path_buf;
}
#endif

int
make_version_info (const char *cli_ver, int *major_ver, int *minor_ver)
{
  const char *p;
  if (cli_ver == NULL)
    {
      return 0;
    }

  p = cli_ver;
  *major_ver = atoi (p);
  p = strchr (p, '.');
  if (p != NULL)
    {
      *minor_ver = atoi (p + 1);
    }
  else
    {
      *minor_ver = 0;
    }

  return 1;
}

int
file_copy (char *src_file, char *dest_file)
{
  char strbuf[1024];
  int src_fd, dest_fd;
  /*
   * signed: read ()/write () return -1 on error, which an unsigned type
   * would turn into a huge count that passes the checks below (a full disk
   * then silently produced a truncated dest_file and a "successful" copy)
   */
  int read_size, write_size;
  int mode = 0644;

#if !defined(WINDOWS)
  struct stat statbuf;

  if (stat (src_file, &statbuf) == 0)
    {
      mode = statbuf.st_mode;
    }
#endif

  if ((src_fd = open (src_file, O_RDONLY)) == -1)
    {
      return -1;
    }

  if ((dest_fd = open (dest_file, O_WRONLY | O_CREAT | O_TRUNC, mode)) == -1)
    {
      close (src_fd);
      return -1;
    }

#if defined(WINDOWS)
  if (setmode (src_fd, O_BINARY) == -1 || setmode (dest_fd, O_BINARY) == -1)
    {
      close (src_fd);
      close (dest_fd);
      return -1;
    }
#endif

  while ((read_size = (int) read (src_fd, strbuf, sizeof (strbuf))) > 0)
    {
      write_size = (int) write (dest_fd, strbuf, (unsigned int) read_size);
      if (write_size != read_size)
	{
	  close (src_fd);
	  close (dest_fd);
	  unlink (dest_file);
	  return -1;
	}
    }

  close (src_fd);

  /* a read error, or a write error that only shows up when the file is closed */
  if (close (dest_fd) != 0 || read_size < 0)
    {
      unlink (dest_file);
      return -1;
    }

  return 0;
}

#if defined (WINDOWS)
/*
 * restore_dest_acl_and_free () - apply a previously-captured owner/DACL back
 *   onto dest_file, then free the security descriptor that was holding it.
 *
 *   The DACL (the actual permission/ACE list - what this fix is for) and
 *   the owner are restored via two separate SetNamedSecurityInfo () calls,
 *   deliberately not combined into one. Reassigning ownership requires
 *   either SeRestorePrivilege or that the target owner be the caller's own
 *   SID.
 */
static void
restore_dest_acl_and_free (char *dest_file, PSID dest_owner, PACL dest_dacl,
			   bool dest_dacl_protected, PSECURITY_DESCRIPTOR dest_sd)
{
  DWORD rc;
  SECURITY_INFORMATION dacl_flags = DACL_SECURITY_INFORMATION;

  if (dest_dacl_protected)
    {
      dacl_flags |= PROTECTED_DACL_SECURITY_INFORMATION;
    }

  rc = SetNamedSecurityInfo (dest_file, SE_FILE_OBJECT, dacl_flags,
			     NULL, NULL, dest_dacl, NULL);
  if (rc != ERROR_SUCCESS)
    {
      LOG_ERROR ("move_file (): SetNamedSecurityInfo () failed to restore '%s''s "
		 "original DACL, error %lu", dest_file, (unsigned long) rc);
    }

  rc = SetNamedSecurityInfo (dest_file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
			     dest_owner, NULL, NULL, NULL);
  if (rc != ERROR_SUCCESS)
    {
      LOG_ERROR ("move_file (): SetNamedSecurityInfo () failed to restore '%s''s "
		 "original owner, error %lu (non-fatal: the file's permissions "
		 "ACL was still restored above)", dest_file, (unsigned long) rc);
    }

  LocalFree (dest_sd);
}
#endif

int
move_file (char *src_file, char *dest_file)
{
#if !defined (WINDOWS)
  /*
   * Preserve dest_file's existing permissions/ownership
   */
  struct stat dest_statbuf;

  if (stat (dest_file, &dest_statbuf) == 0)
    {
      errno = 0;
      if (chown (src_file, dest_statbuf.st_uid, dest_statbuf.st_gid) < 0)
	{
	  LOG_WARN ("chown failed: %s, errno = %d", src_file, errno);
	}

      errno = 0;
      if (chmod (src_file, dest_statbuf.st_mode & 07777) < 0)
	{
	  LOG_ERROR ("chmod failed: %s, errno = %d", src_file, errno);
	}
    }
#else
  /*
   * Preserve dest_file's existing owner/DACL: both MoveFileEx () and the
   * file_copy () fallback below replace dest_file's ACL along with its
   * content
   */
  PSID dest_owner = NULL;
  PACL dest_dacl = NULL;
  PSECURITY_DESCRIPTOR dest_sd = NULL;
  bool have_dest_acl = false;
  bool dest_dacl_protected = false;

  if (GetFileAttributes (dest_file) != INVALID_FILE_ATTRIBUTES)
    {
      DWORD gnsi_rc = GetNamedSecurityInfo (dest_file, SE_FILE_OBJECT,
					    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
					    &dest_owner, NULL, &dest_dacl, NULL, &dest_sd);
      if (gnsi_rc == ERROR_SUCCESS)
	{
	  have_dest_acl = true;

	  SECURITY_DESCRIPTOR_CONTROL control = 0;
	  DWORD revision;
	  if (GetSecurityDescriptorControl (dest_sd, &control, &revision))
	    {
	      dest_dacl_protected = (control & SE_DACL_PROTECTED) != 0;
	    }
	}
      else
	{
	  LOG_ERROR ("move_file (): GetNamedSecurityInfo () failed to read '%s''s "
		     "current ACL, error %lu; the destination's original ACL will "
		     "not be preserved", dest_file, (unsigned long) gnsi_rc);
	}
    }
#endif

  /*
   * make the replace itself atomic wherever the filesystem allows it,
   */
#if defined (WINDOWS)
  if (MoveFileEx (src_file, dest_file, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED))
    {
      if (have_dest_acl)
	{
	  restore_dest_acl_and_free (dest_file, dest_owner, dest_dacl, dest_dacl_protected, dest_sd);
	}
      return 0;
    }

  {
    DWORD move_file_ex_error = GetLastError ();

    if (move_file_ex_error != ERROR_NOT_SAME_DEVICE
	&& move_file_ex_error != ERROR_SHARING_VIOLATION
	&& move_file_ex_error != ERROR_ACCESS_DENIED)
      {
	if (have_dest_acl)
	  {
	    LocalFree (dest_sd);
	  }
	return -1;
      }

    LOG_ERROR ("move_file (): MoveFileEx () of '%s' to '%s' failed with "
	       "error %lu; falling back to a non-atomic copy", src_file,
	       dest_file, (unsigned long) move_file_ex_error);
  }
#else
  if (rename (src_file, dest_file) == 0)
    {
      /*
       * Atomic same-filesystem replace succeeded
       */
      return 0;
    }

  if (errno != EXDEV)
    {
      return -1;
    }

  LOG_ERROR ("move_file (): rename () of '%s' to '%s' failed with "
	     "EXDEV; falling back to a non-atomic copy", src_file,
	     dest_file);
#endif

  /*
   * Fallback for genuine cross-filesystem/cross-volume moves only.
   */
  if (file_copy (src_file, dest_file) < 0)
    {
#if defined (WINDOWS)
      if (have_dest_acl)
	{
	  LocalFree (dest_sd);
	}
#endif
      return -1;
    }
  else
    {
      unlink (src_file);
    }

#if defined (WINDOWS)
  if (have_dest_acl)
    {
      restore_dest_acl_and_free (dest_file, dest_owner, dest_dacl, dest_dacl_protected, dest_sd);
    }
#endif

  return 0;
}

#if defined(WINDOWS)
void
remove_end_of_dir_ch (char *path)
{
  if (path && path[strlen (path) - 1] == '\\')
    {
      path[strlen (path) - 1] = '\0';
    }
}
#endif

int
is_cmserver_process (int pid, const char *module_name)
{
#if defined(WINDOWS)
  HANDLE hModuleSnap = NULL;
  MODULEENTRY32 me32 = { 0 };

  hModuleSnap = CreateToolhelp32Snapshot (TH32CS_SNAPMODULE, pid);
  if (hModuleSnap == (HANDLE) - 1)
    {
      return -1;
    }

  me32.dwSize = sizeof (MODULEENTRY32);

  if (Module32First (hModuleSnap, &me32))
    {
      do
	{
	  if (strcasecmp (me32.szModule, module_name) == 0)
	    {
	      CloseHandle (hModuleSnap);
	      return 1;
	    }
	}
      while (Module32Next (hModuleSnap, &me32));
    }
  CloseHandle (hModuleSnap);
  return 0;
#elif defined(LINUX)
  FILE *fp = NULL;
  char proc_path[PATH_MAX];
  char cmd_line[LINE_MAX];
  char *cmd_name = NULL;

  snprintf (proc_path, sizeof (proc_path), "/proc/%d/cmdline", pid);

  if (access (proc_path, F_OK) != 0)
    {
      return 0;
    }

  if ((fp = fopen (proc_path, "r")) == NULL)
    {
      return 0;
    }

  if (fread (cmd_line, sizeof (char), sizeof (cmd_line) - 1, fp) <= 0)
    {
      fclose (fp);
      return 0;
    }

  // Only the module_name should be compared
  cmd_name = strrchr (cmd_line, '/');
  if (cmd_name == NULL)
    {
      cmd_name = cmd_line;
    }
  else
    {
      cmd_name += 1;
    }

  if (!uStringEqual (cmd_name, module_name))
    {
      fclose (fp);
      return 0;
    }

  fclose (fp);
  return 1;
#elif defined(AIX)
  const char *argv[10];
  int argc = 0;
  int return_value = 0;
  char cmjs_pid[10];
  char result_file[1024];
  char buf[1024], cur_pid[10], prog_name[32];
  FILE *fRes;

  /*Init var */
  cmjs_pid[0] = '\0';
  result_file[0] = '\0';
  buf[0] = '\0';
  cur_pid[0] = '\0';
  prog_name[0] = '\0';

  snprintf (cmjs_pid, sizeof (cmjs_pid) - 1, "%d", pid);
  snprintf (result_file, sizeof (result_file) - 1, "%s/DBMT_js.%d",
	    sco.dbmt_tmp_dir, (int) getpid ());
  argv[argc++] = "/usr/bin/ps";
  argv[argc++] = "-e";
  argv[argc] = NULL;

  if (run_child_env (argv, RUN_FOREGROUND, NULL, result_file, NULL, NULL) < 0)
    {
      /* ps */
      return -1;
    }

  fRes = fopen (result_file, "r");
  if (fRes)
    {
      while (fgets (buf, 1024, fRes))
	{
	  if (sscanf (buf, "%9s %*s %*s %31s", cur_pid, prog_name) != 2)
	    {
	      continue;
	    }

	  if (strcmp (cur_pid, cmjs_pid) == 0
	      && strcmp (prog_name, module_name) == 0)
	    {
	      return_value = 1;
	      break;
	    }
	}

      fclose (fRes);
    }

  unlink (result_file);
  return return_value;
#else
  return -1;
#endif
}

int
make_default_env (void)
{
  int retval = ERR_NO_ERROR;
  char strbuf[512];
  FILE *fd;

  /* create log/manager directory */
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (strbuf, "%s/%s", sco.szCubrid, DBMT_LOG_DIR);
#else
  sprintf (strbuf, "%s", DBMT_LOG_DIR);
#endif
  if ((retval = uCreateDir (strbuf)) != ERR_NO_ERROR)
    {
      return retval;
    }

  /* create var/manager direcory */
#if !defined (DO_NOT_USE_CUBRIDENV)
  sprintf (strbuf, "%s/%s", sco.szCubrid, DBMT_PID_DIR);
#else
  sprintf (strbuf, "%s", DBMT_PID_DIR);
#endif
  if ((retval = uCreateDir (strbuf)) != ERR_NO_ERROR)
    {
      return retval;
    }

  /* create databases directory */
  sprintf (strbuf, "%s", sco.szCubrid_databases);
  if ((retval = uCreateDir (strbuf)) != ERR_NO_ERROR)
    {
      return retval;
    }

  /* if databases.txt file doesn't exist, create 0 byte file. */
  sprintf (strbuf, "%s/%s", sco.szCubrid_databases, CUBRID_DATABASE_TXT);
  if (access (strbuf, F_OK) < 0)
    {
      if ((fd = fopen (strbuf, "a")) == NULL)
	{
	  return ERR_FILE_CREATE_FAIL;
	}
      fclose (fd);
    }
  return retval;
}


/*
 *  dbid, dbpasswd is filled by this function
 *  caller must provide space for dbid, dbpasswd
 */
int
_ut_get_dbaccess (nvplist *req, char *dbid, char *dbpasswd)
{
  char *token, *dbname;

  dbid[0] = dbpasswd[0] = '\0';

  token = nv_get_val (req, "_TOKEN");
  dbname = nv_get_val (req, "dbname");

  /*
   * Read the DB login this session stored with dbmtuserlogin (CBRD-26598).
   * Only this session's own credentials are used; nothing is read from disk,
   * and a different session or user cannot supply them.
   */
  if (!dbmt_user_session_get_dblogin (token, dbname, dbid, 32,
				      dbpasswd, PASSWD_LENGTH + 1))
    {
      return 0;
    }

  return 1;
}


/* Generate status, note and write to log */
void
uGenerateStatus (nvplist *req, nvplist *res, int retval,
		 const char *_dbmt_error)
{
  char strbuf[1024];

  if ((retval == -1) || (retval == 0))
    {
      return;
    }

  if ((retval == 1) || (retval == ERR_NO_ERROR))
    {
      nv_update_val (res, "status", "success");
      return;
    }

  if (retval == ERR_FILE_COMPRESS)
    {
      nv_update_val (res, "status", "success");
      nv_update_val (res, "note",
		     "Can't compress the file. Download original file");
      return;
    }

  nv_update_val (res, "status", "failure");
  switch (retval)
    {
    case ERR_GENERAL_ERROR:
      sprintf (strbuf, "Unknown general error");
      break;
    case ERR_UNDEFINED_TASK:
      sprintf (strbuf, "Undefined request - %s", _dbmt_error);
      break;
    case ERR_DBDIRNAME_NULL:
      sprintf (strbuf, "Can not find the directory database(%s) is located",
	       _dbmt_error);
      break;
    case ERR_GET_FILE:
      sprintf (strbuf, "Can't get requested files");
      break;
    case ERR_REQUEST_FORMAT:
      sprintf (strbuf, "Invalid request format");
      break;
    case ERR_DATABASETXT_OPEN:
      sprintf (strbuf, "'%s' open error", CUBRID_DATABASE_TXT);
      break;
    case ERR_USER_CAPABILITY:
      sprintf (strbuf, "Failed to get user profile for '%s'", _dbmt_error);
      break;
    case ERR_FILE_INTEGRITY:
      sprintf (strbuf, "Password file(%s) integrity failure", _dbmt_error);
      break;
    case ERR_SYSTEM_CALL:
      sprintf (strbuf, "Command returned error : %s", _dbmt_error);
      break;
    case ERR_PASSWORD_FILE:
      sprintf (strbuf, "Password file(%s) open error", _dbmt_error);
      break;
    case ERR_PARAM_MISSING:
      sprintf (strbuf, "Parameter(%s) missing in the request", _dbmt_error);
      break;
    case ERR_DIR_CREATE_FAIL:
      sprintf (strbuf, "Directory(%s) creation failed", _dbmt_error);
      break;
    case ERR_FILE_OPEN_FAIL:
      sprintf (strbuf, "File(%s) open error", _dbmt_error);
      break;
    case ERR_STANDALONE_MODE:
      sprintf (strbuf, "Database(%s) is running in standalone mode",
	       _dbmt_error);
      break;
    case ERR_DB_ACTIVE:
      sprintf (strbuf, "Database(%s) is active state.", _dbmt_error);
      break;
    case ERR_DB_INACTIVE:
      sprintf (strbuf, "Database(%s) is not active state", _dbmt_error);
      break;
    case ERR_DB_NONEXISTANT:
      sprintf (strbuf, "Database(%s) does not exist", _dbmt_error);
      break;
    case ERR_DBMTUSER_EXIST:
      sprintf (strbuf, "CUBRID Manager user(%s) already exist", _dbmt_error);
      break;
    case ERR_DIROPENFAIL:
      sprintf (strbuf, "Failed to read directory(%s)", _dbmt_error);
      break;
    case ERR_PERMISSION:
      sprintf (strbuf, "No permission for %s", _dbmt_error);
      break;
    case ERR_INVALID_TOKEN:
      sprintf (strbuf,
	       "Request is rejected due to invalid token. Please reconnect.");
      break;
    case ERR_SYSTEM_CALL_CON_DUMP:
      sprintf (strbuf, "%s", _dbmt_error);
      break;
    case ERR_STAT:
      sprintf (strbuf, "Failed to get the file information");
      break;
    case ERR_OPENDIR:
      sprintf (strbuf, "Failed to open the directory");
      break;
    case ERR_UNICASCONF_OPEN:
      sprintf (strbuf, "Failed to open unicas.conf");
      break;
    case ERR_UNICASCONF_PARAM_MISSING:
      sprintf (strbuf, "Specified parameter does not exist in unicas.conf");
      break;
    case ERR_DBLOGIN_FAIL:
      sprintf (strbuf, "Failed to log in to database using id:%s",
	       _dbmt_error);
      break;
    case ERR_DBRESTART_FAIL:
      sprintf (strbuf, "Failed to restart database(%s)", _dbmt_error);
      break;
    case ERR_DBUSER_NOTFOUND:
      sprintf (strbuf, "Database user (%s) not found", _dbmt_error);
      break;
    case ERR_DBPASSWD_CLEAR:
      sprintf (strbuf, "Failed to clear existing password - %s", _dbmt_error);
      break;
    case ERR_DBPASSWD_SET:
      sprintf (strbuf, "Failed to set new password - %s", _dbmt_error);
      break;
    case ERR_MEM_ALLOC:
      sprintf (strbuf, "Memory allocation error.");
      break;
    case ERR_TMPFILE_OPEN_FAIL:
      sprintf (strbuf, "Temporal file open error.");
      break;
    case ERR_WITH_MSG:
      strcpy_limit (strbuf, _dbmt_error, sizeof (strbuf));
      break;
    case ERR_UPA_SYSTEM:
      sprintf (strbuf, "Authentication System Error.");
      break;
    case ERR_TEMPLATE_ALREADY_EXIST:
      sprintf (strbuf, "Template (%s) already exist.", _dbmt_error);
      break;
    case ERR_WARNING:
      strcpy_limit (strbuf, _dbmt_error, sizeof (strbuf));
      nv_update_val (res, "status", "warning");
      break;
    default:
      sprintf (strbuf, "error");
      break;
    }
  nv_update_val (res, "note", strbuf);
  ut_error_log (req, strbuf);
}


/*
 *   client ip : client port : dbmt id : pserver pid
 *      15            5           8           5      = 33 + 4 = 37
 *   40 - 37 = 8.
 *   Thus, 3 bytes for checksum
 */
char *
ut_token_generate (char *client_ip, char *client_port, char *dbmt_id,
		   int proc_id, time_t login_time)
{
  /*
   * The token is an opaque random value, not an encryption of the session
   * fields: there is nothing in it to decrypt or forge.
   * The session (ip/port/id, login time, DB logins) is held server-side in the
   * session map keyed by this token. TOKEN_LENGTH random bytes are emitted as
   * a hex string, so the printed length (TOKEN_LENGTH * 2) matches the old
   * token and existing buffers (TOKEN_ENC_LENGTH) are unchanged.
   */
  unsigned char rnd[TOKEN_LENGTH];
  char *token_string;
  int i;

  if ((client_ip == NULL) || (client_port == NULL) || (dbmt_id == NULL))
    {
      return NULL;
    }

  (void) proc_id;
  (void) login_time;

  if (RAND_bytes (rnd, sizeof (rnd)) != 1)
    {
      return NULL;
    }

  token_string = (char *) malloc (TOKEN_ENC_LENGTH);
  if (token_string == NULL)
    {
      return NULL;
    }

  for (i = 0; i < TOKEN_LENGTH; ++i)
    {
      sprintf (token_string + i * 2, "%02x", rnd[i]);
    }
  token_string[TOKEN_LENGTH * 2] = '\0';

  return token_string;
}

/*
 * _accept_connection () - create the session of a successful login.
 *   The token is generated, the session is registered under it, and only
 *   then is the token put in the response, so a client never gets a token
 *   without a session behind it.
 *   return: ERR_NO_ERROR, or an error code with _dbmt_error set; the login
 *   then fails.
 */
int
_accept_connection (nvplist *cli_request, nvplist *cli_response, char *_dbmt_error)
{
  char *pstrbuf;
  char *client_ip, *client_port, *client_id, *client_ver;
  int retval;
#ifdef WINDOWS
  HANDLE proc_id = (HANDLE) getpid ();
#else
  pid_t proc_id = (pid_t) getpid ();
#endif

  time_t login_time = time (NULL);

  client_ip = nv_get_val (cli_request, "_CLIENTIP");
  client_port = nv_get_val (cli_request, "_CLIENTPORT");
  client_id = nv_get_val (cli_request, "id");
  client_ver = nv_get_val (cli_request, "clientver");

  /*
   * NULL when RAND_bytes () fails (no entropy), when an argument is missing,
   * or when memory runs out. Never fall back to a weaker token: refuse the
   * login.
   */
  pstrbuf = ut_token_generate (client_ip, client_port, client_id, getpid (),
			       login_time);
  if (pstrbuf == NULL)
    {
      ut_error_log (cli_request, "failed to generate a session token.");
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s",
		"Failed to create a session. Please try again.");
      return ERR_WITH_MSG;
    }

  ut_access_log (cli_request, "before add token into token list.");
  retval = dbmt_user_new_token_info (client_id, client_ip, client_port, pstrbuf,
				     proc_id, login_time);
  if (retval != ERR_NO_ERROR)
    {
      ut_error_log (cli_request, "failed to register the session.");
      free (pstrbuf);
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s",
		"Failed to create a session. Please try again.");
      return ERR_WITH_MSG;
    }

  /* record the new connection to file */
  dbmt_con_add (client_ip, client_port, client_ver, client_id);

  nv_add_nvp (cli_response, "token", pstrbuf);

  free (pstrbuf);
  return ERR_NO_ERROR;
}


#if defined (WINDOWS)
int
gettimeofday (struct timeval *tp, void *tzp)
{
  struct _timeb tm;
  _ftime (&tm);
  tp->tv_sec = (long) tm.time;
  tp->tv_usec = tm.millitm * 1000;
  return 0;
}
#endif

void
_ut_timeval_diff (struct timeval *start, struct timeval *end, int *res_msec)
{
  int sec, msec;

  sec = end->tv_sec - start->tv_sec;
  msec = (end->tv_usec / 1000) - (start->tv_usec / 1000);
  *res_msec = sec * 1000 + msec;
}

INT64
ut_get_msec_marker (void)
{
#if defined (WINDOWS)
  /*
   * GetSystemTimeAsFileTime () gives a full 64-bit tick count directly.
   * FILETIME counts 100 ns intervals since 1601-01-01; 116444736000000000
   * is that count's value at the Unix epoch (1970-01-01).
   */
  FILETIME ft;
  ULARGE_INTEGER uli;

  GetSystemTimeAsFileTime (&ft);
  uli.LowPart = ft.dwLowDateTime;
  uli.HighPart = ft.dwHighDateTime;

  return (INT64) ((uli.QuadPart - 116444736000000000LL) / 10000);
#else
  struct timeval tv;

  gettimeofday (&tv, NULL);

  return (INT64) tv.tv_sec * 1000 + (INT64) (tv.tv_usec / 1000);
#endif
}

/*
 * _env_mutex () - the lock behind env_mutex_lock ()/env_mutex_unlock ().
 *
 */
static mutex_t *
_env_mutex (void)
{
  struct env_mutex_holder
  {
    mutex_t m;

    env_mutex_holder (void)
    {
      mutex_init (m);
    }
    ~env_mutex_holder (void)
    {
      /* deliberately empty */
    }
  };
  static env_mutex_holder holder;

  return &holder.m;
}

/*
 * env_mutex_lock ()/env_mutex_unlock () - the lock run_child_env () holds
 * while it snapshots the process environment (see cm_server_util.cpp).
 */
void
env_mutex_lock (void)
{
  mutex_lock (*_env_mutex ());
}

void
env_mutex_unlock (void)
{
  mutex_unlock (*_env_mutex ());
}

/*
 * _env_key_len () - length of the "KEY" part of a "KEY=VALUE" string
 *                    (or the whole string, if there is no '=').
 */
static size_t
_env_key_len (const char *kv)
{
  const char *eq = strchr (kv, '=');

  return (eq != NULL) ? (size_t) (eq - kv) : strlen (kv);
}

/*
 * _env_entry_is_delete () - true if kv is a "KEY=" entry with no value
 */
static int
_env_entry_is_delete (const char *kv)
{
  const char *eq = strchr (kv, '=');

  return (eq != NULL) && (eq[1] == '\0');
}

#if defined(WINDOWS)

/*
 * _build_env_block () - build a Windows environment block (a sequence of
 * NUL-terminated "KEY=VALUE" strings, terminated by an extra NUL)
 */
static char *
_build_env_block (const char *const envp[])
{
  char *base_block;
  char *merged_block;
  const char *p;
  char *q;
  size_t merged_size;
  int extra_count, j;

  env_mutex_lock ();

  base_block = GetEnvironmentStrings ();
  if (base_block == NULL)
    {
      env_mutex_unlock ();
      return NULL;
    }

  for (extra_count = 0; envp != NULL && envp[extra_count] != NULL; extra_count++)
    ;

  /* pass 1: compute the merged block size, skipping any base entry that
   * envp[] overrides (Windows env var names are case-insensitive) */
  merged_size = 0;
  for (p = base_block; *p != '\0'; p += strlen (p) + 1)
    {
      size_t key_len = _env_key_len (p);
      int overridden = 0;

      for (j = 0; j < extra_count; j++)
	{
	  if (key_len == _env_key_len (envp[j]) && _strnicmp (p, envp[j], key_len) == 0)
	    {
	      overridden = 1;
	      break;
	    }
	}

      if (!overridden)
	{
	  merged_size += strlen (p) + 1;
	}
    }
  for (j = 0; j < extra_count; j++)
    {
      if (_env_entry_is_delete (envp[j]))
	{
	  continue;
	}
      merged_size += strlen (envp[j]) + 1;
    }
  merged_size += 1;    /* final block-terminating NUL */

  merged_block = (char *) malloc (merged_size);
  if (merged_block == NULL)
    {
      FreeEnvironmentStrings (base_block);
      env_mutex_unlock ();
      return NULL;
    }

  /* pass 2: copy */
  q = merged_block;
  for (p = base_block; *p != '\0'; p += strlen (p) + 1)
    {
      size_t len = strlen (p);
      size_t key_len = _env_key_len (p);
      int overridden = 0;

      for (j = 0; j < extra_count; j++)
	{
	  if (key_len == _env_key_len (envp[j]) && _strnicmp (p, envp[j], key_len) == 0)
	    {
	      overridden = 1;
	      break;
	    }
	}

      if (!overridden)
	{
	  memcpy (q, p, len + 1);
	  q += len + 1;
	}
    }
  for (j = 0; j < extra_count; j++)
    {
      size_t len;

      if (_env_entry_is_delete (envp[j]))
	{
	  continue;
	}
      len = strlen (envp[j]);

      memcpy (q, envp[j], len + 1);
      q += len + 1;
    }
  *q = '\0';

  FreeEnvironmentStrings (base_block);
  env_mutex_unlock ();

  return merged_block;
}

/*
 * envp (in) : NULL-terminated array of "KEY=VALUE" strings to add to (or
 *             override in) the child's environment. An entry of the form
 *             "KEY=" (no value) removes KEY from the child's environment
 * out_start_time (out, optional) : when non-NULL, filled in with the
 *            spawned child's process start time.
 *
 * The command line is built by build_win_command_line () (CBRD-29004), so
 * that the child gets every argument back as it is. -1 is returned without
 * running anything when it cannot be built: argv[0] is missing or holds a
 * '"', or the command line is longer than CreateProcess () takes.
 */
int
run_child_env (const char *const argv[], int wait_flag, const char *stdin_file, char *stdout_file,
	       char *stderr_file, int *exit_status, const char *envp[], long long *out_start_time)
{
  int new_pid;
  STARTUPINFO start_info;
  PROCESS_INFORMATION proc_info;
  BOOL res;
  std::string command_line;
  std::vector<char> cmd_arg;
  WIN_CMDLINE_RESULT cmdline_result;
  BOOL inherit_flag = FALSE;
  HANDLE hStdIn = INVALID_HANDLE_VALUE;
  HANDLE hStdOut = INVALID_HANDLE_VALUE;
  HANDLE hStdErr = INVALID_HANDLE_VALUE;
  char *env_block = NULL;

  if (exit_status != NULL)
    {
      *exit_status = 0;
    }
  if (out_start_time != NULL)
    {
      /*
       * Unlike the POSIX build below, this Windows run_child_env () never
       * hands the child off to any background reaper, so the pid-reuse
       * race out_start_time exists for cannot happen here; left unfilled.
       */
      *out_start_time = -1;
    }

  /* checked before any file is opened, so nothing is left to close on failure */
  cmdline_result = build_win_command_line (argv, command_line);
  if (cmdline_result != WIN_CMDLINE_OK)
    {
      /* the arguments are not logged: they can hold a password */
      LOG_ERROR ("run_child_env (): cannot build the command line of %s (%d)",
		 (argv != NULL && argv[0] != NULL) ? argv[0] : "(null)", (int) cmdline_result);
      return -1;
    }
  /* lpCommandLine must be writable: CreateProcess () may change it */
  cmd_arg.assign (command_line.begin (), command_line.end ());
  cmd_arg.push_back ('\0');

  GetStartupInfo (&start_info);
  start_info.wShowWindow = SW_HIDE;

  /*
   * mirrors the POSIX side: if a redirect the caller explicitly asked for
   * can't be set up, fail the whole call
   */
  if (stdin_file)
    {
      hStdIn = CreateFile (stdin_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
      if (hStdIn == INVALID_HANDLE_VALUE)
	{
	  return -1;
	}
      SetHandleInformation (hStdIn, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
      start_info.dwFlags = STARTF_USESTDHANDLES;
      start_info.hStdInput = hStdIn;
      inherit_flag = TRUE;
    }
  if (stdout_file)
    {
      hStdOut =
	      CreateFile (stdout_file, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
      if (hStdOut == INVALID_HANDLE_VALUE)
	{
	  if (hStdIn != INVALID_HANDLE_VALUE)
	    {
	      CloseHandle (hStdIn);
	    }
	  return -1;
	}
      SetHandleInformation (hStdOut, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
      start_info.dwFlags = STARTF_USESTDHANDLES;
      start_info.hStdOutput = hStdOut;
      inherit_flag = TRUE;
    }
  if (stderr_file)
    {
      hStdErr =
	      CreateFile (stderr_file, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
			  CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
      if (hStdErr == INVALID_HANDLE_VALUE)
	{
	  if (hStdIn != INVALID_HANDLE_VALUE)
	    {
	      CloseHandle (hStdIn);
	    }
	  if (hStdOut != INVALID_HANDLE_VALUE)
	    {
	      CloseHandle (hStdOut);
	    }
	  return -1;
	}
      SetHandleInformation (hStdErr, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
      start_info.dwFlags = STARTF_USESTDHANDLES;
      start_info.hStdError = hStdErr;
      inherit_flag = TRUE;
    }

  if (envp != NULL)
    {
      /* NULL on failure just means "inherit parent env unchanged", same as run_child () */
      env_block = _build_env_block (envp);
    }

  /* env_block is an ANSI block from GetEnvironmentStrings (), so we must NOT pass
   * CREATE_UNICODE_ENVIRONMENT here. */
  res =
	  CreateProcess (argv[0], &cmd_arg[0], NULL, NULL, inherit_flag, CREATE_NO_WINDOW, env_block, NULL, &start_info,
			 &proc_info);

  if (env_block != NULL)
    {
      free (env_block);
    }

  if (hStdIn != INVALID_HANDLE_VALUE)
    {
      CloseHandle (hStdIn);
    }
  if (hStdOut != INVALID_HANDLE_VALUE)
    {
      CloseHandle (hStdOut);
    }
  if (hStdErr != INVALID_HANDLE_VALUE)
    {
      CloseHandle (hStdErr);
    }

  if (res == FALSE)
    {
      return -1;
    }

  new_pid = proc_info.dwProcessId;

  if (wait_flag)
    {
      DWORD status = 0;
      WaitForSingleObject (proc_info.hProcess, INFINITE);
      GetExitCodeProcess (proc_info.hProcess, &status);
      if (exit_status != NULL)
	{
	  *exit_status = status;
	}
      CloseHandle (proc_info.hProcess);
      CloseHandle (proc_info.hThread);
      return 0;
    }
  else
    {
      CloseHandle (proc_info.hProcess);
      CloseHandle (proc_info.hThread);
      return new_pid;
    }
}

#else /* !WINDOWS */

/*
 * _merge_envp () - build a NULL-terminated envp[] array (for execve ()).
 */
static char **
_merge_envp (const char *const envp[])
{
  extern char **environ;
  int base_count, extra_count, i, j;
  int total_count = 0;
  char **merged;

  env_mutex_lock ();

  for (base_count = 0; environ != NULL && environ[base_count] != NULL; base_count++)
    ;
  for (extra_count = 0; envp != NULL && envp[extra_count] != NULL; extra_count++)
    ;

  merged = (char **) malloc (sizeof (char *) * (base_count + extra_count + 1));
  if (merged == NULL)
    {
      LOG_ERROR ("malloc () for execve failed (critical), try execv () instead");
      env_mutex_unlock ();
      return NULL;
    }

  for (i = 0; i < base_count; i++)
    {
      size_t key_len = _env_key_len (environ[i]);
      int overridden = 0;

      for (j = 0; j < extra_count; j++)
	{
	  if (key_len == _env_key_len (envp[j]) && strncmp (environ[i], envp[j], key_len) == 0)
	    {
	      overridden = 1;
	      break;
	    }
	}

      if (!overridden)
	{
	  merged[total_count] = strdup (environ[i]);
	  if (merged[total_count] == NULL)
	    {
	      goto error;
	    }
	  total_count++;
	}
    }

  for (j = 0; j < extra_count; j++)
    {
      if (_env_entry_is_delete (envp[j]))
	{
	  continue;
	}

      merged[total_count] = strdup (envp[j]);
      if (merged[total_count] == NULL)
	{
	  goto error;
	}
      total_count++;
    }

  merged[total_count] = NULL;

  env_mutex_unlock ();
  return merged;

error:
  merged[total_count] = NULL;
  for (i = 0; merged[i] != NULL; i++)
    {
      free (merged[i]);
    }
  free (merged);
  env_mutex_unlock ();
  LOG_ERROR ("strdup () for execve failed (critical), try execv () instead");
  return NULL;
}

static void
_free_envp (char **merged)
{
  int i;

  if (merged == NULL)
    {
      return;
    }
  for (i = 0; merged[i] != NULL; i++)
    {
      free (merged[i]);
    }
  free (merged);
}

/*
 * _reap_child_async (), blocks in waitpid () for exactly one child
 */
static void *
_reap_child_async (void *arg)
{
  pid_t *pid_ptr = (pid_t *) arg;
  pid_t pid = *pid_ptr;

  delete pid_ptr;

  while (waitpid (pid, NULL, 0) < 0 && errno == EINTR)
    ;
  return NULL;
}

/*
 * ut_get_proc_stat_fields () - the single implementation of the
 *   /proc/<pid>/stat parse: one fopen ()/fgets () of the file hands
 *   back field 3 (state) and/or field 22 (starttime), whichever of
 *   state_out/start_time_out the caller passes non-NULL.
 */
int
ut_get_proc_stat_fields (pid_t pid, char *state_out, long long *start_time_out)
{
  char path[64];
  char buf[1024];
  FILE *fp;
  char *p, *tok, *saveptr;
  int field;

  if (pid <= 0)
    {
      return -1;
    }

  snprintf (path, sizeof (path), "/proc/%d/stat", (int) pid);
  fp = fopen (path, "r");
  if (fp == NULL)
    {
      return -1;
    }
  if (fgets (buf, sizeof (buf), fp) == NULL)
    {
      fclose (fp);
      return -1;
    }
  fclose (fp);

  p = strrchr (buf, ')');
  if (p == NULL)
    {
      return -1;
    }

  tok = STRTOK (p + 1, " ", &saveptr);
  if (tok == NULL)
    {
      return -1;
    }
  if (state_out != NULL)
    {
      *state_out = tok[0];
    }

  if (start_time_out != NULL)
    {
      /*
       * tok is field 3 (just captured above); keep tokenizing the same
       * saveptr forward to field 22, rather than re-reading the file.
       */
      for (field = 3; tok != NULL && field < 22; field++)
	{
	  tok = STRTOK (NULL, " ", &saveptr);
	}
      if (tok == NULL || sscanf (tok, "%lld", start_time_out) != 1)
	{
	  return -1;
	}
    }

  return 0;
}

/*
 * ut_get_proc_start_time () - pid's /proc/<pid>/stat starttime field
 *   (field 22); a thin wrapper over ut_get_proc_stat_fields ().
 */
long long
ut_get_proc_start_time (pid_t pid)
{
  long long start_time;

  if (ut_get_proc_stat_fields (pid, NULL, &start_time) != 0)
    {
      return -1;
    }
  return start_time;
}

int
run_child_env (const char *const argv[], int wait_flag, const char *stdin_file, char *stdout_file,
	       char *stderr_file, int *exit_status, const char *envp[], long long *out_start_time)
{
  int pid;
  char **merged_envp = NULL;

  if (exit_status != NULL)
    {
      *exit_status = 0;
    }
  if (out_start_time != NULL)
    {
      *out_start_time = -1;
    }

  if (envp != NULL)
    {
      merged_envp = _merge_envp (envp);
    }

  pid = fork ();
  if (pid == 0)
    {
      /*
       * use async-signal-safe system calls only
       */
      int fd;

      close_all_fds (3);

      if (stdin_file != NULL)
	{
	  fd = open (stdin_file, O_RDONLY);
	  if (fd >= 0)
	    {
	      dup2 (fd, 0);
	      close (fd);
	    }
	  else
	    {
	      _exit (126);
	    }
	}
      if (stdout_file != NULL)
	{
	  fd = open (stdout_file, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0666);
	  if (fd >= 0)
	    {
	      dup2 (fd, 1);
	      close (fd);
	    }
	  else
	    {
	      _exit (126);
	    }
	}
      if (stderr_file != NULL)
	{
	  fd = open (stderr_file, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0666);
	  if (fd >= 0)
	    {
	      dup2 (fd, 2);
	      close (fd);
	    }
	  else
	    {
	      _exit (126);
	    }
	}

      if (merged_envp != NULL)
	{
	  execve ((const char *) argv[0], (char *const *) argv, merged_envp);
	}
      else
	{
	  execv ((const char *) argv[0], (char *const *) argv);
	}
      _exit (127); /* when execve () failed, just _exit () immediately */
    }

  _free_envp (merged_envp);

  if (pid < 0)
    {
      return -1;
    }

  if (out_start_time != NULL)
    {
      /*
       * Read now, in the parent, before pid can be handed to any waiter below
       */
      *out_start_time = ut_get_proc_start_time ((pid_t) pid);
    }

  if (wait_flag)
    {
      int status = 0;
      int wait_rc;

      while ((wait_rc = waitpid (pid, &status, 0)) < 0 && errno == EINTR)
	;
      if (wait_rc < 0)
	{
	  if (errno == ECHILD)
	    {
	      return -1;
	    }

	  /*
	   * fork () still succeeded, so pid is a real child
	   * that has not been reaped here - hand it off to _reap_child_async (),
	   * the same way the wait_flag == false branch below already does, so it does
	   * not linger as a zombie.
	   */
	  pid_t *reap_pid = new pid_t (pid);
	  pthread_t reaper;

	  if (pthread_create (&reaper, NULL, _reap_child_async, reap_pid) == 0)
	    {
	      pthread_detach (reaper);
	    }
	  else
	    {
	      delete reap_pid;
	    }
	  return -1;
	}

      if (exit_status != NULL)
	{
	  *exit_status = status;
	}
      return 0;
    }
  else
    {
      pthread_t reaper;
      pid_t *reap_pid = new pid_t (pid);

      if (pthread_create (&reaper, NULL, _reap_child_async, reap_pid) == 0)
	{
	  pthread_detach (reaper);
	}
      else
	{
	  delete reap_pid;
	  while (waitpid (pid, NULL, 0) < 0 && errno == EINTR)
	    ;
	}
      return pid;
    }
}
#endif

typedef struct _dir_file_node
{
  char *file_name;
  struct _dir_file_node *next;
  struct _dir_file_node *prev;
} dir_file_node;

typedef struct _dir_file_list_head
{
  unsigned int file_num;
  dir_file_node *head;
} dir_file_list_head;

static int
add_node_to_list (dir_file_list_head *file_head, const char *file_name)
{
  dir_file_node *file_node;
  if (file_head == NULL || file_name == NULL)
    {
      return -1;
    }

  file_node = (dir_file_node *) malloc (sizeof (dir_file_node));
  if (file_node == NULL)
    {
      return -1;
    }

  file_node->file_name = strdup (file_name);
  file_node->next = file_head->head;
  if (file_head->head)
    {
      file_head->head->prev = file_node;
    }
  file_node->prev = NULL;
  file_head->head = file_node;
  file_head->file_num++;
  return 0;
}

static void
remove_node_from_list (dir_file_list_head *file_head,
		       dir_file_node *file_node)
{
  if (file_head == NULL || file_node == NULL)
    {
      return;
    }

  if (file_node->prev)
    {
      file_node->prev->next = file_node->next;
    }
  else if (file_node->next)
    {
      file_node->next->prev = NULL;
      file_head->head = file_node->next;
    }
  if (file_node->next)
    {
      file_node->next->prev = file_node->prev;
    }
  else if (file_node->prev)
    {
      file_node->prev->next = NULL;
    }

  file_head->file_num--;
  return;
}

static void
free_file_list (dir_file_list_head *file_head)
{
  dir_file_node *pnode, *pnext;
  if (file_head == NULL)
    {
      return;
    }
  pnode = file_head->head;
  while (pnode)
    {
      pnext = pnode->next;

      if (pnode->file_name)
	{
	  free (pnode->file_name);
	}
      free (pnode);
      pnode = pnext;
    }
  file_head->head = NULL;
  file_head->file_num = 0;
  return;
}


#if defined(WINDOWS)
static int
scan_dir (const char *scan_path, const char *pattern,
	  dir_file_list_head *file_list)
{
  WIN32_FIND_DATA FileData;
  HANDLE hSearch = NULL;
  BOOL finished = FALSE;
  char dir_path[256];

  if (file_list == NULL)
    {
      return -1;
    }

  snprintf (dir_path, 256, "%s/*.*", scan_path);
  hSearch = FindFirstFile (dir_path, &FileData);
  if (hSearch == INVALID_HANDLE_VALUE)
    {
      return -1;
    }

  while (!finished)
    {
      if (strstr (FileData.cFileName, pattern))
	{
	  add_node_to_list (file_list, FileData.cFileName);
	}
      finished = !FindNextFile (hSearch, &FileData);
    }
  FindClose (hSearch);
  return 0;
}
#else
static int
scan_dir (const char *scan_path, const char *pattern,
	  dir_file_list_head *file_list)
{
  DIR *dp;
  struct dirent *ep;
  dp = opendir (scan_path);
  if (dp == NULL)
    {
      return -1;
    }
  while ((ep = readdir (dp)) != NULL)
    {
      if (strstr (ep->d_name, pattern))
	{
	  add_node_to_list (file_list, ep->d_name);
	}
    }
  closedir (dp);

  return 0;
}
#endif

int
remove_extra_subdir (const char *dirpath, const char *pattern,
		     unsigned int save_num)
{
  dir_file_list_head file_list = { 0, NULL };
  dir_file_node *pnode, *pnext;
  char file_path[260];
  if (scan_dir (dirpath, pattern, &file_list) < 0)
    {
      return -1;
    }

  while (file_list.file_num > save_num)
    {
      pnode = file_list.head;
      pnext = pnode;
      while (pnext)
	{
	  if (strcmp (pnode->file_name, pnext->file_name) > 0)
	    {
	      pnode = pnext;
	    }
	  pnext = pnext->next;
	}
      snprintf (file_path, 260, "%s/%s", dirpath, pnode->file_name);
      uRemoveDir (file_path, REMOVE_DIR_FORCED);
      remove_node_from_list (&file_list, pnode);
    }

  free_file_list (&file_list);
  return 0;
}

int
IsValidUserName (const char *pUserName)
{
  size_t len = 0;
  size_t idx = 0;
  if (!pUserName || !*pUserName)
    {
      return -1;
    }

  len = strlen (pUserName);
  if (len < 4 || len > 32)
    {
      return -1;
    }

  // If the first char isn't 'a'-'z' or 'A'-'Z', then return error
  if (! ((pUserName[0] >= 'a' && pUserName[0] <= 'z')
	 || (pUserName[0] >= 'A' && pUserName[0] <= 'Z')))
    {
      return -1;
    }

  // If the char isn't 'a'-'z', 'A'-'Z', '0'-'9' or '_', then return error
  for (idx = 1; idx < len; idx++)
    {
      if (! ((pUserName[idx] >= 'a' && pUserName[idx] <= 'z')
	     || (pUserName[idx] >= 'A' && pUserName[idx] <= 'Z')
	     || (pUserName[idx] >= '0' && pUserName[idx] <= '9')
	     || (pUserName[idx] == '_')))
	{
	  return -1;
	}
    }
  return 0;
}

static int
get_short_filename (char *ret_name, int ret_name_len,
		    char *short_filename)
{
  char *ptr = NULL;
  char *path_p = NULL;
  unsigned int filename_len = 0;

  if (short_filename == NULL)
    {
      return -1;
    }

#if defined(WINDOWS)
  path_p = strrchr (short_filename, '\\');
#else
  path_p = strrchr (short_filename, '/');
#endif

  if (path_p != NULL)
    {
      return -1;
    }

  if (ret_name_len <= (int) strlen (short_filename))
    {
      return -1;
    }

  ptr = strrchr (short_filename, '.');
  if (ptr == NULL)
    {
      snprintf (ret_name, strlen (short_filename) + 1, "%s", short_filename);
      return -1;
    }

  filename_len = (unsigned int) (ptr - short_filename);

  snprintf (ret_name, filename_len + 1, "%s", short_filename);

  return 0;
}

int
ut_get_filename (char *fullpath, int with_ext, char *ret_filename)
{
  char *filename = NULL;
  char short_filename[PATH_MAX];

  short_filename[0] = '\0';

  if (fullpath == NULL)
    {
      return -1;
    }

#if defined(WINDOWS)
  filename = strrchr (fullpath, '\\');
#else
  filename = strrchr (fullpath, '/');
#endif

  if (filename == NULL)
    {
      return -1;
    }

  if (with_ext == 1)
    {
      snprintf (ret_filename, PATH_MAX, "%s", filename + 1);
      return 0;
    }
  else
    {
      if (get_short_filename (short_filename, PATH_MAX, filename + 1) != 0)
	{
	  return -1;
	}
      snprintf (ret_filename, PATH_MAX, "%s", short_filename);
    }
  return 0;
}


#if defined(WINDOWS)

static int
get_cpu_time (__int64 *kernel, __int64 *user, __int64 *idle)
{
  /* this logic allow multi thread init multiple times */
  if (s_symbol_loaded == 0)
    {
      /*
      * kernel32.dll and ntdll.dll is essential DLL about user process.
      * when a process started, that means kernel32.dll and ntdll.dll
      * already load in process memory space.
      * so call LoadLibrary() and FreeLibrary() function once, only
      * increase and decrease dll reference counter. this behavior does
      * not cause kernel32.dll or ntdll.dll unload from current process.
      */

      /*
      * first try find function GetSystemTimes(). Windows OS suport this
      * function since Windows XP SP1, Vista, Server 2003 or Server 2008.
      */
      HMODULE module = LoadLibraryA ("kernel32.dll");
      s_pfnGetSystemTimes =
	      (GET_SYSTEM_TIMES) GetProcAddress (module, "GetSystemTimes");
      FreeLibrary (module);

      if (s_pfnGetSystemTimes != NULL)
	{
	  s_symbol_loaded = 1;
	}
      else
	{
	  /*
	  * OS may be is Windows 2000 or Windows XP. (does not support Windows 9x/NT)
	  * try find function NtQuerySystemInformation()
	  */
	  module = LoadLibraryA ("ntdll.dll");
	  s_pfnNtQuerySystemInformation = (NT_QUERY_SYSTEM_INFORMATION)
					  GetProcAddress (module, "NtQuerySystemInformation");
	  FreeLibrary (module);

	  if (s_pfnNtQuerySystemInformation == NULL)
	    {
	      s_symbol_loaded = 3;
	    }
	  else
	    {
	      s_symbol_loaded = 2;
	    }
	}
    }

  if (s_symbol_loaded == 1)
    {
      FILETIME kernel_time, user_time, idle_time;
      ULARGE_INTEGER lk, lu, li;

      s_pfnGetSystemTimes (&idle_time, &kernel_time, &user_time);

      lk.HighPart = kernel_time.dwHighDateTime;
      lk.LowPart = kernel_time.dwLowDateTime;
      lu.HighPart = user_time.dwHighDateTime;
      lu.LowPart = user_time.dwLowDateTime;
      li.HighPart = idle_time.dwHighDateTime;
      li.LowPart = idle_time.dwLowDateTime;

      /* In win32 system, lk includes "System Idle Process" time,
      * so we should exclude it */
      *kernel = lk.QuadPart - li.QuadPart;
      *user = lu.QuadPart;
      *idle = li.QuadPart;

      return 0;
    }
  else if (s_symbol_loaded == 2)
    {
      SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION sppi;
      ULONG len;

      s_pfnNtQuerySystemInformation (SystemProcessorPerformanceInformation,
				     &sppi, sizeof (sppi), &len);

      /* In win32 system, sppi.KernelTime includes "System Idle Process"
      * time, so we should exclude it */
      *kernel = sppi.KernelTime.QuadPart - sppi.IdleTime.QuadPart;
      *user = sppi.UserTime.QuadPart;
      *idle = sppi.IdleTime.QuadPart;

      return 0;
    }

  return -1;
}

BOOL
SetPrivilege (HANDLE hToken, LPCTSTR lpszPrivilege, BOOL bEnablePrivilege)
{
  TOKEN_PRIVILEGES tp;
  LUID luid;

  /* receives LUID of privilege */
  if (!LookupPrivilegeValue (NULL, lpszPrivilege, &luid))
    {
      return FALSE;
    }

  tp.PrivilegeCount = 1;
  tp.Privileges[0].Luid = luid;
  if (bEnablePrivilege)
    {
      tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    }
  else
    {
      tp.Privileges[0].Attributes = 0;
    }

  if (!AdjustTokenPrivileges (hToken, FALSE, &tp,
			      sizeof (TOKEN_PRIVILEGES), NULL, NULL))
    {
      return FALSE;
    }

  if (GetLastError () == ERROR_NOT_ALL_ASSIGNED)
    {
      return FALSE;
    }

  return TRUE;
}

int
ut_get_proc_stat (T_CMS_PROC_STAT *stat, int pid)
{
  ULARGE_INTEGER lk, lu;
  FILETIME dummy1, dummy2, kt, ut;
  PROCESS_MEMORY_COUNTERS pmc;
  MEMORYSTATUSEX ms;
  HANDLE hProcess = NULL, hToken = NULL;
  int ret = 0;

  stat->pid = pid;
  if (!OpenThreadToken (GetCurrentThread (),
			(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY),
			FALSE, &hToken))
    {
      if (GetLastError () == ERROR_NO_TOKEN)
	{
	  if (!ImpersonateSelf (SecurityImpersonation))
	    {
	      return -1;
	    }

	  if (!OpenThreadToken (GetCurrentThread (),
				(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY),
				FALSE, &hToken))
	    {
	      return -1;
	    }
	}
      else
	{
	  return -1;
	}
    }

  /* enable SeDebugPrivilege */
  if (!SetPrivilege (hToken, SE_DEBUG_NAME, TRUE))
    {
      ret = -1;
      goto error_exit;
    }

  hProcess = OpenProcess (PROCESS_ALL_ACCESS, FALSE, pid);
  if (hProcess == NULL)
    {
      ret = -1;
      goto error_exit;
    }

  if (!GetProcessTimes (hProcess, &dummy1, &dummy2, &kt, &ut))
    {
      ret = -1;
      goto error_exit;
    }

  lk.HighPart = kt.dwHighDateTime;
  lk.LowPart = kt.dwLowDateTime;
  lu.HighPart = ut.dwHighDateTime;
  lu.LowPart = ut.dwLowDateTime;

  stat->cpu_kernel = lk.QuadPart;
  stat->cpu_user = lu.QuadPart;

  memset (&pmc, 0, sizeof (pmc));
  pmc.cb = sizeof (pmc);

  if (!GetProcessMemoryInfo (hProcess, &pmc, sizeof (pmc)))
    {
      ret = -1;
      goto error_exit;
    }

  stat->mem_physical = pmc.WorkingSetSize;

  memset (&ms, 0, sizeof (ms));
  ms.dwLength = sizeof (ms);

  if (!GlobalMemoryStatusEx (&ms))
    {
      ret = -1;
      goto error_exit;
    }

  stat->mem_virtual = ms.ullTotalVirtual - ms.ullAvailVirtual;

error_exit:
  if (hProcess != NULL)
    {
      CloseHandle (hProcess);
    }
  if (hToken != NULL)
    {
      CloseHandle (hToken);
    }
  return ret;
}

int
ut_get_host_stat (T_CMS_HOST_STAT *stat, char *_dbmt_error)
{
  __int64 kernel, user, idle;
  PERFORMANCE_INFORMATION pi;

  if (stat == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "Invalid parameter: %s.",
		"stat");
      return ERR_WITH_MSG;
    }

  if (get_cpu_time (&kernel, &user, &idle) != 0)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"Failed to get the cpu information.");
      return ERR_WITH_MSG;
    }

  stat->cpu_kernel = kernel;
  stat->cpu_user = user;
  stat->cpu_idle = idle;
  stat->cpu_iowait = 0;

  memset (&pi, 0, sizeof (pi));
  pi.cb = sizeof (pi);
  if (!GetPerformanceInfo (&pi, sizeof (pi)))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"Failed to get the memory information.");
      return ERR_WITH_MSG;
    }

  stat->mem_physical_total = ((__int64) pi.PhysicalTotal) * pi.PageSize;
  stat->mem_physical_free = ((__int64) pi.PhysicalAvailable) * pi.PageSize;
  stat->mem_swap_total = ((__int64) pi.CommitLimit) * pi.PageSize;
  stat->mem_swap_free =
	  ((__int64) (pi.CommitLimit - pi.CommitTotal)) * pi.PageSize;

  return ERR_NO_ERROR;
}

#elif defined(AIX)

int
ut_get_proc_stat (T_CMS_PROC_STAT *stat, int pid)
{
  struct pstatus proc_stat;
  struct psinfo proc_psinfo;
  char file_name[PATH_MAX];
  int fd = -1;
  long int ticks_per_sec = 0;

  file_name[0] = '\0';

  if (stat == NULL)
    {
      return -1;
    }

  ticks_per_sec = sysconf (_SC_CLK_TCK);
  snprintf (file_name, PATH_MAX, "/proc/%d/status", pid);

  fd = open (file_name, O_RDONLY);
  if (fd == -1)
    {
      return -1;
    }
  if (read (fd, (void *) &proc_stat, sizeof (struct pstatus)) == -1)
    {
      close (fd);
      return -1;
    }
  close (fd);

  stat->cpu_user =
	  (uint64_t) ((proc_stat.pr_utime.tv_sec +
		       proc_stat.pr_utime.tv_nsec * 10e-9) * ticks_per_sec);
  stat->cpu_kernel =
	  (uint64_t) ((proc_stat.pr_stime.tv_sec +
		       proc_stat.pr_stime.tv_nsec * 10e-9) * ticks_per_sec);

  snprintf (file_name, PATH_MAX, "/proc/%d/psinfo", pid);

  fd = open (file_name, O_RDONLY);
  if (fd == -1)
    {
      return -1;
    }
  if (read (fd, (void *) &proc_psinfo, sizeof (struct psinfo)) == -1)
    {
      close (fd);
      return -1;
    }
  close (fd);

  stat->mem_virtual = proc_psinfo.pr_size * 1024;
  stat->mem_physical = proc_psinfo.pr_rssize * 1024;

  return 0;
}

int
ut_get_host_stat (T_CMS_HOST_STAT *stat, char *_dbmt_error)
{
  perfstat_cpu_total_t cpu_stat;
  perfstat_memory_total_t mem_info;

  if (stat == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "Invalid parameter: %s.", "stat");
      return ERR_WITH_MSG;
    }
  if (perfstat_cpu_total (NULL, &cpu_stat, sizeof (perfstat_cpu_total_t), 1) == -1)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"Failed to get the cpu information.");
      return ERR_WITH_MSG;
    }
  stat->cpu_user = cpu_stat.user;
  stat->cpu_kernel = cpu_stat.sys;
  stat->cpu_idle = cpu_stat.idle;
  stat->cpu_iowait = cpu_stat.wait;

  if (perfstat_memory_total
      (NULL, &mem_info, sizeof (perfstat_memory_total_t), 1) == -1)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE,
		"Failed to get the memory information.");
      return ERR_WITH_MSG;
    }
  stat->mem_physical_total = mem_info.real_total * 4 * 1024;
  stat->mem_physical_free = mem_info.real_free * 4 * 1024;
  stat->mem_swap_total = mem_info.pgsp_total * 4 * 1024;
  stat->mem_swap_free = mem_info.pgsp_free * 4 * 1024;

  return ERR_NO_ERROR;
}

#else

int
ut_get_proc_stat (T_CMS_PROC_STAT *stat, int pid)
{
  unsigned long vmem_pages;
  unsigned long rmem_pages;
  char fname[PATH_MAX];
  FILE *cpufp = NULL;
  FILE *memfp = NULL;

  vmem_pages = 0;
  rmem_pages = 0;
  fname[0] = '\0';

  if (stat == NULL || pid == 0)
    {
      return -1;
    }

  stat->pid = pid;

  snprintf (fname, PATH_MAX - 1, "/proc/%d/stat", (int) pid);
  cpufp = fopen (fname, "r");
  if (!cpufp)
    {
      return -1;
    }

  snprintf (fname, PATH_MAX - 1, "/proc/%d/statm", (int) pid);
  memfp = fopen (fname, "r");
  if (memfp == NULL)
    {
      fclose (cpufp);
      return -1;
    }
  fscanf (cpufp, "%*s%*s%*s%*s%*s%*s%*s%*s%*s%*s%*s%*s%*s%" SCNu64 "%" SCNu64,
	  &stat->cpu_user, &stat->cpu_kernel);
  fscanf (memfp, "%lu%lu", &vmem_pages, &rmem_pages);    /* 'size' and 'resident' in stat file */

  stat->mem_virtual = vmem_pages * sysconf (_SC_PAGESIZE);
  stat->mem_physical = rmem_pages * sysconf (_SC_PAGESIZE);

  fclose (cpufp);
  fclose (memfp);

  return 0;
}

int
ut_get_host_stat (T_CMS_HOST_STAT *stat, char *_dbmt_error)
{
  char linebuf[LINE_MAX];
  char prefix[50];
  uint64_t nice = 0;
  uint64_t buffers = 0;
  uint64_t cached = 0;
  FILE *cpufp = NULL;
  FILE *memfp = NULL;
  int n_cpuitem = 0;
  int n_memitem = 0;
  const char *stat_file = "/proc/stat";
  const char *meminfo_file = "/proc/meminfo";

  linebuf[0] = '\0';
  prefix[0] = '\0';

  if (stat == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "Invalid parameter: %s.", "stat");
      return ERR_WITH_MSG;
    }
  cpufp = fopen (stat_file, "r");
  if (cpufp == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "stat_file");
      return ERR_FILE_OPEN_FAIL;
    }
  memfp = fopen (meminfo_file, "r");
  if (memfp == NULL)
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "meminfo_file");
      fclose (cpufp);
      return ERR_FILE_OPEN_FAIL;
    }

  while (fgets (linebuf, sizeof (linebuf), cpufp))
    {
      sscanf (linebuf, "%49s", prefix);
      if (!strcmp (prefix, "cpu"))
	{
	  sscanf (linebuf, "%*s%" SCNu64 "%" SCNu64 "%" SCNu64 "%" SCNu64 "%" SCNu64,
		  &stat->cpu_user, &nice,
		  &stat->cpu_kernel, &stat->cpu_idle, &stat->cpu_iowait);

	  stat->cpu_user += nice;
	  n_cpuitem++;
	  break;
	}
    }
  if (n_cpuitem != 1)
    {
      goto error_handle;
    }

  while (fgets (linebuf, sizeof (linebuf), memfp))
    {
      sscanf (linebuf, "%49s", prefix);
      if (!strcmp (prefix, "MemTotal:"))
	{
	  sscanf (linebuf, "%*s%" SCNu64, &stat->mem_physical_total);
	  n_memitem++;
	}
      if (!strcmp (prefix, "MemFree:"))
	{
	  sscanf (linebuf, "%*s%" SCNu64, &stat->mem_physical_free);
	  n_memitem++;
	}
      if (!strcmp (prefix, "Buffers:"))
	{
	  sscanf (linebuf, "%*s%" SCNu64, &buffers);
	}
      if (!strcmp (prefix, "Cached:"))
	{
	  sscanf (linebuf, "%*s%" SCNu64, &cached);
	}
      if (!strcmp (prefix, "SwapTotal:"))
	{
	  sscanf (linebuf, "%*s%" SCNu64, &stat->mem_swap_total);
	  n_memitem++;
	}
      if (!strcmp (prefix, "SwapFree:"))
	{
	  sscanf (linebuf, "%*s%" SCNu64, &stat->mem_swap_free);
	  n_memitem++;
	}
    }
  if (n_memitem != 4)
    {
      goto error_handle;
    }

  stat->mem_physical_free += (buffers + cached);

  stat->mem_physical_total *= 1024;
  stat->mem_physical_free *= 1024;
  stat->mem_swap_total *= 1024;
  stat->mem_swap_free *= 1024;

  fclose (cpufp);
  fclose (memfp);
  return ERR_NO_ERROR;

error_handle:
  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s", "read host info error.");
  fclose (cpufp);
  fclose (memfp);
  return ERR_WITH_MSG;
}

#endif // WINDOWS

int
ut_record_cubrid_utility_log_stderr (const char *msg)
{
  if (msg == NULL)
    {
      return -1;
    }
#if !defined(WINDOWS)
  fprintf (stderr, "%s", msg);
#endif
  cm_util_log_write_errstr ("%s", msg);

  return 0;
}

int
ut_record_cubrid_utility_log_stdout (const char *msg)
{
  if (msg == NULL)
    {
      return -1;
    }
#if !defined(WINDOWS)
  fprintf (stdout, "%s", msg);
#endif
  cm_util_log_write_errstr ("%s", msg);

  return 0;
}

int
is_positive_number (const char *str)
{
  char *endptr;
  long num;

  if (str == NULL)
    {
      return 0;
    }

  errno = 0;
  num = strtol (str, &endptr, 10);
  if (errno == ERANGE || (endptr != NULL && strlen (endptr) > 0) || num <= 0 || num > INT_MAX)
    {
      return 0;
    }

  return (int) num;
}

int
gen_tempfile_path (char *tempfile, const char *tempdir, const char *prefix, int task_code, size_t size)
{
  static atomic_counter_t seq = 0;
  time_t now;
  long tid;
  int ret = -1;
  int myseq = ATOMIC_FETCH_ADD1 (seq);

  if (tempfile == NULL)
    {
      return -1;
    }

  tempfile[0] = '\0';

  if (tempdir == NULL || size < 1)
    {
      return -1;
    }

#if defined (WINDOWS)
  tid = GetCurrentThreadId ();
#else
  tid = (long) (intptr_t) pthread_self ();
#endif

  now = time (NULL);

  ret = snprintf (tempfile, size - 1, "%s/%s_%03d_%ld_%ld_%d", tempdir, prefix ? prefix : "", task_code,
		  (long) now, tid, myseq);

  return (ret > 0 && ret < (int) (size - 1)) ? 0 : -1;
}

/*
 * ut_child_exited_ok () - true if a run_child_env () (wait_flag ==
 * RUN_FOREGROUND) child both ran to completion and exited with status 0.
 */

bool
ut_child_exited_ok (int exit_code)
{
#if defined(WINDOWS)
  return (exit_code == 0);
#else
  return (WIFEXITED (exit_code) != 0 && WEXITSTATUS (exit_code) == 0);
#endif
}

#if defined (WINDOWS)
static bool
delete_directory (const std::string &rawPath)
{
  char abs_path[MAX_PATH + 1];
  if (GetFullPathNameA (rawPath.c_str (), MAX_PATH, abs_path, NULL) == 0)
    {
      return false;
    }

  std::string path (abs_path);
  for (size_t i = 0; i < path.length(); ++i)
    {
      if (path[i] == '/')
	{
	  path[i] = '\\';
	}
    }

  strncpy (abs_path, path.c_str (), MAX_PATH - 1);
  abs_path[path.length ()] = '\0';
  abs_path[path.length () + 1] = '\0';

  SHFILEOPSTRUCTA file_op = { 0 };

  file_op.hwnd = NULL;
  file_op.wFunc = FO_DELETE;
  file_op.pFrom = abs_path;
  file_op.fFlags = FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;

  int result = SHFileOperationA (&file_op);

  return (result == 0);
}
#else
static bool
delete_directory (const std::string &path)
{
  struct stat path_stat;

  if (lstat (path.c_str (), &path_stat) != 0)
    {
      return false;
    }

  /*
   * not a directory (a regular file, a symbolic link, ...): remove it
   * like "rm -rf" did. a symbolic link is removed itself, not its target.
   */
  if (!S_ISDIR (path_stat.st_mode))
    {
      return (unlink (path.c_str ()) == 0);
    }

  DIR *dir = opendir (path.c_str ());
  if (!dir)
    {
      return false;
    }

  struct dirent *entry;
  bool success = true;

  while ((entry = readdir (dir)) != nullptr)
    {
      std::string name = entry->d_name;
      if (name == "." || name == "..")
	{
	  continue;
	}

      std::string fullPath = path + "/" + name;
      struct stat statbuf;

      if (lstat (fullPath.c_str (), &statbuf) == 0)
	{
	  if (S_ISDIR (statbuf.st_mode))
	    {
	      if (!delete_directory (fullPath))
		{
		  success = false;
		}
	    }
	  else
	    {
	      if (unlink (fullPath.c_str ()) != 0)
		{
		  success = false;
		}
	    }
	}
    }

  closedir (dir);

  if (success && rmdir (path.c_str ()) == 0)
    {
      return true;
    }

  return false;
}
#endif

bool
isValidEnvChar (char c)
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || (c == '_');
}

/*
 * has_stream_name () - Windows: a ':' anywhere but after the drive letter
 *   names an NTFS alternate data stream (cm.pass:x, cm.pass::$DATA), another
 *   way to reach a file that a plain path comparison does not catch. No
 *   valid file name has one. Always false elsewhere.
 */
static bool
has_stream_name (const std::string &path)
{
#if defined (WINDOWS)
  size_t pos = path.find (':');

  if (pos == 1 && std::isalpha ((unsigned char) path[0]))
    {
      pos = path.find (':', 2);
    }
  return pos != std::string::npos;
#else
  return false;
#endif
}

bool
is_valid_filename (const char *filename, std::string &expanded_path)
{
  if (filename == NULL || strlen (filename) == 0 || strlen (filename) > PATH_MAX)
    {
      return false;
    }

  std::string origin_path = filename;

  try
    {
      expanded_path = expand_env_path (origin_path);
    }
  catch (const std::invalid_argument &e)
    {
      return false;
    }

  if (expanded_path.find_first_of (FORBIDDEN_CHARS) != std::string::npos)
    {
      return false;
    }

  if (has_stream_name (expanded_path))
    {
      return false;
    }

  return true;
}

bool
is_valid_filename (const char *filename)
{
  if (filename == NULL || strlen (filename) == 0)
    {
      return false;
    }

  std::string origin_path = filename;
  std::string expanded_path;

  try
    {
      expanded_path = expand_env_path (origin_path);
    }
  catch (const std::invalid_argument &e)
    {
      return false;
    }

  if (expanded_path.find_first_of (FORBIDDEN_CHARS) != std::string::npos)
    {
      return false;
    }

  if (has_stream_name (expanded_path))
    {
      return false;
    }

  return true;
}

bool
attempt_to_access_parent_dir (const char *path)
{
  if (path == NULL)
    {
      return false;
    }

  std::string filename = path;

  if (filename.empty ())
    {
      return false;
    }

  if (filename.front () == '/' || filename.front () == '\\')
    {
      return true;
    }

  if (filename.length () >= 2 && filename[1] == ':' && std::isalpha (static_cast <unsigned char> (filename[0])))
    {
      return true;
    }

  if (filename.find ("..") != std::string::npos)
    {
      return true;
    }

  return false;
}

bool
is_invalid_schema_file_lists (char *path, char *_dbmt_error)
{
  if (path == NULL)
    {
      return false;
    }

  bool ret = false;
  std::ifstream file (path);

  if (!file.is_open ())
    {
      return false;
    }

  std::string line;

  while (std::getline (file, line))
    {
      if (!line.empty () && line.back () == '\r')
	{
	  line.pop_back ();
	}

      if (line.empty ())
	{
	  continue;
	}

      if (!is_valid_filename (line.c_str ()) || attempt_to_access_parent_dir (line.c_str ()))
	{
	  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "invalid filename or attempt to access file in parent path: %s",
		    line.c_str ());
	  ret = true;
	  break;
	}
    }

  return ret;
}

std::vector<std::string> split_path (const std::string &path, char seperator)
{
  std::vector<std::string> tokens;
  std::stringstream ss (path);
  std::string token;

  while (std::getline (ss, token, seperator))
    {
      if (!token.empty ())
	{
	  tokens.push_back (token);
	}
    }

  return tokens;
}

std::string clean_path (const std::string &path, char seperator)
{
  std::vector<std::string> tokens = split_path (path, seperator);
  std::vector<std::string> cleaned;

  for (const auto &token : tokens)
    {
      if (token == ".")
	{
	  continue;
	}

      if (token == "..")
	{
	  if (!cleaned.empty ())
	    {
	      cleaned.pop_back ();
	    }
	  continue;
	}

      cleaned.push_back (token);
    }

  std::string result;
  for (const auto &token : cleaned)
    {
      result += seperator + token;
    }

  return result.empty () ? std::string (1, seperator) : result;
}

std::string
expand_env_path (const std::string &path)
{
#if defined (WINDOWS)
  DWORD bufferSize = ExpandEnvironmentStringsA (path.c_str (), nullptr, 0);
  if (bufferSize == 0)
    {
      return path;
    }

  std::string expanded (bufferSize, '\0');
  ExpandEnvironmentStringsA (path.c_str (), &expanded[0], bufferSize);

  expanded.erase (std::find (expanded.begin (), expanded.end (), '\0'), expanded.end ());
  return expanded;
#else
  std::string result;
  result.reserve (path.size ());

  size_t i = 0;
  while (i < path.size ())
    {
      char c = path[i];

      if (c == '$')
	{
	  size_t start = i + 1;
	  bool braced = (start < path.size () && path[start] == '{');
	  size_t name_start = braced ? start + 1 : start;
	  size_t j = name_start;

	  while (j < path.size ()
		 && (std::isalnum ((unsigned char) path[j]) || path[j] == '_'))
	    {
	      ++j;
	    }

	  if (j == name_start)
	    {
	      result += c;
	      ++i;
	      continue;
	    }

	  std::string var_name = path.substr (name_start, j - name_start);
	  size_t after = j;

	  if (braced)
	    {
	      if (after >= path.size () || path[after] != '}')
		{
		  throw std::invalid_argument ("malformed ${} in path: " + path);
		}
	      ++after;
	    }

	  const char *val = std::getenv (var_name.c_str ());
	  if (val == nullptr)
	    {
	      throw std::invalid_argument ("undefined env var: " + var_name);
	    }

	  result += val;
	  i = after;
	}
      else
	{
	  result += c;
	  ++i;
	}
    }

  return result;
#endif
}

bool
is_subpath (const char *allowd_path, const char *path)
{
#if defined (WINDOWS)
  char seperator = '\\';
#else
  char seperator = '/';
#endif
  if (allowd_path == NULL || path == NULL)
    {
      return false;
    }

  std::string allowed_dir = allowd_path;
  std::string user_path = path;
  if (allowed_dir.empty () || user_path.empty ())
    {
      return false;
    }
#if defined (WINDOWS)
  std::replace (allowed_dir.begin (), allowed_dir.end (), '/', '\\');
  std::replace (user_path.begin (), user_path.end (), '/', '\\');
  std::transform (allowed_dir.begin (), allowed_dir.end (), allowed_dir.begin (), ::tolower);
  std::transform (user_path.begin (), user_path.end (), user_path.begin (), ::tolower);
#endif
  std::string clean_allowed = clean_path (allowed_dir, seperator);
  std::string clean_user = clean_path (user_path, seperator);

  if (clean_allowed.empty () || clean_user.empty ())
    {
      return false;
    }

  if (clean_allowed.back () != seperator)
    {
      clean_allowed += seperator;
    }
  if (clean_user.back () != seperator)
    {
      clean_user += seperator;
    }
#if defined (WINDOWS)
  if (clean_allowed.substr (0, 2) != clean_user.substr (0, 2))
    {
      return false;
    }
#endif
  return clean_user.rfind (clean_allowed, 0) == 0;
}

/*
 * Protected files.
 *
 * These files hold CMS user passwords and authorities, DB passwords, the
 * TLS private key, or the settings of the automatic jobs, which CMS runs
 * later with its own privileges (a backup path, a database name). No file
 * task may read or write them, whatever the caller's authority (admin
 * included); the server itself reaches them only through its own code, never
 * through a path taken from a request. The automatic job settings are
 * changed only through their tasks (setbackupinfo, setautoaddvol, ...),
 * which check what they write. The files
 * named after the TLS key and certificate (<name>.<anything>, the work files
 * of a replacement) are protected too, see is_tls_work_file ().
 */
static std::vector<std::string>
protected_files (void)
{
  static const T_DBMT_FILE_ID fids[] =
  {
    FID_DBMT_PASS,		/* cm.pass */
    FID_DBMT_CUBRID_PASS,	/* cmdb.pass */
    FID_CONN_LIST,		/* conlist */
    FID_AUTO_JOBS_CONF,		/* autojobs.conf */
    FID_AUTO_EXECQUERY_CONF,	/* autoexecquery.conf */
    FID_AUTO_BACKUPDB_CONF,	/* autobackupdb.conf */
    FID_AUTO_ADDVOLDB_CONF,	/* autoaddvoldb.conf */
    FID_AUTO_HISTORY_CONF	/* autohistory.conf */
  };
  std::vector<std::string> files;
  char buf[PATH_MAX];

  for (size_t i = 0; i < sizeof (fids) / sizeof (fids[0]); i++)
    {
      buf[0] = '\0';
      if (conf_get_dbmt_file (fids[i], buf) != NULL && buf[0] != '\0')
	{
	  files.push_back (buf);
	}
    }
  if (sco.szSSLKey[0] != '\0')
    {
      files.push_back (sco.szSSLKey);
    }
  if (sco.szSSLCertificate[0] != '\0')
    {
      files.push_back (sco.szSSLCertificate);
    }

  return files;
}

/*
 * Admin configuration files.
 *
 * cm.conf holds the security settings of CMS (session_ip_check,
 * token_active_time, max_sessions_per_user, ...) and databases.txt says where
 * each database lives, which CMS trusts to find the files of a database.
 * Users who may run the DB tasks (DBC, DBO) must not be able to change what
 * limits those tasks. Only an admin may write these files, and only through
 * setsysparam (cmconf, databases); no file task writes, empties or deletes
 * them, whatever the caller's authority. Unlike the protected files, any task
 * may still read them.
 */
static std::vector<std::string>
admin_conf_files (void)
{
  std::vector<std::string> files;
  char buf[PATH_MAX];

  buf[0] = '\0';
  if (conf_get_dbmt_file (FID_DBMT_CONF, buf) != NULL && buf[0] != '\0')
    {
      files.push_back (buf);	/* cm.conf */
    }
  if (sco.szCubrid_databases != NULL && sco.szCubrid_databases[0] != '\0')
    {
      files.push_back (std::string (sco.szCubrid_databases) + "/" + CUBRID_DATABASE_TXT);
    }

  return files;
}

/*
 * Broker configuration file (cubrid_broker.conf).
 *
 * Configuring brokers requires AU_BRK, which DBC and DBO do not include. The
 * file tasks are open to DBC and DBO, so no file task writes, empties or
 * deletes this file, whatever the caller's authority: broker_setparam and
 * deletebroker change it, and setsysparam for a user who also has AU_BRK. Any
 * task may still read it.
 */
static std::vector<std::string>
broker_conf_files (void)
{
  std::vector<std::string> files;
  char buf[PATH_MAX];

  buf[0] = '\0';
  cm_get_broker_file (UC_FID_CUBRID_BROKER_CONF, buf);
  if (buf[0] != '\0')
    {
      files.push_back (buf);
    }

  return files;
}

#if defined (WINDOWS)
/*
 * win_final_path () - the name Windows itself gives the existing file or
 *   directory `path`: long names instead of 8.3 short names, the real case,
 *   trailing dots and spaces dropped, and symbolic links and junctions
 *   resolved. Without the "\\?\" prefix that GetFinalPathNameByHandle adds.
 */
static bool
win_final_path (const std::string &path, std::string &final_path)
{
  char buf[PATH_MAX];
  HANDLE h;
  DWORD n;

  /* access 0: only query the name; FILE_FLAG_BACKUP_SEMANTICS opens directories */
  h = CreateFileA (path.c_str (), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
		   OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
  if (h == INVALID_HANDLE_VALUE)
    {
      return false;
    }
  n = GetFinalPathNameByHandleA (h, buf, sizeof (buf), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  CloseHandle (h);
  if (n == 0 || n >= sizeof (buf))
    {
      return false;
    }

  final_path = buf;
  if (final_path.compare (0, 8, "\\\\?\\UNC\\") == 0)
    {
      final_path = "\\" + final_path.substr (7);
    }
  else if (final_path.compare (0, 4, "\\\\?\\") == 0)
    {
      final_path = final_path.substr (4);
    }
  return true;
}
#endif

#if !defined (WINDOWS)
/* symbolic links followed in one path, as in the Linux kernel (MAXSYMLINKS) */
#define MAX_SYMLINKS_FOLLOWED 40
#endif

/*
 * resolve_path () - the path the operating system really opens, so that
 *   another spelling cannot stand in for a protected file, a program
 *   directory ($CUBRID/bin, lib, java) or an allowed directory.
 *   Linux: symbolic links resolved (realpath), also a link whose target does
 *   not exist yet.
 *   Windows: the name the file system gives the file (win_final_path ()), so
 *   that 8.3 short names (CM~1.PAS), trailing dots or spaces (cm.pass.), case,
 *   symbolic links and junctions all map to the same path.
 */
static std::string
resolve_path (const std::string &path)
{
#if defined (WINDOWS)
  char full[PATH_MAX];
  DWORD n;
  std::string final_path, head, tail;

  /* separators, "." and ".." first, as Windows itself reads the path */
  n = GetFullPathNameA (path.c_str (), sizeof (full), full, NULL);
  if (n == 0 || n >= sizeof (full))
    {
      return path;
    }
  head = full;

  while (!win_final_path (head, final_path))
    {
      size_t pos = head.find_last_of ('\\');

      if (pos == std::string::npos || head.size () <= 3)
	{
	  return full;		/* not even the root resolves */
	}

      std::string last = head.substr (pos + 1);

      while (!last.empty () && (last.back () == '.' || last.back () == ' '))
	{
	  last.pop_back ();
	}
      tail = tail.empty () ? last : last + "\\" + tail;
      head = head.substr (0, pos);
      if (head.size () == 2 && head[1] == ':')
	{
	  head += '\\';		/* "C:" is the current directory of C:, not its root */
	}
    }

  if (!tail.empty ())
    {
      if (final_path.empty () || final_path.back () != '\\')
	{
	  final_path += '\\';
	}
      final_path += tail;
    }
  return final_path;
#else
  char buf[PATH_MAX];
  std::string head = path, tail;
  int links = 0;

  while (realpath (head.c_str (), buf) == NULL)
    {
      size_t pos = head.find_last_of ('/');

      if (pos == std::string::npos)
	{
	  return path;		/* relative, no ancestor left */
	}
      std::string last = head.substr (pos + 1);

      /*
       * A symbolic link whose target does not exist: open () with O_CREAT
       * creates the target, so go on with the target, not with the name of
       * the link. More links than the kernel follows cannot be opened.
       */
      ssize_t len = last.empty () ? -1 : readlink (head.c_str (), buf, sizeof (buf));

      if (len > 0)
	{
	  if (len >= (ssize_t) sizeof (buf) || ++links > MAX_SYMLINKS_FOLLOWED)
	    {
	      return path;
	    }
	  std::string target (buf, len);

	  head = (target[0] == '/') ? target : head.substr (0, pos + 1) + target;
	  continue;
	}

      tail = tail.empty () ? last : last + "/" + tail;
      head = (pos == 0) ? "/" : head.substr (0, pos);
    }

  std::string resolved = buf;

  if (!tail.empty ())
    {
      if (resolved.empty () || resolved.back () != '/')
	{
	  resolved += '/';
	}
      resolved += tail;
    }
  return resolved;
#endif
}

/* the same path after normalization (is_subpath () both ways) */
static bool
is_same_path (const std::string &a, const std::string &b)
{
  return is_subpath (a.c_str (), b.c_str ()) && is_subpath (b.c_str (), a.c_str ());
}


/* split `path` into its directory and its last part */
static bool
split_dir_name (const std::string &path, std::string &dir, std::string &name)
{
#if defined (WINDOWS)
  size_t pos = path.find_last_of ("/\\");
#else
  size_t pos = path.find_last_of ('/');
#endif

  if (pos == std::string::npos)
    {
      return false;
    }
  dir = path.substr (0, (pos == 0) ? 1 : pos);
  name = path.substr (pos + 1);
  return !name.empty ();
}

/* `name` is `prefix` followed by at least one character (case-insensitive on Windows) */
static bool
name_starts_with (const std::string &name, const std::string &prefix)
{
  if (name.size () <= prefix.size ())
    {
      return false;
    }
#if defined (WINDOWS)
  return _strnicmp (name.c_str (), prefix.c_str (), prefix.size ()) == 0;
#else
  return name.compare (0, prefix.size (), prefix) == 0;
#endif
}

/*
 * is_tls_work_file () - `path` (expanded) is a file named after the TLS key
 *   or certificate, in the same directory: <name>.<anything>, for example
 *   cm_ssl_cert.key.tmp-<suffix> (the new key) and cm_ssl_cert.key.old-<suffix>
 *   (the previous key) that cm_ssl_cert.cpp writes while it replaces the key
 *   pair (CBRD-27829). They hold private keys, and a replacement runs while
 *   file tasks are served, so they are protected like the key itself.
 */
static bool
is_tls_work_file (const std::string &path)
{
  const char *tls_files[] = { sco.szSSLKey, sco.szSSLCertificate };
  std::string candidates[] = { path, resolve_path (path) };

  for (size_t i = 0; i < sizeof (tls_files) / sizeof (tls_files[0]); i++)
    {
      std::string tls_dir, tls_name;

      if (tls_files[i][0] == '\0' || !split_dir_name (tls_files[i], tls_dir, tls_name))
	{
	  continue;
	}
      std::string prefix = tls_name + ".";
      std::string tls_dir_resolved = resolve_path (tls_dir);

      for (size_t j = 0; j < sizeof (candidates) / sizeof (candidates[0]); j++)
	{
	  std::string dir, name;

	  if (!split_dir_name (candidates[j], dir, name) || !name_starts_with (name, prefix))
	    {
	      continue;
	    }
	  if (is_same_path (dir, tls_dir) || is_same_path (resolve_path (dir), tls_dir_resolved))
	    {
	      return true;
	    }
	}
    }
  return false;
}

/* `path` (expanded) is one of `files`, compared as written and as resolved */
static bool
is_one_of_files (const std::vector<std::string> &files, const std::string &path)
{
  std::string resolved = resolve_path (path);

  for (size_t i = 0; i < files.size (); i++)
    {
      if (is_same_path (files[i], path) || is_same_path (resolve_path (files[i]), resolved))
	{
	  return true;
	}
    }
  return false;
}

/* one of `files` is `dir` (expanded) itself or somewhere under it */
static bool
contains_one_of_files (const std::vector<std::string> &files, const std::string &dir)
{
  std::string resolved = resolve_path (dir);

  for (size_t i = 0; i < files.size (); i++)
    {
      if (is_subpath (dir.c_str (), files[i].c_str ())
	  || is_subpath (resolved.c_str (), resolve_path (files[i]).c_str ()))
	{
	  return true;
	}
    }
  return false;
}

/* `path` (expanded) is one of the protected files */
static bool
is_protected_file (const std::string &path)
{
  return is_one_of_files (protected_files (), path) || is_tls_work_file (path);
}

/* a protected file is `dir` (expanded) itself or somewhere under it */
static bool
contains_protected_file (const std::string &dir)
{
  return contains_one_of_files (protected_files (), dir);
}

/* an admin configuration file is `dir` (expanded) itself or somewhere under it */
static bool
contains_admin_conf_file (const std::string &dir)
{
  return contains_one_of_files (admin_conf_files (), dir);
}

/*
 * is_admin_conf_file () - `path` is cm.conf or databases.txt (see
 *   admin_conf_files ()), also when written another way (a symbolic link,
 *   "..", repeated separators, and on Windows an 8.3 name, case, trailing dots
 *   or spaces). setsysparam requires AU_ADMIN for such a path; the file tasks
 *   refuse it through is_authorized_filename () and is_authorized_dirname ()
 *   with FOR_WRITE. False for an invalid file name.
 */
bool
is_admin_conf_file (const char *path)
{
  std::string expanded_path;

  if (path == NULL || !is_valid_filename (path, expanded_path))
    {
      return false;
    }

  return is_one_of_files (admin_conf_files (), expanded_path);
}

/*
 * is_broker_conf_file () - `path` is cubrid_broker.conf (see
 *   broker_conf_files ()), also when written another way, as in
 *   is_admin_conf_file (). setsysparam requires AU_BRK for such a path; the
 *   file tasks refuse it with FOR_WRITE. False for an invalid file name.
 */
bool
is_broker_conf_file (const char *path)
{
  std::string expanded_path;

  if (path == NULL || !is_valid_filename (path, expanded_path))
    {
      return false;
    }

  return is_one_of_files (broker_conf_files (), expanded_path);
}

/*
 * Program directories of CUBRID: no file task may write, empty or delete
 * anything in them. They hold the executables (bin), the shared libraries
 * (lib) and the jars of the PL server (java); overwriting one, even with
 * text, can stop the engine or the PL server from starting.
 */
static const char *const cubrid_program_dirs[] = { "bin", "lib", "java" };

/* `path` (expanded) is $CUBRID/<dir> or under it */
static bool
is_under_cubrid_dir (const std::string &path, const char *dir)
{
  std::string top = std::string (sco.szCubrid) + "/" + dir;

  return is_subpath (top.c_str (), path.c_str ())
	 || is_subpath (resolve_path (top).c_str (), resolve_path (path).c_str ());
}

/*
 * is_under_cubrid_program_dir () - `path` (expanded) is one of the program
 *   directories ($CUBRID/bin, lib, java) or under it. Returns that
 *   directory's name, or NULL.
 */
static const char *
is_under_cubrid_program_dir (const std::string &path)
{
  for (size_t i = 0; i < sizeof (cubrid_program_dirs) / sizeof (cubrid_program_dirs[0]); i++)
    {
      if (is_under_cubrid_dir (path, cubrid_program_dirs[i]))
	{
	  return cubrid_program_dirs[i];
	}
    }
  return NULL;
}

/*
 * overlaps_cubrid_program_dir () - a program directory is `dir` (expanded)
 *   itself, under it, or above it (so a recursive copy into or a delete of
 *   `dir` would reach it). Returns that directory's name, or NULL.
 */
static const char *
overlaps_cubrid_program_dir (const std::string &dir)
{
  for (size_t i = 0; i < sizeof (cubrid_program_dirs) / sizeof (cubrid_program_dirs[0]); i++)
    {
      std::string top = std::string (sco.szCubrid) + "/" + cubrid_program_dirs[i];

      if (is_under_cubrid_dir (dir, cubrid_program_dirs[i])
	  || is_subpath (dir.c_str (), top.c_str ())
	  || is_subpath (resolve_path (dir).c_str (), resolve_path (top).c_str ()))
	{
	  return cubrid_program_dirs[i];
	}
    }
  return NULL;
}

/* reasons for refusing an admin or broker configuration file in a file task */
#define ADMIN_CONF_FILE_ERROR \
  "cm.conf and databases.txt can be changed only by an admin with setsysparam"
#define ADMIN_CONF_DIR_ERROR \
  "the directory contains cm.conf or databases.txt"
#define BROKER_CONF_FILE_ERROR \
  "cubrid_broker.conf can be changed only by a user with BRK, with broker_setparam"
#define BROKER_CONF_DIR_ERROR \
  "the directory contains cubrid_broker.conf"

static void
set_path_error (char *_dbmt_error, const char *reason, const char *path)
{
  std::string origin_path = path ? path : "(NULL)";

  std::replace (origin_path.begin (), origin_path.end (), '%', '*');
  snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "%s: %s", reason, origin_path.c_str ());
}

/* "writing under $CUBRID/<dir> is not allowed: <path>" */
static void
set_program_dir_error (char *_dbmt_error, const char *dir, const char *path)
{
  std::string reason = std::string ("writing under $CUBRID/") + dir + " is not allowed";

  set_path_error (_dbmt_error, reason.c_str (), path);
}

/*
 * is_writable_conf_path () - `expanded_path` is neither an admin configuration
 *   file (cm.conf, databases.txt) nor the broker configuration file
 *   (cubrid_broker.conf), which only their own tasks may write. `path` is the
 *   path as given, for the error message.
 */
static bool
is_writable_conf_path (const std::string &expanded_path, const char *path, char *_dbmt_error)
{
  if (is_one_of_files (admin_conf_files (), expanded_path))
    {
      set_path_error (_dbmt_error, ADMIN_CONF_FILE_ERROR, path);
      return false;
    }

  if (is_one_of_files (broker_conf_files (), expanded_path))
    {
      set_path_error (_dbmt_error, BROKER_CONF_FILE_ERROR, path);
      return false;
    }

  return true;
}

/*
 * check_base_path () - the checks every file task needs: `path` is a valid
 *   file name, is under $CUBRID or $CUBRID_DATABASES, and is not a protected
 *   file (cm.pass, cmdb.pass, conlist, autojobs.conf, autoexecquery.conf, the
 *   TLS key and certificate and their work files). On success `expanded_path`
 *   holds `path` with its environment variables expanded.
 */
static bool
check_base_path (const char *path, std::string &expanded_path, char *_dbmt_error)
{
  if (path == NULL || !is_valid_filename (path, expanded_path))
    {
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "filename is not authorized: %s", path ? path : "(NULL)");
      return false;
    }

  if (!is_subpath (sco.szCubrid, expanded_path.c_str ())
      && !is_subpath (sco.szCubrid_databases, expanded_path.c_str ()))
    {
      std::string origin_path = path;
      std::string allowed_path = std::string (sco.szCubrid) + ", " + sco.szCubrid_databases;

      std::replace (origin_path.begin (), origin_path.end (), '%', '*');
      snprintf (_dbmt_error, DBMT_ERROR_MSG_SIZE, "path is not authorized (allowed paths are %s): %s",
		allowed_path.c_str (), origin_path.c_str ());
      return false;
    }

  if (is_protected_file (expanded_path))
    {
      set_path_error (_dbmt_error, "access to a protected file is not allowed", path);
      return false;
    }

  return true;
}

/*
 * is_authorized_filename () - a file task may use the file `path` for
 *   `purpose`.
 *
 *   FOR_READ: the task reads the file (view, search, list, run). `path` must
 *     pass check_base_path ().
 *   FOR_WRITE: the task writes, empties or deletes the file (writeandsaveconf,
 *     writeprivatedata, resetlog, removelog). In addition, `path` must not be
 *     under a program directory ($CUBRID/bin, lib, java) nor be an admin
 *     configuration file (cm.conf, databases.txt; see admin_conf_files ()) or
 *     the broker configuration file (cubrid_broker.conf; see
 *     broker_conf_files ()). No file task writes those files; setsysparam
 *     does, for an admin only or a user with AU_BRK, and checks that itself.
 *     Whether the file is executable is not checked here, as it can change
 *     before the task opens the file: a task that replaces the contents of a
 *     file checks the file it has opened (ut_open_for_content_write ()).
 */
bool
is_authorized_filename (const char *path, T_PATH_ACCESS_PURPOSE purpose, char *_dbmt_error)
{
  std::string expanded_path;
  const char *program_dir;

  if (!check_base_path (path, expanded_path, _dbmt_error))
    {
      return false;
    }

  if (purpose != FOR_WRITE)
    {
      return true;
    }

  if ((program_dir = is_under_cubrid_program_dir (expanded_path)) != NULL)
    {
      set_program_dir_error (_dbmt_error, program_dir, path);
      return false;
    }

  return is_writable_conf_path (expanded_path, path, _dbmt_error);
}

/*
 * is_authorized_dirname () - a file task may use the directory tree `path`
 *   for `purpose`.
 *
 *   FOR_READ: the task reads the tree (the source of copyfolder). `path` must
 *     pass check_base_path () and hold no protected file.
 *   FOR_WRITE: the task writes into or deletes the tree (the destination of
 *     copyfolder, deletefolder). In addition, the tree must not overlap a
 *     program directory ($CUBRID/bin, lib, java) nor hold an admin
 *     configuration file (cm.conf, databases.txt) or cubrid_broker.conf.
 */
bool
is_authorized_dirname (const char *path, T_PATH_ACCESS_PURPOSE purpose, char *_dbmt_error)
{
  std::string expanded_path;
  const char *program_dir;

  if (!check_base_path (path, expanded_path, _dbmt_error))
    {
      return false;
    }

  if (contains_protected_file (expanded_path))
    {
      set_path_error (_dbmt_error, "the directory contains a protected file", path);
      return false;
    }

  if (purpose != FOR_WRITE)
    {
      return true;
    }

  if ((program_dir = overlaps_cubrid_program_dir (expanded_path)) != NULL)
    {
      set_program_dir_error (_dbmt_error, program_dir, path);
      return false;
    }

  if (contains_admin_conf_file (expanded_path))
    {
      set_path_error (_dbmt_error, ADMIN_CONF_DIR_ERROR, path);
      return false;
    }

  if (contains_one_of_files (broker_conf_files (), expanded_path))
    {
      set_path_error (_dbmt_error, BROKER_CONF_DIR_ERROR, path);
      return false;
    }

  return true;
}

/*
 * is_absolute_path () - `path` is absolute: /dir on Linux; C:\dir, C:/dir or
 *   \\server\share on Windows. A relative path would depend on the current
 *   directory of whichever process uses it.
 */
bool
is_absolute_path (const std::string &path)
{
#if defined (WINDOWS)
  if (path.size () >= 3 && isalpha ((unsigned char) path[0]) && path[1] == ':'
      && (path[2] == '\\' || path[2] == '/'))
    {
      return true;
    }
  return path.size () >= 2 && (path[0] == '\\' || path[0] == '/') && (path[1] == '\\' || path[1] == '/');
#else
  return !path.empty () && path[0] == '/';
#endif
}

/*
 * has_parent_dir_part () - `path` has a ".." part. A DB utility task path
 *   may name directories that do not exist yet, and uCreateDir () creates
 *   every directory along the path as written: in <outside>/../<allowed>/x,
 *   the path leads under <allowed>, but <outside> is created on the way. The
 *   comparison cannot see that, so ".." is refused in these paths. On
 *   Windows a part of only dots and spaces with two dots or more is refused
 *   too, as Windows drops trailing dots and spaces.
 */
static bool
has_parent_dir_part (const std::string &path)
{
#if defined (WINDOWS)
  const char *separators = "/\\";
#else
  const char *separators = "/";
#endif
  size_t start = 0;

  while (start <= path.size ())
    {
      size_t end = path.find_first_of (separators, start);
      std::string part = path.substr (start, (end == std::string::npos) ? std::string::npos : end - start);

#if defined (WINDOWS)
      if (part.find_first_not_of (". ") == std::string::npos
	  && std::count (part.begin (), part.end (), '.') >= 2)
	{
	  return true;
	}
#else
      if (part == "..")
	{
	  return true;
	}
#endif
      if (end == std::string::npos)
	{
	  break;
	}
      start = end + 1;
    }
  return false;
}

/*
 * add_registered_db_dirs () - append to `dirs` the volume and log
 *   directories registered for `dbname` in databases.txt. An HA name
 *   (db@host) is looked up by the part before '@'. Nothing is added when the
 *   database is not registered.
 */
static void
add_registered_db_dirs (const char *dbname, std::vector<std::string> &dirs)
{
  /* the fields of a databases.txt line: name, volume path, host, log path */
  static const int db_txt_fields[] = { 1, 3 };
  std::string name = dbname;
  size_t at = name.find ('@');

  if (at != std::string::npos)
    {
      name.erase (at);
    }
  if (name.empty ())
    {
      return;
    }

  for (size_t i = 0; i < sizeof (db_txt_fields) / sizeof (db_txt_fields[0]); i++)
    {
      char dir[PATH_MAX];

      if (uReadDBtxtFile (name.c_str (), db_txt_fields[i], dir) == ERR_NO_ERROR && dir[0] != '\0'
	  && is_absolute_path (dir))
	{
	  dirs.push_back (dir);
	}
    }
}

/*
 * is_authorized_db_path () - a DB utility task (backupdb, restoredb,
 *   createdb, addvoldb, copydb, renamedb, unloaddb, loaddb, ...) may use
 *   `path`, a file or directory it reads, creates, writes or deletes.
 */
bool
is_authorized_db_path (const char *path, const char *dbname, char *_dbmt_error)
{
  std::string expanded_path;
  const char *program_dir;

  if (path == NULL || !is_valid_filename (path, expanded_path))
    {
      set_path_error (_dbmt_error, "filename is not authorized", path);
      return false;
    }

  /*
   * The tasks pass the path as given to uCreateDir (), fopen () and the
   * utilities (execv (), no shell), which do not expand environment
   * variables: "$CUBRID_DATABASES/bk" would be checked expanded but used as
   * a relative path under the current directory of CMS. A path with an
   * environment variable ($NAME, ${NAME}, on Windows %NAME%) is refused, so
   * that the path checked below is the one the task uses.
   */
  if (expanded_path != path)
    {
      set_path_error (_dbmt_error, "path must not contain an environment variable", path);
      return false;
    }

  /*
   * The tasks copy the path into PATH_MAX buffers: a path that does not fit
   * is refused here, before any copy, rather than cut later into one that was
   * not checked.
   */
  if (expanded_path.size () >= PATH_MAX)
    {
      set_path_error (_dbmt_error, "path is too long", path);
      return false;
    }

  if (!is_absolute_path (expanded_path))
    {
      set_path_error (_dbmt_error, "path must be an absolute path", path);
      return false;
    }

  if (has_parent_dir_part (expanded_path))
    {
      set_path_error (_dbmt_error, "path must not contain \"..\"", path);
      return false;
    }

  if (is_protected_file (expanded_path))
    {
      set_path_error (_dbmt_error, "access to a protected file is not allowed", path);
      return false;
    }

  if ((program_dir = is_under_cubrid_program_dir (expanded_path)) != NULL)
    {
      set_program_dir_error (_dbmt_error, program_dir, path);
      return false;
    }

  if (!is_writable_conf_path (expanded_path, path, _dbmt_error))
    {
      return false;
    }

  std::vector<std::string> dirs = get_allowed_db_dirs ();
  std::string resolved = resolve_path (expanded_path);

  if (dbname != NULL && dbname[0] != '\0')
    {
      add_registered_db_dirs (dbname, dirs);
    }

  for (size_t i = 0; i < dirs.size (); i++)
    {
      if (is_subpath (resolve_path (dirs[i]).c_str (), resolved.c_str ()))
	{
	  return true;
	}
    }

  set_path_error (_dbmt_error, "path is not under allowed_db_dirs", path);
  return false;
}

bool
is_valid_env_name_format (const std::string &name)
{
  if (name.empty ())
    {
      return false;
    }

  if (!std::isalpha (static_cast <unsigned char> (name[0])) && name[0] != '_')
    {
      return false;
    }

  for (char c : name)
    {
      if (!std::isalnum (static_cast <unsigned char> (c)) && c != '_')
	{
	  return false;
	}
    }

  return true;
}

bool
is_allowed_script_env (const std::string &name)
{
  if (!is_valid_env_name_format (name))
    {
      return false;
    }

  const auto &allowed = allowed_script_env_names ();

  return allowed.find (name) != allowed.end ();
}

/*
 * is_queryable_env_var () - whether getenvvarbyname may return the
 *   environment variable 'name'. Only the names of
 *   queryable_env_var_names () are; an empty name never is.
 */
bool
is_queryable_env_var (const std::string &name)
{
  if (name.empty ())
    {
      return false;
    }

  const auto &queryable = queryable_env_var_names ();

  return queryable.find (name) != queryable.end ();
}

std::string
extract_env_name (const std::string &env_entry)
{
  if (env_entry.empty ())
    {
      return "";
    }

  size_t pos = env_entry.find ('=');

  if (pos == std::string::npos)
    {
      return "";
    }

  return env_entry.substr (0, pos);
}

bool
is_pid_dir (const std::string &name)
{
  if (name.empty ())
    {
      return false;
    }

  for (char c:name)
    {
      if (!std::isdigit (static_cast < unsigned char > (c)))
	{
	  return false;
	}
    }

  return true;
}

bool
get_proc_uid (const std::string &pid, uid_t &uid)
{
  std::ifstream status_file ("/proc/" + pid + "/status");

  if (!status_file.is_open ())
    {
      return false;
    }

  std::string line;
  while (std::getline (status_file, line))
    {
      if (line.compare (0, 4, "Uid:") == 0)
	{
	  std::istringstream iss (line.substr (4));
	  iss >> uid;
	  return true;
	}
    }
  return false;
}

bool
get_proc_comm (const std::string &pid, std::string &comm)
{
  std::ifstream comm_file ("/proc/" + pid + "/comm");

  if (!comm_file.is_open ())
    {
      return false;
    }

  std::getline (comm_file, comm);

  while (!comm.empty () && std::isspace (static_cast < unsigned char > (comm.back ())))
    {
      comm.pop_back ();
    }

  return true;
}

