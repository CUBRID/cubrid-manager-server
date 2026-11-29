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
 * cm_cmd_util.h -
 */

#ifndef _CM_CMD_UTIL_H_
#define _CM_CMD_UTIL_H_

#ifdef HAVE_GETOPT_H
#include <getopt.h>
#else
#include "getopt.h"
#endif


/* typedef struct option GETOPT_LONG; */

/*
 * CM_ADMIN COMMON MACRO.
 */
#define CM_ADMIN_NAME           "cm_admin"
#define CM_ADMIN_VERSION        "0.1"

#define OPT_STR_LEN             128
#define DBNAME_LEN              128
#define UID_LEN                 18
#define PORT_LEN                8
#define BROKER_ADDR_LEN         MAXHOSTNAMELEN + PORT_LEN + 1

#define ADMIN_FLAG              1

#ifndef PATH_MAX
#define PATH_MAX                1024
#endif

#ifndef LINE_MAX
#define LINE_MAX                1024
#endif

#define SQL_STAT_LEN            1024
#define DBMT_USER_ADMIN_NAME    "admin"
#define AUTH_NUM_TOTAL          3


/*
 * CM_ADMIN ARG NAME DEFINITION.
 */

#define ARG_DBMT_USER_NAME      "dbmtuser-name"
#define ARG_DBMT_USER_PWD       "dbmtuser-password"
#define ARG_DB_NAME             "dbname"

#define ARG_UNICAS              "broker"
#define ARG_DBCREATE            "dbcreate"
#define ARG_MONITOR             "monitor"

#define ARG_AUTH                "auth"
#define ARG_UID                 "uid"
#define ARG_HOST                "host"
#define ARG_PORT                "port"

#define ARG_OLD_PASS            "old"
#define ARG_NEW_PASS            "new"
#define ARG_ADMIN_PASS          "adminpass"

#define ARG_DB_INFO             "dbinfo"


/*
 * CM_ADMIN ERROR ID DEFINITION.
 */
#define E_SUCCESS               2000
#define E_FAILURE               2001
#define E_CMD_NOT_EXIST         2002
#define E_ARG_ERR               2003

typedef enum
{
  PTN_ARG_MISS,
  PTN_ARG_MORE,
  PTN_ARG_NUM_ERR,
  PTN_ARG_FORMAT_ERR,
  PTN_ARG_MUST_APPEAR_ERR,
  PTN_DBMT_USER_NOT_EXIST,
  PTN_DBMT_USER_EXIST,
  PTN_DBMT_USER_NOT_DEL,
  PTN_DBMT_USER_PWD_ERR,
  PTN_DB_NOT_AUTH,
  PTN_DB_ALREADY_AUTH,
  PTN_DB_NOT_EXIST,
  PTN_DB_ADD_TWICE,
  PTN_BROKER_ADDR_ERR,
  PTN_MEM_ALLOC_ERR,
  PTN_UNDEFINE,
} PTN_ID;

void print_cmd (void);
void print_help_msg (int cmd_id);

int run_task (const char *task_name, int argc, const char *argv[]);
int get_cmdname_by_id (int cmd_id, char *cmd_name, int buf_size);
const char *get_msg_by_id (int ptn_id);
char *utility_make_getopt_optstring (struct option *opt_array, char *buf);
#endif /* !_CM_CMD_UTIL_H_ */
