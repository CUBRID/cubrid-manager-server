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
 * cm_cmd_task.h -
 */

#ifndef _CM_CMD_TASK_H_
#define _CM_CMD_TASK_H_

#include <stdio.h>
#ifdef HAVE_GETOPT_H
#include <getopt.h>
#else
#include "getopt.h"
#endif

typedef enum
{
  CMD_CHANGEDBPWD,
  CMD_LISTDB,
  CMD_ADDUSER,
  CMD_DELUSER,
  CMD_VIEWUSER,
  CMD_CHGUSER_AUTH,
  CMD_CHGUSER_PWD,
  CMD_ADDDBINFO,
  CMD_DELDBINFO,
  CMD_CHGDBINFO,
  CMD_UNDEFINED,
} CMD_ID;


int cmd_listdb (int argc, const char *in_argv[]);
int cmd_adduser (int argc, const char *in_argv[]);
int cmd_deluser (int argc, const char *in_argv[]);
int cmd_viewuser (int argc, const char *in_argv[]);
int cmd_chguser_pwd (int argc, const char *in_argv[]);
int cmd_chguser_auth (int argc, const char *in_argv[]);
int cmd_adddbinfo (int argc, const char *in_argv[]);
int cmd_deldbinfo (int argc, const char *in_argv[]);
int cmd_chgdbinfo (int argc, const char *in_argv[]);

#endif /* ! _CM_CMD_TASK_H_ */
