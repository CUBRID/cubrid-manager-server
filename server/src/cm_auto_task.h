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
 * cm_auto_task.h -
 */

#ifndef _CM_AUTO_TASK_H_
#define _CM_AUTO_TASK_H_

#include "cm_porting.h"
#include "cm_dep.h"

typedef struct
{
  SOCKET sock_fd;
  int state;
  char *user_id;
  char *ip_address;
  short port;
} T_CLIENT_INFO;

int ts_validate_user (nvplist *req, nvplist *res, char *_dbmt_error);
int ts_get_server_version (nvplist *req, nvplist *res);
int ts_check_client_version (nvplist *req, nvplist *res);
int ts_check_already_connected (nvplist *cli_response, int max_index,
				int current_index,
				T_CLIENT_INFO *client_info);

#endif /* _CM_AUTO_TASK_H_ */
