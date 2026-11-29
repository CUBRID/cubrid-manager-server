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
 * cm_connect_info.h -
 */

#ifndef _CM_CONNECT_INFO_H_
#define _CM_CONNECT_INFO_H_

#define DBMT_USER_NAME_LEN 64

int dbmt_con_search (const char *ip, const char *port, char *cli_ver);
int dbmt_con_add (const char *ip, const char *port, const char *cli_ver,
		  const char *user_name);
int dbmt_con_delete (const char *ip, const char *port);

#endif /* _CM_CONNECT_INFO_H_ */
