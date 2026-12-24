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
 * cm_ha_add_nodes.h - the task that runs the HA job script ($CUBRID/share/cms/ha_task.sh)
 */

#ifndef _CM_HA_ADD_NODES_H_
#define _CM_HA_ADD_NODES_H_

#include "json/json.h"

#if !defined(WINDOWS)
int ext_ha_task (Json::Value &request, Json::Value &response);

#include <string>
/* an HA job lock that refuses the general HA and database tasks on this host (see ha_job_lock_refuses ()) */
struct ha_job_lock_info
{
  std::string owner, host, task, job, since, why;
  bool local;
};
bool ha_job_lock_refuses (const std::string &ignore_uuid, ha_job_lock_info *info);
std::string ha_job_lock_note (const ha_job_lock_info &info);
#endif

#endif /* _CM_HA_ADD_NODES_H_ */
