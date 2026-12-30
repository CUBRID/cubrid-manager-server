/*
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
 * cm_ha_applyinfo.h - HA log copy and apply information (applyinfo -v) of this host's HA databases
 */

#ifndef _CM_HA_APPLYINFO_H_
#define _CM_HA_APPLYINFO_H_

#include <json/json.h>

/* gethaapplyinfo: one pair as before (the 8 values), detail=yes (the parsed applyinfo -v), all=yes (every pair of
   this host's HA databases and other nodes, pairs[]) */
int ha_applyinfo_task (Json::Value &request, Json::Value &response);
/* all=yes, detail=yes or db_names: the request is for ha_applyinfo_task, not the one pair as before */
bool ha_applyinfo_new_request (const Json::Value &request);

#endif /* _CM_HA_APPLYINFO_H_ */
