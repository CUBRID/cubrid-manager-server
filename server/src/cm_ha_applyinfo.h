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

/* every HA database of this host x every other node: one call, all pairs */
int ext_ha_applyinfo_all (Json::Value &request, Json::Value &response);
/* one database and one other node */
int ext_ha_applyinfo (Json::Value &request, Json::Value &response);
/* gethaapplyinfo: the old request and response, filled by the new runner and parser */
int ha_applyinfo_legacy (Json::Value &request, Json::Value &response);

#endif /* _CM_HA_APPLYINFO_H_ */
