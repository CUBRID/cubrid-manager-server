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
 * cm_ha_task_args.h - an ha_task request turned into the arguments of ha_task.sh, by one fixed rule.
 *
 *   The manager knows no argument of the script: every key of the request becomes an argument the same way, and the
 *   script checks the names and the values. The rule does not change when the script gets new arguments:
 *     key foo_bar                  --foo-bar
 *     a string or a number         --foo-bar <value>
 *     an array of those            --foo-bar <a> --foo-bar <b> (an empty array gives nothing)
 *     true                         --foo-bar
 *     false                        nothing
 *     an object, null, an array holding an object, an array, true, false or null: refused
 *   A key is [a-z][a-z0-9_]*. The keys the manager reads itself (action, uuid, offset, login, dba_passwords,
 *   db_accounts, task, token and its own '_' keys) are not turned into arguments. A key that would give one of the
 *   arguments only the manager passes (--job-dir, --ssh-config, ...) is refused, and so is a value that starts with '-'
 *   (it would read as an argument of its own) or has a line break (a job's arguments are kept one per line).
 *
 *   No CUBRID or CMS dependency, so that the rule can be tested on its own (server/test/unit/test_ha_task_args.cpp).
 */

#ifndef _CM_HA_TASK_ARGS_H_
#define _CM_HA_TASK_ARGS_H_

#include <string>
#include <vector>

#include "json/json.h"

/* true for a key the manager reads itself, which is never an argument */
bool ha_task_cms_key (const std::string &key);

/* true for an argument (--name) only the manager passes, which a request cannot give */
bool ha_task_cms_arg (const std::string &arg);

/*
 * Appends the arguments of `request` (an object) to *args, in the order of its keys.
 * false when the request cannot be turned into arguments: *bad is the key and why; *args is left as it was.
 */
bool ha_task_request_args (const Json::Value &request, std::vector<std::string> *args, std::string *bad);

#endif /* _CM_HA_TASK_ARGS_H_ */
