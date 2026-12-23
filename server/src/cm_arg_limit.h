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
 * cm_arg_limit.h - the limits of the request values that become arguments
 *   of the programs CMS runs (csql, broker_log_top, ...), and the checks of
 *   those limits (CBRD-29004).
 *
 *   A request value is copied into a fixed size buffer or array on its way
 *   to run_child_env (), so every value, every list of values and the
 *   command line they make up must be checked against a limit before that.
 *   The limits are kept here so that the tasks share them.
 *
 *   No CUBRID or CMS dependency, so that the checks can be tested on their
 *   own (server/test/unit/test_arg_limit.cpp).
 */

#ifndef _CM_ARG_LIMIT_H_
#define _CM_ARG_LIMIT_H_

#include <limits.h>
#include <stddef.h>

typedef enum
{
  ARG_LIMIT_OK = 0,
  ARG_LIMIT_MISSING,
  ARG_LIMIT_TOO_LONG,
  ARG_LIMIT_TOO_MANY
} ARG_LIMIT_RESULT;

/*
 * The longest value in bytes, without the terminating NUL.
 */

/* DB_MAX_USER_LENGTH of the engine (dbtype_def.h); the engine refuses a longer user name */
#define ARG_LIMIT_DB_USER_LEN		32

/* DB_MAX_PASSWORD_LENGTH of the engine (dbtype_def.h), PASSWD_LENGTH of cm_server_util.h */
#define ARG_LIMIT_DB_PASSWORD_LEN	32

/* MAXHOSTNAMELEN of cm_porting.h, the size of the CMS host name buffers */
#define ARG_LIMIT_HOST_NAME_LEN		64

/* PATH_MAX of the build without the NUL: 256 of cm_porting.h on Windows, limits.h elsewhere */
#if defined (WINDOWS)
#define ARG_LIMIT_PATH_LEN		255
#else
#define ARG_LIMIT_PATH_LEN		(PATH_MAX - 1)
#endif

/* the longest lpCommandLine of CreateProcess (), 32,767 characters with the NUL */
#define ARG_LIMIT_WIN_COMMAND_LINE_LEN	32766

/*
 * The most items of a list in a request.
 */

/* analyzecaslog logfilelist: broker_log_top reads all of them in one run */
#define ARG_LIMIT_ANALYZECASLOG_FILES	64

ARG_LIMIT_RESULT check_request_value_length (const char *value, size_t max_len);
ARG_LIMIT_RESULT check_request_item_count (size_t count, size_t max_count);
ARG_LIMIT_RESULT check_command_line_length (size_t length);
void format_arg_limit_error (ARG_LIMIT_RESULT result, const char *name, size_t limit, char *buf, size_t buf_size);

#endif /* _CM_ARG_LIMIT_H_ */
