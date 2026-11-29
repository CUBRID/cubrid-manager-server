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

#ifndef _CM_SERVER_AUTOUPDATE_H_
#define _CM_SERVER_AUTOUPDATE_H_

#ifdef WINDOWS

#define DEFAULT_UPDATE_HOST_NAME "jira.cubrid.org"
#define DEFAULT_UPDATE_REMOTE_PATH "/secure/attachment/14895/"
#define DOWNLOAD_BUFFER 16384
#define SHELL_NAME "auto_update.bat"

#else

#define DEFAULT_PATCH_URL "http://jira.cubrid.org/secure/attachment/14806/patch_9.1.0001.zip"
#define SHELL_NAME "auto_update.sh"

#endif

#define MAX_LINE 1024

int unzip (const char *zip_file, const char *unzip_dir);

#endif
