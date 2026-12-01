/*
 *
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

/* config.h for the CMake build.
 *
 * The automake build generates this from config.h.in with the full autoconf check set;
 * only the macros the sources actually test are reproduced here.
 */
#ifndef _CM_CMAKE_CONFIG_H_
#define _CM_CMAKE_CONFIG_H_

#cmakedefine HAVE_BZERO 1
#cmakedefine HAVE_MEMSET 1
#cmakedefine HAVE_GETOPT_H 1
#cmakedefine HAVE_GETOPT_LONG 1
#cmakedefine HAVE_NETINET_IN_H 1
#cmakedefine HAVE_SYS_CDEFS_H 1
#cmakedefine HAVE_INT64_T 1

#endif /* _CM_CMAKE_CONFIG_H_ */
