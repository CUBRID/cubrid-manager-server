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
 * cm_server_stat.h -
 */

#ifndef _CM_SERVER_STAT_H_
#define _CM_SERVER_STAT_H_

#ident "$Id$"

#include <time.h>

#if !defined(HOST_MONITOR_PROC) && defined(HOST_MONITOR_IO)
#undef HOST_MONITOR_IO
#endif

#include "cm_dep.h"
#include "cm_config.h"

#define CPUSTATES     5
#define CPUSTATE_IOWAIT 3
#define CPUSTATE_SWAP   4

typedef struct
{
#ifdef HOST_MONITOR_PROC
  int load_avg[3];
  int memory_stats[5];
  int cpu_states[CPUSTATES];
#else
  int dummy;
#endif
} sys_stat;

typedef struct
{
#ifdef HOST_MONITOR_PROC
  char db_name[64];
  int db_pid;
  unsigned long db_size;
  char proc_stat[2];
  time_t db_start_time;
  double db_cpu_usage;
  double db_mem_usage;
#else
  int dummy;
#endif
} db_stat;

typedef struct
{
#ifdef HOST_MONITOR_PROC
  char cas_name[64];
  int cas_pid;
  unsigned long cas_size;
  char proc_stat[2];
  time_t cas_start_time;
  double cas_cpu_usage;
  double cas_mem_usage;
#else
  int dummy;
#endif
} cas_stat;

typedef struct
{
  char dbsrv_refresh_flag;
  time_t last_request_time;
  sys_stat ssbuf;
  int dbvect[MAX_INSTALLED_DB];	/* 0:inactive, 1:active */
  db_stat dbbuf[MAX_INSTALLED_DB];
  int casvect[MAX_UNICAS_PROC];
  cas_stat casbuf[MAX_UNICAS_PROC];
} userdata;

#endif /* _CM_SERVER_STAT_H_ */
