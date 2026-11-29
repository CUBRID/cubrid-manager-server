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
 * cm_autojob.h -
 */

#ifndef _CM_AUTOJOB_H_
#define _CM_AUTOJOB_H_

#include <time.h>
#include "cm_cmd_exec.h"

#define AUTOJOB_SIZE 4
#define MIN_AUTO_ADDVOL_PAGE_SIZE      1000
#define DBNAME_MAX_LEN 64

/* autobackupdb.conf */
#define AJ_BACKUP_CONF_DBNAME          "dbname"
#define AJ_BACKUP_CONF_BACKUPID        "backupid"
#define AJ_BACKUP_CONF_PATH            "path"
#define AJ_BACKUP_CONF_PERIOD_TYPE     "period_type"
#define AJ_BACKUP_CONF_PERIOD_DATE     "period_date"
#define AJ_BACKUP_CONF_TIME            "time"
#define AJ_BACKUP_CONF_LEVEL           "level"
#define AJ_BACKUP_CONF_ARCHIVEDEL      "archivedel"
#define AJ_BACKUP_CONF_UPDATESTATUS    "updatestatus"
#define AJ_BACKUP_CONF_STOREOLD        "storeold"
#define AJ_BACKUP_CONF_ONOFF           "onoff"

class GeneralSpacedbResult;

/* automatic job */
typedef struct _ajob
{
  char name[64];
  char config_file[512];                            /* config file name */
  time_t last_modi;                                 /* last modified time of config file */
  int is_on;
  void (*ajob_handler) (void *, time_t, time_t);
  void (*ajob_loader) (struct _ajob *);
  void *hd;                                         /* handler specific data strudture */
  /* this pointer will be handed to ajob_handler as parameter */
  void *mondata;
} ajob;

typedef struct autoaddvoldb_t
{
  char dbname[DBNAME_MAX_LEN];
  int data_vol;
  double data_warn_outofspace;
  int data_ext_page;
  int index_vol;
  double index_warn_outofspace;
  int index_ext_page;
  struct autoaddvoldb_t *next;
} autoaddvoldb_node;

void aj_initialize (ajob *ajlist, void *ud);
void aj_add_volume (char *dbname, const char *type,
		    int increase, int pagesize);
double
ajFreeSpace (GeneralSpacedbResult *cmd_res, const char *type);

#endif /* _CM_AUTOJOB_H_ */
