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

/**
* @brief cm_mon_stat.h include the definition of cm_mon_stat class.
*/

#ifndef _CM_MON_STAT_H_
#define _CM_MON_STAT_H_

#ifndef PATH_MAX
#define PATH_MAX                1024
#endif

#include <stdio.h>
#include <time.h>
#include <string.h>

#include "json/json.h"
#include "cm_porting.h"

using namespace std;

enum AGG_TYPE
{
  HOUR, DAY
};

enum MDTYPE
{
  DAILY = 0,
  WEEKLY,
  MONTHLY,
  YEARLY
};

// TODO: need a switch for monitoring data collection

class cm_mon_stat
{
  public:
    static cm_mon_stat *get_instance (void);
    bool initial (void);
    void gather_mon_data (void);
    bool set_mon_interval (time_t interval);
    bool get_mon_interval (time_t &interval) const;
    bool get_mon_statistic (const Json::Value req, Json::Value &res,
			    string &errmsg) const;

  protected:
    cm_mon_stat (string data_path);
    virtual ~ cm_mon_stat (void)
    {
      MUTEX_DESTROY (_data_mutex);
      delete _instance;
      _instance = NULL;
    }

  private:
    bool init_meta (int interval);
    bool reset_meta (int new_interval);
    bool flush_meta_file ();
    bool load_meta_file ();
    void aggregate_2_hour (time_t gather_time);
    void aggregate_2_day (time_t gather_time);
    void aggregate_os (int read_offset, int buf_base, int write_offset,
		       AGG_TYPE atype, time_t gather_time);
    void aggregate_dbs (int read_offset, int buf_base, int write_offset,
			AGG_TYPE atype, time_t gather_time);
    void aggregate_brokers (int read_offset, int buf_base, int write_offset,
			    AGG_TYPE atype, time_t gather_time);
    void gather_daily_brokers_mon (time_t gather_time);
    bool gather_dbs_tran_query (time_t gather_time, Json::Value &db_tq);
    void gather_daily_dbs_mon (time_t gather_time);
    void gather_daily_os_mon (time_t gather_time);
    bool reset_mon_file (string fpath, int block_num, int mlen,
			 int new_interval);
    bool get_rrd_data (MDTYPE mdtype, string dpath, int didx, int midx,
		       int pfactor, bool ddiff, int mlen, Json::Value &res, string &errmsg) const;
    bool m_get_mon_statistic (const Json::Value req, Json::Value &res, string &errmsg) const;

  private:
    static cm_mon_stat *_instance;
    const string _data_path;
    const string _meta_file;
    Json::Value _meta;

    int _daily_idx;
    int _monthly_idx;
    int _yearly_idx;
    time_t _prev_gather;
    Json::Value _brokers;
    Json::Value _dbs;
    MUTEX_T _data_mutex;
    bool _init;
};

#endif /* _CM_MON_STAT_H_ */
