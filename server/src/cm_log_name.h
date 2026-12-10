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
 * cm_log_name.h - tell whether a file name is a log file of a given broker
 *   or database (CBRD-26446).
 *
 *   A broker or database name can hold '_', which is also the separator
 *   after the name in its log file names, so the whole suffix after the name
 *   is checked against the names the engine gives its log files.
 *
 *   No CUBRID or CMS dependency, so that the rules can be tested on their
 *   own (server/test/unit/test_log_name.cpp).
 */

#ifndef _CM_LOG_NAME_H_
#define _CM_LOG_NAME_H_

#include <istream>
#include <string>
#include <sys/types.h>

bool ut_is_broker_log_file (const char *fname, const char *bname, bool shard);
bool ut_is_db_server_err_log (const char *fname, const char *dbname);
bool ut_is_regular_file_mode (unsigned int st_mode);

/*
 * A database can name its server error log itself with error_log in
 * cubrid.conf, e.g. "server/demodb.err". That file is a log of the database
 * too, whatever its name. cubrid.conf is read here as the engine reads it
 * (ini_parser.c, system_parameter.c), without depending on the engine.
 */
bool ut_get_db_conf_param (std::istream &conf, const std::string &dbname, const std::string &key,
			   std::string &value);
bool ut_get_db_err_log_param (std::istream &conf, const std::string &dbname, std::string &value);
bool ut_resolve_err_log_param (const std::string &param, const std::string &log_dir, std::string &path);
bool ut_is_same_path (const std::string &path1, const std::string &path2);
std::string ut_lexical_path (const std::string &path);
std::string ut_windows_path_key (const std::string &path);

/*
 * A file to find in a directory listing by its directory entry, however its
 * path is spelled. Its lstat () is taken once, when it is made, and is() then
 * looks up only an entry with the same file name, so a listing of N files
 * costs at most one more lstat (), not 2N.
 */
class ut_file_entry
{
  public:
    explicit ut_file_entry (const std::string &path);
    bool is (const std::string &path) const;
    bool is (const std::string &dir, const char *name) const;

  private:
    std::string m_path;
    std::string m_name;
    bool m_known;
#if !defined(WINDOWS)
    dev_t m_dev;
    ino_t m_ino;
#endif
};

#endif /* _CM_LOG_NAME_H_ */
