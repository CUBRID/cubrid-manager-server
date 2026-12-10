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
 * cm_db_user_sql.h - build the SQL statements of createuser, updateuser and
 *   deleteuser from the values of a request (CBRD-28630).
 *
 *   Changes of a database user made through the C API (db_add_user (),
 *   db_grant (), ...) are not replicated to the other nodes of an HA
 *   database, while the same changes made by SQL statements are. Every
 *   name and password of a request is quoted here, or refused when it
 *   cannot be quoted, so that it cannot change the statement.
 *
 *   No CUBRID or CMS dependency, so that the statements can be tested on
 *   their own (server/test/unit/test_db_user_sql.cpp).
 */

#ifndef _CM_DB_USER_SQL_H_
#define _CM_DB_USER_SQL_H_

#include <map>
#include <set>
#include <string>
#include <vector>

typedef enum
{
  DB_USER_SQL_OK = 0,
  DB_USER_SQL_INVALID_NAME,
  DB_USER_SQL_INVALID_PASSWORD
} DB_USER_SQL_STATUS;

/* how the database reads a backslash in a string literal: cubrid.conf no_backslash_escapes */
typedef enum
{
  SQL_BACKSLASH_IS_LITERAL = 0,		/* no_backslash_escapes=yes, the default */
  SQL_BACKSLASH_IS_ESCAPE		/* no_backslash_escapes=no */
} SQL_BACKSLASH_MODE;

/*
 * The privilege bits of the "authorization" values of createuser and
 * updateuser. They are the DB_AUTH values of the engine (dbtype_def.h);
 * a value holds the privileges in its low byte and the privileges given
 * with the grant option in the byte above it.
 */
typedef enum
{
  SQL_PRIV_SELECT = 1,
  SQL_PRIV_INSERT = 2,
  SQL_PRIV_UPDATE = 4,
  SQL_PRIV_DELETE = 8,
  SQL_PRIV_ALTER = 16,
  SQL_PRIV_INDEX = 32,
  SQL_PRIV_EXECUTE = 64,
  SQL_PRIV_ALL = 127
} SQL_PRIVILEGE_BIT;

#define SQL_PRIV_GRANT_OPTION_SHIFT 8

SQL_BACKSLASH_MODE sql_backslash_mode_of_conf_value (const std::string &no_backslash_escapes);

DB_USER_SQL_STATUS quote_sql_identifier (const std::string &name, std::string &quoted);
DB_USER_SQL_STATUS quote_sql_class_name (const std::string &name, std::string &quoted);
DB_USER_SQL_STATUS quote_sql_string (const std::string &value, SQL_BACKSLASH_MODE mode, std::string &quoted);

DB_USER_SQL_STATUS build_create_user_sql (const std::string &user, const std::string &password,
    const std::vector<std::string> &groups, const std::vector<std::string> &members,
    SQL_BACKSLASH_MODE mode, std::string &sql);
DB_USER_SQL_STATUS build_alter_user_password_sql (const std::string &user, const std::string &password,
    SQL_BACKSLASH_MODE mode, std::string &sql);
DB_USER_SQL_STATUS build_add_member_sql (const std::string &group, const std::string &member, std::string &sql);
DB_USER_SQL_STATUS build_drop_member_sql (const std::string &group, const std::string &member, std::string &sql);
DB_USER_SQL_STATUS build_drop_user_sql (const std::string &user, std::string &sql);
DB_USER_SQL_STATUS build_grant_sql (const std::string &user, const std::string &class_name, int authorization,
				    std::vector<std::string> &statements);
extern const char *const SQL_SELECT_PARTITIONS;
extern const char *const SQL_SELECT_PARTITIONS_WITHOUT_OWNER;
bool parse_partition_row (const std::string &line, std::string &partition, std::string &partitioned_class);
bool has_partition_name (const std::string &class_name);
bool is_system_class_name (const std::string &class_name, const std::set<std::string> &system_classes);
bool find_partitioned_class (const std::string &class_name, const std::map<std::string, std::string> &partition_of,
			     std::string &partitioned_class);
void plan_class_revokes (const std::set<std::string> &granted_classes, const std::set<std::string> &system_classes,
			 const std::map<std::string, std::string> &partition_of, std::vector<std::string> &revoke_classes,
			 std::vector<std::string> &grant_first_classes);

DB_USER_SQL_STATUS build_revoke_all_sql (const std::string &user, const std::string &class_name, std::string &sql);

#endif /* _CM_DB_USER_SQL_H_ */
