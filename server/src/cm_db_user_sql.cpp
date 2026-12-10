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
 * cm_db_user_sql.cpp - see cm_db_user_sql.h
 *
 * The statements are run by csql, which reads them as the engine's lexer
 * does (csql_lexer.l) after splitting them at ';' (csql_support.c):
 *   - [name] is an identifier with any character but ']' and newline.
 *     There is no escape for ']', so a name holding one is refused.
 *   - 'value' is a string; '' is a quote, and a backslash escapes the next
 *     character only when no_backslash_escapes=no.
 * Control characters are refused in names and passwords: csql reads a line
 * starting with ';' as its own command, and a newline cannot start a line
 * of a statement this way.
 *
 * Statements are returned without the trailing ';'.
 */

#include <ctype.h>

#include "cm_db_user_sql.h"

namespace
{
  struct privilege_name
  {
    int bit;
    const char *name;
  };

  /* in the order GRANT and REVOKE list them in the manual */
  const privilege_name privilege_names[] =
  {
    {SQL_PRIV_SELECT, "SELECT"},
    {SQL_PRIV_INSERT, "INSERT"},
    {SQL_PRIV_UPDATE, "UPDATE"},
    {SQL_PRIV_DELETE, "DELETE"},
    {SQL_PRIV_ALTER, "ALTER"},
    {SQL_PRIV_INDEX, "INDEX"},
    {SQL_PRIV_EXECUTE, "EXECUTE"}
  };
}

/*
 * has_control_char () - whether s holds a C0 control character or DEL.
 * Bytes of multibyte UTF-8 characters are 0x80 or above and pass.
 */
static bool
has_control_char (const std::string &s)
{
  for (std::string::size_type i = 0; i < s.size (); i++)
    {
      unsigned char c = (unsigned char) s[i];

      if (c < 0x20 || c == 0x7f)
	{
	  return true;
	}
    }
  return false;
}

/*
 * sql_backslash_mode_of_conf_value () - how csql reads a backslash in a
 * string literal, for the value of no_backslash_escapes in cubrid.conf.
 *
 * The false words of the engine's boolean_words (system_parameter.c), in any
 * case, make a backslash an escape. Anything else, an empty value (not set)
 * included, is the default yes, under which a backslash is a backslash.
 *
 * HA replicates the text of a statement, and applylogdb of another node
 * reads it again with the cubrid.conf of that node: the nodes need the same
 * no_backslash_escapes, as for any statement run on the database.
 */
SQL_BACKSLASH_MODE
sql_backslash_mode_of_conf_value (const std::string &no_backslash_escapes)
{
  static const char *const false_words[] = { "no", "n", "0", "false", "off" };
  std::string value;

  for (std::string::size_type i = 0; i < no_backslash_escapes.size (); i++)
    {
      value += (char) tolower ((unsigned char) no_backslash_escapes[i]);
    }

  for (const char *word : false_words)
    {
      if (value == word)
	{
	  return SQL_BACKSLASH_IS_ESCAPE;
	}
    }
  return SQL_BACKSLASH_IS_LITERAL;
}

/*
 * quote_sql_identifier () - quote a user or group name as [name].
 *
 * A name that is empty, or holds ']', '.' or a control character, is
 * refused. '.' separates the owner from the class name since 11.2, so a
 * user name with it would not be read as one name.
 *
 * return: DB_USER_SQL_OK, quoted set
 *         DB_USER_SQL_INVALID_NAME, quoted unchanged
 */
DB_USER_SQL_STATUS
quote_sql_identifier (const std::string &name, std::string &quoted)
{
  if (name.empty () || has_control_char (name) || name.find_first_of ("].") != std::string::npos)
    {
      return DB_USER_SQL_INVALID_NAME;
    }

  quoted = "[" + name + "]";
  return DB_USER_SQL_OK;
}

/*
 * quote_sql_class_name () - quote a class name as [class] or, when it is
 * given with its owner as "owner.class" (11.2 or later), as [owner].[class].
 *
 * More than one '.', or an empty owner or class, is refused, and so is
 * each part quote_sql_identifier () refuses.
 *
 * return: DB_USER_SQL_OK, quoted set
 *         DB_USER_SQL_INVALID_NAME, quoted unchanged
 */
DB_USER_SQL_STATUS
quote_sql_class_name (const std::string &name, std::string &quoted)
{
  std::string::size_type dot = name.find ('.');
  std::string owner_part, class_part;

  if (dot == std::string::npos)
    {
      return quote_sql_identifier (name, quoted);
    }

  if (quote_sql_identifier (name.substr (0, dot), owner_part) != DB_USER_SQL_OK
      || quote_sql_identifier (name.substr (dot + 1), class_part) != DB_USER_SQL_OK)
    {
      return DB_USER_SQL_INVALID_NAME;
    }

  quoted = owner_part + "." + class_part;
  return DB_USER_SQL_OK;
}

/*
 * quote_sql_string () - quote a password as a string literal 'value'.
 *
 * ' is doubled. A backslash is doubled too when the database reads it as an
 * escape (mode SQL_BACKSLASH_IS_ESCAPE), so that it stays a backslash. An
 * empty value gives ''. A value with a control character is refused.
 *
 * return: DB_USER_SQL_OK, quoted set
 *         DB_USER_SQL_INVALID_PASSWORD, quoted unchanged
 */
DB_USER_SQL_STATUS
quote_sql_string (const std::string &value, SQL_BACKSLASH_MODE mode, std::string &quoted)
{
  std::string result = "'";

  if (has_control_char (value))
    {
      return DB_USER_SQL_INVALID_PASSWORD;
    }

  for (std::string::size_type i = 0; i < value.size (); i++)
    {
      char c = value[i];

      if (c == '\'' || (c == '\\' && mode == SQL_BACKSLASH_IS_ESCAPE))
	{
	  result += c;
	}
      result += c;
    }
  result += "'";

  quoted = result;
  return DB_USER_SQL_OK;
}

/*
 * quote_sql_identifier_list () - quote each name and join them with ", ".
 */
static DB_USER_SQL_STATUS
quote_sql_identifier_list (const std::vector<std::string> &names, std::string &list)
{
  std::string result;

  for (std::vector<std::string>::size_type i = 0; i < names.size (); i++)
    {
      std::string quoted;

      if (quote_sql_identifier (names[i], quoted) != DB_USER_SQL_OK)
	{
	  return DB_USER_SQL_INVALID_NAME;
	}
      if (i > 0)
	{
	  result += ", ";
	}
      result += quoted;
    }

  list = result;
  return DB_USER_SQL_OK;
}

/*
 * build_create_user_sql () - CREATE USER [user] [PASSWORD '...']
 *   [GROUPS [g], ...] [MEMBERS [m], ...]
 *
 * The user is made a member of groups, and members are made members of the
 * user. An empty password gives a user without one, as createuser did
 * through db_add_user_with_password (). Groups and members are used as
 * given; dropping those that do not exist is up to the caller.
 *
 * return: DB_USER_SQL_OK, sql set
 *         DB_USER_SQL_INVALID_NAME or DB_USER_SQL_INVALID_PASSWORD, sql unchanged
 */
DB_USER_SQL_STATUS
build_create_user_sql (const std::string &user, const std::string &password,
		       const std::vector<std::string> &groups, const std::vector<std::string> &members,
		       SQL_BACKSLASH_MODE mode, std::string &sql)
{
  std::string quoted_user, quoted_password, group_list, member_list;
  std::string result;

  if (quote_sql_identifier (user, quoted_user) != DB_USER_SQL_OK
      || quote_sql_identifier_list (groups, group_list) != DB_USER_SQL_OK
      || quote_sql_identifier_list (members, member_list) != DB_USER_SQL_OK)
    {
      return DB_USER_SQL_INVALID_NAME;
    }
  if (quote_sql_string (password, mode, quoted_password) != DB_USER_SQL_OK)
    {
      return DB_USER_SQL_INVALID_PASSWORD;
    }

  result = "CREATE USER " + quoted_user;
  if (!password.empty ())
    {
      result += " PASSWORD " + quoted_password;
    }
  if (!groups.empty ())
    {
      result += " GROUPS " + group_list;
    }
  if (!members.empty ())
    {
      result += " MEMBERS " + member_list;
    }

  sql = result;
  return DB_USER_SQL_OK;
}

/*
 * build_alter_user_password_sql () - ALTER USER [user] PASSWORD '...'
 *
 * An empty password removes the password of the user.
 *
 * return: DB_USER_SQL_OK, sql set
 *         DB_USER_SQL_INVALID_NAME or DB_USER_SQL_INVALID_PASSWORD, sql unchanged
 */
DB_USER_SQL_STATUS
build_alter_user_password_sql (const std::string &user, const std::string &password, SQL_BACKSLASH_MODE mode,
			       std::string &sql)
{
  std::string quoted_user, quoted_password;

  if (quote_sql_identifier (user, quoted_user) != DB_USER_SQL_OK)
    {
      return DB_USER_SQL_INVALID_NAME;
    }
  if (quote_sql_string (password, mode, quoted_password) != DB_USER_SQL_OK)
    {
      return DB_USER_SQL_INVALID_PASSWORD;
    }

  sql = "ALTER USER " + quoted_user + " PASSWORD " + quoted_password;
  return DB_USER_SQL_OK;
}

/*
 * build_member_sql () - ALTER USER [group] <action> MEMBERS [member]
 */
static DB_USER_SQL_STATUS
build_member_sql (const std::string &group, const char *action, const std::string &member, std::string &sql)
{
  std::string quoted_group, quoted_member;

  if (quote_sql_identifier (group, quoted_group) != DB_USER_SQL_OK
      || quote_sql_identifier (member, quoted_member) != DB_USER_SQL_OK)
    {
      return DB_USER_SQL_INVALID_NAME;
    }

  sql = "ALTER USER " + quoted_group + " " + action + " MEMBERS " + quoted_member;
  return DB_USER_SQL_OK;
}

/*
 * build_add_member_sql () - ALTER USER [group] ADD MEMBERS [member]
 *
 * There is no statement that sets the groups of a user; a user is put in a
 * group by adding it to the members of the group.
 *
 * return: DB_USER_SQL_OK, sql set
 *         DB_USER_SQL_INVALID_NAME, sql unchanged
 */
DB_USER_SQL_STATUS
build_add_member_sql (const std::string &group, const std::string &member, std::string &sql)
{
  return build_member_sql (group, "ADD", member, sql);
}

/*
 * build_drop_member_sql () - ALTER USER [group] DROP MEMBERS [member]
 *
 * return: DB_USER_SQL_OK, sql set
 *         DB_USER_SQL_INVALID_NAME, sql unchanged
 */
DB_USER_SQL_STATUS
build_drop_member_sql (const std::string &group, const std::string &member, std::string &sql)
{
  return build_member_sql (group, "DROP", member, sql);
}

/*
 * build_drop_user_sql () - DROP USER [user]
 *
 * return: DB_USER_SQL_OK, sql set
 *         DB_USER_SQL_INVALID_NAME, sql unchanged
 */
DB_USER_SQL_STATUS
build_drop_user_sql (const std::string &user, std::string &sql)
{
  std::string quoted_user;

  if (quote_sql_identifier (user, quoted_user) != DB_USER_SQL_OK)
    {
      return DB_USER_SQL_INVALID_NAME;
    }

  sql = "DROP USER " + quoted_user;
  return DB_USER_SQL_OK;
}

/*
 * privilege_list () - "SELECT, INSERT, ..." for the privilege bits set in bits
 */
static std::string
privilege_list (int bits)
{
  std::string list;

  for (const privilege_name &p : privilege_names)
    {
      if ((bits & p.bit) == 0)
	{
	  continue;
	}
      if (!list.empty ())
	{
	  list += ", ";
	}
      list += p.name;
    }
  return list;
}

/*
 * build_grant_sql () - GRANT the privileges of one "authorization" value of
 * createuser or updateuser on class_name to user.
 *
 * The low byte of authorization holds the privileges and the byte above it
 * the privileges given with the grant option, as the engine's
 * cm_ts_create_user () and cm_ts_update_user () read them. This gives
 *   GRANT <privileges without the option> ON [class] TO [user]
 *   GRANT <privileges with the option> ON [class] TO [user] WITH GRANT OPTION
 * leaving out a statement without privileges. A privilege given with the
 * grant option is given even when its bit in the low byte is not set, as
 * db_grant () did. Bits that are not privileges are ignored, and a value
 * without privileges gives no statement.
 *
 * return: DB_USER_SQL_OK, statements appended to
 *         DB_USER_SQL_INVALID_NAME, statements unchanged
 */
DB_USER_SQL_STATUS
build_grant_sql (const std::string &user, const std::string &class_name, int authorization,
		 std::vector<std::string> &statements)
{
  std::string quoted_user, quoted_class;
  int with_option = (authorization >> SQL_PRIV_GRANT_OPTION_SHIFT) & SQL_PRIV_ALL;
  int without_option = authorization & SQL_PRIV_ALL & ~with_option;

  if (quote_sql_identifier (user, quoted_user) != DB_USER_SQL_OK
      || quote_sql_class_name (class_name, quoted_class) != DB_USER_SQL_OK)
    {
      return DB_USER_SQL_INVALID_NAME;
    }

  if (without_option != 0)
    {
      statements.push_back ("GRANT " + privilege_list (without_option) + " ON " + quoted_class + " TO " + quoted_user);
    }
  if (with_option != 0)
    {
      statements.push_back ("GRANT " + privilege_list (with_option) + " ON " + quoted_class + " TO " + quoted_user
			    + " WITH GRANT OPTION");
    }
  return DB_USER_SQL_OK;
}

/*
 * build_revoke_all_sql () - REVOKE ALL PRIVILEGES ON [class] FROM [user]
 *
 * updateuser revokes every privilege of the user on a class before it
 * grants the requested ones, as revoke_all_from_user () did.
 *
 * return: DB_USER_SQL_OK, sql set
 *         DB_USER_SQL_INVALID_NAME, sql unchanged
 */
DB_USER_SQL_STATUS
build_revoke_all_sql (const std::string &user, const std::string &class_name, std::string &sql)
{
  std::string quoted_user, quoted_class;

  if (quote_sql_identifier (user, quoted_user) != DB_USER_SQL_OK
      || quote_sql_class_name (class_name, quoted_class) != DB_USER_SQL_OK)
    {
      return DB_USER_SQL_INVALID_NAME;
    }

  sql = "REVOKE ALL PRIVILEGES ON " + quoted_class + " FROM " + quoted_user;
  return DB_USER_SQL_OK;
}

/*
 * SQL_SELECT_PARTITIONS - the partitions of the database that the login user
 * can see, one row each: "]<owner>.<partition class>]<owner>.<partitioned
 * class>]", as db_get_class_name () names them (userinfo), lowercase, for
 * CUBRID 11.2 or later, whose classes belong to the schema of their owner.
 * SQL_SELECT_PARTITIONS_WITHOUT_OWNER is the same before 11.2, where a class
 * name has no owner and db_partition has no owner_name:
 * "]<partition class>]<partitioned class>]". The
 * ']' around the names find them in any output format of csql, and the
 * alias keeps them out of the column title: a name holding ']' cannot be
 * quoted for a statement anyway (quote_sql_identifier ()).
 *
 * db_partition lists the partitions only, not the partitioned classes, and
 * PUBLIC can read it.
 *
 * CONCAT (), not ||: || joins strings only under pipes_as_concat=yes, the
 * default, and is OR under pipes_as_concat=no, where the query would be a
 * syntax error.
 */
const char *const SQL_SELECT_PARTITIONS =
	"SELECT CONCAT (']', LOWER ([owner_name]), '.', [partition_class_name], ']', LOWER ([owner_name]), '.',"
	" [class_name], ']') AS [p] FROM [db_partition]";

const char *const SQL_SELECT_PARTITIONS_WITHOUT_OWNER =
	"SELECT CONCAT (']', [partition_class_name], ']', [class_name], ']') AS [p] FROM [db_partition]";

/*
 * parse_partition_row () - the partition and its partitioned class from a
 * line of the output of SQL_SELECT_PARTITIONS.
 *
 * return: true and both set when the line holds a row, false otherwise
 */
bool
parse_partition_row (const std::string &line, std::string &partition, std::string &partitioned_class)
{
  std::string::size_type first = line.find (']');
  std::string::size_type second, third;

  if (first == std::string::npos)
    {
      return false;
    }
  second = line.find (']', first + 1);
  if (second == std::string::npos)
    {
      return false;
    }
  third = line.find (']', second + 1);
  if (third == std::string::npos || second == first + 1 || third == second + 1)
    {
      return false;
    }

  partition = line.substr (first + 1, second - first - 1);
  partitioned_class = line.substr (second + 1, third - second - 1);
  return true;
}

/*
 * lower_ascii () - name with its ASCII letters in lowercase. The engine keeps
 * class names in lowercase and compares them without case.
 */
static std::string
lower_ascii (const std::string &name)
{
  std::string lower = name;

  for (std::string::size_type i = 0; i < lower.size (); i++)
    {
      if (lower[i] >= 'A' && lower[i] <= 'Z')
	{
	  lower[i] = (char) (lower[i] - 'A' + 'a');
	}
    }
  return lower;
}

/*
 * has_partition_name () - whether class_name could be a partition: the engine
 * names every partition <class>__p__<partition> (PARTITIONED_SUB_CLASS_TAG
 * of parse_tree.h). Only then are the partitions read from db_partition
 * (SQL_SELECT_PARTITIONS); the name alone does not tell a partition.
 */
bool
has_partition_name (const std::string &class_name)
{
  return lower_ascii (class_name).find ("__p__") != std::string::npos;
}

/*
 * find_partitioned_class () - the partitioned class of class_name when
 * partition_of (from SQL_SELECT_PARTITIONS, lowercase) has it as a
 * partition, compared without case.
 *
 * return: true and partitioned_class set when class_name is a partition
 */
bool
find_partitioned_class (const std::string &class_name, const std::map<std::string, std::string> &partition_of,
			std::string &partitioned_class)
{
  std::map<std::string, std::string>::const_iterator it = partition_of.find (lower_ascii (class_name));

  if (it == partition_of.end ())
    {
      return false;
    }
  partitioned_class = it->second;
  return true;
}

/*
 * is_system_class_name () - whether updateuser leaves the privileges on
 * class_name alone, as cm_ts_update_user () did for a system class
 * (db_is_system_class ()).
 *
 * system_classes is the "systemclass" list of classinfo (cm_ts_class_info ()),
 * which has only the classes the login user may select: a login user that is
 * not of DBA does not see the catalog classes (_db_class, _db_auth, ...) in
 * it, while userinfo shows the privileges of INFORMATION_SCHEMA on them. So a
 * name with the prefix "_db_", which the engine keeps for its catalog
 * classes, is a system class too.
 */
bool
is_system_class_name (const std::string &class_name, const std::set<std::string> &system_classes)
{
  return system_classes.count (class_name) > 0 || lower_ascii (class_name).compare (0, 4, "_db_") == 0;
}

/*
 * plan_class_revokes () - the classes updateuser revokes all the privileges
 * of the user on, for the classes it has privileges on.
 *
 * SQL refuses GRANT and REVOKE on a partition ("Invalid partition
 * requests.", name resolution of the engine), and so do db_grant () and
 * db_revoke (). GRANT and REVOKE on a partitioned class give and take the
 * privileges on its partitions too (au_grant_class (), au_revoke_class ()):
 *   - a system class (is_system_class_name ()) is left alone, as
 *     cm_ts_update_user () did.
 *   - for a partition, its partitioned class goes to revoke_classes.
 *   - a partitioned class to revoke goes to grant_first_classes too. A
 *     partition made after the GRANT on its partitioned class (ALTER TABLE
 *     ... PARTITION BY, ADD PARTITION) gets no entry of the user, and the
 *     REVOKE on the partitioned class then fails on it with "GRANT not
 *     found.". A GRANT on the partitioned class first gives an entry on each
 *     partition, and the REVOKE ALL after it takes them all, with what the
 *     GRANT gave.
 *   - any other class goes to revoke_classes.
 * Each class is listed once, in the order of its name.
 */
void
plan_class_revokes (const std::set<std::string> &granted_classes, const std::set<std::string> &system_classes,
		    const std::map<std::string, std::string> &partition_of, std::vector<std::string> &revoke_classes,
		    std::vector<std::string> &grant_first_classes)
{
  std::set<std::string> partitioned_lower, revoke_set;
  std::string partitioned_class;

  for (const std::pair<const std::string, std::string> &partition : partition_of)
    {
      partitioned_lower.insert (lower_ascii (partition.second));
    }

  for (const std::string &class_name : granted_classes)
    {
      if (is_system_class_name (class_name, system_classes))
	{
	  continue;
	}
      if (find_partitioned_class (class_name, partition_of, partitioned_class))
	{
	  revoke_set.insert (partitioned_class);
	}
      else
	{
	  revoke_set.insert (class_name);
	}
    }

  /* a partitioned class the user has privileges on comes from userinfo, maybe in another case */
  for (const std::string &class_name : revoke_set)
    {
      bool listed = false;

      for (const std::string &other : revoke_classes)
	{
	  listed = listed || lower_ascii (other) == lower_ascii (class_name);
	}
      if (listed)
	{
	  continue;
	}
      revoke_classes.push_back (class_name);
      if (partitioned_lower.count (lower_ascii (class_name)) > 0)
	{
	  grant_first_classes.push_back (class_name);
	}
    }
}
