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

/*
 * test_db_user_sql.cpp - unit tests of server/src/cm_db_user_sql.cpp, the
 *   SQL statements createuser, updateuser and deleteuser run so that the
 *   changes are replicated in HA (CBRD-28630).
 *
 *   Each case is a request value and the statement it gives, or the value
 *   being refused. A refused value leaves the output as it was.
 *
 *   Build and run with run_unit_tests.sh in this directory; it needs no
 *   CUBRID build.
 */

#include <stdio.h>

#include <map>
#include <set>
#include <string>
#include <vector>

#include "cm_db_user_sql.h"

static int failures = 0;
static int checks = 0;

static const char *
status_name (DB_USER_SQL_STATUS status)
{
  switch (status)
    {
    case DB_USER_SQL_OK:
      return "OK";
    case DB_USER_SQL_INVALID_NAME:
      return "INVALID_NAME";
    case DB_USER_SQL_INVALID_PASSWORD:
      return "INVALID_PASSWORD";
    }
  return "?";
}

static void
check_result (const char *what, DB_USER_SQL_STATUS got_status, DB_USER_SQL_STATUS expect_status,
	      const std::string &got, const std::string &expect)
{
  checks++;
  if (got_status != expect_status || got != expect)
    {
      failures++;
      printf ("FAIL  %s\n      expected %s \"%s\"\n      got      %s \"%s\"\n", what, status_name (expect_status),
	      expect.c_str (), status_name (got_status), got.c_str ());
    }
}

/* a refused value leaves the output as it was: start from this and expect it back */
static const std::string untouched = "<untouched>";

static void
identifier (const std::string &name, DB_USER_SQL_STATUS expect_status, const std::string &expect)
{
  std::string got = untouched;
  DB_USER_SQL_STATUS status = quote_sql_identifier (name, got);

  check_result (("identifier \"" + name + "\"").c_str (), status, expect_status, got, expect);
}

static void
class_name (const std::string &name, DB_USER_SQL_STATUS expect_status, const std::string &expect)
{
  std::string got = untouched;
  DB_USER_SQL_STATUS status = quote_sql_class_name (name, got);

  check_result (("class name \"" + name + "\"").c_str (), status, expect_status, got, expect);
}

static void
string_literal (const std::string &value, SQL_BACKSLASH_MODE mode, DB_USER_SQL_STATUS expect_status,
		const std::string &expect)
{
  std::string got = untouched;
  DB_USER_SQL_STATUS status = quote_sql_string (value, mode, got);

  check_result (("string \"" + value + "\" " + (mode == SQL_BACKSLASH_IS_ESCAPE ? "(backslash escapes)" :
      "(backslash literal)")).c_str (), status, expect_status, got, expect);
}

static void
backslash_mode (const std::string &value, SQL_BACKSLASH_MODE expect)
{
  SQL_BACKSLASH_MODE got = sql_backslash_mode_of_conf_value (value);

  check_result (("no_backslash_escapes \"" + value + "\"").c_str (), DB_USER_SQL_OK, DB_USER_SQL_OK,
		got == SQL_BACKSLASH_IS_ESCAPE ? "escape" : "literal", expect == SQL_BACKSLASH_IS_ESCAPE ? "escape" : "literal");
}

static void
test_backslash_mode (void)
{
  const SQL_BACKSLASH_MODE literal = SQL_BACKSLASH_IS_LITERAL;
  const SQL_BACKSLASH_MODE escape = SQL_BACKSLASH_IS_ESCAPE;

  /* not set: the default yes */
  backslash_mode ("", literal);
  backslash_mode ("yes", literal);
  backslash_mode ("Y", literal);
  backslash_mode ("1", literal);
  backslash_mode ("TRUE", literal);
  backslash_mode ("on", literal);
  backslash_mode ("no", escape);
  backslash_mode ("No", escape);
  backslash_mode ("N", escape);
  backslash_mode ("0", escape);
  backslash_mode ("false", escape);
  backslash_mode ("OFF", escape);
  /* not a boolean word: csql does not start then; the default */
  backslash_mode ("nope", literal);
  backslash_mode ("no ", literal);
}

static void
test_identifier (void)
{
  identifier ("dba", DB_USER_SQL_OK, "[dba]");
  identifier ("PUBLIC", DB_USER_SQL_OK, "[PUBLIC]");
  identifier ("user_1", DB_USER_SQL_OK, "[user_1]");
  /* characters that end or change a statement are inside the brackets */
  identifier ("a b", DB_USER_SQL_OK, "[a b]");
  identifier ("a'b", DB_USER_SQL_OK, "[a'b]");
  identifier ("a\"b", DB_USER_SQL_OK, "[a\"b]");
  identifier ("a`b", DB_USER_SQL_OK, "[a`b]");
  identifier ("a;b", DB_USER_SQL_OK, "[a;b]");
  identifier ("a[b", DB_USER_SQL_OK, "[a[b]");
  identifier ("a--b", DB_USER_SQL_OK, "[a--b]");
  identifier ("a/*b", DB_USER_SQL_OK, "[a/*b]");
  identifier ("a\\b", DB_USER_SQL_OK, "[a\\b]");
  identifier ("x]; DROP USER dba; --", DB_USER_SQL_INVALID_NAME, untouched);
  identifier ("\xec\x82\xac\xec\x9a\xa9\xec\x9e\x90", DB_USER_SQL_OK, "[\xec\x82\xac\xec\x9a\xa9\xec\x9e\x90]");

  identifier ("", DB_USER_SQL_INVALID_NAME, untouched);
  identifier ("a]b", DB_USER_SQL_INVALID_NAME, untouched);
  identifier ("]", DB_USER_SQL_INVALID_NAME, untouched);
  identifier ("a.b", DB_USER_SQL_INVALID_NAME, untouched);
  identifier ("a\nb", DB_USER_SQL_INVALID_NAME, untouched);
  identifier ("a\n;exit", DB_USER_SQL_INVALID_NAME, untouched);
  identifier ("a\rb", DB_USER_SQL_INVALID_NAME, untouched);
  identifier ("a\tb", DB_USER_SQL_INVALID_NAME, untouched);
  identifier ("a\x7f" "b", DB_USER_SQL_INVALID_NAME, untouched);
  identifier (std::string ("a\0b", 3), DB_USER_SQL_INVALID_NAME, untouched);
}

static void
test_class_name (void)
{
  class_name ("athlete", DB_USER_SQL_OK, "[athlete]");
  class_name ("public.athlete", DB_USER_SQL_OK, "[public].[athlete]");
  class_name ("u 1.t 1", DB_USER_SQL_OK, "[u 1].[t 1]");

  class_name ("", DB_USER_SQL_INVALID_NAME, untouched);
  class_name (".athlete", DB_USER_SQL_INVALID_NAME, untouched);
  class_name ("public.", DB_USER_SQL_INVALID_NAME, untouched);
  class_name (".", DB_USER_SQL_INVALID_NAME, untouched);
  class_name ("a.b.c", DB_USER_SQL_INVALID_NAME, untouched);
  class_name ("public.a]b", DB_USER_SQL_INVALID_NAME, untouched);
  class_name ("pub]lic.ab", DB_USER_SQL_INVALID_NAME, untouched);
  class_name ("public.a\nb", DB_USER_SQL_INVALID_NAME, untouched);
}

static void
test_string (void)
{
  const SQL_BACKSLASH_MODE literal = SQL_BACKSLASH_IS_LITERAL;
  const SQL_BACKSLASH_MODE escape = SQL_BACKSLASH_IS_ESCAPE;

  string_literal ("1111", literal, DB_USER_SQL_OK, "'1111'");
  string_literal ("", literal, DB_USER_SQL_OK, "''");
  string_literal ("it's", literal, DB_USER_SQL_OK, "'it''s'");
  string_literal ("'", literal, DB_USER_SQL_OK, "''''");
  string_literal ("''", literal, DB_USER_SQL_OK, "''''''");
  string_literal ("x'; DROP USER dba; --", literal, DB_USER_SQL_OK, "'x''; DROP USER dba; --'");
  string_literal ("a\"b;c]d[e`f", literal, DB_USER_SQL_OK, "'a\"b;c]d[e`f'");
  string_literal ("a/*b*/c--d", literal, DB_USER_SQL_OK, "'a/*b*/c--d'");
  string_literal ("\xec\x95\x94\xed\x98\xb8", literal, DB_USER_SQL_OK, "'\xec\x95\x94\xed\x98\xb8'");

  /* a backslash is doubled only where the database reads it as an escape */
  string_literal ("a\\b", literal, DB_USER_SQL_OK, "'a\\b'");
  string_literal ("a\\b", escape, DB_USER_SQL_OK, "'a\\\\b'");
  string_literal ("a\\", literal, DB_USER_SQL_OK, "'a\\'");
  string_literal ("a\\", escape, DB_USER_SQL_OK, "'a\\\\'");
  string_literal ("\\'", literal, DB_USER_SQL_OK, "'\\'''");
  string_literal ("\\'", escape, DB_USER_SQL_OK, "'\\\\'''");
  string_literal ("it's", escape, DB_USER_SQL_OK, "'it''s'");

  string_literal ("a\nb", literal, DB_USER_SQL_INVALID_PASSWORD, untouched);
  string_literal ("a\n;exit", literal, DB_USER_SQL_INVALID_PASSWORD, untouched);
  string_literal ("a\rb", literal, DB_USER_SQL_INVALID_PASSWORD, untouched);
  string_literal ("a\tb", escape, DB_USER_SQL_INVALID_PASSWORD, untouched);
  string_literal ("a\x7f" "b", literal, DB_USER_SQL_INVALID_PASSWORD, untouched);
  string_literal (std::string ("a\0b", 3), literal, DB_USER_SQL_INVALID_PASSWORD, untouched);
}

static void
test_create_user (void)
{
  const SQL_BACKSLASH_MODE literal = SQL_BACKSLASH_IS_LITERAL;
  std::vector<std::string> none;
  std::vector<std::string> one_group (1, "public");
  std::vector<std::string> groups;
  std::vector<std::string> members (1, "m1");
  std::vector<std::string> bad_names (1, "a]b");
  std::string sql;
  DB_USER_SQL_STATUS status;

  groups.push_back ("g1");
  groups.push_back ("g 2");

  sql = untouched;
  status = build_create_user_sql ("u1", "1111", none, none, literal, sql);
  check_result ("create user, password", status, DB_USER_SQL_OK, sql, "CREATE USER [u1] PASSWORD '1111'");

  /* createuser with __NULL__ or no password: a user without one */
  sql = untouched;
  status = build_create_user_sql ("u1", "", none, none, literal, sql);
  check_result ("create user, no password", status, DB_USER_SQL_OK, sql, "CREATE USER [u1]");

  sql = untouched;
  status = build_create_user_sql ("u1", "1111", one_group, none, literal, sql);
  check_result ("create user, a group", status, DB_USER_SQL_OK, sql,
		"CREATE USER [u1] PASSWORD '1111' GROUPS [public]");

  sql = untouched;
  status = build_create_user_sql ("u1", "1'1", groups, members, literal, sql);
  check_result ("create user, groups and members", status, DB_USER_SQL_OK, sql,
		"CREATE USER [u1] PASSWORD '1''1' GROUPS [g1], [g 2] MEMBERS [m1]");

  sql = untouched;
  status = build_create_user_sql ("u1", "", none, members, literal, sql);
  check_result ("create user, members only", status, DB_USER_SQL_OK, sql, "CREATE USER [u1] MEMBERS [m1]");

  sql = untouched;
  status = build_create_user_sql ("a]b", "1111", none, none, literal, sql);
  check_result ("create user, bad user", status, DB_USER_SQL_INVALID_NAME, sql, untouched);

  sql = untouched;
  status = build_create_user_sql ("u1", "1111", bad_names, none, literal, sql);
  check_result ("create user, bad group", status, DB_USER_SQL_INVALID_NAME, sql, untouched);

  sql = untouched;
  status = build_create_user_sql ("u1", "1111", none, bad_names, literal, sql);
  check_result ("create user, bad member", status, DB_USER_SQL_INVALID_NAME, sql, untouched);

  sql = untouched;
  status = build_create_user_sql ("u1", "a\nb", none, none, literal, sql);
  check_result ("create user, bad password", status, DB_USER_SQL_INVALID_PASSWORD, sql, untouched);
}

static void
test_alter_user (void)
{
  std::string sql;
  DB_USER_SQL_STATUS status;

  sql = untouched;
  status = build_alter_user_password_sql ("u1", "2222", SQL_BACKSLASH_IS_LITERAL, sql);
  check_result ("alter password", status, DB_USER_SQL_OK, sql, "ALTER USER [u1] PASSWORD '2222'");

  sql = untouched;
  status = build_alter_user_password_sql ("u1", "", SQL_BACKSLASH_IS_LITERAL, sql);
  check_result ("alter password, empty", status, DB_USER_SQL_OK, sql, "ALTER USER [u1] PASSWORD ''");

  sql = untouched;
  status = build_alter_user_password_sql ("u1", "a\\'b", SQL_BACKSLASH_IS_ESCAPE, sql);
  check_result ("alter password, backslash escapes", status, DB_USER_SQL_OK, sql,
		"ALTER USER [u1] PASSWORD 'a\\\\''b'");

  sql = untouched;
  status = build_alter_user_password_sql ("u.1", "2222", SQL_BACKSLASH_IS_LITERAL, sql);
  check_result ("alter password, bad user", status, DB_USER_SQL_INVALID_NAME, sql, untouched);

  sql = untouched;
  status = build_alter_user_password_sql ("u1", "a\rb", SQL_BACKSLASH_IS_LITERAL, sql);
  check_result ("alter password, bad password", status, DB_USER_SQL_INVALID_PASSWORD, sql, untouched);

  sql = untouched;
  status = build_add_member_sql ("g1", "u1", sql);
  check_result ("add member", status, DB_USER_SQL_OK, sql, "ALTER USER [g1] ADD MEMBERS [u1]");

  sql = untouched;
  status = build_drop_member_sql ("g1", "u1", sql);
  check_result ("drop member", status, DB_USER_SQL_OK, sql, "ALTER USER [g1] DROP MEMBERS [u1]");

  sql = untouched;
  status = build_add_member_sql ("g]1", "u1", sql);
  check_result ("add member, bad group", status, DB_USER_SQL_INVALID_NAME, sql, untouched);

  sql = untouched;
  status = build_drop_member_sql ("g1", "", sql);
  check_result ("drop member, empty member", status, DB_USER_SQL_INVALID_NAME, sql, untouched);
}

static void
test_drop_user (void)
{
  std::string sql;
  DB_USER_SQL_STATUS status;

  sql = untouched;
  status = build_drop_user_sql ("u1", sql);
  check_result ("drop user", status, DB_USER_SQL_OK, sql, "DROP USER [u1]");

  sql = untouched;
  status = build_drop_user_sql ("u1]; DROP USER dba", sql);
  check_result ("drop user, bad user", status, DB_USER_SQL_INVALID_NAME, sql, untouched);
}

static std::string
joined (const std::vector<std::string> &statements)
{
  std::string result;

  for (std::vector<std::string>::size_type i = 0; i < statements.size (); i++)
    {
      result += (i > 0 ? " | " : "") + statements[i];
    }
  return result;
}

static void
grant (int authorization, DB_USER_SQL_STATUS expect_status, const std::string &expect)
{
  std::vector<std::string> statements;
  DB_USER_SQL_STATUS status = build_grant_sql ("u1", "public.t1", authorization, statements);
  char what[64];

  snprintf (what, sizeof (what), "grant 0x%x", authorization);
  check_result (what, status, expect_status, joined (statements), expect);
}

static void
test_grant (void)
{
  const std::string on = " ON [public].[t1] TO [u1]";
  std::vector<std::string> statements (1, untouched);
  DB_USER_SQL_STATUS status;

  grant (0, DB_USER_SQL_OK, "");
  grant (SQL_PRIV_SELECT, DB_USER_SQL_OK, "GRANT SELECT" + on);
  grant (SQL_PRIV_SELECT | SQL_PRIV_UPDATE, DB_USER_SQL_OK, "GRANT SELECT, UPDATE" + on);
  grant (SQL_PRIV_ALL, DB_USER_SQL_OK, "GRANT SELECT, INSERT, UPDATE, DELETE, ALTER, INDEX, EXECUTE" + on);

  /* the byte above the privileges: the same privileges with the grant option */
  grant (SQL_PRIV_SELECT | (SQL_PRIV_SELECT << SQL_PRIV_GRANT_OPTION_SHIFT), DB_USER_SQL_OK,
	 "GRANT SELECT" + on + " WITH GRANT OPTION");
  grant (SQL_PRIV_SELECT | SQL_PRIV_INSERT | (SQL_PRIV_INSERT << SQL_PRIV_GRANT_OPTION_SHIFT), DB_USER_SQL_OK,
	 "GRANT SELECT" + on + " | GRANT INSERT" + on + " WITH GRANT OPTION");
  grant (SQL_PRIV_ALL | (SQL_PRIV_ALL << SQL_PRIV_GRANT_OPTION_SHIFT), DB_USER_SQL_OK,
	 "GRANT SELECT, INSERT, UPDATE, DELETE, ALTER, INDEX, EXECUTE" + on + " WITH GRANT OPTION");
  /* with the grant option only: db_grant () gave the privilege too */
  grant (SQL_PRIV_DELETE << SQL_PRIV_GRANT_OPTION_SHIFT, DB_USER_SQL_OK, "GRANT DELETE" + on + " WITH GRANT OPTION");

  /* bits that are not privileges */
  grant (0x80, DB_USER_SQL_OK, "");
  grant (0x8000 | 0x10000, DB_USER_SQL_OK, "");
  grant (0x80 | SQL_PRIV_EXECUTE, DB_USER_SQL_OK, "GRANT EXECUTE" + on);
  grant (-1, DB_USER_SQL_OK, "GRANT SELECT, INSERT, UPDATE, DELETE, ALTER, INDEX, EXECUTE" + on
	 + " WITH GRANT OPTION");

  /* a refused name appends nothing */
  status = build_grant_sql ("u1", "t]1", SQL_PRIV_SELECT, statements);
  check_result ("grant, bad class", status, DB_USER_SQL_INVALID_NAME, joined (statements), untouched);
  status = build_grant_sql ("u.1", "t1", SQL_PRIV_SELECT, statements);
  check_result ("grant, bad user", status, DB_USER_SQL_INVALID_NAME, joined (statements), untouched);

  /* statements are appended to those already there */
  status = build_grant_sql ("u1", "t1", SQL_PRIV_SELECT, statements);
  check_result ("grant, appended", status, DB_USER_SQL_OK, joined (statements),
		untouched + " | GRANT SELECT ON [t1] TO [u1]");
}

static void
test_revoke (void)
{
  std::string sql;
  DB_USER_SQL_STATUS status;

  sql = untouched;
  status = build_revoke_all_sql ("u1", "t1", sql);
  check_result ("revoke", status, DB_USER_SQL_OK, sql, "REVOKE ALL PRIVILEGES ON [t1] FROM [u1]");

  sql = untouched;
  status = build_revoke_all_sql ("u1", "public.t1", sql);
  check_result ("revoke, owner", status, DB_USER_SQL_OK, sql, "REVOKE ALL PRIVILEGES ON [public].[t1] FROM [u1]");

  sql = untouched;
  status = build_revoke_all_sql ("u1", "a.b.c", sql);
  check_result ("revoke, bad class", status, DB_USER_SQL_INVALID_NAME, sql, untouched);

  sql = untouched;
  status = build_revoke_all_sql ("", "t1", sql);
  check_result ("revoke, empty user", status, DB_USER_SQL_INVALID_NAME, sql, untouched);
}

static void
partition_row (const std::string &line, bool expect, const std::string &expect_partition,
	       const std::string &expect_class)
{
  std::string partition = untouched, partitioned_class = untouched;
  bool got = parse_partition_row (line, partition, partitioned_class);

  check_result (("partition row: \"" + line + "\"").c_str (), DB_USER_SQL_OK, DB_USER_SQL_OK,
		got ? partition + " of " + partitioned_class : "none",
		expect ? expect_partition + " of " + expect_class : "none");
}

static void
partitioned_class_of (const std::string &class_name, const std::map<std::string, std::string> &partition_of,
		      const std::string &expect)
{
  std::string got = untouched;
  bool found = find_partitioned_class (class_name, partition_of, got);

  check_result (("partitioned class of \"" + class_name + "\"").c_str (), DB_USER_SQL_OK, DB_USER_SQL_OK,
		found ? got : "none", expect.empty () ? "none" : expect);
}

static std::string
joined_names (const std::vector<std::string> &names)
{
  std::string result;

  for (std::vector<std::string>::size_type i = 0; i < names.size (); i++)
    {
      result += (i > 0 ? " " : "") + names[i];
    }
  return result;
}

static void
revokes (const char *what, const std::set<std::string> &granted, const std::set<std::string> &system_classes,
	 const std::map<std::string, std::string> &partition_of, const std::string &expect_revoke,
	 const std::string &expect_grant_first)
{
  std::vector<std::string> revoke_classes, grant_first_classes;

  plan_class_revokes (granted, system_classes, partition_of, revoke_classes, grant_first_classes);
  check_result (what, DB_USER_SQL_OK, DB_USER_SQL_OK,
		"revoke [" + joined_names (revoke_classes) + "] grant first [" + joined_names (grant_first_classes) + "]",
		"revoke [" + expect_revoke + "] grant first [" + expect_grant_first + "]");
}

static void
test_partition (void)
{
  std::map<std::string, std::string> partition_of;
  std::set<std::string> revoked;

  /* rows of SQL_SELECT_PARTITIONS as csql prints them */
  partition_row ("']public.t__p__p0]public.t]'", true, "public.t__p__p0", "public.t");
  partition_row ("  ']dba.pt__p__p1]dba.pt]'  \n", true, "dba.pt__p__p1", "dba.pt");
  /* the queries hold no ||, which is OR under pipes_as_concat=no */
  check_result ("SQL_SELECT_PARTITIONS without ||", DB_USER_SQL_OK, DB_USER_SQL_OK,
		std::string (SQL_SELECT_PARTITIONS).find ("||") == std::string::npos ? "none" : "||", "none");
  check_result ("SQL_SELECT_PARTITIONS_WITHOUT_OWNER without ||", DB_USER_SQL_OK, DB_USER_SQL_OK,
		std::string (SQL_SELECT_PARTITIONS_WITHOUT_OWNER).find ("||") == std::string::npos ? "none" : "||", "none");

  /* before 11.2: no owner (SQL_SELECT_PARTITIONS_WITHOUT_OWNER) */
  partition_row ("']pt__p__p0]pt]'", true, "pt__p__p0", "pt");
  partition_row ("p", false, "", "");
  partition_row ("=== <Result of SELECT Command in Line 1> ===", false, "", "");
  partition_row ("2 rows selected. (0.001 sec) Committed.", false, "", "");
  partition_row ("']]public.t]'", false, "", "");
  partition_row ("']public.t__p__p0]]'", false, "", "");
  partition_row ("']public.t__p__p0]public.t'", false, "", "");

  partition_of["public.t__p__p0"] = "public.t";
  partition_of["public.t__p__p1"] = "public.t";
  partition_of["public.u__p__p0"] = "public.u";

  partitioned_class_of ("public.t__p__p0", partition_of, "public.t");
  partitioned_class_of ("PUBLIC.T__P__P1", partition_of, "public.t");
  partitioned_class_of ("public.t", partition_of, "");
  /* a table of its own with a name like a partition */
  partitioned_class_of ("public.t__p__archive", partition_of, "");
  partitioned_class_of ("athlete", partition_of, "");

  partition_row ("']PUBLIC.x]y]'", true, "PUBLIC.x", "y");

  std::set<std::string> none, system_classes, granted;

  system_classes.insert ("db_root");

  granted.insert ("public.t");
  granted.insert ("public.t__p__p0");
  granted.insert ("public.t__p__p1");
  granted.insert ("public.t__p__archive");
  granted.insert ("db_root");
  revokes ("revoke a partitioned table, not its partitions", granted, system_classes, partition_of,
	   "public.t public.t__p__archive", "public.t");

  granted.clear ();
  granted.insert ("public.u__p__p0");
  granted.insert ("athlete");
  revokes ("a partition listed alone", granted, system_classes, partition_of,
	   "athlete public.u", "public.u");

  granted.clear ();
  granted.insert ("PUBLIC.T");
  granted.insert ("public.t__p__p0");
  revokes ("the partitioned table in another case", granted, system_classes, partition_of, "PUBLIC.T", "PUBLIC.T");

  /* partitions made after the GRANT have no entry: the partitioned table alone is listed */
  granted.clear ();
  granted.insert ("public.t");
  granted.insert ("athlete");
  revokes ("a partitioned table whose partitions are not listed", granted, system_classes, partition_of,
	   "athlete public.t", "public.t");

  revokes ("no privileges", none, system_classes, partition_of, "", "");

  /* the catalog classes are not in the classinfo of a login user not of DBA */
  granted.clear ();
  granted.insert ("_db_class");
  granted.insert ("_DB_AUTH");
  granted.insert ("db_root");
  granted.insert ("athlete");
  revokes ("catalog classes not in system_classes", granted, system_classes, partition_of, "athlete", "");
  check_result ("is_system_class_name", DB_USER_SQL_OK, DB_USER_SQL_OK,
		std::string (is_system_class_name ("_db_class", none) ? "y" : "n")
		+ (is_system_class_name ("db_root", system_classes) ? "y" : "n")
		+ (is_system_class_name ("db_class", none) ? "y" : "n")
		+ (is_system_class_name ("_db", none) ? "y" : "n")
		+ (is_system_class_name ("public._db_x", none) ? "y" : "n"), "yynnn");

  /* has_partition_name () */
  partitioned_class_of ("", partition_of, "");
  check_result ("has_partition_name", DB_USER_SQL_OK, DB_USER_SQL_OK,
		std::string (has_partition_name ("public.t__p__p0") ? "y" : "n") + (has_partition_name ("T__P__X") ? "y" : "n")
		+ (has_partition_name ("athlete") ? "y" : "n"), "yyn");
}

int
main (void)
{
  test_backslash_mode ();
  test_identifier ();
  test_class_name ();
  test_string ();
  test_create_user ();
  test_alter_user ();
  test_drop_user ();
  test_grant ();
  test_revoke ();
  test_partition ();

  printf ("%d of %d checks failed\n", failures, checks);
  return (failures == 0) ? 0 : 1;
}
