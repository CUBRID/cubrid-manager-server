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
 * test_win_command_line.cpp - unit tests of server/src/cm_win_command_line.cpp,
 *   the command line the Windows run_child_env () gives CreateProcess ()
 *   (CBRD-29004).
 *
 *   Each argv[] is built into a command line, which split_crt_command_line ()
 *   splits back by the rules of the MSVC CRT (the UCRT parse_command_line ()
 *   of Visual Studio 2008 and later). The test passes when the child would
 *   get the same argv[]. A few cases also check the command line itself.
 *
 *   Build and run with run_unit_tests.sh in this directory; it needs no
 *   CUBRID build and no Windows.
 */

#include <stdio.h>

#include <string>
#include <vector>

#include "cm_arg_limit.h"
#include "cm_win_command_line.h"

static int failures = 0;
static int checks = 0;

static const char *
result_name (WIN_CMDLINE_RESULT result)
{
  switch (result)
    {
    case WIN_CMDLINE_OK:
      return "OK";
    case WIN_CMDLINE_NO_PROGRAM:
      return "NO_PROGRAM";
    case WIN_CMDLINE_INVALID_PROGRAM:
      return "INVALID_PROGRAM";
    case WIN_CMDLINE_TOO_LONG:
      return "TOO_LONG";
    }
  return "?";
}

static void
fail (const std::string &what, const std::string &detail)
{
  failures++;
  printf ("FAIL  %s\n      %s\n", what.c_str (), detail.c_str ());
}

/*
 * split_crt_command_line () - split a command line as the MSVC CRT does
 *   for main ()'s argv[].
 */
static std::vector<std::string>
split_crt_command_line (const std::string &command_line)
{
  std::vector<std::string> args;
  const char *p = command_line.c_str ();
  std::string arg;
  bool in_quotes = false;

  /* argv[0]: up to the next '"' when quoted, else up to a space or tab; no escapes */
  if (*p == '"')
    {
      for (p++; *p != '\0' && *p != '"'; p++)
	{
	  arg += *p;
	}
      if (*p == '"')
	{
	  p++;
	}
    }
  else
    {
      for (; *p != '\0' && *p != ' ' && *p != '\t'; p++)
	{
	  arg += *p;
	}
    }
  args.push_back (arg);

  for (;;)
    {
      while (*p == ' ' || *p == '\t')
	{
	  p++;
	}
      if (*p == '\0')
	{
	  break;
	}

      arg.clear ();
      for (;;)
	{
	  bool copy_char = true;
	  size_t backslashes = 0;

	  while (*p == '\\')
	    {
	      p++;
	      backslashes++;
	    }

	  if (*p == '"')
	    {
	      if (backslashes % 2 == 0)
		{
		  if (in_quotes && p[1] == '"')
		    {
		      p++;	/* "" in quotes is a literal " */
		    }
		  else
		    {
		      copy_char = false;
		      in_quotes = !in_quotes;
		    }
		}
	      backslashes /= 2;
	    }

	  arg.append (backslashes, '\\');

	  if (*p == '\0' || (!in_quotes && (*p == ' ' || *p == '\t')))
	    {
	      break;
	    }
	  if (copy_char)
	    {
	      arg += *p;
	    }
	  p++;
	}
      args.push_back (arg);
    }

  return args;
}

static std::string
show (const std::vector<std::string> &args)
{
  std::string s = "[";

  for (size_t i = 0; i < args.size (); i++)
    {
      s += (i == 0) ? "<" : ", <";
      s += args[i] + ">";
    }
  return s + "]";
}

/*
 * round_trip () - build argv[] into a command line, split it back and
 *   compare. expect_line, when not NULL, is the command line expected.
 */
static void
round_trip (const std::string &what, const std::vector<std::string> &args, const char *expect_line)
{
  std::vector<const char *> argv;
  std::string line;
  WIN_CMDLINE_RESULT result;

  for (size_t i = 0; i < args.size (); i++)
    {
      argv.push_back (args[i].c_str ());
    }
  argv.push_back (NULL);

  checks++;
  result = build_win_command_line (&argv[0], line);
  if (result != WIN_CMDLINE_OK)
    {
      fail (what, std::string ("build returned ") + result_name (result));
      return;
    }

  std::vector<std::string> got = split_crt_command_line (line);
  if (got != args)
    {
      fail (what, "line " + line + "\n      expected " + show (args) + "\n      got      " + show (got));
      return;
    }

  if (expect_line != NULL && line != expect_line)
    {
      fail (what, std::string ("expected line ") + expect_line + "\n      got line      " + line);
    }
}

static const std::string program = "C:\\CUBRID\\bin\\csql.exe";

static void
one_arg (const std::string &what, const std::string &arg, const char *expect_line)
{
  std::vector<std::string> args;

  args.push_back (program);
  args.push_back (arg);
  round_trip (what, args, expect_line);
}

static void
test_arguments (void)
{
  one_arg ("plain", "dba", "\"C:\\CUBRID\\bin\\csql.exe\" \"dba\"");
  one_arg ("empty", "", "\"C:\\CUBRID\\bin\\csql.exe\" \"\"");
  one_arg ("space", "select 1 from db_root", NULL);
  one_arg ("tab", "a\tb", NULL);
  one_arg ("newline", "a\nb", NULL);
  one_arg ("quote", "a\"b", "\"C:\\CUBRID\\bin\\csql.exe\" \"a\\\"b\"");
  one_arg ("only a quote", "\"", NULL);
  one_arg ("two quotes", "\"\"", NULL);
  one_arg ("quoted value", "\"dba\"", NULL);
  one_arg ("backslash inside", "a\\b", "\"C:\\CUBRID\\bin\\csql.exe\" \"a\\b\"");
  one_arg ("two backslashes inside", "a\\\\b", NULL);
  one_arg ("backslash before quote", "a\\\"b", "\"C:\\CUBRID\\bin\\csql.exe\" \"a\\\\\\\"b\"");
  one_arg ("two backslashes before quote", "a\\\\\"b", NULL);
  one_arg ("trailing backslash", "C:\\dir\\", "\"C:\\CUBRID\\bin\\csql.exe\" \"C:\\dir\\\\\"");
  one_arg ("two trailing backslashes", "a\\\\", NULL);
  one_arg ("only a backslash", "\\", NULL);
  one_arg ("UNC path", "\\\\server\\share\\dir\\file.log", NULL);
  one_arg ("UNC path with trailing backslash", "\\\\server\\share\\", NULL);
  one_arg ("path with spaces", "C:\\Program Files\\CUBRID\\log\\broker\\sql_log\\query_editor_1.sql.log", NULL);
  one_arg ("UTF-8", "\xea\xb0\x80\xeb\x82\x98 \xeb\x8b\xa4", NULL);
  one_arg ("percent and caret", "%PATH% ^& |", NULL);

  /* an option put in a value must stay part of that value */
  one_arg ("option injection", "x\" --output-file \"C:\\out.txt", NULL);
  one_arg ("option injection with backslash", "x\\\" -o \\\"C:\\out.txt\\", NULL);

  /* what csql of userverify gets: every value stays one argument */
  std::vector<std::string> csql;
  csql.push_back (program);
  csql.push_back ("--CS-mode");
  csql.push_back ("--user");
  csql.push_back ("dba\" --output-file \"C:\\x");
  csql.push_back ("--password");
  csql.push_back ("");
  csql.push_back ("--command");
  csql.push_back ("select 1 from db_root");
  csql.push_back ("demodb");
  round_trip ("csql of userverify", csql, NULL);

  /* broker_log_top of analyzecaslog with several logs */
  std::vector<std::string> log_top;
  log_top.push_back ("C:\\CUBRID\\bin\\broker_log_top.exe");
  log_top.push_back ("-t");
  for (int i = 0; i < ARG_LIMIT_ANALYZECASLOG_FILES; i++)
    {
      log_top.push_back ("C:\\CUBRID\\log\\broker\\sql_log\\query_editor_" + std::to_string (i + 1) + ".sql.log");
    }
  round_trip ("broker_log_top with the most logs", log_top, NULL);

  std::vector<std::string> no_args;
  no_args.push_back (program);
  round_trip ("program only", no_args, "\"C:\\CUBRID\\bin\\csql.exe\"");

  std::vector<std::string> spaced_program;
  spaced_program.push_back ("C:\\Program Files\\CUBRID\\bin\\csql.exe");
  spaced_program.push_back ("-v");
  round_trip ("program with spaces", spaced_program, NULL);
}

static void
build_error (const std::string &what, const char *const argv[], WIN_CMDLINE_RESULT expect)
{
  std::string line = "<untouched>";
  WIN_CMDLINE_RESULT result = build_win_command_line (argv, line);

  checks++;
  if (result != expect)
    {
      fail (what, std::string ("expected ") + result_name (expect) + ", got " + result_name (result));
    }
  else if (line != "<untouched>")
    {
      fail (what, "command line changed on an error: " + line);
    }
}

static void
test_program_errors (void)
{
  const char *null_program[] = { NULL };
  const char *empty_program[] = { "", "a", NULL };
  const char *quoted_program[] = { "C:\\a\"b.exe", "a", NULL };

  build_error ("NULL argv", NULL, WIN_CMDLINE_NO_PROGRAM);
  build_error ("NULL program", null_program, WIN_CMDLINE_NO_PROGRAM);
  build_error ("empty program", empty_program, WIN_CMDLINE_NO_PROGRAM);
  build_error ("program with a quote", quoted_program, WIN_CMDLINE_INVALID_PROGRAM);
}

/*
 * length_case () - a command line of exactly total characters: the
 *   program "p.exe" ("\"p.exe\"" is 7) and one argument of plain
 *   characters (" \"...\"" is 3 more).
 */
static void
length_case (size_t total, WIN_CMDLINE_RESULT expect)
{
  std::string arg (total - 7 - 3, 'a');
  const char *argv[] = { "p.exe", arg.c_str (), NULL };
  std::string line = "<untouched>";
  WIN_CMDLINE_RESULT result = build_win_command_line (argv, line);
  std::string what = "command line of " + std::to_string (total);

  checks++;
  if (result != expect)
    {
      fail (what, std::string ("expected ") + result_name (expect) + ", got " + result_name (result));
    }
  else if (expect == WIN_CMDLINE_OK && line.size () != total)
    {
      fail (what, "built " + std::to_string (line.size ()) + " characters");
    }
  else if (expect != WIN_CMDLINE_OK && line != "<untouched>")
    {
      fail (what, "command line changed on an error");
    }
}

static void
test_length (void)
{
  /* longer than the cmd_arg[1024] of run_child_env () before CBRD-29004 */
  length_case (2048, WIN_CMDLINE_OK);
  length_case (ARG_LIMIT_WIN_COMMAND_LINE_LEN, WIN_CMDLINE_OK);
  length_case (ARG_LIMIT_WIN_COMMAND_LINE_LEN + 1, WIN_CMDLINE_TOO_LONG);

  /* quoting counts: 16,000 '"' become 32,000 characters */
  std::string quotes (16000, '"');
  const char *quoted[] = { "p.exe", quotes.c_str (), NULL };
  std::string line;
  checks++;
  if (build_win_command_line (quoted, line) != WIN_CMDLINE_OK)
    {
      fail ("16,000 quotes", "refused");
    }
  else if (split_crt_command_line (line)[1] != quotes)
    {
      fail ("16,000 quotes", "not read back");
    }

  std::string more_quotes (16400, '"');
  const char *too_quoted[] = { "p.exe", more_quotes.c_str (), NULL };
  build_error ("16,400 quotes", too_quoted, WIN_CMDLINE_TOO_LONG);

  /* many short arguments add up */
  std::vector<std::string> many (4000, "C:\\a.log");
  std::vector<const char *> argv;
  argv.push_back ("p.exe");
  for (size_t i = 0; i < many.size (); i++)
    {
      argv.push_back (many[i].c_str ());
    }
  argv.push_back (NULL);
  build_error ("4,000 arguments", &argv[0], WIN_CMDLINE_TOO_LONG);
}

static void
test_append (void)
{
  std::string line = "x";

  append_quoted_argument (line, NULL);
  checks++;
  if (line != "x\"\"")
    {
      fail ("NULL argument", "got " + line);
    }

  line = "x";
  checks++;
  if (append_quoted_program_name (line, "C:\\a\"b") != WIN_CMDLINE_INVALID_PROGRAM || line != "x")
    {
      fail ("program with a quote", "not refused or line changed: " + line);
    }
}

int
main (void)
{
  test_arguments ();
  test_program_errors ();
  test_length ();
  test_append ();

  printf ("%d of %d checks failed\n", failures, checks);
  return (failures == 0) ? 0 : 1;
}
