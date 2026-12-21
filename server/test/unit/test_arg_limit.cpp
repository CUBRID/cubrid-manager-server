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
 * test_arg_limit.cpp - unit tests of server/src/cm_arg_limit.cpp, the limits
 *   of the request values that become arguments of the programs CMS runs
 *   (CBRD-29004).
 *
 *   Each case is a value, a count or a length at, just under and just over
 *   its limit, and the result it gives.
 *
 *   Build and run with run_unit_tests.sh in this directory; it needs no
 *   CUBRID build.
 */

#include <stdio.h>
#include <string.h>

#include <string>

#include "cm_arg_limit.h"

static int failures = 0;
static int checks = 0;

static const char *
result_name (ARG_LIMIT_RESULT result)
{
  switch (result)
    {
    case ARG_LIMIT_OK:
      return "OK";
    case ARG_LIMIT_MISSING:
      return "MISSING";
    case ARG_LIMIT_TOO_LONG:
      return "TOO_LONG";
    case ARG_LIMIT_TOO_MANY:
      return "TOO_MANY";
    }
  return "?";
}

static void
check_result (const std::string &what, ARG_LIMIT_RESULT got, ARG_LIMIT_RESULT expect)
{
  checks++;
  if (got != expect)
    {
      failures++;
      printf ("FAIL  %s\n      expected %s\n      got      %s\n", what.c_str (), result_name (expect),
	      result_name (got));
    }
}

static void
check_text (const std::string &what, const std::string &got, const std::string &expect)
{
  checks++;
  if (got != expect)
    {
      failures++;
      printf ("FAIL  %s\n      expected \"%s\"\n      got      \"%s\"\n", what.c_str (), expect.c_str (),
	      got.c_str ());
    }
}

static void
value_of_length (size_t len, size_t max_len, ARG_LIMIT_RESULT expect)
{
  std::string value (len, 'a');

  check_result ("value of " + std::to_string (len) + " bytes, limit " + std::to_string (max_len),
		check_request_value_length (value.c_str (), max_len), expect);
}

static void
test_value_length (void)
{
  const size_t limits[] =
  {
    ARG_LIMIT_DB_USER_LEN, ARG_LIMIT_DB_PASSWORD_LEN, ARG_LIMIT_HOST_NAME_LEN, ARG_LIMIT_PATH_LEN
  };

  for (size_t i = 0; i < sizeof (limits) / sizeof (limits[0]); i++)
    {
      value_of_length (0, limits[i], ARG_LIMIT_OK);
      value_of_length (limits[i] - 1, limits[i], ARG_LIMIT_OK);
      value_of_length (limits[i], limits[i], ARG_LIMIT_OK);
      value_of_length (limits[i] + 1, limits[i], ARG_LIMIT_TOO_LONG);
    }

  /* a value far over the limit, as an attacker sends it */
  value_of_length (64 * 1024, ARG_LIMIT_DB_USER_LEN, ARG_LIMIT_TOO_LONG);

  /* a limit of 0 allows only the empty value */
  value_of_length (0, 0, ARG_LIMIT_OK);
  value_of_length (1, 0, ARG_LIMIT_TOO_LONG);

  check_result ("NULL value", check_request_value_length (NULL, ARG_LIMIT_DB_USER_LEN), ARG_LIMIT_MISSING);

  /* the length is in bytes: 11 characters of 3 bytes are 33 bytes */
  std::string utf8;
  for (int i = 0; i < 11; i++)
    {
      utf8 += "\xea\xb0\x80";	/* U+AC00 */
    }
  check_result ("UTF-8 value of 33 bytes", check_request_value_length (utf8.c_str (), ARG_LIMIT_DB_USER_LEN),
		ARG_LIMIT_TOO_LONG);

  /*
   * the value is read up to max_len + 1 bytes only: a buffer of exactly
   * max_len + 1 bytes with no NUL in it is TOO_LONG, and nothing past it is
   * read (valgrind or ASan would report it)
   */
  char unterminated[ARG_LIMIT_DB_USER_LEN + 1];
  memset (unterminated, 'a', sizeof (unterminated));
  check_result ("value with no NUL in max_len + 1 bytes",
		check_request_value_length (unterminated, ARG_LIMIT_DB_USER_LEN), ARG_LIMIT_TOO_LONG);
}

static void
test_item_count (void)
{
  const size_t max_files = ARG_LIMIT_ANALYZECASLOG_FILES;

  check_result ("0 items", check_request_item_count (0, max_files), ARG_LIMIT_OK);
  check_result ("1 item", check_request_item_count (1, max_files), ARG_LIMIT_OK);
  check_result ("limit items", check_request_item_count (max_files, max_files), ARG_LIMIT_OK);
  check_result ("limit + 1 items", check_request_item_count (max_files + 1, max_files), ARG_LIMIT_TOO_MANY);
  /* the size of the argv[] of ts_analyzecaslog () before CBRD-29004 */
  check_result ("256 items", check_request_item_count (256, max_files), ARG_LIMIT_TOO_MANY);
}

static void
test_command_line_length (void)
{
  check_result ("command line of 0", check_command_line_length (0), ARG_LIMIT_OK);
  /* the size of the cmd_arg[] of run_child_env () before CBRD-29004 */
  check_result ("command line of 1024", check_command_line_length (1024), ARG_LIMIT_OK);
  check_result ("command line of 32766", check_command_line_length (32766), ARG_LIMIT_OK);
  check_result ("command line of 32767", check_command_line_length (32767), ARG_LIMIT_TOO_LONG);
  check_result ("command line of 64K", check_command_line_length (64 * 1024), ARG_LIMIT_TOO_LONG);
}

static std::string
message_of (ARG_LIMIT_RESULT result, const char *name, size_t limit, size_t buf_size)
{
  char buf[256];

  memset (buf, 'x', sizeof (buf));
  format_arg_limit_error (result, name, limit, buf, buf_size);
  if (buf_size == 0)
    {
      return std::string (buf, 1);
    }
  return std::string (buf);
}

static void
test_error_message (void)
{
  check_text ("TOO_LONG message", message_of (ARG_LIMIT_TOO_LONG, "dbuser", ARG_LIMIT_DB_USER_LEN, 256),
	      "dbuser is longer than 32 bytes.");
  check_text ("TOO_MANY message", message_of (ARG_LIMIT_TOO_MANY, "logfilelist", 64, 256),
	      "logfilelist has more than 64 items.");
  check_text ("MISSING message", message_of (ARG_LIMIT_MISSING, "dbuser", 0, 256), "dbuser is missing.");
  check_text ("OK message", message_of (ARG_LIMIT_OK, "dbuser", ARG_LIMIT_DB_USER_LEN, 256), "");
  check_text ("NULL name", message_of (ARG_LIMIT_TOO_LONG, NULL, 32, 256), " is longer than 32 bytes.");

  /* a small buffer is cut and still NUL-terminated */
  check_text ("cut message", message_of (ARG_LIMIT_TOO_LONG, "dbpasswd", 32, 9), "dbpasswd");
  /* a buffer of size 0 is not written */
  check_text ("buffer of 0", message_of (ARG_LIMIT_TOO_LONG, "dbpasswd", 32, 0), "x");
  /* a NULL buffer is ignored */
  format_arg_limit_error (ARG_LIMIT_TOO_LONG, "dbpasswd", 32, NULL, 16);
}

int
main (void)
{
  test_value_length ();
  test_item_count ();
  test_command_line_length ();
  test_error_message ();

  printf ("%d of %d checks failed\n", failures, checks);
  return (failures == 0) ? 0 : 1;
}
