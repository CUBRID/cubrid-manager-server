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
 * cm_win_command_line.cpp - see cm_win_command_line.h
 *
 * The MSVC CRT splits a command line into argv[] by these rules
 * ("Parsing C command-line arguments", Microsoft Learn):
 *   - argv[0], the program name, ends at the first space or tab, or, when
 *     it starts with '"', at the next '"'. A backslash is an ordinary
 *     character there, and there is no way to put a '"' in it.
 *   - The other arguments are separated by spaces and tabs outside quotes.
 *     2n backslashes followed by '"' give n backslashes and start or end
 *     the quotes; 2n + 1 backslashes followed by '"' give n backslashes and
 *     a literal '"'. Backslashes not followed by '"' are literal.
 * Every argument is quoted, so an empty argument and one with spaces stay
 * one argument, and every '"' and the backslashes before it or before the
 * closing quote are escaped by the rules above.
 */

#include "cm_arg_limit.h"
#include "cm_win_command_line.h"

/*
 * append_quoted_program_name () - append the program name, argv[0], to
 *   command_line in quotes.
 *
 *   return: WIN_CMDLINE_OK, WIN_CMDLINE_NO_PROGRAM when program is NULL or
 *           empty, or WIN_CMDLINE_INVALID_PROGRAM when it holds a '"'
 *   command_line (in/out): the command line, unchanged on an error
 *   program (in): the program name
 *
 *   The CRT reads argv[0] up to the next '"' with no escape, so a program
 *   name holding a '"' cannot be quoted. Windows does not allow '"' in a
 *   file name, so no real program name is refused.
 */
WIN_CMDLINE_RESULT
append_quoted_program_name (std::string &command_line, const char *program)
{
  std::string name;

  if (program == NULL || program[0] == '\0')
    {
      return WIN_CMDLINE_NO_PROGRAM;
    }

  name = program;
  if (name.find ('"') != std::string::npos)
    {
      return WIN_CMDLINE_INVALID_PROGRAM;
    }

  command_line += '"';
  command_line += name;
  command_line += '"';

  return WIN_CMDLINE_OK;
}

/*
 * append_quoted_argument () - append one argument after argv[0] to
 *   command_line in quotes, escaped so that the CRT reads it back as it
 *   is.
 *
 *   return: none
 *   command_line (in/out): the command line
 *   arg (in): the argument; NULL is taken as the empty argument
 *
 *   A run of backslashes is doubled when a '"' or the closing quote
 *   follows it, and each '"' gets one more backslash before it. Other
 *   backslashes, as in "C:\dir\file" or "\\server\share", are left as they
 *   are.
 */
void
append_quoted_argument (std::string &command_line, const char *arg)
{
  size_t backslashes = 0;
  const char *p;

  command_line += '"';

  for (p = (arg != NULL) ? arg : ""; *p != '\0'; p++)
    {
      if (*p == '\\')
	{
	  backslashes++;
	  continue;
	}

      if (*p == '"')
	{
	  command_line.append (backslashes * 2 + 1, '\\');
	}
      else
	{
	  command_line.append (backslashes, '\\');
	}
      command_line += *p;
      backslashes = 0;
    }

  /* the backslashes at the end come before the closing quote */
  command_line.append (backslashes * 2, '\\');
  command_line += '"';
}

/*
 * build_win_command_line () - build the command line of CreateProcess ()
 *   from argv[], the program name and its arguments.
 *
 *   return: WIN_CMDLINE_OK, WIN_CMDLINE_NO_PROGRAM, WIN_CMDLINE_INVALID_PROGRAM
 *           (see append_quoted_program_name ()), or WIN_CMDLINE_TOO_LONG when
 *           the command line is longer than CreateProcess () takes
 *   argv (in): NULL-terminated array of the program name and its arguments
 *   command_line (out): the command line, unchanged on an error
 *
 *   The arguments are separated by one space. The length is checked against
 *   ARG_LIMIT_WIN_COMMAND_LINE_LEN once the line is built, since quoting
 *   can make an argument up to twice as long plus 2.
 */
WIN_CMDLINE_RESULT
build_win_command_line (const char *const argv[], std::string &command_line)
{
  std::string line;
  WIN_CMDLINE_RESULT result;
  int i;

  if (argv == NULL)
    {
      return WIN_CMDLINE_NO_PROGRAM;
    }

  result = append_quoted_program_name (line, argv[0]);
  if (result != WIN_CMDLINE_OK)
    {
      return result;
    }

  for (i = 1; argv[i] != NULL; i++)
    {
      line += ' ';
      append_quoted_argument (line, argv[i]);

      /* stop early on a huge argv[] instead of building all of it */
      if (check_command_line_length (line.size ()) != ARG_LIMIT_OK)
	{
	  return WIN_CMDLINE_TOO_LONG;
	}
    }

  if (check_command_line_length (line.size ()) != ARG_LIMIT_OK)
    {
      return WIN_CMDLINE_TOO_LONG;
    }

  command_line.swap (line);

  return WIN_CMDLINE_OK;
}
