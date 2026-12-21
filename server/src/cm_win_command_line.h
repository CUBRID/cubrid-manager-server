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
 * cm_win_command_line.h - build the command line of CreateProcess () from
 *   an argv[] (CBRD-29004).
 *
 *   Windows hands a child one command line, which the C runtime of the
 *   child (MSVC CRT) splits back into argv[]. Every argument is quoted
 *   here so that the child gets each one back as it was, whatever spaces,
 *   quotes or backslashes it holds.
 *
 *   No Windows, CUBRID or CMS dependency, so that the command lines can be
 *   tested on their own (server/test/unit/test_win_command_line.cpp).
 */

#ifndef _CM_WIN_COMMAND_LINE_H_
#define _CM_WIN_COMMAND_LINE_H_

#include <string>

typedef enum
{
  WIN_CMDLINE_OK = 0,
  WIN_CMDLINE_NO_PROGRAM,
  WIN_CMDLINE_INVALID_PROGRAM,
  WIN_CMDLINE_TOO_LONG
} WIN_CMDLINE_RESULT;

WIN_CMDLINE_RESULT append_quoted_program_name (std::string &command_line, const char *program);
void append_quoted_argument (std::string &command_line, const char *arg);
WIN_CMDLINE_RESULT build_win_command_line (const char *const argv[], std::string &command_line);

#endif /* _CM_WIN_COMMAND_LINE_H_ */
