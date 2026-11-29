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
 * cm_cmd.cpp -
 */

#include <stdio.h>

#if defined(WINDOWS)
#include <io.h>
#include <direct.h>
#include <process.h>
#else
#include <unistd.h>
#include <dirent.h>
#endif

#include "cm_config.h"
#include "cm_cmd_task.h"
#include "cm_cmd_util.h"

static void _print_help (void);

#if _MSC_VER >= 1900
extern "C" {
  FILE __iob_func[3] = { *stdin, *stdout, *stderr };
}
#endif

int
main (int argc, char *argv[])
{
  int retval = 0;

  if (argc < 2)
    {
      retval = 0;
      goto print_help_msg;
    }

  sys_config_init ();
  if (uReadEnvVariables (argv[0]) < 0)
    {
      return -1;
    }

  retval = run_task (argv[1], (argc - 1), (const char **) (&argv[1]));

  if (retval == E_CMD_NOT_EXIST)
    {
      retval = -1;
      goto print_help_msg;
    }

  return 0;

print_help_msg:
  _print_help ();
  return retval;
}

static void
_print_help (void)
{
  const char *title_pattern =
	  "cmserver utility, version R%s\nusage: %s <utility-name> [args]\n";
  printf (title_pattern, CM_ADMIN_VERSION, CM_ADMIN_NAME);
  print_cmd ();

  return;
}
