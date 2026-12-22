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
 * cm_arg_limit.cpp - see cm_arg_limit.h
 */

#include <stdio.h>

#include "cm_arg_limit.h"

/*
 * check_request_value_length () - whether a request value is at most
 *   max_len bytes long, without the terminating NUL.
 *
 *   return: ARG_LIMIT_OK, ARG_LIMIT_MISSING when value is NULL, or
 *           ARG_LIMIT_TOO_LONG
 *   value (in): the request value
 *   max_len (in): the longest value allowed, one of ARG_LIMIT_*_LEN
 *
 *   Reads at most max_len + 1 bytes of value, so that a very long value is
 *   not read to its end. A task that allows the value to be left out checks
 *   for NULL itself before this.
 */
ARG_LIMIT_RESULT
check_request_value_length (const char *value, size_t max_len)
{
  size_t len;

  if (value == NULL)
    {
      return ARG_LIMIT_MISSING;
    }

  for (len = 0; len <= max_len; len++)
    {
      if (value[len] == '\0')
	{
	  return ARG_LIMIT_OK;
	}
    }

  return ARG_LIMIT_TOO_LONG;
}

/*
 * check_request_item_count () - whether a list of a request has at most
 *   max_count items.
 *
 *   return: ARG_LIMIT_OK or ARG_LIMIT_TOO_MANY
 *   count (in): the number of items of the list
 *   max_count (in): the most items allowed, one of ARG_LIMIT_* of a list
 *
 *   A list may be empty here; a task that needs at least one item checks
 *   that itself.
 */
ARG_LIMIT_RESULT
check_request_item_count (size_t count, size_t max_count)
{
  if (count > max_count)
    {
      return ARG_LIMIT_TOO_MANY;
    }

  return ARG_LIMIT_OK;
}

/*
 * check_command_line_length () - whether a command line built for
 *   CreateProcess () fits its lpCommandLine.
 *
 *   return: ARG_LIMIT_OK or ARG_LIMIT_TOO_LONG
 *   length (in): the length of the command line in characters, without the
 *                terminating NUL
 *
 *   CreateProcess () refuses a command line of more than 32,767 characters
 *   counting the NUL, so the longest one is ARG_LIMIT_WIN_COMMAND_LINE_LEN.
 *   The check itself has no Windows dependency, so it is built everywhere.
 */
ARG_LIMIT_RESULT
check_command_line_length (size_t length)
{
  if (length > ARG_LIMIT_WIN_COMMAND_LINE_LEN)
    {
      return ARG_LIMIT_TOO_LONG;
    }

  return ARG_LIMIT_OK;
}

/*
 * format_arg_limit_error () - write the error message of a failed check
 *   into buf, for the diag_error of a task (ERR_WITH_MSG).
 *
 *   return: none
 *   result (in): what a check returned
 *   name (in): the name of the request value or list, as the request has it
 *   limit (in): the limit the check was given
 *   buf (out): the message, always NUL-terminated when buf_size > 0
 *   buf_size (in): the size of buf
 *
 *   ARG_LIMIT_OK leaves buf empty. The message holds the name and the limit
 *   but never the value, which can be a password.
 */
void
format_arg_limit_error (ARG_LIMIT_RESULT result, const char *name, size_t limit, char *buf, size_t buf_size)
{
  if (buf == NULL || buf_size == 0)
    {
      return;
    }

  if (name == NULL)
    {
      name = "";
    }

  switch (result)
    {
    case ARG_LIMIT_MISSING:
      snprintf (buf, buf_size, "%s is missing.", name);
      break;
    case ARG_LIMIT_TOO_LONG:
      snprintf (buf, buf_size, "%s is longer than %lu bytes.", name, (unsigned long) limit);
      break;
    case ARG_LIMIT_TOO_MANY:
      snprintf (buf, buf_size, "%s has more than %lu items.", name, (unsigned long) limit);
      break;
    case ARG_LIMIT_OK:
    default:
      buf[0] = '\0';
      break;
    }
}
