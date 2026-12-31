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
 * cm_ha_task_args.cpp - an ha_task request turned into the arguments of ha_task.sh (see cm_ha_task_args.h)
 */

#include "cm_ha_task_args.h"

#include <cmath>
#include <stdio.h>
#include <string.h>

using std::string;
using std::vector;

bool
ha_task_cms_key (const string &key)
{
  static const char *keys[] = { "action", "uuid", "offset", "login", "dba_passwords", "db_accounts", "task", "token" };
  if (!key.empty () && key[0] == '_')
    {
      return true;		/* the manager's own keys: a client's '_' keys are taken out before the task runs */
    }
  for (const char *k : keys)
    {
      if (key == k)
	{
	  return true;
	}
    }
  return false;
}

bool
ha_task_cms_arg (const string &arg)
{
  static const char *args[] = { "--job-dir", "--ssh-config", "--node-script-sha256", "--dba-passwords-fd5",
				"--db-accounts-fd5", "--cms-port", "--watch", "--cp-dir", "--interactive",
				"--input-file", "--interface-version", "--help", "--node", "--ssh-prepare", "--ssh-classify"
			      };
  for (const char *a : args)
    {
      if (arg == a)
	{
	  return true;
	}
    }
  return false;
}

bool
ha_task_script_action (const string &action)
{
  static const char *actions[] = { "check_server", "check_node", "check_options", "plan", "run", "rollback", "cleanup" };
  for (const char *a : actions)
    {
      if (action == a)
	{
	  return true;
	}
    }
  return false;
}

vector<string>
ha_task_job_argv (const string &action, const string &job_dir, const string &ssh_config, const string &cp_dir,
		  const string &node_script_sha256, const string &cms_port, const vector<string> &fd5_flags,
		  const vector<string> &request_args)
{
  vector<string> argv = { "/dev/fd/4", "--watch" };
  if (!ssh_config.empty ())
    {
      argv.insert (argv.end (), { "--ssh-config", ssh_config, "--cp-dir", cp_dir });
    }
  argv.insert (argv.end (), { "--", action, "--job-dir", job_dir });
  if (!ssh_config.empty ())
    {
      argv.insert (argv.end (), { "--ssh-config", ssh_config });
    }
  argv.insert (argv.end (), { "--node-script-sha256", node_script_sha256, "--cms-port", cms_port });
  argv.insert (argv.end (), fd5_flags.begin (), fd5_flags.end ());
  argv.insert (argv.end (), request_args.begin (), request_args.end ());
  return argv;
}

namespace
{
  bool key_shape (const string &key)
  {
    if (key.empty () || key[0] < 'a' || key[0] > 'z')
      {
	return false;
      }
    for (char c : key)
      {
	if (! ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
	  {
	    return false;
	  }
      }
    return true;
  }

  /* a string or an integer (16.0 is 16) as one argument: not empty, no control character (a job's arguments are kept one
     per line), not starting with '-' (it would read as an argument of its own, a negative number too) */
  bool arg_value (const Json::Value &v, string *out, string *why)
  {
    char buf[64];
    switch (v.type ())
      {
      case Json::stringValue:
	*out = v.asString ();
	break;
      case Json::intValue:
	snprintf (buf, sizeof (buf), "%d", v.asInt ());
	*out = buf;
	break;
      case Json::uintValue:
	snprintf (buf, sizeof (buf), "%u", v.asUInt ());
	*out = buf;
	break;
      case Json::realValue:
      {
	double d = v.asDouble ();
	if (!std::isfinite (d) || d != std::floor (d) || std::fabs (d) >= 1e15)
	  {
	    *why = "is not an integer";
	    return false;
	  }
	snprintf (buf, sizeof (buf), "%.0f", d);
	*out = buf;
	break;
      }
      default:
	*why = "has to be a string, an integer, an array of those, true or false";
	return false;
      }
    if (out->empty ())
      {
	*why = "is empty";
	return false;
      }
    for (char c : *out)
      {
	if ((unsigned char) c < 0x20)
	  {
	    *why = "has a control character";
	    return false;
	  }
      }
    if ((*out)[0] == '-')
      {
	*why = "starts with '-'";
	return false;
      }
    return true;
  }
}

bool
ha_task_request_args (const Json::Value &request, vector<string> *args, string *bad)
{
  /* by type: this jsoncpp takes null for an empty array or object (isArray, isObject) */
  if (request.type () != Json::objectValue)
    {
      *bad = "the request is not an object";
      return false;
    }
  vector<string> out;
  Json::Value::Members keys = request.getMemberNames ();
  for (const string &key : keys)
    {
      if (ha_task_cms_key (key))
	{
	  continue;
	}
      if (!key_shape (key))
	{
	  *bad = key + " (a key is lower case letters, digits and '_', starting with a letter)";
	  return false;
	}
      string arg = "--" + key;
      for (char &c : arg)
	{
	  c = c == '_' ? '-' : c;
	}
      if (ha_task_cms_arg (arg))
	{
	  *bad = key + " (given by the manager only)";
	  return false;
	}
      const Json::Value &v = request[key];
      string value, why;
      if (v.type () == Json::booleanValue)
	{
	  if (v.asBool ())
	    {
	      out.push_back (arg);
	    }
	  continue;
	}
      if (v.type () == Json::arrayValue)
	{
	  for (Json::UInt i = 0; i < v.size (); i++)
	    {
	      if (!arg_value (v[i], &value, &why))
		{
		  *bad = key + "[" + std::to_string ((unsigned long) i) + "] (" + why + ")";
		  return false;
		}
	      out.push_back (arg);
	      out.push_back (value);
	    }
	  continue;
	}
      if (!arg_value (v, &value, &why))
	{
	  *bad = key + " (" + why + ")";
	  return false;
	}
      out.push_back (arg);
      out.push_back (value);
    }
  args->insert (args->end (), out.begin (), out.end ());
  return true;
}
