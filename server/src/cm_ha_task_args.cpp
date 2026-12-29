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
				"--interface-version", "--help", "--node"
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

  /* a string or a number as one argument; false for anything else */
  bool one_value (const Json::Value &v, string *out, string *why)
  {
    char buf[64];
    switch (v.type ())
      {
      case Json::stringValue:
	*out = v.asString ();
	if (out->find ('\n') != string::npos || out->find ('\r') != string::npos)
	  {
	    *why = "has a line break";
	    return false;
	  }
	return true;
      case Json::intValue:
	snprintf (buf, sizeof (buf), "%d", v.asInt ());
	*out = buf;
	return true;
      case Json::uintValue:
	snprintf (buf, sizeof (buf), "%u", v.asUInt ());
	*out = buf;
	return true;
      case Json::realValue:
      {
	double d = v.asDouble ();
	if (!std::isfinite (d))
	  {
	    *why = "is not a finite number";
	    return false;
	  }
	/* 16.0 is 16, as the screen meant it */
	if (d == std::floor (d) && std::fabs (d) < 1e15)
	  {
	    snprintf (buf, sizeof (buf), "%.0f", d);
	  }
	else
	  {
	    snprintf (buf, sizeof (buf), "%.17g", d);
	  }
	*out = buf;
	return true;
      }
      default:
	*why = "has to be a string, a number, an array of those, true or false";
	return false;
      }
  }

  /* one_value, and not starting with '-': a value never reads as an argument of its own */
  bool arg_value (const Json::Value &v, string *out, string *why)
  {
    if (!one_value (v, out, why))
      {
	return false;
      }
    if (!out->empty () && (*out)[0] == '-')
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
