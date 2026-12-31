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
 * test_ha_task_args.cpp - unit tests of server/src/cm_ha_task_args.cpp, the one rule that turns an ha_task request
 *   into the arguments of ha_task.sh (CBRD-28879).
 *
 *   Build and run with run_unit_tests.sh in this directory; it needs no CUBRID build (jsoncpp is built from
 *   server/external/jsoncpp/src).
 */

#include <stdio.h>

#include <string>
#include <vector>

#include "cm_ha_task_args.h"

static int failures = 0;
static int checks = 0;

static Json::Value
parse (const char *text)
{
  Json::Value v;
  Json::Reader r;
  if (!r.parse (text, v))
    {
      printf ("FAIL: the test input does not parse: %s\n", text);
      failures++;
    }
  return v;
}

static std::string
joined (const std::vector<std::string> &v)
{
  std::string s;
  for (const std::string &a : v)
    {
      s += (s.empty () ? "" : " ") + ("[" + a + "]");
    }
  return s;
}

/* the request gives exactly `want` (arguments in brackets, one space between them) */
static void
expect_args (const char *request, const char *want)
{
  std::vector<std::string> args;
  std::string bad;
  checks++;
  bool ok = ha_task_request_args (parse (request), &args, &bad);
  if (!ok || joined (args) != want)
    {
      printf ("FAIL: %s\n  want %s\n  got  %s%s%s\n", request, want, joined (args).c_str (), ok ? "" : " refused: ",
	      bad.c_str ());
      failures++;
    }
}

/* the request is refused, with `key` at the start of the reason, and nothing is appended */
static void
expect_refused (const char *request, const char *key)
{
  std::vector<std::string> args = { "--before" };
  std::string bad;
  checks++;
  bool ok = ha_task_request_args (parse (request), &args, &bad);
  if (ok || bad.compare (0, std::string (key).size (), key) != 0 || args.size () != 1)
    {
      printf ("FAIL: %s\n  want refused at %s\n  got  %s, reason \"%s\", args %s\n", request, key, ok ? "taken" : "refused",
	      bad.c_str (), joined (args).c_str ());
      failures++;
    }
}

static void
expect (bool cond, const char *what)
{
  checks++;
  if (!cond)
    {
      printf ("FAIL: %s\n", what);
      failures++;
    }
}

int
main ()
{
  /* the rule: keys in order, '_' to '-', a value after its argument */
  expect_args ("{}", "");
  expect_args ("{\"master_host\": \"h1\"}", "[--master-host] [h1]");
  expect_args ("{\"repl_verify_sec\": 60}", "[--repl-verify-sec] [60]");
  expect_args ("{\"repl_verify_sec\": \"60\"}", "[--repl-verify-sec] [60]");
  expect_args ("{\"transfer_limit_mb\": 0}", "[--transfer-limit-mb] [0]");
  expect_args ("{\"transfer_limit_mb\": 16.0}", "[--transfer-limit-mb] [16]");
  expect_refused ("{\"transfer_limit_mb\": 1.5}", "transfer_limit_mb");
  expect_refused ("{\"transfer_limit_mb\": 1e300}", "transfer_limit_mb");
  expect_refused ("{\"db\": [\"a\", 2.5]}", "db[1]");
  expect_args ("{\"ha_port_id\": 4294967295}", "[--ha-port-id] [4294967295]");
  expect_args ("{\"db\": [\"demodb\", \"testdb\"]}", "[--db] [demodb] [--db] [testdb]");
  expect_args ("{\"db\": []}", "");
  expect_args ("{\"db\": [\"a\", 2]}", "[--db] [a] [--db] [2]");
  expect_args ("{\"new\": [\"slave:h2:22:cubrid\"], \"node_ip\": [\"h2=192.168.3.81\"]}",
	       "[--new] [slave:h2:22:cubrid] [--node-ip] [h2=192.168.3.81]");
  expect_args ("{\"no_start_ha\": true}", "[--no-start-ha]");
  expect_args ("{\"no_start_ha\": false}", "");
  expect_args ("{\"confirm_full_restart\": true, \"auto_rollback\": false, \"db\": [\"d1\"]}",
	       "[--confirm-full-restart] [--db] [d1]");
  expect_args ("{\"b_key\": \"2\", \"a_key\": \"1\"}", "[--a-key] [1] [--b-key] [2]");
  /* a value is passed as it is: the script checks it (spaces, any other character) */
  expect_args ("{\"backup_path\": \"/a b\"}", "[--backup-path] [/a b]");
  expect_args ("{\"master_host\": \"h;rm -rf /\"}", "[--master-host] [h;rm -rf /]");
  /* a key the script does not know becomes an argument too: the script refuses it (the manager knows no names) */
  expect_args ("{\"job\": \"add_nodes\"}", "[--job] [add_nodes]");
  expect_args ("{\"x9\": \"1\"}", "[--x9] [1]");

  /* the keys the manager reads itself are not arguments, whatever they hold */
  expect_args ("{\"action\": \"plan\", \"uuid\": \"abc\", \"offset\": 0, \"task\": \"ha_task\", \"token\": \"t\"}", "");
  expect_args ("{\"login\": [{\"host\": \"h2\", \"os_password\": \"pw\"}], \"master_host\": \"h1\"}",
	       "[--master-host] [h1]");
  expect_args ("{\"dba_passwords\": [{\"db\": \"d\", \"password\": \"p\"}], \"db_accounts\": [{\"db\": \"d\"}]}", "");
  /* the manager's own '_' keys (any of them, with any value: they come before the shape of a key is checked) */
  expect_args ("{\"_ID\": \"admin\", \"_IP\": \"1.2.3.4\", \"_PORT\": 1, \"_TOKEN\": \"t\", \"_CLIENTIP\": \"x\","
	       " \"_CLIENTPORT\": 5, \"_STAMP\": 1, \"_PROGNAME\": \"x\", \"_TASK\": \"ha_task\", \"_X\": {\"a\": null},"
	       " \"master_host\": \"h1\"}", "[--master-host] [h1]");
  expect (ha_task_cms_key ("login") && ha_task_cms_key ("_TASK") && !ha_task_cms_key ("db") && !ha_task_cms_key ("logins"),
	  "ha_task_cms_key: login, _TASK yes; db, logins no");

  /* objects and null: refused (only login takes objects); this jsoncpp takes null for an empty array, which must not
     pass as one */
  expect_refused ("{\"new\": {\"host\": \"h2\"}}", "new");
  expect_refused ("{\"master_host\": null}", "master_host");
  expect_refused ("{\"new\": [{\"host\": \"h2\"}]}", "new[0]");
  expect_refused ("{\"db\": [\"a\", [\"b\"]]}", "db[1]");
  expect_refused ("{\"db\": [\"a\", null]}", "db[1]");
  expect_refused ("{\"db\": [true]}", "db[0]");
  expect_refused ("{\"db\": [false]}", "db[0]");
  expect_refused ("{\"a_key\": \"1\", \"z_key\": {}}", "z_key");

  /* the shape of a key */
  expect_refused ("{\"Master_host\": \"h1\"}", "Master_host");
  expect_refused ("{\"MASTER_HOST\": \"h1\"}", "MASTER_HOST");
  expect_refused ("{\"master-host\": \"h1\"}", "master-host");
  expect_refused ("{\"1db\": \"x\"}", "1db");
  expect_refused ("{\"\": \"x\"}", "");
  expect_refused ("{\"db name\": \"x\"}", "db name");
  expect_refused ("{\"db\\u00e9\": \"x\"}", "db");

  /* the arguments only the manager passes */
  const char *cms_only[] = { "job_dir", "ssh_config", "node_script_sha256", "dba_passwords_fd5", "db_accounts_fd5", "cms_port",
			     "watch", "cp_dir", "interactive", "input_file", "interface_version", "help", "node", "ssh_prepare", "ssh_classify"
			   };
  for (const char *k : cms_only)
    {
      std::string req = std::string ("{\"") + k + "\": \"x\"}";
      expect_refused (req.c_str (), k);
      req = std::string ("{\"") + k + "\": true}";
      expect_refused (req.c_str (), k);
      req = std::string ("{\"") + k + "\": false}";
      expect_refused (req.c_str (), k);
    }
  expect (ha_task_cms_arg ("--job-dir") && ha_task_cms_arg ("--node") && !ha_task_cms_arg ("--new") && !ha_task_cms_arg ("--nodes"),
	  "ha_task_cms_arg: --job-dir, --node yes; --new, --nodes no");
  expect_args ("{\"node_ip\": [\"h=1.2.3.4\"], \"nodes\": \"x\"}", "[--node-ip] [h=1.2.3.4] [--nodes] [x]");

  /* a value starting with '-' would read as an argument of its own */
  expect_refused ("{\"master_host\": \"--job-dir\"}", "master_host");
  expect_refused ("{\"master_host\": \"-h\"}", "master_host");
  expect_refused ("{\"db\": [\"a\", \"--cms-port\"]}", "db[1]");
  expect_refused ("{\"transfer_limit_mb\": -3}", "transfer_limit_mb");
  expect_refused ("{\"transfer_limit_mb\": -1.5}", "transfer_limit_mb");
  expect_args ("{\"master_host\": \"h-1\", \"hosts_entry\": [\"a-b=1.2.3.4\"]}", "[--hosts-entry] [a-b=1.2.3.4] [--master-host] [h-1]");

  /* an empty value or a control character would spoil the job's arguments, kept one per line */
  expect_refused ("{\"backup_path\": \"\"}", "backup_path");
  expect_refused ("{\"db\": [\"a\", \"\"]}", "db[1]");
  expect_refused ("{\"master_host\": \"h1\\n--cms-port\"}", "master_host");
  expect_refused ("{\"db\": [\"a\", \"b\\rc\"]}", "db[1]");
  expect_refused ("{\"db\": [\"a\\tb\"]}", "db[0]");
  expect_refused ("{\"db\": [\"a\\u0001b\"]}", "db[0]");

  /* a request that is not an object */
  expect_refused ("[\"a\"]", "the request");
  expect_refused ("null", "the request");

  /* appended after what is there (the manager's own arguments come first) */
  {
    std::vector<std::string> args = { "plan", "--job-dir", "/j" };
    std::string bad;
    checks++;
    if (!ha_task_request_args (parse ("{\"db\": [\"d\"]}"), &args, &bad) || joined (args) != "[plan] [--job-dir] [/j] [--db] [d]")
      {
	printf ("FAIL: appended after the manager's arguments: %s\n", joined (args).c_str ());
	failures++;
      }
  }

  /* the actions the script runs, nothing else as its first argument */
  expect (ha_task_script_action ("check_server") && ha_task_script_action ("check_node") && ha_task_script_action ("check_options")
	  && ha_task_script_action ("plan") && ha_task_script_action ("run") && ha_task_script_action ("rollback")
	  && ha_task_script_action ("cleanup"), "ha_task_script_action: the seven actions");
  expect (!ha_task_script_action ("--node") && !ha_task_script_action ("--watch") && !ha_task_script_action ("status")
	  && !ha_task_script_action ("check_ssh") && !ha_task_script_action ("") && !ha_task_script_action ("Plan"),
	  "ha_task_script_action: not --node, --watch, status, check_ssh, empty, Plan");

  /* the command line: the watch, "--", the action, the manager's arguments, then the request's */
  {
    std::vector<std::string> req = { "--db", "d1", "--new", "slave:h2:22:cubrid" };
    std::vector<std::string> a = ha_task_job_argv ("plan", "/c/tmp/ha_add_nodes/u1", "/c/tmp/ha_add_nodes/u1/ssh_config.ab",
				 "/c/tmp/hs01234567", "f00d", "8001", { "--db-accounts-fd5" }, req);
    checks++;
    if (joined (a) != "[/dev/fd/4] [--watch] [--ssh-config] [/c/tmp/ha_add_nodes/u1/ssh_config.ab] [--cp-dir] [/c/tmp/hs01234567]"
	" [--] [plan] [--job-dir] [/c/tmp/ha_add_nodes/u1] [--ssh-config] [/c/tmp/ha_add_nodes/u1/ssh_config.ab]"
	" [--node-script-sha256] [f00d] [--cms-port] [8001] [--db-accounts-fd5] [--db] [d1] [--new] [slave:h2:22:cubrid]")
      {
	printf ("FAIL: the command line of a plan: %s\n", joined (a).c_str ());
	failures++;
      }
    /* without nodes to log in to: no --ssh-config, no --cp-dir */
    a = ha_task_job_argv ("check_server", "/j", "", "/c/tmp/hs01234567", "f00d", "8001", { }, { "--db", "d1" });
    checks++;
    if (joined (a) != "[/dev/fd/4] [--watch] [--] [check_server] [--job-dir] [/j] [--node-script-sha256] [f00d] [--cms-port] [8001]"
	" [--db] [d1]")
      {
	printf ("FAIL: the command line without logins: %s\n", joined (a).c_str ());
	failures++;
      }
    a = ha_task_job_argv ("run", "/j", "/j/c", "/h", "f00d", "8001", { "--dba-passwords-fd5", "--db-accounts-fd5" }, { });
    checks++;
    if (joined (a) != "[/dev/fd/4] [--watch] [--ssh-config] [/j/c] [--cp-dir] [/h] [--] [run] [--job-dir] [/j] [--ssh-config] [/j/c]"
	" [--node-script-sha256] [f00d] [--cms-port] [8001] [--dba-passwords-fd5] [--db-accounts-fd5]")
      {
	printf ("FAIL: the command line with both fd5 flags: %s\n", joined (a).c_str ());
	failures++;
      }
  }

  printf ("test_ha_task_args: %d checks, %d failures\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
