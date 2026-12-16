# getallsysparam

Get configuration files.

Permissions required to run this task: none (any logged-in user)

* `confname` other than the listed names reads `$CUBRID/conf/<confname>`; a protected file such as `cm.pass` is refused (see [File Access](README.md#file-access)).

## Request JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| token | token returned by login |
| confname | cubridconf, cmconf, haconf, databases |

## Request Sample

```
{
  "task": "getallsysparam",
  "token": "cdfb4c5717170c5e237a227a2ceeccc6ae9e10c16754fb85371c0d74fa0d9d577926f07dd201b6aa",
  "confname": "cubridconf"
}
```

## Response JSON Syntax

| **Key** | **Description** |
| --- | --- |
| note | if failed, a brief description will be given here |
| status | execution result, success or failed. |
| task | task name |
| confname | name of the configuration file |
| conflist | list of configuration file data |

### conflist
conflist is composed of objects with following structure

| **Key** | **Description** |
| --- | --- |
| confdata | content of configuration file |

## Response Sample

```json
{
   "__EXEC_TIME" : "0 ms",
   "conflist" : [
      {
         "confdata" : [
            "# cm.conf ",
            "#     -- CUBRID database management tool server configuration file",
            "#",
            "#",
            "# When server starts, it looks for the environment variable ",
            "# 'CUBRID_MANAGER' and use it to locate this file. It is assumed that",
            "# 'CUBRID_MANAGER' is the root directory of all CUBRID Manager related files.",
            "#",
            "# Manager server section - a section for 'cubrid service' command",
            "# Common section - properties for CUBRID Manager Server",
            "# This section will be applied before starting manager server.",
            "[cm]",
            "#",
            "# Port number designation",
            "# A port for the connection between CUBRID Manager server and Client.",
            "# CUBRID Manager server uses the value cm_port. ",
            "# The default value is 8001. ",
            "#",
            "cm_port=8001",
            "",
            "#",
            "# CMS Process Monitoring interval setting",
            "#",
            "cm_process_monitor_interval=5",
            "",
            "#",
            "# Maximum number of sessions (logins) one CUBRID Manager user can hold at once.",
            "# An integer from 1 to 64, default 16; set 1 for one session per user.",
            "#",
            "#max_sessions_per_user=16",
            "",
            "###############################",
            "# diagnostics parameter",
            "###############################",
            "#",
            "# turn ON/OFF diag",
            "#",
            "#execute_diag=ON",
            "",
            "#",
            "# server long query time (sec)",
            "#",
            "server_long_query_time=10",
            "",
            "#",
            "# Auto jobs execution timeout (sec)",
            "# Default value: 43200 (12 hours)",
            "# Minimum value: 60",
            "auto_job_timeout=43200",
            "",
            "#",
            "# Define token active time (session timeout) in seconds, default value is 7200.",
            "# An integer from 1 to 2147483647; any other value is logged and 7200 is used.",
            "#",
            "#token_active_time=7200",
            "",
            "#",
            "# Compare the IP address of each request with the IP address its session",
            "# logged in from (off/log/enforce), default log.",
            "#   off     : do not compare.",
            "#   log     : on a mismatch, write a warning to the log and process the request.",
            "#   enforce : on a mismatch, write a warning to the log, reject the request as",
            "#             an invalid token and delete the session.",
            "# Set enforce only when each client has a fixed IP address and does not share",
            "# its token with other hosts: behind a proxy pool, or with clients that share",
            "# one token, valid requests come from different addresses.",
            "# Any other value is logged and log is used.",
            "#",
            "#session_ip_check=log",
            "",
            "#",
            "# SMTP server of the automatic mail report (automail) and of the sendmail",
            "# task (debug builds only), host[:port], no default.",
            "#   host : a host name or an IPv4 address; an IPv6 address in [] ([::1]:25).",
            "#   port : 1 to 65535, default 25.",
            "# automail and sendmail connect only to this server. When it is not set, they",
            "# fail without connecting; an invalid value is logged at startup and taken as",
            "# not set. It is read at startup: restart cub_manager to change it.",
            "# The SMTP session is not encrypted; use a relay on a network you trust.",
            "#",
            "#smtp_server=smtp.example.com:25",
            "",
            "#",
            "# support monitoring statistic (YES/NO), default NO",
            "# If you want to use the advanced monitoring feature on CUBRID Manager,",
            "# you should set this value to YES.",
            "#",
            "support_mon_statistic=NO",
            "",
            "#",
            "# max log file number: default 10",
            "# When the log files is more than max_log_files,",
            "# The oldest log will be removed.",
            "#",
            "max_log_files=10"
         ]
      }
   ],
   "confname" : "cmconf",
   "note" : "none",
   "status" : "success",
   "task" : "getallsysparam"
}
```