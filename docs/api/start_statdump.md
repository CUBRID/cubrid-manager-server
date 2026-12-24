# start_statdump

Activate *background* statdump process to accumulate values per seconds, to stop it use [stop_statdump](stop_statdump.md)

Permissions required to run this task: one of DBC, DBO, MON

## Request JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| token | token returned by login |
| dbname | database name to activate statdump|
| dbuser | database username |
| dbpasswd | password of dbuser |
| interval | interval as seconds for dumping statistics periodically. Digits only, up to 9 digits (e.g. "5"); any other value, such as " 5", fails with "invalid interval" |
| async | default "no", if "yes" run the task in asynchronous mode |

* The status of a task running in asynchronous mode can be checked using the 'gettaskstatus' api

## Request Sample

```json
{
  "task":"start_statdump",
  "token": "cdfb4c5717170c5e9c6856b4d1c61ee8132bcc7d82bd609066ed9ece2554c47f7926f07dd201b6aa",
  "dbname": "demodb",
  "dbuser":"dba",
  "dbpasswd":"",
  "interval":"5",
  "async":"yes"
}
```

## Response JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| status | execution result, success or failure |
| pid | process id of statdump if succeed |
| dbname | database name of statdump without "@host" if succeed |
| interval | interval of statdump as seconds if succeed. If statdump was already running, the interval it is running with, which may differ from the requested one |
| launch | "new" if statdump was started by this request, "existing" if statdump was already running |
| note | database name if statdump was started by this request, "already running" if statdump was already running. If failed, a brief description will be given here |

* If statdump of the database is already running, the request succeeds without starting another one, and "launch" is "existing".
* The request fails with "statdump is starting" or "statdump is stopping" while another start_statdump or stop_statdump of the database is in progress.

## Response Sample

```
{
  "__EXEC_TIME" : "0 ms",
  "dbname" : "demodb",
  "interval" : "5",
  "launch" : "new",
  "note" : "demodb",
  "pid" : "24989",
  "status" : "success",
  "task" : "start_statdump"
}
```

## Response Sample (statdump already running)

```
{
  "__EXEC_TIME" : "0 ms",
  "dbname" : "demodb",
  "interval" : "5",
  "launch" : "existing",
  "note" : "already running",
  "pid" : "24989",
  "status" : "success",
  "task" : "start_statdump"
}
```

## Response Sample (async mode)
```
{
   "job-status" : "running",
   "note" : "none",
   "status" : "success",
   "task" : "start_statdump",
   "uuid" : "1877908931382247367"
}
```
