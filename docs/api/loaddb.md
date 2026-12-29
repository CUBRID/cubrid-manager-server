# loaddb

The loaddb interface will load a database from files.

Permissions required to run this task: one of DBC, DBO

## Request JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| token | token returned by login |
| dbname | a name of the database |
| dbuser | database user to load as (optional). Without it, the DB login saved in this session by `dbmtuserlogin` is used |
| dbpasswd | password of `dbuser` (optional) |
| checkoption | check syntax for data file or not |
| period | insertion COUNT for periodic commit |
| user | load databases user name |
| estimated | estimated NUMBER of instances; default:none |
| oiduse | use OID |
| nolog | don’t create log |
| schema | schema file path |
| object | object file path |
| index | index file path |
| errorcontrolfile | FILE to control error(s) during loading |
| ignoreclassfile | input file of class names that skip load |
| no-user-specified-name | Find classes, serials, and triggers by their object names without their owner names |
| schema-file-list | name of schema-file-list, list of schema file names to be used in loaddb |
| delete_orignal_files | delete original file after a successful load |
| statisticsuse | y or n, update the statistics after the load |
| trigger | the full path of the trigger file to be loaded |
| async | default "no", if "yes" run the task in asynchronous mode |

* `_DBID`/`_DBPASSWD`: older clients send the DB login under these internal names. For compatibility CMS still takes them as `dbuser`/`dbpasswd` (a `dbuser`/`dbpasswd` in the same request wins). This will be removed in the next release; send `dbuser`/`dbpasswd`.
* The status of a task running in asynchronous mode can be checked using the 'gettaskstatus' api
* A task running in asynchronous mode can be cancelled with [canceltask](canceltask.md): the rows committed before the cancel stay, and the input files are kept, even with `"delete_orignal_files":"y"`. See [What Is Left After a Cancel](canceltask.md#what-is-left-after-a-cancel)
* `schema`, `object`, `index`, `errorcontrolfile`, `ignoreclassfile`, `schema-file-list` and every file the list names must be under `allowed_db_dirs` of `cm.conf` or under a directory registered for `dbname` in `databases.txt`; see [DB Utility Task Paths](README.md#db-utility-task-paths). They are checked before loaddb runs: if one is not allowed, loaddb does not run.
* With `delete_orignal_files: "y"`, the files are deleted only when loaddb succeeds (before, they were deleted even when it failed). Each file is checked again right before it is deleted; a file that no longer passes is kept, logged, and named in the response note (`loaded, but the original files are not deleted: …`) while the status stays `success`.
* Only one of these database tasks — addvoldb, backupdb, checkdb, compactdb, copydb, createdb, deletedb, loaddb, optimizedb, renamedb, restoredb, startdb, stopdb, unloaddb — can run against the same `dbname` at a time, whether or not `async` is used; a request is rejected immediately if another one of them is already running on that database

## Request Sample

```
{
  "task": "loaddb",
  "token": "cdfb4c5717170c5e34919b640249979f8375a218acf865b0b8100f0f25c069587926f07dd201b6aa",
  "dbname": "alatestdb",
  "checkoption": "both",
  "period": "none",
  "user": "dba",
  "estimated": "none",
  "oiduse": "yes",
  "nolog": "no",
  "schema": "$CUBRID_DATABASES/demodb/demodb_schema",
  "object": "$CUBRID_DATABASES/demodb/demodb_objects",
  "index": "none",
  "errorcontrolfile": "none",
  "ignoreclassfile": "none",
  "delete_orignal_files": "y",
  "async":"yes"
}
```

## Response Sample (async mode)
```
{
   "job-status" : "running",
   "note" : "none",
   "status" : "success",
   "uuid" : "1877908931382247367"
}
```

## Response Sample (rejected: database busy)
```
{
   "job-status" : "rejected",
   "note" : "database 'xyz' is busy with another task ('createdb')",
   "status" : "failure",
   "task" : "loaddb"
}
```

## Response JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| status | execution result, success or failed. |
| note | if failed, a brief description will be given here |
| line | a line of the output of the `cubrid loaddb` utility |

## Response Sample

```
{
   "__EXEC_TIME" : "3023 ms",
   "line" : [
      "",
      "Start schema loading.",
      "Total       48 statements executed.",
      "Schema loading from /home/cubrid/CUBRID-11.5.0.2441-6ba9522-Linux.x86_64/tmp/test_loaddb_schema finished.",
      "Statistics for Catalog classes have been updated.",
      "",
      "",
      "Start object loading.",
      "Total 19202 object(s) inserted, 0 object(s) failed."
   ],
   "note" : "none",
   "status" : "success",
   "task" : "loaddb"
}
```
