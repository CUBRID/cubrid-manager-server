# unloaddb

The unloaddb interface will unload a database server.

Permissions required to run this task: one of DBC, DBO

## Request JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| token | token returned by login |
| dbname | a name of the database |
| targetdir | PATH of output directory |
| usehash | whether use hash file, (yes/no), if yes, hashdir is valid. |
| hashdir | FILE for hash; default: generate by tmpnam() |
| target | unload schema/object or both |
| class | unload class list |
| classname | unload class name |
| ref | include referenced tables; |
| classonly | include specified class only |
| as-dba | extract the same schema file as the DBA |
| split-schema-files | split schema information by object |
| delimit | use '"' where an identifier begins and ends; default: don't use |
| estimate | estimated NUMBER of instances; default: auto computed |
| prefix | PREFIX for output files; default: the database name |
| cache | NUMBER of cached pages; default: 100 |
| lofile | lo file COUNT per a directory; default: 0 |
| dbuser | database user id |
| dbpasswd | the password of the database user |
| async | default "no", if "yes" run the task in asynchronous mode |

* The status of a task running in asynchronous mode can be checked using the 'gettaskstatus' api
* A task running in asynchronous mode can be cancelled with [canceltask](canceltask.md): the database is not changed, and the incomplete output files are left. See [What Is Left After a Cancel](canceltask.md#what-is-left-after-a-cancel)
* `targetdir` and `hashdir` must be under `allowed_db_dirs` of `cm.conf` or under a directory registered for `dbname` in `databases.txt`; see [DB Utility Task Paths](README.md#db-utility-task-paths). `targetdir: "+D"` stands for `files/` under `web_manager_path` of `cm.conf` (default `$CUBRID/share/webmanager`) and is checked the same way, so it is refused unless that directory is listed in `allowed_db_dirs`.
* `prefix` must be a file name without a directory part (no `/`, `\`, `.` or `..`): `prefix must be a file name without a directory`.
* Only one of these database tasks — addvoldb, backupdb, checkdb, compactdb, copydb, createdb, deletedb, loaddb, optimizedb, renamedb, restoredb, startdb, stopdb, unloaddb — can run against the same `dbname` at a time, whether or not `async` is used; a request is rejected immediately if another one of them is already running on that database

## Request Sample

```
{
  "task": "unloaddb",
  "token": "cdfb4c5717170c5e34919b640249979f8375a218acf865b0b8100f0f25c069587926f07dd201b6aa",
  "dbname": "demodb",
  "targetdir": "$CUBRID_DATABASES/demodb",
  "usehash": "no",
  "hashdir": "none",
  "target": "both",
  "class": [
    {
      "classname": "code"
    }
  ],
  "ref": "no",
  "classonly": "no",
  "delimit": "no",
  "estimate": "none",
  "prefix": "none",
  "cach": "none",
  "lofile": "none",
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
   "task" : "unloaddb"
}
```

## Response JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| status | execution result, success or failed. |
| note | if failed, a brief description will be given here |
| result | the files which have been created by the unload |

The same information is returned later by [unloadinfo](unloadinfo.md).

## Response Sample

```
{
   "__EXEC_TIME" : "99 ms",
   "note" : "none",
   "result" : [
      {
         "public.code" : "6 (100%/100%)"
      }
   ],
   "status" : "success",
   "task" : "unloaddb"
}
```
