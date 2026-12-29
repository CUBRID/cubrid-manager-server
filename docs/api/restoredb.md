# restoredb

The restoredb interface will restore a database from backup.

Permissions required to run this task: one of DBC, DBO

## Request JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| token | token returned by login |
| dbname | a name of the database |
| date | restore the database up to its condition at given DATE, DATE is given as follows: dd-mm-yyyy:hh:mm:ss. none is backup time. |
| level | LEVEL of backup to be restored |
| partial | perform partial recovery if any log archive is absent |
| pathname | PATH is a directory of backup volumes to be restored |
| recoverypath | restore the database and log volumes to the path specified in the database location file |
| async | default "no", if "yes" run the task in asynchronous mode |

* The status of a task running in asynchronous mode can be checked using the 'gettaskstatus' api
* A task running in asynchronous mode can be cancelled with [canceltask](canceltask.md): the volumes are only partly restored, so the database must be restored again before it is used. See [What Is Left After a Cancel](canceltask.md#what-is-left-after-a-cancel)
* `pathname` must be under `allowed_db_dirs` of `cm.conf` or under a directory registered for `dbname` in `databases.txt`. `recoverypath` is a new location of the database and must be under `allowed_db_dirs`. See [DB Utility Task Paths](README.md#db-utility-task-paths).
* Only one of these database tasks — addvoldb, backupdb, checkdb, compactdb, copydb, createdb, deletedb, loaddb, optimizedb, renamedb, restoredb, startdb, stopdb, unloaddb — can run against the same `dbname` at a time, whether or not `async` is used; a request is rejected immediately if another one of them is already running on that database

## Request Sample

```
{
  "task": "restoredb",
  "token": "cdfb4c5717170c5e237a227a2ceeccc6ae9e10c16754fb85371c0d74fa0d9d577926f07dd201b6aa",
  "dbname": "alatestdb",
  "date": "none",
  "level": "0",
  "partial": "y",
  "pathname": "$CUBRID_DATABASES/alatestdb/backup/alatestdb_backup_lv0",
  "recoverypath": "$CUBRID_DATABASES/alatestdb",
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
   "task" : "restoredb"
}
```

## Response JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| status | execution result, success or failed. |
| note | if failed, a brief description will be given here |

## Response Sample

```
{
   "__EXEC_TIME" : "12 ms",
   "note" : "none",
   "status" : "success",
   "task" : "restoredb"
}
```
