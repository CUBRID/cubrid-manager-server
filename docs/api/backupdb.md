# backupdb

The backupdb interface will create a database backup file.

Permissions required to run this task: one of DBC, DBO

## Request JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| token | token returned by login |
| dbname | database name |
| level | backup level, 0, 1 or 2 |
| volname | the name of the backup volume |
| backupdir | the directory the backup volume is created in |
| removelog | y or n, remove the archive logs after the backup |
| check | y or n, check the consistency of the database before the backup |
| mt | the number of the threads used by the backup, 0 means the number of the cores |
| zip | y or n, compress the backup volume |
| async | default "no", if "yes" run the task in asynchronous mode |

* The status of a task running in asynchronous mode can be checked using the 'gettaskstatus' api
* A task running in asynchronous mode can be cancelled with [canceltask](canceltask.md): the database is not changed, and the incomplete backup volumes are left. See [What Is Left After a Cancel](canceltask.md#what-is-left-after-a-cancel)
* Only one of these database tasks — addvoldb, backupdb, checkdb, compactdb, copydb, createdb, deletedb, loaddb, optimizedb, renamedb, restoredb, startdb, stopdb, unloaddb — can run against the same `dbname` at a time, whether or not `async` is used; a request is rejected immediately if another one of them is already running on that database

## Request Sample

```
{
  "task": "backupdb",
  "token": "cdfb4c5717170c5e237a227a2ceeccc6ae9e10c16754fb85371c0d74fa0d9d577926f07dd201b6aa",
  "dbname": "alatestdb",
  "level": "0",
  "backupdir": "$CUBRID_DATABASES/alatestdb/backup",
  "volname": "alatestdb_backup_lv0",
  "removelog": "n",
  "check": "y",
  "mt": "0",
  "zip": "y",
  "async":"yes"
}
```
## additional information about *backupdir* and *volume*
* The final backup directory is determined by the **backupdir** and **volname** parameters. <br>
  - If the value of backupdir is **/tmp/backupdir** and the value of volname is **lv0**,
  - the final database backup directory becomes **/tmp/backupdir/lv0**.
* If **volname is omitted**, backupdir is used as the database backup directory.
* The final backup directory name must be used as the **pathname** for the restoredb API.
* *volname* can be omitted, but *backupdir* cannot.
* The final backup directory must be under `allowed_db_dirs` of `cm.conf` or under a directory registered for `dbname` in `databases.txt`; see [DB Utility Task Paths](README.md#db-utility-task-paths).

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
   "task" : "backupdb"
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
   "task" : "backupdb"
}
```
