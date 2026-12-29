# copydb

Copy database.

Permissions required to run this task: DBC

## Request JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| token | token returned by login |
| srcdbname | source database |
| destdbname | destination database |
| exvolpath | extend volume path |
| logpath | log volume path |
| overwrite | on-off indicating whether to replace existing database |
| move | on-off indicating whether to remove existing database |
| advanced | on-off indicating whether to offer local control files |
| destdbpath | the directory the database volumes of the new database are created in |
| async | default "no", if "yes" run the task in asynchronous mode |

* The status of a task running in asynchronous mode can be checked using the 'gettaskstatus' api
* A task running in asynchronous mode can be cancelled with [canceltask](canceltask.md): the source database is kept, even with `"move":"y"`, and the incomplete files of the new database are left. Once the copy has ended and the source database is being deleted, the job cannot be cancelled. See [What Is Left After a Cancel](canceltask.md#what-is-left-after-a-cancel)
* After the database is copied, `cubrid.conf` of the database directory of `srcdbname` is copied to that of `destdbname`, under the rules of [File Access](README.md#file-access): a `cubrid.conf` already there that is executable is not overwritten (copydb still succeeds, and the refusal is written to the error log of CMS), and a new copy has no execute bit.
* The copy is a new database, so `logpath`, `destdbpath` and `exvolpath` (without `advanced`) and each target path of `volume` (with `advanced`) must be under `allowed_db_dirs` of `cm.conf`; the directories of `srcdbname` do not count. See [DB Utility Task Paths](README.md#db-utility-task-paths).
* Only one of these database tasks — addvoldb, backupdb, checkdb, compactdb, copydb, createdb, deletedb, loaddb, optimizedb, renamedb, restoredb, startdb, stopdb, unloaddb — can run against the same database at a time (for copydb, both `srcdbname` and `destdbname` are locked), whether or not `async` is used; a request is rejected immediately if another one of them is already running on that database

## Request Sample

```
{
  "task":"copydb",
  "token":"cdfb4c5717170c5edfc2912f2940ab35013dd1336cf7d77e4cfaae281cffa1417926f07dd201b6aa",
  "srcdbname":"alatestdb",
  "destdbname":"destinationdb",
  "destdbpath":"$CUBRID_DATABASES/destinationdb",
  "exvolpath":"$CUBRID_DATABASES/destinationdb",
  "logpath":"$CUBRID_DATABASES/destinationdb",
  "overwrite":"y",
  "move":"n",
  "advanced":"off",
  "async":"yes"
}
```

## Response JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| status | execution result, success or failed. |
| note | if failed, a brief description will be given here; on a successful copy, may instead carry a warning that a manual check is recommended (see below) |

* Copying the database itself (and removing the source database, if `move` is `"y"`) is what `status` reflects. Afterward, CMS also does best-effort bookkeeping: adding the new database's entry to its own user-authorization file (`cmdb.pass`), and, if `move` was requested, removing the source database's entry from it. If that bookkeeping fails - normally because a short internal lock could not be acquired in time, or an internal update error - the copy (and delete, if `move` was requested) is **not** rolled back; `status` still reports `"success"`, and `note` instead explains that `cmdb.pass` may need to be corrected manually before the new (and, for `move`, the old) database is manageable through CMS. This applies whether the task is run synchronously or with `async:"yes"`.
* If `move` is `"y"` and the copy succeeded but the source database could not be deleted, `status` is `"failure"` and `note` says so. The new database is complete and is added to `cmdb.pass`; the source database keeps its entry there, so it can be deleted again with [deletedb](deletedb.md).

## Response Sample

```
{
   "__EXEC_TIME" : "33 ms",
   "note" : "none",
   "status" : "success",
   "task" : "copydb"
}
```

## Response Sample (success, manual check recommended)
```
{
   "__EXEC_TIME" : "40 ms",
   "note" : "WARNING: database 'alatestdb' was copied to 'destinationdb', but cmdb.pass could not be updated with the new database's dbinfo (lock timeout, read failure, or an internal update error); the copy itself succeeded, but 'destinationdb' may not be manageable through CMS until cmdb.pass is corrected manually",
   "status" : "success",
   "task" : "copydb"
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
   "task" : "copydb"
}
```
