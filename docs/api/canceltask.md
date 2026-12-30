# canceltask

Cancel a task asynchronously running

Permissions required to run this task: none (only the user who started the job, or a user with ADMIN)

## Request JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| token | token returned by login |
| uuid | uuid from the asynchronous task response |

* `uuid` is an opaque decimal-digit string; send back exactly the string you received, as for [gettaskstatus](gettaskstatus.md)
* Only a job of one of these tasks that was started with `"async":"yes"` can be cancelled: [backupdb](backupdb.md), [copydb](copydb.md), [createdb](createdb.md), [loaddb](loaddb.md), [restoredb](restoredb.md), [unloaddb](unloaddb.md). A request without `"async":"yes"` that ran past `http_timeout` also gets a `uuid`, but it cannot be cancelled.
* The response does not wait for the job to end: `status` `success` means only that the cancel was accepted. Poll [gettaskstatus](gettaskstatus.md) with the same `uuid` until `job-status` is no longer `running`; the job then ends with `"error":"cancelled"`, or in rare cases with its normal result (success or its own error), if its utility ended by itself just before the cancel reached it. The work that follows the utility is then done as usual, for `copydb` with `"move":"y"` including the deletion of the source database.
* CMS ends the cubrid utility of the job and all processes it started: it sends SIGTERM first and SIGKILL to what is left after 10 seconds. On Windows the processes are terminated at once.
* A cancel accepted before the utility has started does not end the preparation of the task, but the utility is then not started and the job ends as cancelled. For `unloaddb` the preparation includes the password check of the database user, which can take long if the database is stopped.
* **CMS does not undo what the utility has done**: it does not delete files, repair volumes or change `databases.txt`. What is left depends on the task and on how far it was; see [What Is Left After a Cancel](#what-is-left-after-a-cancel).
* A job cannot be cancelled any more once its utility has ended and only the work that follows it is left, such as updating `cmdb.pass`, or for `copydb` with `"move":"y"` deleting the source database.
* An accepted cancel, a refused one and the result are written to the error log of CMS (`$CUBRID/log/manager/cub_manager.err`).

## Request Sample

```
{
  "task": "canceltask",
  "token": "cdfb4c5717170c5e237a227a2ceeccc6ae9e10c16754fb85371c0d74fa0d9d577926f07dd201b6aa",
  "uuid": "1885904949543985986"
}
```

## Response JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| status | `success` if the cancel was accepted, otherwise `failure` |
| note | "none", or why the cancel was refused |
| uuid | uuid given in the request; absent if `note` is `invalid uuid` or `uuid not found` |
| cancellable | only `no`, when the job is still running but cannot be cancelled |

A cancel is refused with one of these in `note`:

| **note** | **Description** |
| --- | --- |
| invalid uuid | `uuid` is missing or malformed, or the job was started by another user and the requester is not an administrator |
| uuid not found | no such job: it was never started, was dropped `async_job_ttl_sec` after it finished, or CMS was restarted since (see [Orphan Jobs After a CMS Restart](async_readme.md#orphan-jobs-after-a-cms-restart)) |
| the job is already finished | get its result with [gettaskstatus](gettaskstatus.md) |
| only a job started with "async":"yes" can be cancelled | the job is a synchronous request that ran past `http_timeout` |
| this task does not support cancel | the task of the job is not in the list above |
| a cancel of this job was already requested | the first request is being processed |
| the utility of this task has ended, and the work that follows it cannot be cancelled | the job ends by itself soon |

## Response Sample

```
{
   "note" : "none",
   "status" : "success",
   "task" : "canceltask",
   "uuid" : "1885904949543985986"
}
```

## Response Sample if the job cannot be cancelled

```
{
   "cancellable" : "no",
   "note" : "this task does not support cancel",
   "status" : "failure",
   "task" : "canceltask",
   "uuid" : "1885904949543986009"
}
```

## Response Sample if the job is already finished

```
{
   "note" : "the job is already finished",
   "status" : "failure",
   "task" : "canceltask",
   "uuid" : "1885904949543985986"
}
```

## What Is Left After a Cancel

The `note` of the final [gettaskstatus](gettaskstatus.md) response tells the same for the task of the job. If the job was cancelled before its utility started, the databases are not changed.

| **Task** | **What is left, and what to do** |
| --- | --- |
| backupdb | The database is not changed. Delete the incomplete backup volumes (`<database>_bk<level>v<number>`) in the backup directory. If the database server was running, it ends the backup and deletes these volumes by itself shortly after the cancel, so delete only what is left after that; until then a new backup can fail with `Backup is already running`. Older backups of the same or a higher level in that directory may have been deleted when this backup started, so check the list of backups and take a full backup if needed. |
| copydb | The source database is kept, even with `"move":"y"`. Delete the files that the job created in the paths of the new database. The new database may not be in `databases.txt`, and then `deletedb` cannot delete them. With `"overwrite":"y"` the database to overwrite may be already deleted. |
| createdb | The new database is not registered in `cmdb.pass`. If it is in `databases.txt`, delete it with `cubrid deletedb` and then check the folders for remaining files. If not, delete the files that the job created in the volume, log, additional volume and lob folders. Also delete the `cubrid.conf` that the job created in the volume folder. A new `createdb` in the same folders fails while the files are there. |
| loaddb | The rows committed before the cancel stay, and the rows after the last commit are rolled back at the next start of the database. Before loading again, delete the loaded rows or restore a backup taken before the load. The input files are kept, even with `"delete_orignal_files":"y"`. |
| restoredb | The volumes are only partly restored, so do not start or use the database. Restore it again from the beginning with the same backup, and check the log folder for remaining `*_tmp` files. If `recoverypath` was given, the path in `databases.txt` is already changed to it. |
| unloaddb | The database is not changed. Delete the incomplete output files (`<prefix>_schema`, `<prefix>_objects`, `<prefix>_indexes`, `<prefix>_trigger` and others) and the hash file in the target directory. |

A utility that worked on a stopped database (standalone mode) was cut off like in a crash, so the next start of that database, or the next utility on it, first runs a recovery and can take longer than usual.

## See Also

* [gettaskstatus](gettaskstatus.md)
* [Asynchronous Task Execution](async_readme.md)
* [getserverstatus](getserverstatus.md)
