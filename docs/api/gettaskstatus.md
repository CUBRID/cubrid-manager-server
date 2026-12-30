# gettaskstatus

Check the status of a task asynchronously running

Permissions required to run this task: none (only the user who started the job, or a user with ADMIN)

## Request JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| token | token returned by login |
| uuid | uuid from the asynchronous task response |

* an uuid is dropped 3,600 seconds after the job is finished by default,<br>
 it can be changed in cm.conf, for example "async_job_ttl_sec=7200"
* `uuid` is an opaque decimal-digit string, up to 19 digits long, sent and expected as a JSON string (quoted), never as a JSON number - see the note in [Asynchronous Task Execution](async_readme.md). Send back exactly the string you received; do not parse it into a number first, since a `double` (e.g. a JS/TS `number`) cannot represent every value at this size without losing precision, which this task will then reject as `"invalid uuid"` or fail to find as `"uuid not found"`.

## Request Sample

```
{
  "task": "gettaskstatus",
  "token": "cdfb4c5717170c5e237a227a2ceeccc6ae9e10c16754fb85371c0d74fa0d9d577926f07dd201b6aa",
  "uuid":"$UUID"
}
```

## Response JSON Syntax

| **Key** | **Description** |
| --- | --- |
| job-status | one of running, success, error, rejected |
| status | execution result, success or failed. |
| note | if failed, a brief description will be given here; for a handful of tasks (see below), may instead be non-"none" on a *successful* job to flag that a manual check is recommended |
| uuid | uuid given in the request |
| task | name of the original async task (e.g. createdb); absent while the job is still running |
| cancellable | only while the job is running: `yes` if [canceltask](canceltask.md) can cancel it now, otherwise `no` |
| cancellable-reason | only if `cancellable` is `no`: why the job cannot be cancelled, the same text as the `note` of a refused [canceltask](canceltask.md) |
| error | only for a job cancelled with [canceltask](canceltask.md): `cancelled` if it has ended, `cancel_failed` if one of its processes is still running after it was killed |
| remaining-pid | only if `error` is `cancel_failed`: pid of a process of the utility that is still running |

* `rejected` is returned directly in the response to the original task request, when CMS could not start the async job at all - for example because the concurrent async job limit (`max_num_async_task`) was reached, or another async job was already running against the same database. See [Request Rejected](async_readme.md#request-rejected) for details. A rejected request never receives a `uuid`, so `job-status` is never `rejected` in an actual `gettaskstatus` response - it is listed here only for a complete reference of the possible `job-status` values.
* `job-status` is derived entirely from `status`: it is `"success"` whenever `status` is `"success"`, regardless of what `note` says. For [createdb](createdb.md), [deletedb](deletedb.md), [renamedb](renamedb.md), [copydb](copydb.md) and [updateuser](updateuser.md), a non-"none" `note` on an otherwise successful job means the requested database operation completed, but some secondary bookkeeping (an internal cache/config file) could not be updated and should be checked manually - see each task's own page for what that means for it. It is not a partial success at the database-operation level, and `job-status`/`status` do not distinguish it from an unremarkable success; only `note` does.


* A cancelled job has `job-status` `error` and `status` `failure`, like any job that failed; `error` tells it apart. Its `note` tells what is left and what to do, see [What Is Left After a Cancel](canceltask.md#what-is-left-after-a-cancel).
* `cancel_failed` is not the end of the job: `job-status` stays `running`, although `status` is `failure`, and the job keeps its async slot and its database until the process ends. A process survives SIGKILL while it waits inside the kernel, for example for a disk that does not answer; `remaining-pid` is there to look into it on the server.

## Response Sample if task is running

```
{
   "cancellable" : "yes",
   "job-status" : "running",
   "note" : "none",
   "status" : "success",
   "uuid" : "1877908931382247367"
}
```

## Response Sample if task is running and cannot be cancelled

```
{
   "cancellable" : "no",
   "cancellable-reason" : "this task does not support cancel",
   "job-status" : "running",
   "note" : "none",
   "status" : "success",
   "uuid" : "1885904949543986009"
}
```

## Response Sample if task is completed successfully
```
{
   "__EXEC_TIME" : "66860 ms",
   "job-status" : "success",
   "note" : "none",
   "status" : "success",
   "task" : "createdb",
   "uuid" : "1877908931382247367"
}
```

## Response Sample if task is completed successfully but a manual check is recommended

See the note above the samples: this is still `job-status:"success"`/`status:"success"` - the database operation completed - but `note` is non-"none" because a secondary bookkeeping file could not be updated. Currently only [deletedb](deletedb.md), [renamedb](renamedb.md) and [copydb](copydb.md) can produce this in async mode.

```
{
   "__EXEC_TIME" : "401 ms",
   "job-status" : "success",
   "note" : "WARNING: database 'alatestdb' was deleted, but the following bookkeeping file(s) could not be updated (lock timeout, file I/O error, or an internal update error): cmdb.pass, the auto-job backupdb config file; manual check recommended",
   "status" : "success",
   "task" : "deletedb",
   "uuid" : "1877908931382247367"
}
```

## Response Sample if task is completed with error
```
{
   "__EXEC_TIME" : "26 ms",
   "job-status" : "error",
   "note" : "Couldn't create database.<end>Database \"testdb\" already exists.<end>",
   "status" : "failure",
   "task" : "createdb",
   "uuid" : "1877908931382247367"
}
```

## Response Sample if task was cancelled
```
{
   "__EXEC_TIME" : "521 ms",
   "error" : "cancelled",
   "job-status" : "error",
   "note" : "backupdb was cancelled. The database is not changed. Delete the incomplete backup volumes (<database>_bk<level>v<number>) in the backup directory. If the database server was running, it ends the backup and deletes these volumes by itself shortly after the cancel, so delete only what is left after that; until then a new backup can fail with 'Backup is already running'. Older backups of the same or a higher level in that directory may have been deleted when this backup started, so check the list of backups and take a full backup if needed. If the database server was not running, the next start of the database recovers it first and may take longer than usual.",
   "status" : "failure",
   "task" : "backupdb",
   "uuid" : "1885904949543986010"
}
```

## Response Sample if a cancelled task cannot be ended
```
{
   "cancellable" : "no",
   "cancellable-reason" : "a cancel of this job was already requested",
   "error" : "cancel_failed",
   "job-status" : "running",
   "note" : "The job was cancelled, but a process of its utility is still running after it was killed. The job ends when the process ends.",
   "remaining-pid" : 12345,
   "status" : "failure",
   "uuid" : "1885904949543986010"
}
```

## Response Sample if the original request was rejected

This is not a `gettaskstatus` response - it is the response CMS gives directly to the original `"async":"yes"` request when it rejects the job. It is shown here only because `job-status` can be `rejected`; see [Request Rejected](async_readme.md#request-rejected).

```
{
   "job-status" : "rejected",
   "note" : "maximum number of concurrent async tasks (8) reached; try again later",
   "status" : "failure",
   "task" : "compactdb"
}
```

## Response Sample with invalid uuid
```
{
   "note" : "invalid uuid",
   "status" : "failure"
}
```

## See Also

* [canceltask](canceltask.md)
* [Asynchronous Task Execution](async_readme.md)
* [getserverstatus](getserverstatus.md)
