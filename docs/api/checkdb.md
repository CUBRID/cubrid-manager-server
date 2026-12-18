# checkdb

Check consistency of database.

Permissions required to run this task: one of DBC, DBO

## Request JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| token | token returned by login |
| dbname | database name |
| repairdb | on-off indicating whether to repair database |
| input-class-file | absolute path of a file on the CMS host that lists the classes to check, one class name per line. environment variables such as `$CUBRID` are not expanded. cannot be given together with class-names |
| class-names | a list of class names to check. cannot be given together with input-class-file |
| async | default "no", if "yes" run the task in asynchronous mode |

* If neither `input-class-file` nor `class-names` is given, the whole database is checked. An empty list (`"class-names": []`) is the same as not giving the key
* The classes are handed to `cubrid checkdb` by `-i` (`--input-file`). A class that does not exist fails the task
* An empty class name in `class-names` (`"class-names": ""`, or `""` in the list) fails the task, and so does a class name with a newline or any other control character
* Since CUBRID 11.2, a class name is given with its owner, such as `public.athlete`. A system class is given with the owner `dba`, such as `dba._db_class`
* The status of a task running in asynchronous mode can be checked using the 'gettaskstatus' api
* Only one of these database tasks — addvoldb, backupdb, checkdb, compactdb, copydb, createdb, deletedb, loaddb, optimizedb, renamedb, restoredb, startdb, stopdb, unloaddb — can run against the same `dbname` at a time, whether or not `async` is used; a request is rejected immediately if another one of them is already running on that database

## Request Sample

```
{
  "task": "checkdb",
  "token": "cdfb4c5717170c5e237a227a2ceeccc6ae9e10c16754fb85371c0d74fa0d9d577926f07dd201b6aa",
  "dbname": "alatestdb",
  "repairdb": "n",
  "async":"yes"
}
```

`class-names` checks only the given classes:

```
{
  "task": "checkdb",
  "token": "cdfb4c5717170c5e237a227a2ceeccc6ae9e10c16754fb85371c0d74fa0d9d577926f07dd201b6aa",
  "dbname": "alatestdb",
  "repairdb": "n",
  "class-names": ["public.athlete", "public.event"]
}
```

`input-class-file` does the same with a file that the caller has prepared on the CMS host:

```
{
  "task": "checkdb",
  "token": "cdfb4c5717170c5e237a227a2ceeccc6ae9e10c16754fb85371c0d74fa0d9d577926f07dd201b6aa",
  "dbname": "alatestdb",
  "repairdb": "n",
  "input-class-file": "/home/cubrid/CUBRID/tmp/alatestdb-input-class-file"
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
   "__EXEC_TIME" : "33 ms",
   "note" : "none",
   "status" : "success",
   "task" : "checkdb"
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

## Response Sample (failed: both input-class-file and class-names)
```
{
   "note" : "Use only one of the two keys: 'input-class-file' or 'class-names'",
   "status" : "failure",
   "task" : "checkdb"
}
```

## Response Sample (rejected: database busy)
```
{
   "job-status" : "rejected",
   "note" : "database 'xyz' is busy with another task ('createdb')",
   "status" : "failure",
   "task" : "checkdb"
}
```
