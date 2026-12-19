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
| input-class-file | absolute path of a file on the CMS host that lists the classes to check, one class name per line. it must be under allowed_db_dirs of cm.conf (default `$CUBRID_DATABASES`) or a directory of the database, and must not have an environment variable such as `$CUBRID`. cannot be given together with class-names |
| class-names | a list of class names to check. cannot be given together with input-class-file |
| async | default "no", if "yes" run the task in asynchronous mode |

* If neither `input-class-file` nor `class-names` is given, the whole database is checked. An empty list (`"class-names": []`) is the same as not giving the key
* The classes are handed to `cubrid checkdb` by `-i` (`--input-file`): `class-names` is written to a temporary file of CMS first. A class that does not exist fails the task
* `input-class-file` outside allowed_db_dirs and the directories of the database fails the task, as the paths of the other database tasks do (backupdb, loaddb, ...). So does an empty `input-class-file` or one that does not exist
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

`input-class-file` does the same with a file under allowed_db_dirs:

```
{
  "task": "checkdb",
  "token": "cdfb4c5717170c5e237a227a2ceeccc6ae9e10c16754fb85371c0d74fa0d9d577926f07dd201b6aa",
  "dbname": "alatestdb",
  "repairdb": "n",
  "input-class-file": "/home/cubrid/CUBRID/databases/alatestdb_class_list"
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

## Response Sample (failed: input-class-file outside allowed_db_dirs)
```
{
   "note" : "path is not under allowed_db_dirs: /home/cubrid/CUBRID/tmp/alatestdb_class_list",
   "status" : "failure",
   "task" : "checkdb"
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
