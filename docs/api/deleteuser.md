# deleteuser

Delete database user.

Permissions required to run this task: one of DBC, DBO

## Request JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| token | token returned by login |
| dbname | database name |
| dbuser | (optional) DB login user; the DB login of `dbmtuserlogin` when not given |
| dbpasswd | (optional) password of `dbuser` |
| username | database user name |

The task runs `DROP USER [username]`, and on success removes the auto-execute queries of the user from `autoexecquery.conf`.

* The change is made by an SQL statement run by csql, logged in as the DB login of the request (`dbuser`/`dbpasswd`, or the one of `dbmtuserlogin`). In an HA database the statement is replicated, so the user is dropped on the standby and replica nodes too. The database must be running in client/server mode; on an HA database, run the task on the CMS of the active node.
* A user name that is empty, or has `]`, `.` or a control character, fails before the statement runs.

## Request Sample

```
{
   "task":"deleteuser",
   "token":"cdfb4c5717170c5ed30ef86644baf8151531ce5adff4a1f9a54711c51e0f50767926f07dd201b6aa",
   "dbname":"demodb",
   "username":"yifan"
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
   "__EXEC_TIME" : "148 ms",
   "note" : "none",
   "status" : "success",
   "task" : "deleteuser"
}
```

## Response Sample (failure)

```
{
   "__EXEC_TIME" : "45 ms",
   "note" : "In the command from line 1,<end>ERROR: User \"yifan\" is invalid.<end>",
   "status" : "failure",
   "task" : "deleteuser"
}
```
