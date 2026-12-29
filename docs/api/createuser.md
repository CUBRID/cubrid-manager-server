# createuser

Create database user.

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
| userpass | database user password; missing, `""` or `"__NULL__"` makes a user without a password |
| authorization | authorities of this user |
| groups | the groups the database user belongs to |
| addmembers | (optional) users that become members of the new user |

The task runs `CREATE USER [username] [PASSWORD '...'] [GROUPS ...] [MEMBERS ...]`, then a `GRANT` for each class of `authorization`.

* The change is made by SQL statements run by csql as one transaction, logged in as the DB login of the request (`dbuser`/`dbpasswd`, or the one of `dbmtuserlogin`). In an HA database the statements are replicated, so the change reaches the standby and replica nodes too. The database must be running in client/server mode; on an HA database, run the task on the CMS of the active node.
* A user, group, member or class name must not be empty, and must not have `]`, `.` (except between the owner and the class name) or a control character; a password must not have a control character. Such a request fails before any statement runs, and the password is not written in `note`.
* A password is quoted for `no_backslash_escapes` of the database in `cubrid.conf`, so that a `\` in it stays a `\`. The HA nodes need the same `no_backslash_escapes`, as for any statement replicated between them.
* `authorization` is a list of `{"<class>":"<value>"}`. Give a class of an owner as `owner.class` (11.2 or later), as `userinfo` lists it. `<value>` is a number: its low byte holds the privileges and the byte above it the privileges given with the grant option. The privileges are SELECT 1, INSERT 2, UPDATE 4, DELETE 8, ALTER 16, INDEX 32 and EXECUTE 64; for example 259 (= 3 + 1 * 256) gives SELECT and INSERT, SELECT with the grant option.
* A partition (as `db_partition` lists it) in `authorization` is not granted on its own: SQL refuses `GRANT` on a partition, and a `GRANT` on its partitioned table gives the privileges on its partitions too. `userinfo` lists the partitions beside their partitioned table, so a list taken from it works as it is.
* A user that exists already, a group, member or class that does not exist, or a `GRANT` the DB login user may not give fails the whole request, and the user is not created. (Before CBRD-28630, a missing group, member or class, or a failed `GRANT`, was skipped and the user was created without it.)

## Request Sample

```
{
  "task":"createuser",
  "token":"cdfb4c5717170c5ed30ef86644baf8151531ce5adff4a1f9a54711c51e0f50767926f07dd201b6aa",
  "dbname":"demodb",
  "username":"yifan",
  "userpass":"1111",
  "groups":{"group":["public"]},
  "authorization":[{"public.athlete":"259"}]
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
   "__EXEC_TIME" : "647 ms",
   "note" : "none",
   "status" : "success",
   "task" : "createuser"
}
```

## Response Sample (failure)

```
{
   "__EXEC_TIME" : "44 ms",
   "note" : "In the command from line 1,<end>ERROR: User \"no_such_group\" is invalid.<end>",
   "status" : "failure",
   "task" : "createuser"
}
```
