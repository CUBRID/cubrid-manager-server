# updateuser

Update database user information.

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
| userpass | (optional) new password of the database user; the password is kept when not given. `""` and `"__NULL__"` are refused |
| groups | the groups the database user belongs to after the request. The user leaves its other groups, also when `groups` is not given |
| removemembers | (optional) users that stop being members of the user |
| addmembers | (optional) users that become members of the user |
| authorization | (optional) authorities of this user. When given, the privileges of the user on all classes but system classes are replaced by these; when not given, they are kept. An empty list `[]` is the same as not given; send `[{}]` to revoke them all |

The task first reads the groups of the user and the classes it has privileges on, then runs only what changes: `ALTER USER [username] PASSWORD '...'`, `ALTER USER [group] DROP MEMBERS` / `ADD MEMBERS [username]`, `ALTER USER [username] DROP MEMBERS` / `ADD MEMBERS` for `removemembers` / `addmembers`, and, when `authorization` is given, `REVOKE ALL PRIVILEGES` on each class the user has privileges on, then a `GRANT` for each class of `authorization`. A privilege on a system class is neither revoked nor given: a class in the `systemclass` list of `classinfo`, or a class whose name starts with `_db_` (the catalog classes, which that list leaves out when the login user is not in DBA). SQL refuses `GRANT` and `REVOKE` on a partition (as `db_partition` lists it; `Invalid partition requests.`), while those on a partitioned table give and take the privileges on its partitions too. So a partition in `authorization` is not granted on its own (it gets the privileges of its partitioned table), and a partition the user has privileges on is revoked through its partitioned table. A partition made after the user got privileges on its partitioned table (`ALTER TABLE ... PARTITION BY`, `ADD PARTITION`) has no entry of the user, and a `REVOKE` on the partitioned table would fail on it with `GRANT not found.`; so the task gives `SELECT` on each partitioned table first, which gives an entry on each partition, and then revokes all on it. A table that only has a name like a partition is granted and revoked on its own. A request that changes nothing runs no statement.

* The change is made by SQL statements run by csql as one transaction, logged in as the DB login of the request (`dbuser`/`dbpasswd`, or the one of `dbmtuserlogin`). In an HA database the statements are replicated, so the change reaches the standby and replica nodes too. The database must be running in client/server mode; on an HA database, run the task on the CMS of the active node.
* A user, group, member or class name must not be empty, and must not have `]`, `.` (except between the owner and the class name) or a control character; a password must not have a control character. Such a request fails before any statement runs, and the password is not written in `note`.
* A password is quoted for `no_backslash_escapes` of the database in `cubrid.conf`, so that a `\` in it stays a `\`. The HA nodes need the same `no_backslash_escapes`, as for any statement replicated between them.
* `authorization` is a list of `{"<class>":"<value>"}`. Give a class of an owner as `owner.class` (11.2 or later), as `userinfo` lists it. `<value>` is a number: its low byte holds the privileges and the byte above it the privileges given with the grant option. The privileges are SELECT 1, INSERT 2, UPDATE 4, DELETE 8, ALTER 16, INDEX 32 and EXECUTE 64; for example 259 (= 3 + 1 * 256) gives SELECT and INSERT, SELECT with the grant option.
* A user that does not exist, a group, member or class that does not exist, or a `GRANT` or `REVOKE` the DB login user may not run fails the whole request, and nothing is changed. (Before CBRD-28630, a missing group, member or class, or a failed `GRANT`, was skipped.)
* `REVOKE` run by a DBA or by the owner of the class revokes what the owner gave. A privilege the user got from another user, who had it with the grant option (for example `u_owner` gives `u_mid` SELECT on `u_owner.t1` WITH GRANT OPTION, and `u_mid` gives it to the user), is not found then, and a request with `authorization` fails with `GRANT not found.` until that user (`u_mid`) revokes it first. (Before CBRD-28630, the failed `REVOKE` was skipped and the privilege stayed.)
* The request JSON is turned into name-value pairs, where an empty list leaves no entry: `"authorization":[]` cannot be told from a request without `authorization`, and keeps the privileges, as before CBRD-28630. `"authorization":[{}]` gives an empty `authorization`, and revokes all the privileges but those on system classes.

## Request Sample

```
{
  "task":"updateuser",
  "token":"cdfb4c5717170c5edfc2912f2940ab35013dd1336cf7d77e4cfaae281cffa1417926f07dd201b6aa",
  "dbname":"demodb",
  "username":"yifan",
  "userpass":"1111",
  "groups": {"group":["public"]},
  "authorization":[]
}
```

## Response JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| status | execution result, success or failed. |
| note | if failed, a brief description will be given here; on a successful password change, may instead carry a warning that a manual check is recommended (see below) |

* If `userpass` is given, the database user's password is changed with the rest of the request; that change is what `status` reflects. Updating the encrypted copy of the new password cached in `autoexecquery.conf` (used to run the user's scheduled auto-execute queries) is a separate, best-effort step performed afterward. If that step fails - a lock timeout, a file I/O error, or an internal update error - the password change is **not** rolled back and `status` still reports `"success"`; `note` instead explains that the cached copy in `autoexecquery.conf` may be stale and should be checked manually. Any scheduled auto-execute query for this user could keep using the old password until that is corrected.

## Response Sample

```
{
   "__EXEC_TIME" : "148 ms",
   "note" : "none",
   "status" : "success",
   "task" : "updateuser"
}
```

## Response Sample (success, manual check recommended)
```
{
   "__EXEC_TIME" : "151 ms",
   "note" : "WARNING: the password for database user 'yifan' on database 'demodb' was changed, but updating the cached password in autoexecquery.conf failed (lock timeout, file I/O error, or an internal update error); manual check recommended",
   "status" : "success",
   "task" : "updateuser"
}
```
