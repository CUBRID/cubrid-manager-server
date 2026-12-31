# CUBRID Manager Server API Manual

## Overview

The CUBRID Manager Server (CMS) HTTP Interface is an interface that exists between the CUBRID manager server and the application client, through which a web-based application client can access the CUBRID manager server. The CUBRID manager server delivers the request received from an application client to the CUBRID, and transfers the execution result to the client.

## System Architecture

CMS is a manager tools for CUBRID including database configure, monitor, SQL query. As a component of the CUBRID Database Management System, CMS provides a web-based tool that allows users to remotely manage the database and the Broker.

![CMS Architecture](images/architecture.png)
CMS Architecture

## Writing HTTP Application Program

CMS http interface is REST-like interface, client can POST JSON-format request to url `http://cms_ip:cms_port/cm_api`, and receive the execution result.

The basic steps used for writing programs are as follows. First client must log in CMS with DBMT user name and password. If client login success, CMS will return a token which will be used in following request. The steps are implemented in example codes.

Example in Python Request:

```
import http.client,urllib.parse  

body = "{\"task\":\"login\",\  
\"id\":\"admin\",\  
\"password\":\"admin\",\  
\"clientver\":\"8.4\"}"  

headers = {"Accept": "text/plain;charset=utf-8"}  
conn = http.client.HTTPConnection("localhost", 8003)  
conn.request("POST", "/cm_api", body, headers)  
r = conn.getresponse()  
print (r.read())
```

The client will receive response in JSON-format. If success, `status` is `success`, otherwise `failure` and `note` will give error reason. The data `token` will be used in following request.

The token is an opaque random value of 256 hexadecimal characters; it carries no information and a client must not interpret it. See [Session](#session).

```
{
	   "note" : "none",
	   "status" : "success",
 	   "task" : "authenticate",
	   "token" : "3f9a...(256 hexadecimal characters)...c21e"
}
```

## Interface Permission

Every task requires one of the permissions below, or only a login. The permission a task requires is written at the top of its document ("Permissions required to run this task") and in the tables under [CMS Interfaces](#cms-interfaces). Both are generated from the task tables of the server source by `tools/gen_task_authority.py`.

| **Permission Name** | **Permission Description** |
| --- | --- |
| DBC | Database Creation - create, delete, rename and copy databases. Includes every permission of DBO |
| DBO | Database Operation - use database utilities, manage database users, control HA and modify configuration files |
| BRK | Broker - start, stop and configure brokers (including shard brokers) |
| MON | Monitoring - start and stop statdump and change status templates. The monitoring interval (`set_mon_interval`) needs ADMIN |
| JOB | Automation - set up automated jobs and read their settings |
| VAR | Show Variable - no task requires it at present |
| ADMIN | Administrator - runs every task, including CMS user management |

- **Several permissions listed** ("one of DBC, DBO"): having any one of them is enough.
- **none (any logged-in user)**: the task needs only a valid token; most read-only tasks are of this kind. `getautojobconf`, which returns the mail and automatic job settings, needs the same permission as `setautojobconf` (one of DBC, DBO, JOB).
- **ADMIN**: a user with ADMIN runs every task, whatever the task lists. The user named `admin` always has ADMIN.
- A user without the permission gets `"status":"failure"` with the note `The user don't have authority to execute the task: <task>`.

### Permissions of a CMS user

The permissions of a CMS user are read from `cmdb.pass` on every request:

- A user created or changed by `adddbmtuser_new`/`updatedbmtuser_new` has a `user_auth` entry, and it is used as it is - even when it holds no permission at all (such a user can run only "any logged-in user" tasks).
- A user created by `adddbmtuser`/`updatedbmtuser` has no `user_auth` entry. Its permissions come from the three authorities of CUBRID Manager:

| **Entry** | **Value** | **Permission** |
| --- | --- | --- |
| dbcreate | admin | DBC |
| casauth (unicas) | admin | BRK |
| statusmonitorauth | admin | MON |
| any of them | monitor, none | (none) |
| - | - | DBO and JOB are always given |

- When `updatedbmtuser` changes one of the three authorities of a user that also has `user_auth`, the matching permission in `user_auth` is changed with it; the other permissions are kept.

### Rules beyond the permission

- CMS user management (`adddbmtuser`, `updatedbmtuser`, `deletedbmtuser`, `adddbmtuser_new`, `updatedbmtuser_new`, `force_logout`) requires ADMIN.
- `setdbmtpasswd`: every user can change its own password; only ADMIN can change another user's.
- Starting, stopping and configuring brokers requires BRK. DBC and DBO do not include it. This also holds for the tasks that write a file: see `cubrid_broker.conf` in [File Access](#file-access).
- `execautostart` starts databases and brokers. It starts the brokers only if the user also has BRK (or ADMIN); without it only the databases are started, and the response (`auto_start.brokers`) and `autojobs.log` tell that the brokers were skipped.
- No response carries a password: neither CMS user passwords (`getdbmtuserinfo`) nor the mail password (`getautojobconf`).

## Session

- `login` creates a session and returns its token. Send the token with every following request.
- A user can hold several sessions at once (one per login). `max_sessions_per_user` in `cm.conf` limits them (1 to 64, default 16); when a login would exceed it, the least recently used session of that user is closed. Set it to 1 for one session per user.
- A session expires after `token_active_time` seconds (default 7200) without a request. It must be an integer from 1 to 2147483647; any other value is logged and 7200 is used.
- `logout` closes only its own session. Deleting a CMS user closes all of its sessions. Changing a password keeps the existing sessions; the new password applies from the next login.
- `force_logout` (ADMIN) closes all sessions of a CMS user without changing the user. A closed session's token is refused like an expired one, and the user can log in again; to keep the user out, also change its password or delete it.
- The DB login given to `dbmtuserlogin` is kept in that session only, in memory, and is used for later requests of the same session that name the database and give no `dbuser`/`dbpasswd` of their own. Other sessions, other users and the disk never see it.

### Request IP check

CMS compares the IP address each request comes from with the IP address its session logged in from. `session_ip_check` in `cm.conf` sets what happens when they differ:

| Value | When a request comes from another IP address |
| --- | --- |
| `off` | Nothing; the addresses are not compared. |
| `log` (default) | A warning is written to the error log (`cub_manager.err`) and the request is processed. |
| `enforce` | A warning is written, the session is closed together with its DB logins, and the request is rejected as an invalid token, the same response as an expired session. Log in again to go on. |

Any other value is logged and `log` is used.

- The port is not compared. Addresses are compared in a normalized form, so different spellings of one address are equal: an IPv6 address with or without leading zeros or in another case, a link-local address with a scope (`fe80::1%eth0`), and an IPv4-mapped IPv6 address (`::ffff:1.2.3.4`, the same as `1.2.3.4`).
- `login` and `getcmsenv` are not checked: they do not use a token.
- When an address cannot be determined, this is logged and the request is not treated as coming from another address.
- The warning names the user, the login IP, the request IP, the task and what was done. It never contains the token. When the request is processed (`log`, or an address that cannot be determined), the warning is written once for each address, not for every request: a session remembers the last 8 addresses it warned about, so that a client that shares its token, or a forward proxy whose requests come from several addresses in turn, does not fill the error log; the requests in between are recorded by `login_ip=` in the access log. A rejection (`enforce`) is always written.
- Whatever the value, the access log and the error log write the address of the request and, when it differs from the login IP, end the line with `login_ip=<login IP>`. As before, the access log is written only for some tasks.

Set `enforce` only when each client has a fixed IP address and does not share its token with other hosts. The check has these limits:

- Valid requests come from different addresses when several hosts share one token, or behind a forward proxy with several outgoing addresses; `enforce` rejects them.
- Clients behind the same NAT or forward proxy share one address and are not told apart.
- Behind a forward proxy with more than 8 outgoing addresses in turn, `log` can still write a warning for most requests, because the addresses warned about longest ago are forgotten.
- Behind a reverse proxy or a layer 4 load balancer, CMS sees the address of the proxy, and the check has no effect. CMS does not read `X-Forwarded-For` or the PROXY protocol.
- An active man-in-the-middle logs in from its own address, so it is not detected. What the check detects is a token used somewhere other than where it was issued, such as a token leaked from a log or a client PC.

### SMTP server

`smtp_server` in `cm.conf` is the only SMTP server the automatic mail report ([automail](setautojobconf.md)) and the [sendmail](sendmail.md) task connect to:

```
smtp_server=smtp.example.com:587
```

- The host is a host name or an IPv4 address, or an IPv6 address in `[]` (`[2001:db8::25]:587`). The port is 1 to 65535; without it, 25 is used.
- There is no default: when `smtp_server` is not set, `automail` and `sendmail` fail without connecting, and the reason is written to the CMS log. A value in another form is written to the error log at startup and taken as not set; CMS still starts.
- The value is read at startup; restart CMS to change it (a value changed by `setsysparam` takes effect after the restart).
- Only an admin can set it, so any port is taken, in release builds too.
- `sendmail` is built only in debug builds; `automail` is in both builds.
- `smtp_server` of `mail_config` in `autojobs.conf`, used by `automail` of older versions, is ignored: `setautojobconf` does not store it, `getautojobconf` does not return it, and a value left in `autojobs.conf` is logged once as ignored.
- The SMTP session is not encrypted: the login of the SMTP account (`AUTH PLAIN` / `AUTH LOGIN` are only base64) and the mail go over the network as they are. Use a relay on a network you trust.

### Reserved keys

Keys starting with `_` (`_ID`, `_DBID`, `_DBPASSWD`, ...) are reserved for values the server sets. A client must not send them: CMS removes them from a request at every nesting level before processing it. Send the DB login as `dbuser`/`dbpasswd`. (For compatibility, `loaddb` and `killtransaction` still take `_DBID`/`_DBPASSWD` for one more release; see their documents.)

A request is a JSON object, and `task` is a top-level string. CMS runs that task only; a `task` inside a nested object does not change which task runs, and neither does a `token` inside one change the session.

## File Access

Tasks that take a file or directory path accept only paths under `$CUBRID` and `$CUBRID_DATABASES`, and in addition:

- These files are never read or written through a task that takes a file path, whatever the user's permission: `conf/cm.pass`, `conf/cmdb.pass`, `log/manager/conlist`, `conf/autojobs.conf`, `conf/autoexecquery.conf`, the automatic job settings `conf/autobackupdb.conf`, `conf/autoaddvoldb.conf` and `conf/autohistory.conf` (changed only through their own tasks, such as [setbackupinfo](setbackupinfo.md) and [setautoaddvol](setautoaddvol.md)), and the TLS key and certificate of CMS (`conf/cm_ssl_cert.key`, `conf/cm_ssl_cert.crt`) together with any file named after them in the same directory (`conf/cm_ssl_cert.key.*`, `conf/cm_ssl_cert.crt.*`, such as the temporary files of a replacement). A request for one fails with `access to a protected file is not allowed`. (Only the server itself replaces the TLS key and certificate, at their fixed paths, and in debug builds [generatecert](generatecert.md); see [TLS Certificate](ssl_certificate.md).)
- A task that copies or deletes a whole directory (`copyfolder`, `deletefolder`) refuses a directory that holds one of those files (`the directory contains a protected file`).
- `copyfolder` refuses a destination that is the source directory itself or a directory under it, also when a link leads there (`a directory cannot be copied to itself or to a directory under it: <destdir>`). Nothing is created or changed. A file in the destination that is the source file itself, through a hard link, is left as it is, and the copy stops there (`source and destination are the same file: <file>`); the files copied before it stay.
- `copyfolder` does not follow links inside the tree: on Linux a symbolic link is copied as a link (its target is not read), on Windows a symbolic link or junction in the source fails the copy, and on both it fails rather than write through a link that is already in the destination. `deletefolder` removes a link itself, not what it points to.
- Tasks that write, empty or delete a file (`writeandsaveconf`, `writeprivatedata`, `resetlog`, `removelog`, the destination of `copyfolder`) and `deletefolder` refuse `$CUBRID/bin` and paths under it (`writing under $CUBRID/bin is not allowed`).
- `$CUBRID/conf/cm.conf` and `$CUBRID_DATABASES/databases.txt` can be written only by an admin, with [setsysparam](setsysparam.md). The tasks above refuse them whatever the user's permission (`cm.conf and databases.txt can be changed only by an admin with setsysparam`), and `copyfolder` (destination) and `deletefolder` refuse a directory that holds one of them (`the directory contains cm.conf or databases.txt`). Any task may still read them.
- `$CUBRID/conf/cubrid_broker.conf` can be written only by a user with BRK (or ADMIN), with [broker_setparam](broker_setparam.md), or with [setsysparam](setsysparam.md) if the user may also run that task. The other tasks above refuse it whatever the user's permission (`cubrid_broker.conf can be changed only by a user with BRK, with broker_setparam`), and `copyfolder` (destination) and `deletefolder` refuse a directory that holds it (`the directory contains cubrid_broker.conf`). Any task may still read it.
- Both checks compare the file the operating system really opens, so another name for the same file does not get past them, also when the last parts of the path do not exist yet (they are judged through the nearest existing directory, so `<link to $CUBRID/bin>/new/dir` counts as under `$CUBRID/bin`): a symbolic link, and on Windows also an 8.3 short name (`CM~1.PAS`), trailing dots or spaces (`cm.pass.`), a different case or a junction. On Windows a path with an alternate data stream (`cm.pass:x`, a `:` anywhere but after the drive letter) is refused as an invalid file name.
- Tasks that replace the contents of a file (`writeandsaveconf`, `writeprivatedata`, [setsysparam](setsysparam.md)) refuse an existing executable file and leave it as it is (`writing to an executable file is not allowed`), since the file would keep its mode and the new contents could be run. On Linux that is a file with any execute bit, of the owner, the group or the others (for a symbolic link, the file it points to). On Windows it is a file whose extension Windows runs (`.com`, `.exe`, `.bat`, `.cmd`, `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, `.wsh`, `.msc`, `.cpl`, `.ps1`), also when it is reached by another name. A new file is created without an execute bit (at most `0644` on Linux, whatever the umask), and an existing file that is not executable keeps its mode. To change an executable file, take its execute bits away or edit it on the server. `writeandsaveconf` refuses an executable file before it makes the backup `<file>.bak`, so a refused request leaves no backup. The backup is written under the same rules as the file itself: it is refused when `<file>.bak` is executable (the request fails and `<file>` is not changed), and a new backup gets the mode of the file without its execute bits.
- `copyfolder` copies each file under the same rules. It does not overwrite a file in the destination that is executable: the copy stops with `writing to an executable file is not allowed: <file>`, that file is left as it is, and the files copied before it stay. A new copy gets the mode of the source file without its execute bits, so a copied script is not executable until its execute bits are set on the server. On Windows, where the extension decides, a source file with one of the extensions above cannot be copied at all, and the copy stops there. [copydb](copydb.md) copies `cubrid.conf` under the same rules, but does not fail when it is refused: the database is already copied.
- [createdb](createdb.md) writes `cubrid.conf` and `extvol.spec` into `genvolpath` under the same rules, and fails before it creates the database when one of them is executable.

### DB Utility Task Paths

The paths given to the DB utility tasks that create, write or read database volumes, logs, backups and unload or load files ([backupdb](backupdb.md), [restoredb](restoredb.md), [backupvolinfo](backupvolinfo.md), [createdb](createdb.md), [addvoldb](addvoldb.md), [copydb](copydb.md), [renamedb](renamedb.md), [unloaddb](unloaddb.md), [loaddb](loaddb.md), and the auto backup plans of [addbackupinfo](addbackupinfo.md) and [setbackupinfo](setbackupinfo.md), checked again when each backup runs) follow their own rule instead of the one above:

- The path must not contain an environment variable (`$NAME`, `${NAME}`, on Windows `%NAME%`): `path must not contain an environment variable`. The tasks hand the path as it is to the utilities, which do not expand it, so `$CUBRID_DATABASES/bk` would become a relative path under the current directory of CMS. Send the actual path (see the note on request samples below).
- The path must be absolute (`path must be an absolute path`).
- It must be shorter than the platform path limit (`PATH_MAX`): `path is too long`; a longer path is refused rather than cut.
- It must not contain a `..` part (`path must not contain ".."`): the directories along a path are created as written, so `<outside>/../<allowed>/x` would create `<outside>` even though the path leads under `<allowed>`.
- It must be under a directory listed in `allowed_db_dirs` of `cm.conf` (default `$CUBRID_DATABASES`; `;`-separated, `$NAME` expanded when CMS starts, read at startup). For a task on an existing database, the volume and log directories registered for that database in `databases.txt` are allowed too, so work on a database made outside `allowed_db_dirs` goes on; a new location (a new database of createdb or copydb, the `recoverypath` of restoredb) must be under `allowed_db_dirs`. Otherwise: `path is not under allowed_db_dirs`.
- Protected files, `$CUBRID/bin`, `lib` and `java`, `cm.conf` and `databases.txt` are refused even under a listed directory, with the messages above.
- The comparison follows symbolic links to where the path really leads (on Windows also 8.3 names, case and junctions); a path that does not exist yet is judged by its nearest existing directory.

## TLS Certificate

CMS serves only over TLS. It generates its own key pair (`conf/cm_ssl_cert.crt`, `conf/cm_ssl_cert.key`) when it first starts and replaces a key pair an earlier version shipped. A client must authenticate the server by its certificate, by pinning its fingerprint or by PKI verification. See [TLS Certificate](ssl_certificate.md) for the startup check, the generated certificate, how to replace it, and server authentication by clients.

## Asynchronous Task Execution

Some tasks can be run in the background instead of blocking until they finish; see [Asynchronous Task Execution](async_readme.md) for the list of supported tasks, how to request async mode, and the related `cm.conf` settings.

## Paths in Request Samples

Some request samples in the interface documents write a path as `$CUBRID/...` or `$CUBRID_DATABASES/...`. These stand for the CUBRID installation directory and the databases directory of the host where CMS runs; they are notation for the reader. Unless an interface document says otherwise, CMS uses a path in a request as it is, without expanding environment variables, so a client has to send the actual absolute path instead.

For example, when CUBRID is installed in `/home/cubrid/CUBRID`, a sample written as

```
  "backupdir": "$CUBRID_DATABASES/alatestdb/backup",
```

is sent as

```
  "backupdir": "/home/cubrid/CUBRID/databases/alatestdb/backup",
```

## CMS Interfaces

CMS Interfaces are composed by JSON and is used for communication between CMS and Cubrid Manager.

The Permission column is generated from the task tables (see [Interface Permission](#interface-permission)); where several permissions are listed, any one of them is enough.

### Broker

| **Interface Name** | **Connection Type** | **Permission** | **Support Version** |
| --- | --- | --- | --- |
| [startbroker](startbroker.md) | socket, http | BRK |
| [stopbroker](stopbroker.md) | socket, http | BRK |
| [getaddbrokerinfo](getaddbrokerinfo.md) | socket, http | any logged-in user |
| [deletebroker](deletebroker.md) | socket, http | BRK |
| [getbrokerstatus](getbrokerstatus.md) | socket, http | any logged-in user |
| [broker_setparam](broker_setparam.md) | socket, http | BRK |
| [broker_start](broker_start.md) | socket, http | BRK |
| [broker_stop](broker_stop.md) | socket, http | BRK |
| [broker_restart](broker_restart.md) | socket, http | BRK |
| [getbrokerdiagdata](getbrokerdiagdata.md) | socket, http | any logged-in user |
| [getbrokersinfo](getbrokersinfo.md) | socket, http | any logged-in user |

### DB

| **Interface Name** | **Connection Type** | **Permission** | **Support Version** |
| --- | --- | --- | --- |
| [createdb](createdb.md) | socket, http | DBC |
| [deletedb](deletedb.md) | socket, http | DBC |
| [renamedb](renamedb.md) | socket, http | DBC |
| [startdb](startdb.md) | socket, http | DBC, DBO |
| [stopdb](stopdb.md) | socket, http | DBC, DBO |
| [dbspaceinfo](dbspaceinfo.md) | socket, http | any logged-in user |
| [copydb](copydb.md) | socket, http | DBC |
| [optimizedb](optimizedb.md) | socket, http | DBC, DBO |
| [checkdb](checkdb.md) | socket, http | DBC, DBO |
| [compactdb](compactdb.md) | socket, http | DBC, DBO |
| [backupdb](backupdb.md) | socket, http | DBC, DBO |
| [unloaddb](unloaddb.md) | socket, http | DBC, DBO |
| [loaddb](loaddb.md) | socket, http | DBC, DBO |
| [lockdb](lockdb.md) | socket, http | any logged-in user |
| [restoredb](restoredb.md) | socket, http | DBC, DBO |
| [getdbsize](getdbsize.md) | socket, http | any logged-in user |
| [startinfo](startinfo.md) | socket, http | any logged-in user |
| [getbackuplist](getbackuplist.md) | socket, http | any logged-in user |
| [getdbprocstat](getdbprocstat.md) | socket, http | any logged-in user |
| [changemode](changemode.md) | socket, http | DBC, DBO |
| [getdbmode](getdbmode.md) | socket, http | any logged-in user |
| [addvoldb](addvoldb.md) | socket, http | DBC, DBO |
| [class](class.md) | socket, http | any logged-in user |
| [classinfo](classinfo.md) | socket, http | any logged-in user |
| [start_statdump](start_statdump.md) | socket, http | DBC, DBO, MON |
| [stop_statdump](stop_statdump.md) | socket, http | DBC, DBO, MON |
| [unloadinfo](unloadinfo.md) | socket, http | any logged-in user |
| [dbspace](dbspace.md) | socket, http | any logged-in user |

### DB User

| **Interface Name** | **Connection Type** | **Permission** | **Support Version** |
| --- | --- | --- | --- |
| [userinfo](userinfo.md) | socket, http | any logged-in user |
| [createuser](createuser.md) | socket, http | DBC, DBO |
| [deleteuser](deleteuser.md) | socket, http | DBC, DBO |
| [updateuser](updateuser.md) | socket, http | DBC, DBO |
| [userverify](userverify.md) | socket, http | any logged-in user |

### CM User

| **Interface Name**| **Connection Type** | **Permission** | **Support Version** |
| --- | --- | --- | --- |
| [getdbmtuserinfo](getdbmtuserinfo.md) | socket, http | any logged-in user |
| [deletedbmtuser](deletedbmtuser.md) | socket, http | ADMIN |
| [updatedbmtuser](updatedbmtuser.md) | socket, http | ADMIN |
| [setdbmtpasswd](setdbmtpasswd.md) | socket, http | any logged-in user |
| [adddbmtuser](adddbmtuser.md) | socket, http | ADMIN |
| [getaddvolstatus](getaddvolstatus.md) | socket, http | any logged-in user |
| [dbmtuserlogin](dbmtuserlogin.md) | socket, http | any logged-in user |
| [force_logout](force_logout.md) | http | ADMIN |

### Transaction

| **Interface Name** | **Connection Type** | **Permission** | **Support Version** |
| --- | --- | --- | --- |
| [gettransactioninfo](gettransactioninfo.md) | socket, http | any logged-in user |
| [killtransaction](killtransaction.md) | socket, http | DBC, DBO |

### Trigger

| **Interface Name** | **Connection Type** | **Permission** | **Support Version** |
| --- | --- | --- | --- |
| [addtrigger](addtrigger.md) | socket, http | DBC, DBO |
| [altertrigger](altertrigger.md) | socket, http | DBC, DBO |
| [droptrigger](droptrigger.md) | socket, http | DBC, DBO |
| [gettriggerinfo](gettriggerinfo.md) | socket, http | any logged-in user |

### Automation

| **Interface Name** | **Connection Type** | **Permission** | **Support Version** |
| --- | --- | --- | --- |
| [backupdbinfo](backupdbinfo.md) | socket, http | any logged-in user |
| [getbackupinfo](getbackupinfo.md) | socket, http | any logged-in user |
| [addbackupinfo](addbackupinfo.md) | socket, http | DBC, DBO, JOB |
| [deletebackupinfo](deletebackupinfo.md) | socket, http | DBC, DBO, JOB |
| [setbackupinfo](setbackupinfo.md) | socket, http | DBC, DBO, JOB |
| [getautoaddvol](getautoaddvol.md) | socket, http | any logged-in user |
| [setautoaddvol](setautoaddvol.md) | socket, http | DBC, DBO, JOB |
| [getautoexecquery](getautoexecquery.md) | socket, http | any logged-in user |
| [setautoexecquery](setautoexecquery.md) | socket, http | DBC, DBO, JOB |

### HA

| **Interface Name** | **Connection Type** | **Permission** | **Support Version** |
| --- | --- | --- | --- |
| [heartbeatlist](heartbeatlist.md) | socket, http | any logged-in user |
| [ha_reload](ha_reload.md) | socket, http | DBC, DBO |
| [ha_status](ha_status.md) | socket, http | any logged-in user |
| [ha_start](ha_start.md) | socket, http | DBC, DBO |
| [ha_stop](ha_stop.md) | socket, http | DBC, DBO |
| [gethaapplyinfo](gethaapplyinfo.md) | http | any logged-in user |

### Monitoring

| **Interface Name** | **Connection Type** | **Permission** | **Support Version** |
| --- | --- | --- | --- |
| [get_mon_interval](get_mon_interval.md) | http | any logged-in user |
| [set_mon_interval](set_mon_interval.md) | http | ADMIN |
| [get_mon_statistic](get_mon_statistic.md) | http | any logged-in user |
| [getserverstatus](getserverstatus.md) | http | ADMIN |
| [getserverinfo](getserverinfo.md) | http | any logged-in user |
| [gettaskstatus](gettaskstatus.md) | http | the user who started the job |
| [monitorprocess](monitorprocess.md) | socket, http | any logged-in user |
| [gethoststat](gethoststat.md) | socket, http | any logged-in user |
| [addstatustemplate](addstatustemplate.md) | socket, http | DBC, DBO, MON |
| [updatestatustemplate](updatestatustemplate.md) | socket, http | DBC, DBO, MON |
| removestatustemplate | socket, http | DBC, DBO, MON |

### Log

| **Interface Name** | **Connection Type** | **Permission** | **Support Version** |
| --- | --- | --- | --- |
| [getloginfo](getloginfo.md) | socket, http | any logged-in user |
| [viewlog/viewlog2](viewlogviewlog2.md) | socket, http | any logged-in user |
| [loadaccesslog](loadaccesslog.md) | socket, http | any logged-in user |
| [getautobackupdberrlog](getautobackupdberrlog.md) | socket, http | any logged-in user |
| [getautoexecqueryerrlog](getautoexecqueryerrlog.md) | socket, http | any logged-in user |
| [getautoaddvollog](getautoaddvollog.md) | socket, http | any logged-in user |
| [getadminloginfo](getadminloginfo.md) | socket, http | any logged-in user |
| [getlogfileinfo](getlogfileinfo.md) | socket, http | any logged-in user |
| [analyzecaslog](analyzecaslog.md) | socket, http | any logged-in user |
| [getcaslogtopresult](getcaslogtopresult.md) | socket, http | any logged-in user |
| resetlog | socket, http | DBC, DBO |
| removelog | socket, http | DBC, DBO |
| [errortrace](errortrace.md) | socket, http | any logged-in user |

### Shard

| **Interface Name** | **Connection Type** | **Permission** | **Support Version** |
| --- | --- | --- | --- |
| [getshardinfo](getshardinfo.md) | socket, http | any logged-in user |

### Others

| **Interface Name** | **Connection Type** | **Permission** | **Support Version** |
| --- | --- | --- | --- |
| [setsysparam](setsysparam.md) | socket, http | DBC, DBO |
| [getallsysparam](getallsysparam.md) | socket, http | any logged-in user |
| [plandump](plandump.md) | socket, http | any logged-in user |
| [paramdump](paramdump.md) | socket, http | any logged-in user |
| [statdump](statdump.md) | socket, http | any logged-in user |
| [backupvolinfo](backupvolinfo.md) | socket, http | any logged-in user |
| [getdiagdata](getdiagdata.md) | socket, http | any logged-in user |
| [getstandbyserverstat](getstandbyserverstat.md) | socket, http | any logged-in user |
| [login](login.md) | socket, http | no login required |
| [logout](logout.md) | socket, http | any logged-in user |
| [getcmsenv](getcmsenv.md) | socket, http | no login required |
| [getenv](getenv.md) | socket, http | any logged-in user |
| [shard_start](shard_start.md) | socket, http | BRK |
| [shard_stop](shard_stop.md) | socket, http | BRK |

<!-- generated by tools/gen_task_authority.py: tasks without a document -->

### Other tasks

These tasks are not listed in the sections above; most of them have no
document of their own yet.

| **Interface Name** | **Connection Type** | **Permission** |
| --- | --- | --- |
| adddbmtuser_new | http | ADMIN |
| automail | http | DBC, DBO, JOB |
| autoupdate | socket, http | ADMIN |
| broker_changer | socket, http | BRK |
| [checkdir](checkdir.md) | socket, http | any logged-in user |
| [checkfile](checkfile.md) | socket, http | any logged-in user |
| copyfolder | socket, http | DBC, DBO |
| deletefolder | socket, http | DBC, DBO |
| execautostart | http | DBC, DBO |
| [executecasrunner](executecasrunner.md) | socket, http | DBC, DBO |
| [generatecert](generatecert.md) | socket, http | ADMIN (debug builds only) |
| getaccesslogfiles | socket, http | any logged-in user |
| [getautojobconf](getautojobconf.md) | http | DBC, DBO, JOB |
| getautostart | http | any logged-in user |
| getbrokerlog | http | any logged-in user |
| getdberrorlog | http | any logged-in user |
| [getdbmtuserinfo_new](getdbmtuserinfo_new.md) | http | DBC, DBO |
| getenvvarbyname | socket, http | ADMIN |
| geterrorlogfiles | socket, http | any logged-in user |
| getfiletotallinenum | socket, http | any logged-in user |
| getfolderswithkeyword | socket, http | any logged-in user |
| getinitbrokersinfo | socket, http | any logged-in user |
| getprocstat | http | any logged-in user |
| getshardstatus | socket, http | any logged-in user |
| getstatustemplate | socket, http | any logged-in user |
| getsysdiskinfo | http | any logged-in user |
| ha_applylogdb | socket, http | DBC, DBO |
| ha_copylogdb | socket, http | DBC, DBO |
| isupdatesuccess | socket, http | ADMIN |
| keepalive | socket, http | any logged-in user |
| kill_process | socket, http | ADMIN |
| list_dir | socket, http | any logged-in user |
| readprivatedata | http | DBC, DBO, BRK |
| removecasrunnertmpfile | socket, http | DBC, DBO |
| removefiles | socket, http | DBC, DBO |
| [rolechange](rolechange.md) | socket, http | DBC, DBO |
| [runscript](runscript.md) | socket, http | ADMIN (debug builds only) |
| runsqlstatement | socket, http | DBC, DBO |
| [sendmail](sendmail.md) | http | DBC, DBO, MON (debug builds only) |
| [setautojobconf](setautojobconf.md) | http | DBC, DBO, JOB |
| setautostart | http | DBC, DBO, JOB |
| setloglevel | http | ADMIN |
| updateattribute | socket, http | DBC, DBO |
| updatedbmtuser_new | http | ADMIN |
| writeandsaveconf | socket, http | DBC, DBO |
| writeprivatedata | http | DBC, DBO, BRK |

<!-- end of generated table -->
