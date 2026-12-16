# setautojobconf

Save a configuration of the automation jobs in `autojobs.conf`.

Permissions required to run this task: one of DBC, DBO, JOB

## Request JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| token | token returned by login |
| service | the configuration to save: `mail_config`, `mail_report` or `auto_start` |
| jobconf | the configuration; it replaces the saved one of `service` as a whole |

### mail_config

`automail` sends the mail report with these members of `mail_config`. Like this task, `automail` needs one of DBC, DBO or JOB.

| **Key** | **Description** |
| --- | --- |
| onoff | 1 to send the mail report, 0 not to |
| sender | sender address, `user@host` or `name <user@host>`; a local address without `@` (`root`) is also taken. The receivers of `mail_report` take the same forms |
| username | SMTP user name; empty for no authentication |
| password | SMTP password (see below) |
| authtype | 1: AUTH LOGIN, 2: AUTH PLAIN (default) |

`mail_config` has no SMTP server: `automail` connects only to `smtp_server` of `cm.conf`, which only an admin can set (see [SMTP server](README.md#smtp-server)). When it is not set, every mail of the run fails without connecting, and the CMS log says why. `smtp_server` in `mail_config`, taken by older versions, is not stored: `setautojobconf` drops it, and a value still in `autojobs.conf` is ignored.

The SMTP session is not encrypted, so the SMTP login and the report go over the network as they are. Use a relay on a network you trust.

The report is sent as a UTF-8 HTML mail. Each wait for the SMTP server (connecting, each reply) is at most 30 seconds. A mail that cannot be sent is logged in the CMS log with the reason; the `automail` response tells only whether it was sent.

Every value put into the report is HTML escaped (`&`, `<`, `>`, `"`, `'`): the log lines and log file names, the start and end times, and `url_prefix` of `mail_report`, so they are shown as text and never taken as HTML. `url_prefix` is the target of the "See More Detail Log" link only when it starts with `http://` or `https://` (in any case); otherwise the link is left out, and that is logged.

### password of mail_config

* For `mail_config`, `jobconf` must be an object.
* `password`: the SMTP password. It is stored encrypted and never returned by `getautojobconf`.
* When `password` is missing or empty and `username` is the saved one, the saved password is kept, so a client can save the `mail_config` it got from `getautojobconf` (which has no `password`) without losing the password. A password cannot be cleared to empty this way.
* When `username` changes, `password` must be sent again: without it, `setautojobconf` fails with `password must be provided when changing username` and keeps the saved `mail_config`, unless there is no saved password (then the password is stored empty).
* `username` must be a string (`username of mail_config must be a string`).
* To use an SMTP server without authentication, save `mail_config` with an empty (or no) `username`: authentication is used only when `username` is not empty. The saved password is then not kept, so send `password` again when setting a `username` later.

## Request Sample

```
{
  "task": "setautojobconf",
  "token": "",
  "service": "mail_config",
  "jobconf": {
    "onoff": 1,
    "receiver": "dba@example.com"
  }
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
   "note" : "none",
   "status" : "success",
   "task" : "setautojobconf"
}
```
