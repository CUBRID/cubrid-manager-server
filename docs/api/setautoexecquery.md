# setautoexecquery

Set a configuration of a query automation.

Permissions required to run this task: one of DBC, DBO, JOB

## Request JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| token | token returned by login |
| dbname | database name |
| planlist | auto-query plan list |
| queryplan | auto-query plan |
| query_id | auto-query id |
| username | DB user that runs the query |
| userpass | password of the DB user, or one of the values in [Description of 'userpass'](#description-of-userpass) |
| period | the cycle of auto-query, such as weekly, monthly, everyday and "one". |
| detail | auto-query time (or interval,start with "i", the measurement is minutes) |
| query_string | sql statement |

## Restrictions of the values

autoexecquery.conf keeps a query in one line, and separates its values with spaces.
The task fails, and autoexecquery.conf is not changed, when a value of the request breaks this:

* every value must be a string, and planlist and queryplan must be arrays.
* dbname, query_id and username: 1 to 62 bytes, without a space, a tab or a control character
  (CR, LF, ...), and must not start with '#'.
* period: one of ONE, DAY, WEEK and MONTH.
* detail and query_string: not empty, and without a control character other than a tab.
* the date field of detail (the word before the time): one or more dates of period, separated by
  commas without a space: YYYY/MM/DD of a date that exists (not 2027/02/29) for ONE, EVERYDAY for DAY, SUN to SAT for WEEK and 1 to 31
  for MONTH.
* the line of a query must be shorter than 4352 bytes (MAX_JOB_CONFIG_FILE_LINE_LENGTH), with
  query_string of at most 4095 bytes.

## Description of 'userpass'

* **none** or **<<AUTO_QUERY_EMPTY_PASSWD>>**: the DB user has no password.
* **unknown** or **<<AUTO_QUERY_PASSWD_NO_CHANGES>>**: keep the stored password of the query.
  The stored password is kept only when autoexecquery.conf has an entry whose dbname, query_id,
  username and owner (the CMS user who sent the request) are all the same as the request.
  Otherwise the task fails, and the request has to give the password.
  A query of another CMS user, or a query whose username is changed, needs the password.
* any other value: the password, stored encrypted.

## Description of 'period', 'detail'

* **period**: the period must be one of the following values
  * ONE: execute once at a specific date
  * DAY: execute at a specific time every day
  * WEEK: execute on a specific day every week
  * MONTH: execute on specific days of each month

* **detail**: specify the time to execute (**must have two fields**: date and time).
  * if *period* is 'ONE', 'date' refers to specific date on which the task is to be executed <br>
  (for example, 'ONE', '2026/09/12 12:30')
  * if *period* is 'MONTH', 'date' refers to the day within the month on which the task is to be executed. <br>
  (for example, 'MONTH', '1 12:00')
  * if *period* is 'WEEK', 'date' is one of ('SUN', 'MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT') <br>
  (for example, 'WEEK', 'MON 12:00')
  * if *period* is 'DAY', 'date' is 'EVERYDAY' <br>
  (for example 'DAY', 'EVERYDAY 12:30')

  * for repeated execution, specify the interval in minutes, starting with 'i'.
  (for example if a query should be executed every minute, 'DAY', 'EVERYDAY i1'; every hour, 'DAY', 'EVERYDAY i60')
## Request Sample: ONCE

```
{
  "task": "setautoexecquery",
  "token": "cdfb4c5717170c5e99586a2763e2b6dce92982faacefb068d7e5a24b9c5fa0a37926f07dd201b6aa",
  "dbname": "alatestdb",
  "planlist": [
    {
      "queryplan": [
        {
          "query_id": "bbaa",
          "username": "dba",
          "userpass": "none",
          "period": "ONE",
          "detail": "2026/09/12 12:30",
          "query_string": "select * from db_class;"
        }
      ]
    }
  ]
}
```
## Request Sample: execute once a Month
```
{
  "task": "setautoexecquery",
  "token": "cdfb4c5717170c5e99586a2763e2b6dce92982faacefb068d7e5a24b9c5fa0a37926f07dd201b6aa",
  "dbname": "alatestdb",
  "planlist": [
    {
      "queryplan": [
        {
          "query_id": "bbaa",
          "username": "dba",
          "userpass": "none",
          "period": "MONTH",
          "detail": "1 12:30",
          "query_string": "select * from db_class;"
        }
      ]
    }
  ]
}
```

## Request Sample: execute every minute
```
{
  "task": "setautoexecquery",
  "token": "cdfb4c5717170c5e99586a2763e2b6dce92982faacefb068d7e5a24b9c5fa0a37926f07dd201b6aa",
  "dbname": "alatestdb",
  "planlist": [
    {
      "queryplan": [
        {
          "query_id": "bbaa",
          "username": "dba",
          "userpass": "none",
          "period": "DAY",
          "detail": "EVERYDAY i1",
          "query_string": "select * from db_class;"
        }
      ]
    }
  ]
}
```


#
## Response JSON Syntax

| **Key** | **Description** |
| --- | --- |
| task | task name |
| status | execution result, success or failed. |
| note | if failed, a brief description will be given here |

#
## Response Sample

```json
{
   "__EXEC_TIME" : "396 ms",
   "note" : "none",
   "status" : "success",
   "task" : "setautoexecquery"
}
```
