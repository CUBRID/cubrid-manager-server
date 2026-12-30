# CMS API 테스트 (test_tasks.py)

`test_tasks.py`는 실행 중인 CUBRID Manager Server(CMS)의 JSON API를 실제로 호출해,
각 task가 기대한 결과(성공/실패)를 내는지 검증하는 통합 테스트다. CMS가 노출하는
HTTPS 인터페이스(`cm_port`, `/cm_api`)를 그대로 사용한다.

---

## 1. 사전 조건

- `test_tasks.conf`에 접속 대상이 적혀 있을 것. **이 파일이 없으면 테스트는
  시작되지 않고 경고를 출력한 뒤 종료한다.**
- CUBRID가 설치되어 있고 `CUBRID` / `CUBRID_DATABASES` 환경변수가 설정되어 있을 것
- CMS(`cub_manager`)가 실행 중일 것 (`cubrid manager start`)
- `python3` (표준 라이브러리만 사용, 추가 패키지 불필요)
- CM 관리자 계정 정보. 기본값은 `admin` / `admin`이며 `task_test_case/<세트>/login`에 들어 있다.

CMS는 `cm_port`에서 **HTTPS(자체 서명 인증서)** 로 서비스한다. 스크립트는 인증서를
검증하지 않도록 되어 있다(`ssl._create_unverified_context()`).

접속 대상은 `test_tasks.conf`가 정한다. 테스트 대상 CMS가 이 호스트에 있으리라는
보장이 없으므로, 주소는 로컬 설치본에서 알아내는 것이 아니라 설정으로 둔다.
`key value` / `key=value` 두 표기를 모두 인식하고 `#`부터는 주석이다.

```
cmsip 192.168.2.80    # CMS가 떠 있는 호스트
port  8001            # 그 호스트 $CUBRID/conf/cm.conf의 cm_port
```

---

## 2. 실행 방법

```sh
cd server/test

# 기본 테스트 세트(task_status_check) 실행
./run_tests.sh

# 다른 세트 실행
./run_tests.sh task_test_case/task_result_check.txt
./run_tests.sh task_result_check.txt

# 결과 파일 비교 모드 (.answer 대조). 버전을 생략하면 11.4
./run_tests.sh -fc task_result_check.txt
./run_tests.sh -fc 11.4 task_result_check.txt

# 기준값(.answer) 재생성 -- 이 옵션 없이는 생성되지 않는다
./run_tests.sh -a 11.4 task_result_check.txt

# 목록의 sleep 줄 무시 (비동기 처리가 없는 서버용)
./run_tests.sh -ns

# 동기로 실행된 요청이 http_timeout을 넘기면 실패로 처리 (기본은 경고만, 4.5 참고)
./run_tests.sh -st

# task_test_case/ 의 모든 세트를 차례로 실행 (이름으로만 실행하는 세트는 제외, 4.10 참고)
./run_tests.sh --all

# 단건 응답을 실제 토큰으로 덤프 (문서 검증/작성용)
./run_tests.sh --dump getbrokersinfo checkfile

# 리포트와 .result 파일 정리
./run_tests.sh --clean
```

`run_tests.sh`는 인자를 그대로 `test_tasks.py`에 넘긴다. 러너를 직접 불러도 된다.

```sh
python3 test_tasks.py                          # task_status_check
python3 test_tasks.py task_result_check.txt
python3 test_tasks.py task_result_check.txt -fc
python3 test_tasks.py task_result_check.txt -fc 11.5
python3 test_tasks.py task_result_check.txt -a 11.4
```

`-fc`와 `-a`는 함께 쓸 수 없다. 하나는 기준값과 대조하고 하나는 기준값을 갈아치우므로,
같이 주면 오류로 끝난다.

JUnit XML은 항상 세트 이름으로 생성된다(`TEST_XML` 환경변수는 없어졌다).
`task_status_check.txt`를 돌리면 `log/task_status_check.xml`과
`log/task_status_check_detail.xml`이 나온다.

종료 코드: 하나라도 기대와 다르면 **1**, 전부 통과하면 **0** 이다.

출력은 task별로 색상 표시된다. 초록 = 기대대로, 빨강 = 기대와 다름
(`expected <A>, got <B>`).

---

## 3. 디렉터리 / 파일 구조

테스트는 **세트(test set)** 단위다. 세트 하나는 *목록 파일* 과 그 목록이 가리키는
*케이스 디렉터리* 로 이루어지고, 리포트도 세트 이름을 따른다.

```
server/test/
  run_tests.sh                        실행 스크립트 (옛 Makefile 대체)
  test_tasks.py                       러너 본체
  task_test_case/
    task_status_check.txt             세트 1: 목록 (status 필드로 판정)
    task_status_check/<case>          그 세트의 요청 JSON (확장자 없음)
    task_result_check.txt             세트 2: 목록 (.answer 대조로 판정)
    task_result_check/<case>          요청 JSON (버전 무관, 공통)
    task_result_check/11_4/           CUBRID 버전별 기준값 디렉터리
      <case>.answer                     기준 응답 (커밋 대상)
      <case>.result                     -fc 실행 결과 (git 미추적)
    task_result_check/11_5/  11_2/  11_0/  10_2/
    task_auth_check.txt               세트 3: 권한 검사 (CMS 사용자별, 4.8 참고)
    task_auth_check/<case>            그 세트의 요청 JSON
    task_session_ip_check.txt         세트 4: 요청 IP 검사 (session_ip_check, 4.10 참고)
    task_session_ip_check/<case>      그 세트의 요청 JSON
    task_sendmail_check.txt           세트 5: sendmail (cm.conf smtp_server, 4.12 참고)
    task_sendmail_check/<case>        그 세트의 요청 JSON
    task_cancel_check.txt             세트 6: 실행 중인 작업 취소 (canceltask, 4.13 참고)
    task_cancel_check/<case>          그 세트의 요청 JSON
  unit/                               단위 테스트 (CUBRID 빌드 없이 실행, unit/README.md)
  task_test_config/                   케이스가 읽을 픽스처
    test_analyzecaslog.sql.log          analyzecaslog 용 CAS 로그
    tmp_file_for_test/                  getcaslogtopresult / removecasrunnertmpfile 용
  log/                                리포트 출력 (git 미추적)
    task_status_check.xml
    task_status_check_detail.xml
```

케이스 파일에 **확장자를 붙이지 않는다.** `<case>` / `<case>.answer` / `<case>.result`가
한 묶음으로 나란히 놓이도록 하기 위한 것이다.

목록 파일 이름이 곧 케이스 디렉터리 이름이다. 새 세트를 만들려면 목록 파일
`task_test_case/<이름>.txt`와 같은 이름의 디렉터리 `task_test_case/<이름>/`을 두면 된다.
러너에는 목록 파일 이름만 넘긴다.

---

## 4. 동작 방식

### 4.1 실행 흐름

1. **접속 정보 로드** — `load_config()`가 `test_tasks.conf`에서 `cmsip`과 `port`를
   읽는다. 파일이 없거나, 두 키 중 하나가 빠졌거나, `port`가 숫자가 아니거나,
   해석할 수 없는 줄이 있으면 **요청을 보내기 전에** 경고를 출력하고 종료한다.
   기본 호스트로 폴백하지 않는 것은, 그럴 경우 아무것도 검증하지 못하거나 더
   나쁘게는 남의 서버를 상대로 테스트를 돌리게 되기 때문이다.
2. **이전 실행 잔재 정리** — `reset_leftovers()` (전체 실행에서만)
   - `sweep_stale_helpers()`로 남아 있는 보조 프로세스 회수
   - `reset_test_dbs()`로 테스트가 만든 DB 디렉터리 · `databases.txt` 항목 ·
     살아남은 `cub_server <db>` 프로세스 정리
   - `remove_name_match_decoys()`로 로그 파일 이름 매칭 미끼 정리 (4.11 참고)
   - `remove_exec_write_files()`로 `file_exec_*` 케이스의 파일 정리 (4.8 참고)
   - `remove_script_files()`로 `runscript` 스크립트와 `script_path` 케이스의 파일 정리 (4.8 참고)
   - `remove_copy_dirs()`로 `file_exec_copy` 케이스의 디렉터리 정리 (4.8 참고)
   - `remove_createdb_dirs()`로 `file_exec_createdb` 케이스의 디렉터리 정리 (4.8 참고)
   - 마지막의 `clean_env()`와 같은 일을 **시작 시점에 먼저** 한 번 더 한다.
     `SIGKILL`로 죽은 실행은 `finally`에 도달하지 못해 잔재를 남기는데, 그것이
     다음 실행까지 번지지 않게 하려는 것이다.
   - **`restart_services()`보다 먼저** 도는 것이 중요하다. 남아 있는
     `cub_server <db>`는 `cubrid service stop` **전에** 죽어야 한다. 그러지 않으면
     곧 삭제될 볼륨을 붙든 채로 서비스가 다시 올라온다.
   - 이 시점에는 서버가 없어 `getenv`를 쓸 수 없으므로 경로를 환경변수에서 얻는다.
     `build_env()`가 `getenv`가 알려준 경로로 `reset_test_dbs()`를 한 번 더 부르는
     이유가 이것이다(둘이 다를 수 있다).
3. **서비스 재시작** — `restart_services()` (전체 실행에서만, `--dump`는 건너뜀)
   - `cubrid service stop` → `mon_data/*` 삭제 → `cubrid service start`
     → `cubrid server start demodb` → `cm_port` 응답 대기
   - 중단된 이전 실행이 남긴 클라이언트/서버/모니터링 메타 불일치를 한 번에 털어낸다.
     모니터링 파일은 정지 상태에서만 안전하게 지울 수 있고, 재기동 시 CMS가 다시 만든다.
4. **세션 준비** — `init_env()`
   - 그 세트의 `login` 케이스로 로그인 → **실제 토큰** 획득
     (실패 시 비밀번호를 대화식으로 입력받아 재시도)
   - `getenv`로 `CUBRID` / `CUBRID_DATABASES` 실제 경로를 받아 치환에 사용
5. **환경 구성** — `build_env()`
   - `reset_test_dbs()` 재실행 (2번 참고: 이번에는 `getenv`가 알려준 경로로)
   - `copydb_advance`가 복사할 `destinationdb1` 디렉터리 생성
   - `getcaslogtopresult` / `removecasrunnertmpfile`가 읽을 픽스처를 `$CUBRID/tmp`로 복사
   - `removelog`용 일회용 파일과 `runscript`용 스크립트(`$CUBRID/conf/test_runscript.sh`, 0700) 생성.
     `runscript`는 `$CUBRID/conf` 바로 아래의, CMS 실행 사용자나 root만 바꿀 수 있는 스크립트만
     실행하므로 러너는 CMS와 같은 사용자로 돌아야 하고 `$CUBRID/conf`는 group/others 쓰기 권한이
     없어야 한다
   - `make_loaddb_input()`이 `loaddb`가 소비할 일회용 덤프를 만든다
     (`loaddb`는 `delete_orignal_files:"y"`라 입력을 지운다. 예전에는 demodb의 원본
     덤프를 가리켜서 직전 실행의 `unloaddb` 결과에 의존했다)
   - **`null` 응답을 피하기 위한 사전 데이터**를 만든다 (4.7 참고):
     `analyzecaslog`용 CAS 로그 픽스처와 `getfolderswithkeyword`가 찾을 디렉터리
   - `make_name_match_decoys()`가 로그 파일 이름 매칭 케이스의 미끼를 `$CUBRID/log`에
     만든다 (4.11 참고)
   - `make_exec_write_files()`가 `file_exec_*` 케이스가 쓰려는 실행 파일, 그 링크,
     실행 권한이 없는 파일, 백업(`.bak`)이 실행 파일인 파일을 `$CUBRID/tmp`에 만든다 (4.8 참고)
   - `make_script_path_files()`가 `script_path` 케이스의 스크립트를 `$CUBRID/conf`(정상, group·others
     쓰기 가능, 바깥을 가리키는 링크, 하위 디렉터리), `$CUBRID/tmp`, `$CUBRID_DATABASES`에 만든다 (4.8 참고)
   - `make_copy_dirs()`가 `file_exec_copy` 케이스의 복사 원본과 실행 파일이 있는 대상 디렉터리를
     `$CUBRID/tmp`에 만든다 (4.8 참고)
   - `make_createdb_dirs()`가 `file_exec_createdb` 케이스의 실행 가능한 `cubrid.conf`, `extvol.spec`이 든
     디렉터리를 `$CUBRID_DATABASES`에 만든다 (4.8 참고)
   - 중단된 실행이 남긴 dbmt 사용자 `yifan`을 best-effort로 제거
   - `wait_for_mon_data()`가 첫 모니터링 수집이 끝날 때까지 대기
     (그 전에는 `vol_mon`이 없어 `set_mon_interval`이 실패한다)
   - `start_kill_targets()`가 `killprocess` / `killtransaction`의 대상을 만들고
     실제 id를 플레이스홀더에 채운다 (4.3 참고)
6. **본 실행** — `do_all_jobs()`가 세트의 목록 파일을 순서대로 처리
7. **정리** — `clean_env()`가 보조 프로세스를 종료하고 임시 DB와 4.11의 미끼를 정리
   (`finally` + `atexit` + `SIGTERM`/`SIGHUP` 핸들러로 비정상 종료에서도 실행)
8. **리포트** — JUnit XML 기록, 실패 수만큼 종료 코드 반영
   - 세트 이름으로 **두 개**가 나온다. `log/<세트>.xml`은 통과/실패만 담은 간단한
     리포트(CI용), `log/<세트>_detail.xml`은 각 `<testcase>`에 **서버 응답 원문**을
     `<system-out>`으로 담는다.
   - 응답은 재직렬화하지 않고 **서버가 보낸 그대로** 저장한다. `docs/api/*.md`의
     Response Sample이 서버의 출력 형식을 그대로 인용하고 있어서, 다시 찍으면
     비교가 안 되기 때문이다.

> 실행이 `kill -9`로 죽으면 `clean_env()`가 돌지 못한다. 이때 csql 세션은 파이프가 닫혀
> 스스로 종료하므로 트랜잭션은 남지 않지만, 더미 `sleep`은 남는다. `start_kill_targets()`가
> `log/helper_pids`에 pid와 커맨드라인을 적어 두고, 다음 실행의 `reset_leftovers()`가
> 커맨드라인이 일치하는 경우에만 회수한다. 정리가 시작과 끝 양쪽에 있는 이유가 이것이다.

### 4.2 토큰 처리 (중요)

러너가 매 요청 직전에 **로그인으로 얻은 실제 토큰을 채워 넣는다**(`send_one`과
`dump_one`의 `req["token"] = token`). 따라서 케이스 파일의 토큰 값은 전송되지 않으며,
`"token": ""`로 비워 둔다. 과거에는 실행할 때마다 달라지는 만료된 토큰 문자열이
파일마다 하드코딩돼 있었는데(30가지), 아무 의미가 없어 전부 빈 문자열로 정리했다.
새 케이스를 만들 때도 `"token": ""`로 두면 된다(키를 생략해도 동작한다).

예외는 `"token": "$CASE_LOGIN_TOKEN"`이다. 이 요청은 같은 케이스에서 마지막으로 성공한
`login` 요청이 받은 토큰으로 보낸다. 다른 CMS 사용자로 실행해야 하는 권한 검사(4.8)에
쓴다.

### 4.3 요청 파일 포맷

`task_test_case/<세트>/<name>`은 하나의 JSON 객체(또는 객체 배열)다. 확장자는 없다.

```json
{
  "task": "getbrokerstatus",
  "token": "",
  "bname": "query_editor"
}
```

객체 **배열**이면 배열의 각 요청을 순서대로 보낸다(다단계 시나리오).

다음 플레이스홀더는 전송 전에 치환된다(`replace_env_vars`):

| 플레이스홀더 | 치환 값 |
| --- | --- |
| `$CUBRID` | `getenv`가 반환한 CUBRID 설치 경로 |
| `$CUBRID_DATABASES` | `getenv`가 반환한 databases 경로 |
| `$AUTO_DATE` | 다음 1분의 날짜 `YYYY-MM-DD` |
| `$AUTO_TIME` | 다음 1분의 시각 `HHMM` |
| `$AUTO_QUERY_TIME` | 다음 1분 `YYYY/MM/DD HH:MM` |
| `$TEST_KILL_PID` | `build_env()`가 띄운 더미 프로세스의 pid (`killprocess`용) |
| `$TEST_TRANINDEX` | `build_env()`가 demodb에 열어 둔 트랜잭션의 인덱스 (`killtransaction`용) |
| `$LAST_ASYNC_UUID` | 러너가 마지막으로 따라간 async 작업의 `uuid` (`gettaskstatus` 재조회용, 4.5 참고) |
| `$CASE_ASYNC_UUID` | 같은 케이스에서 `uuid`가 있던 마지막 응답의 `uuid`. 최상위 `uuid`에만 쓴다. 다른 값은 케이스 파일을 읽을 때 치환되지만 이것은 요청을 보내기 직전에 치환되므로, 케이스 안에서 시작한 작업을 가리킬 수 있다 (4.13 참고) |

`$AUTO_*`는 예약 작업(backup/exec query 등)을 “곧 실행되도록” 만들기 위한 것이다.
`task_result_check`/`task_status_check`의 `setbackupinfo`·`setautoexecquery`는 이것을 쓰지 않고
**2099-12-31 23:59**로 예약한다. 다음 1분으로 예약하면 잡이 `stopdb` 뒤에 발동할 수 있고, 그러면
매니저가 꺼진 `alatestdb`에 SA 모드로 백업이나 `csql --SA-mode`를 띄운다. 그 프로세스가 DB를 잡고
있는 동안 뒤의 `loaddb`(`... is in use by user cubrid on process ...`)와 `restoredb`(`Database(alatestdb)
is running in standalone mode`)가 간헐적으로 실패했다. `deletebackupinfo`·`setautoexecquery_clear`로
지우는 것만으로는 막지 못한다: 매니저는 예약 파일을 mtime(초 단위)으로 다시 읽으므로, 같은 초 안의
등록과 삭제는 삭제가 반영되지 않을 수 있다. 등록·조회 응답은 그대로 검사되고, 실제 실행은 이 세트에서
검사하지 않는다(실행 결과를 보는 `get*errlog`는 원래 status 전용이다).
`$TEST_*`는 고정 id(pid `99999`, tranindex `2(+)`)로는 어느 호스트에서도 통과할 수 없던
두 케이스를 결정적으로 만들기 위한 것이다.

### 4.4 시나리오 파일: `task_test_case/<세트>.txt`

한 줄에 케이스 하나. 문법:

```
<name>              # 결과 비교 대상. -fc 에서 <name>.answer 와 대조한다
<name>,success      # status 만 검사 (success 기대). 기준값을 갖지 않는다
<name>,failure      # status 만 검사 (failure 기대). 부정 테스트
<name>,sync         # status 만 검사 (success 기대) + 동기 응답이어야 함
                    # (uuid / job-status 가 있으면 실패, 4.5 참고)
sleep <초>          # 다음 케이스 전까지 대기 (예: sleep 10, sleep 20)
cm_conf <key>=<value>  # cm.conf 변경 후 manager 재시작
cm_restart          # cm.conf를 바꾸지 않고 manager만 재시작
statdump_procs <db> <개수>  # 이 호스트의 <db> statdump 프로세스 수 검사
no_tmp_file <prefix>  # $CUBRID/tmp 에 <prefix> 로 시작하는 파일이 없는지 검사
autojobs_conf <service>.<key>=<value>  # autojobs.conf 를 API를 거치지 않고 직접 변경
                    # 빈 줄은 무시 (가독성용 구분)
// ...              # '/'로 시작하면 주석/구분 헤더 (실행 안 함)
```

### `sleep <초>` — 비동기 task 뒤의 대기

일부 task는 **작업이 끝나기 전에 응답한다.** 요청은 성공으로 돌아오지만 DB는 아직
바쁘고, 같은 DB를 건드리는 다음 케이스가 거부된다. 서버가 상호 배타로 막는 task라면
`another task is running` 류로 실패한다.

케이스 파일이 아니라 **목록에 적는다.** 대기가 필요한지는 그 케이스의 성질이 아니라
바로 뒤에 무엇이 오는지에 달린 시나리오 문제이기 때문이다.

```
createdb
sleep 10
startdb
sleep 10
```

- 값은 초 단위, 소수점도 된다 (`sleep 0.5`)
- 무거운 케이스는 그 줄만 올리면 된다 (`sleep 20`)
- 실패를 기대하는 케이스(`,failure`)에는 붙이지 않는다. 거부된 요청은 아무 작업도
  시작하지 않는다

`uuid`를 돌려준 요청은 러너가 끝날 때까지 기다린다(4.5의 자동 폴링). `sleep` 줄은
응답에 `uuid`가 없는데도 작업이 뒤에서 이어지는 경우를 위한 것이다.

**`-ns` / `--no-sleep`** — 목록의 `sleep` 줄을 전부 무시한다. 비동기 처리가 들어가지
않은 서버에는 기다릴 이유가 없고, 대기가 실행 시간의 대부분이기 때문이다. 목록 하나로
두 종류의 서버를 다 검증할 수 있다.

```sh
./run_tests.sh -ns
./run_tests.sh -ns -fc 11.4 task_result_check.txt
```

무시된 줄은 로그에 `sleep 10 (ignored, --no-sleep)`으로 남아, 목록에 대기가 있었는데
건너뛴 것인지 애초에 없었던 것인지 구분된다.

현재 두 목록에는 아래 task를 성공 기대로 실행하는 케이스 뒤에 `sleep 10`이 들어 있다
(각 36곳, 실행 시간 6분 증가).

```
addvoldb  backupdb  broker_restart  broker_start  broker_stop  checkdb
compactdb  copydb  createdb  deletedb  ha_reload  ha_start  ha_stop
loaddb  lockdb  optimizedb  renamedb  restoredb  start_statdump
startbroker  startdb  stop_statdump  stopbroker  stopdb  unloaddb
```

### `cm_conf <key>=<value>` — cm.conf 변경과 manager 재시작

manager는 cm.conf를 시작할 때만 읽으므로, 설정에 따라 동작이 바뀌는지 보려면 설정을 바꾸고
다시 시작해야 한다. 목록에 다음 줄을 두면 러너가 `$CUBRID/conf/cm.conf`의 `[cm]` 절에서 그
항목을 바꾸고 `cubrid manager stop` / `start`로 다시 시작한다.

```
cm_conf session_ip_check=enforce     # 항목을 이 값으로 (없으면 추가)
cm_conf session_ip_check             # 항목을 지움 (서버 기본값으로)
```

- 다시 시작하면 모든 세션이 끝나므로, 러너는 자기 토큰을 새로 로그인해 받는다. 케이스 안의
  `$CASE_LOGIN_TOKEN`은 케이스마다 새로 로그인하므로 영향이 없다.
- 주석 처리된 줄(`#session_ip_check=log`)은 건드리지 않는다.
- 세트 끝에서 바꾼 항목을 되돌리는 줄을 둔다. 중간에 멈춘 실행이 남긴 변경은 다음 실행의
  시작에서 `cmstest_backup`으로 복원된다(`prepare_confs ()`).
- manager가 이 호스트에 있어야 한다. 로컬 환경을 준비하지 않는 세트(`task_ha_result_check`)에서는
  쓸 수 없다.

### `autojobs_conf <service>.<key>=<value>` — autojobs.conf 직접 변경

`setautojobconf`를 거치지 않고 `$CUBRID/conf/autojobs.conf`의 `<service>` 객체에 문자열 항목을 쓴다.
현재 `setautojobconf`가 저장하지 않는 항목 (예: `mail_config.smtp_server`)이 이전 버전에서 남은 파일을 만들어,
manager가 그 값을 쓰지 않는지 확인할 때 쓴다.

```
autojobs_conf mail_config.smtp_server=127.0.0.1:25252   # 항목을 이 값으로 (없으면 추가)
autojobs_conf mail_config.smtp_server                   # 항목을 지움
```

- manager는 요청마다 `autojobs.conf`를 새로 읽으므로 재시작하지 않는다.
- 임시 파일에 쓴 뒤 rename으로 바꾼다 (manager가 쓰는 방식과 같음). 파일 모드는 유지한다.
- 파일이 JSON이 아니면 실행을 멈춘다.
- `autojobs.conf`는 `cmstest_backup`의 복원 대상이 아니므로, 목록 끝에서 바꾼 항목을 지우는 줄을 둔다.
- `cm_conf`와 마찬가지로 manager가 이 호스트에 있어야 한다.

### `cm_restart` — 설정 변경 없는 manager 재시작

`cm_conf`와 같은 방법 (`cubrid manager stop` / `start`, 러너 토큰 재발급)으로 manager만 다시
시작한다. cm.conf는 건드리지 않는다. manager가 띄우고 남겨 둔 프로세스 (statdump) 도 그대로
두므로, 재시작한 manager가 그것을 어떻게 다루는지 확인하는 데 쓴다. `cm_conf`와 마찬가지로
manager가 이 호스트에 있어야 한다.

### `statdump_procs <db> <개수>` — statdump 프로세스 검사

이 호스트에서 러너와 같은 사용자로 실행 중인 `<db>`의 statdump가 정확히 `<개수>`개인지 검사하고,
케이스 하나처럼 성공/실패로 기록한다. dispatcher (`cubrid statdump`) 는 자기 인자를 지우므로
(엔진의 `hide_cmd_line_args ()`) `statdump -i <n> <db>[@host]`가 남는 worker만 센다.

- 개수가 맞을 때까지 최대 10초 기다린다. `stop_statdump` 직후처럼 프로세스가 끝나는 중이어도
  `sleep`이 필요 없다.
- 개수가 1이면 pid도 본다. 앞선 `statdump_procs <db> 1`에서 본 pid와 같아야 하고, 바로 앞
  응답에 `pid`가 있으면 그 값과도 같아야 한다. 재시작 뒤의 `start_statdump`가 새로 띄우지 않고
  기존 statdump의 pid를 응답하는지를 이렇게 확인한다.
- 개수가 0이면 기억한 pid를 지운다.

```
start_statdump
statdump_procs demodb 1        # 1개, pid 기억
cm_restart
start_statdump_existing        # "launch":"existing"
statdump_procs demodb 1        # 여전히 1개, 같은 pid, 응답 pid와 같음
cm_restart
stop_statdump                  # 재시작 직후의 stop
statdump_procs demodb 0
```

**`,<status>`가 붙으면 그 케이스는 status 검사 전용이다.** `-a`로도 기준값을 만들지 않고,
`-fc`에서도 선언한 status로만 판정한다. 쓰는 경우는 두 가지다.

- **부정 테스트** — `userverify_fail,failure` 처럼 서버가 거부해야 하는 케이스
- **기준값을 가질 수 없는 케이스** — 응답이 실행과 함께 자라는 것들 (4.5 참고)

**`,sync`** 는 `,success`처럼 status 전용이면서, 응답이 **동기 응답**인지도 본다. 응답에
`uuid`나 `job-status`가 있으면 status와 상관없이 실패(`async`)로 기록하고, 자동 폴링도 하지
않는다. async를 지원하지 않는 task에 `"async":"yes"`를 보내면 무시되고 동기로 실행된다는
것을 확인하는 데 쓴다.

```
// "async" on a task that does not support it is ignored: plain synchronous run
getdbsize_async,sync
```

- `<name>`은 그 세트의 케이스 디렉터리에 있는 파일명과 일치해야 한다
  (`task_test_case/<세트>/<name>`, 확장자 없음).
- 실행 **순서에 의미가 있다**. 예: `createdb` → `startdb` → … → `deletedb`.
  상태를 만드는 케이스가 그것을 쓰는 케이스보다 먼저 와야 한다.
- 두 세트(`task_status_check`, `task_result_check`)는 같은 목록으로 시작한다.
  판정 방식만 다르다(4.5 참고).

### `no_tmp_file <prefix>` — 임시 파일 잔존 검사

manager가 임시 파일을 쓰는 `$CUBRID/tmp` 에 `<prefix>` 로 시작하는 파일이 하나도 없는지 검사하고,
케이스 하나처럼 성공/실패로 기록한다. 남은 파일이 있으면 그 이름을 note에 적는다.

- `class-names` 를 임시 파일에 쓰는 task (checkdb의 `checkdb_input_class`, compactdb의
  `compactdb_input_class`) 의 케이스 뒤에 두어, 성공, 실패, `async` 어느 경로로 끝나도 파일이
  지워지는지 확인한다.
- 응답이 작업보다 먼저 오는 서버에서는 `sleep` 뒤에 둔다.
- `cm_conf`와 마찬가지로 manager가 이 호스트에 있어야 한다.

```
checkdb_classnames,success
no_tmp_file checkdb_input_class
checkdb_classnames_noclass,failure
no_tmp_file checkdb_input_class
```

### 4.5 판정 방식 — status 검사와 결과 파일 검사

판정 방식이 두 가지 있고, `-fc` / `--file-check` 옵션으로 고른다.

**(1) status 검사 (기본)**

각 요청의 응답에서 `status`를 읽어 기대값과 비교한다.
- 목록에 `,<status>`가 없으면 `success`를 기대
- `,failure`가 붙은 줄은 `failure`를 기대 (필수 파라미터 누락, 잘못된 값 등 검증)

응답이 JSON이 아니면 그 자체를 실패로 기록한다.

기본 실행은 **파일을 아무것도 쓰지 않는다.** 기준값 생성은 `-a` / `--answer`를 줘야
일어난다. 오늘의 응답을 내일의 기준값으로 삼는 일은 명시적으로 요청해야 한다는 원칙이다.

**async 작업의 자동 폴링**

응답이 `"job-status":"running"`과 `uuid`를 담고 있으면 작업이 아직 끝나지 않은 것이다.
두 가지 경우가 있다.

- 요청에 `"async":"yes"`를 넣은 경우 (`docs/api/async_readme.md`의 25개 task)
- `"async"` 없이 보냈지만 서버의 `http_timeout`(기본 30초)을 넘긴 경우. 이때 즉시 응답은
  `"status":"failure"`, `"note":"timeout"`이지만 작업은 뒤에서 계속 돈다

러너는 이 응답으로 판정하지 않는다. 같은 토큰으로 `gettaskstatus`에 그 `uuid`를 보내
`job-status`가 `running`이 아닐 때까지 폴링하고, **최종 응답**으로 판정한다
(`send_one()` → `follow_job()`).

- 판정은 최종 응답의 `status`다. `job-status:"error"`인 작업은 `status:"failure"`이므로
  `,failure` 케이스로 검증할 수 있다
- `gettaskstatus`가 `uuid not found`를 돌려주면(예: 그사이 CMS 재시작) 그 응답이 최종 응답이다
- 폴링 간격은 `ASYNC_POLL_SEC`(1초), 최대 대기는 `ASYNC_WAIT_SEC`(600초)다. 넘기면
  `timeout`으로 실패를 기록한다
- 콘솔에는 `job <uuid> running ... polling gettaskstatus`와 `job <uuid> ended after N s`가
  찍히고, 결과와 상세 XML에는 최종 응답만 남는다
- 동기로 실행된 요청이 `http_timeout`을 넘긴 경우(즉시 응답의 `note`가 `timeout`)는
  **timeout fallback**으로 따로 표시한다. task가 느려진 회귀는 최종 결과가 `success`여도
  놓치면 안 되기 때문이다
  - 판단은 즉시 응답의 `note`로만 한다. async를 지원하는 task에 `"async":"yes"`를 보내면
    `note`가 `none`이라 해당되지 않고, 지원하지 않는 task(예: `getdbsize`)에 보낸
    `"async":"yes"`는 무시되고 동기로 실행되므로 timeout이 나면 해당된다
  - 그 자리에서 `warning: <case> ran past http_timeout ...` 경고를 찍고, 실행이 끝나면
    `N request(s) ran past http_timeout ...` 아래에 케이스, 최종 status, 걸린 시간, `uuid`를
    모아 보여 준다. 상세 XML의 해당 `<testcase>`에는 `timeout_fallback` property가 붙는다
  - 기본은 경고만 하고 판정은 최종 결과로 한다
  - **`-st` / `--strict-timeout`** 을 주면 그런 케이스를 실패로 센다. `-fc`에서 결과 파일이
    기준값과 같아도, `,failure` 케이스여도 실패다
- `uuid`는 받은 문자열 그대로 보낸다. 19자리까지 가능해 double로 바꾸면 값이 깨진다
- 따라간 작업의 `uuid`는 `$LAST_ASYNC_UUID`에 남는다. 다음 케이스가 끝난 작업을 다시
  조회할 때 쓴다 (`gettaskstatus_done`, `gettaskstatus_failed`). `gettaskstatus_failed`는
  `startdb_async_fail`이 실제로 async 작업으로 실행됐는지도 확인한다. 동기로 실패했다면 이 값이
  그 전 `checkdb_async`의 성공한 작업을 가리키므로 `,failure` 기대와 어긋나 실패한다
- `-fc`에서는 `uuid`를 `VOLATILE_KEYS`로 가린다
- `--dump`도 즉시 응답 다음에 최종 응답을 출력한다

`,sync` 케이스는 자동 폴링을 하지 않는다(4.4 참고).

**(2) 결과 파일 검사 (`-fc`, `--file-check`)**

각 케이스의 응답을 `<case>.result`로 쓰고, 앞서 만들어 둔 `<case>.answer`와 비교한다.
- 내용이 같으면 **success**
- 다르면 **failed** (첫 번째로 달라진 줄을 함께 출력한다)
- `.answer`가 없으면 **failed**. 비교 대상으로 올려놨는데 기준값이 없는 것은 메워야 할
  구멍이므로 조용히 넘기지 않는다. `-a`로 만들면 된다

이 모드에서는 `status` 값이 아니라 **비교 결과가 판정**이다. 따라서 `status`는 그대로인데
응답 내용이 바뀌는 회귀를 잡을 수 있고, 반대로 부정 케이스가 같은 이유로 계속 거부되는
것도 통과로 본다.

**status 전용 케이스** — 목록에 `,<status>`가 붙은 줄은 이 모드에서도 비교하지 않고
(1)의 status 판정을 그대로 쓴다. 출력에 `(status only)`가 붙고, 마지막에 그 건수를
따로 알려준다. 비교할지 status로 볼지는 **`.answer` 파일의 유무가 아니라 목록의 선언**이
결정한다.

**기준값 생성 (`-a`, `--answer`)**

```sh
./run_tests.sh -a 11.4 task_result_check.txt
```

`,<status>`가 없는 케이스만 `<case>.answer`를 새로 쓴다. status 전용 케이스는 건너뛴다.
`-fc`와 동시에 줄 수 없다.

**버전별 기준값**

같은 요청이라도 엔진 버전이 다르면 응답이 다르다. 그래서 기준값은 **CUBRID 버전 디렉터리**
안에 둔다.

```
task_test_case/task_result_check/11_4/<case>.answer
task_test_case/task_result_check/11_4/<case>.result
```

버전은 `-a` / `-fc`에 **맨 인자**로 준다. `11.4`와 `11_4` 둘 다 인식하고, 생략하면
`DEFAULT_VERSION`(현재 `11_5`)을 쓴다. 목록 파일은 `.txt`로 끝나고 버전은 `숫자_숫자`
꼴이라 순서에 상관없이 구분된다. 모르는 버전은 거부한다.

```sh
./run_tests.sh -a  11.4 task_result_check.txt   # 11_4/ 에 기준값 생성
./run_tests.sh -fc 11.5 task_result_check.txt   # 11_5/ 기준값과 대조
```

디렉터리는 `KNOWN_VERSIONS`(`10_2`, `11_0`, `11_2`, `11_4`, `11_5`)에 선언되어 있다.
새 버전을 추가하려면 여기에 넣고 그 버전 엔진에서 `-a`를 한 번 돌리면 된다.

11.5는 엔진에 release 브랜치가 아직 없으므로, `11_5/` 기준값은 CMS API test workflow가
빌드하는 엔진 `develop` 최신 소스를 따른다. develop의 엔진 변경으로 응답이 바뀌면 기준값을
그 응답으로 갱신하므로, 그보다 오래된 11.5 빌드에서는 맞지 않는 케이스가 생긴다. 예를 들어
CBRD-29163은 CBRD-27508 (HA 시스템 클래스 추가) 과 CBRD-28648 (`broker_restart` 뒤 CAS
상태) 에 맞춰 `classinfo`, `compactdb`, `userinfo` 계열과 `getdiagdata` 계열을 갱신했다.
오래된 11.5 빌드로 `-fc`를 돌리려면 엔진을 develop 최신으로 올리거나, 그 빌드에서 `-a 11.5`로
기준값을 다시 만들어 비교한다. 이렇게 만든 기준값은 커밋하지 않는다.

버전을 나눈 이유가 되는 실제 사례가 있다. `dbmtuserlogin`은 11.4에서는 성공하지만
11.5에서는 실패한다. CMS가 던지는 고정 SQL이 `db_user.groups`의 원소를 객체로 보고
`SET{t.g.name}`을 쓰는데, 11.5에서는 그 원소가 이름(varchar)이라 타입 오류가 난다
(`cm_job_task.cpp:10173`). 하나의 기준값으로는 두 버전을 함께 담을 수 없다.

배열 케이스(요청 여러 건)는 응답을 순서대로 이어 붙여 한 파일에 담는다.
케이스 하나가 결과 파일 하나에 대응한다.

**정규화** — 실행마다 달라지는 값은 비교 전에 걸러낸다. 그대로 비교하면 서버 동작이
같아도 매번 실패한다.

| 대상 | 처리 |
| --- | --- |
| `__EXEC_TIME` | 응답에서 제거 |
| CUBRID 설치 경로 | `$CUBRID`로 환원 |
| databases 경로 | `$CUBRID_DATABASES`로 환원 |
| 호스트 이름 | `$HOSTNAME`으로 환원 |
| `getenv`의 `osinfo_detail` | 이 호스트의 os-release로 만든 기대값과 같으면 `$OSINFO_DETAIL`로 환원 (아래 설명) |
| `VOLATILE_KEYS`의 키 | 값을 `<volatile>`로 치환 |
| `VOLATILE_PATTERNS`에 걸리는 문자열 | `<timestamp>` / `<date>` / `_<tmpid>` / `<size>` 등으로 치환 |
| `UNORDERED_LISTS`의 목록 | 정해진 항목으로 정렬 (`getlogfileinfo`의 `logfile`, `dbspaceinfo`의 로그 볼륨, `classinfo`의 `class`, `userinfo`의 `user`) |
| `compactdb`의 `log.line` | 각 pass의 클래스 줄을 이름순으로 정렬하고 `<n> instances.`, `<n> objects processed.`의 수를 `<count>`로 치환 |

`VOLATILE_KEYS`는 **키 이름**으로 가린다. 값 전체가 실행마다 바뀌는 것들이다:
`pid`, `as_pid`, `as_psize`, `as_lat`, `time`, `tran_time`, `tranindex`,
`cpu_*`, `mem_*`, `free_size`, `freespace`, `size`, `total`, `token`, `uuid`, `sizelock`
(`lockdb`의 락 테이블 메모리. 실행 중 잡은 락의 양과 엔진 빌드에 따라 달라진다).

`getenv`의 `osinfo_detail`은 서버 호스트의 os-release로 만든 OS 정보다. os-release(5)대로
`/etc/os-release`를 읽고, 그 파일이 없을 때만 `/usr/lib/os-release`를 읽는다. "NAME VERSION"을 쓰고,
VERSION이 없으면 PRETTY_NAME, "NAME VERSION_ID", NAME 순으로 대신한다. 서버를 로컬에서
준비하는 세트(`NO_LOCAL_ENV_SETS`가 아닌 세트)는 서버와 같은 호스트에서 돌므로, `test_tasks.py`가
시작할 때 이 호스트의 os-release를 같은 규칙으로 직접 읽어 기대값을 만들고(`osinfo_detail of this host: ...`로
출력) 응답 값이 그와 같으면 `$OSINFO_DETAIL`로 환원한다. 다르면 실제 값이 남아 케이스가 실패한다.
서버가 값을 읽지 못해 `Unknown`을 돌려주는 경우도 여기서 잡힌다. 기대값을 만드는 파서는 서버 코드가
아니라 os-release(5) 규칙대로 따로 작성했다. 호스트 파일 하나로는 만들 수 없는 입력(이스케이프, 닫히지 않은
따옴표, 잘못된 UTF-8, 자르기, 너무 긴 줄, `/usr/lib/os-release` 폴백)은 단위 테스트
`unit/test_os_release`가 확인한다. 그 밖의 세트(HA)는 서버가 다른 호스트에 있으므로
`<volatile>`로 가린다.

`classinfo`와 `compactdb`는 엔진이 카탈로그 힙에서 클래스를 찾는 순서대로 나열하고, `compactdb`는 카탈로그 크기를 센다. 둘 다 시스템 클래스에 컬럼이 하나 추가되는 엔진 변경만으로 바뀌므로(예: CUBRID CBRD-26076이 `_db_trigger`에 컬럼 두 개 추가) 순서와 수는 비교하지 않고, 어떤 클래스가 보고되는지만 비교한다.

`VOLATILE_PATTERNS`는 **모양**으로 가린다. 긴 문자열 안에 박혀 있어서 키 단위로는
못 거르는 것들이다.

| 예 | 나오는 곳 |
| --- | --- |
| `Fri Aug 21 08:11:54 2026` | `backupvolinfo`의 백업 볼륨 헤더 |
| `demodb_20260821_0813.err` | `paramdump`의 `error_log` |
| `2026/08/21 08:12:27`, `2026.08.21.08.12` | `getbrokerdiagdata`, `backupdbinfo` |
| `2026.08.21` | 로그 목록의 `lastupdate` |
| `log_run_res_142_1787267549_943250_982` | `executecasrunner`, `analyzecaslog`의 임시 파일 |
| `Memory Hard Limit:           171.88 MB`, `Max Plan Size:               42.97 MB` | `plandump`의 플랜 캐시 한도. 엔진의 계산식에 따라 달라지므로 수만 `<size>`로 치환 |

새 케이스를 넣고 `-fc`가 계속 실패하면, 출력된 "첫 번째로 달라진 줄"을 보고 키를
`VOLATILE_KEYS`에 넣거나 모양을 `VOLATILE_PATTERNS`에 추가한다.

**같은 케이스가 목록에 두 번 나오는 경우** — `startinfo`처럼 시나리오의 앞뒤에서 두 번
실행되면 응답이 서로 다르다. 두 번째부터는 `<case>.2.answer` / `<case>.2.result`로
따로 기준값을 갖는다.

**기준값을 가질 수 없는 케이스** — 아무리 마스킹해도 두 실행이 같아지지 않는 것들이다.
응답이 실행 자체와 함께 자란다. 목록에서 `,success`를 붙여 status 전용으로 선언한다.

| 케이스 | 이유 |
| --- | --- |
| `loadaccesslog,success` | 이 테스트가 계속 append 하는 매니저 access 로그를 그대로 돌려준다 |
| `getloginfo,success` | 실행마다 새로 생기는 서버 error 로그 파일이 목록에 추가된다 |
| `get_mon_statistic,success` | 그때까지 수집된 모니터링 샘플 개수만큼 돌려준다 |
| `getautoexecqueryerrlog,success` | auto exec query 에러 로그가 영구 누적된다. 게다가 요청이 아니라 **스케줄러**가 append 하므로, 예전처럼 질의를 다음 1분에 예약하면 기준값을 쓴 실행과 검사하는 실행 사이에 잡이 발동했는지가 타이밍 문제였다(지금은 2099년으로 예약해 발동하지 않는다, 4.3 참고). 다른 실행이 남긴 로그도 그대로 읽는다 |
| `getautoexecqueryerrlog_optional,success` | 위와 같은 로그를 읽는다 |
| `setautoexecquery_clear,success` | `setautoexecquery`가 등록한 질의를 빈 `queryplan`(`"planlist":[{"queryplan":[]}]`)으로 지운다. `ext_set_autoexec_query ()`는 `planlist[0].queryplan`이 없으면 `Parameter(planquery) missing`으로 거부하므로 `"planlist":[]`로는 지울 수 없다. 응답은 status뿐이다 |

정규화로 해결되는 것과 그렇지 않은 것의 차이는, 달라지는 부분이 **값 하나인지 구조인지**다.
값 하나면 `VOLATILE_KEYS` / `VOLATILE_PATTERNS`로 가릴 수 있고, 배열의 길이나 항목 수가
달라지면 가릴 방법이 없다.

### 4.6 `--dump` 모드

```sh
python3 test_tasks.py --dump <name> [<name> ...]
```

로그인해 **실제 토큰**으로 각 케이스를 1회 실행하고, 원본 JSON 응답을 그대로 출력한다.
전체 목록은 실행하지 않는다. 실제 응답값을 확인하거나 `docs/api/*.md` 문서를 검증·갱신할 때 쓴다.

### 4.7 `null` 응답을 만들지 않기 위한 사전 데이터

응답에 목록이 비어 있으면 서버는 `[]`가 아니라 **`null`**을 돌려준다
(`nv_to_json`, `cm_server_interface.cpp:359` — 빈 섹션은 기본값 `Json::Value`로 대입된다).
`status`만 보는 판정에서는 통과하지만, 정작 그 목록을 만드는 코드는 한 줄도 실행되지
않는다. 그래서 아래 항목은 `build_env()`가 미리 데이터를 만들어 둔다.

| 케이스 | `null`이던 필드 | 사전 작업 |
| --- | --- | --- |
| `analyzecaslog`, `analyzecaslog_option_no` | `resultlist` | 질의 2건이 담긴 CAS 로그 픽스처(`task_test_config/test_analyzecaslog.sql.log`)를 `$CUBRID/tmp`로 복사하고 케이스가 그것을 분석하게 한다 |
| `killtransaction` | `transactioninfo` | demodb에 트랜잭션을 **두 개** 연다. 하나를 죽이고 남은 하나가 목록에 잡힌다 |
| `getfolderswithkeyword` | `folders` | `$CUBRID/tmp/test_result_folder`를 만들고 케이스의 패턴을 `*result*`로 둔다 |
| `getfolderswithkeyword_multi` | `folders` | `$CUBRID/tmp/test_multi_folder_1`, `_2`와 파일 `test_multi_file`을 만들고 패턴을 `test_multi_*`로 둔다. 두 폴더가 모두 나오고 파일은 나오지 않아야 한다 |
| `adddbmtuser`, `setdbmtpasswd` | `dbauth` | `adddbmtuser` 케이스에 `dbauth`(demodb) 항목을 넣어 CM 사용자에게 DB 권한을 준다 |

주의할 점 두 가지.

- `analyzecaslog`를 살아 있는 CAS 로그로 겨누면 안 된다. 이 목록에는 브로커를 거쳐 SQL을
  보내는 케이스가 없어서 CAS 로그에 질의 기록이 남지 않고, `broker_log_top`이 빈 리포트를
  써서 다시 `null`이 된다. 픽스처를 쓰는 이유가 이것이다.
- `getfolderswithkeyword`의 `keyword`는 부분 문자열이 아니라 **glob 패턴**이다
  (`fnmatch`). `res`는 `res`라는 이름의 디렉터리만 찾는다.
- `getfolderswithkeyword`의 `keyword`는 `search_folder` 안의 이름 패턴만 받는다 (CBRD-29031).
  빈 값, 255바이트 초과, `/`, `\`, `:`, `..`, `<`, `>`, `"`, `|`, 제어 문자는 거부한다.
  `*`, `?`는 두 플랫폼 모두 와일드카드이고, `[`는 Linux (`fnmatch`)에서만 와일드카드이며
  Windows (`FindFirstFile`)에서는 일반 문자다. 케이스는 `getfolderswithkeyword_*`이다.

남아 있는 `null` 두 가지는 데이터 성격상 정상이라 그대로 둔다.

- `userinfo`의 DBA `authorization`/`groups`와 PUBLIC `groups` — DBA는 권한을 암묵적으로
  가지므로 `db_auth`에 행이 없다. 같은 응답의 `INFORMATION_SCHEMA` 항목이 두 필드의
  비어 있지 않은 경우를 이미 보여준다.
- `adddbmtuser` 응답의 **첫 번째** `userlist` — 이 task는 사용자 목록을 두 번 담는데,
  앞쪽이 `dbauth`가 채워지기 전 상태다. 뒤쪽은 채워져 있다.

### 4.8 권한 검사 세트 (`task_auth_check`)

다른 세트는 모두 `admin`으로 실행하므로, task별 필요 권한(`task_info[]`,
`ext_task_info[]`)과 `ext_ut_validate_auth()`의 사용자 권한 계산은 검증하지 못한다.
`task_auth_check` 세트는 케이스마다 CMS 사용자를 만들고, 그 사용자로 로그인해 권한
검사가 거부하는 task와 통과시키는 task를 확인한 뒤 사용자를 지운다.

```sh
./run_tests.sh task_auth_check.txt
```

케이스는 요청 배열이고, 목록에는 `,success`(status 전용)로 올린다. 요청마다 다음
두 key를 쓸 수 있다.

| key | 뜻 |
| --- | --- |
| `"token": "$CASE_LOGIN_TOKEN"` | 케이스 안에서 마지막으로 성공한 `login`의 토큰으로 보낸다. 없으면 러너의 `admin` 토큰 |
| `"token": "$CASE_LOGIN_TOKEN#n"` | 케이스 안에서 n번째(1부터)로 성공한 `login`의 토큰. 한 사용자가 세션 여러 개를 동시에 쓰는 케이스에 쓴다 |
| 중첩 객체·배열 안의 `"$CASE_LOGIN_TOKEN[#n]"` 값 | 최상위 `token`과 같은 규칙으로 해당 토큰으로 바꿔 보낸다. 중첩 객체에 다른 세션의 토큰을 몰래 넣는 케이스에 쓴다 |
| `"test_sleep": <초>` | 이 요청을 보내기 전에 기다린다. 러너가 지우고 보낸다 |
| `"test_expect": "<판정>"` | 이 요청만의 기대값. 러너가 지우고 보낸다. 없으면 목록의 기대값 |
| `"test_note": "<문자열>"` | 응답 `note`에 이 문자열이 있어야 통과. 러너가 지우고 보낸다. 같은 `failure`라도 원하는 이유로 거부됐는지 구분할 때 쓴다 |
| `"test_no_text": "<문자열>"` | 응답 원문에 이 문자열이 없어야 통과. 러너가 지우고 보낸다. 비밀번호가 응답에 나오지 않는지 확인할 때 쓴다 |
| `"test_source_ip": "<주소>"` | 이 요청을 이 호스트의 그 주소에서 보낸다. 러너가 지우고 보낸다. 서버가 다른 클라이언트의 요청으로 보게 할 때 쓴다. `cmsip`가 `127.0.0.1`이면 Linux에서는 `127.0.0.2`처럼 `127.x.x.x` 아무 주소나 쓸 수 있다 |
| `"test_debug_only": true` | 디버그 빌드에만 있는 task의 요청. 러너가 지우고 보낸다. release 빌드에서는 이 요청이 `Undefined request - <task>`로 실패해야 통과하고, 이 요청의 다른 `test_*` 검사는 하지 않으며, 케이스는 baseline 비교 없이 상태로만 판정한다(`--answer`도 baseline을 쓰지 않는다). 빌드 종류는 첫 요청에서 한 번 `/upload`로 확인한다: 디버그 빌드만 `/upload`를 처리해 쿠키 없는 요청에 `{"failure" : true}`를 주고, release 빌드는 `{"error" : "Not Found"}`를 준다. 확인 결과는 `manager server: debug build`처럼 출력한다 |
| `"test_smtp_connections": <n>` | 이 요청을 보내고 응답을 받는 동안 가짜 SMTP 서버 (`fake_smtp.py`)가 받은 연결이 정확히 n개여야 통과. 러너가 지우고 보낸다. sendmail이 cm.conf의 서버로만 접속하는지, 접속하지 않아야 할 때 (미설정, 잘못된 수신자) 접속하지 않는지 확인한다. 가짜 서버는 `task_sendmail_check` 세트에서만 뜬다 (4.12). 0 이상의 정수가 아니면 오류로 실행을 멈춘다 |
| `"test_smtp_mail": ["<text>", ...]` | 이 요청 동안 받는 가짜 SMTP 서버가 메일을 하나 이상 받았고, 받은 메일마다 모든 텍스트가 들어 있어야 통과. 메일은 헤더, base64를 푼 본문, 로그인했으면 `X-Fake-Auth: <user>:<password>` 줄로 이루어진 텍스트다. 러너가 지우고 보낸다. `task_sendmail_check` 세트에서만 쓴다 (4.12) |
| `"test_smtp_mail_no_text": ["<text>", ...]` | `test_smtp_mail`과 같지만, 받은 메일 어디에도 그 텍스트가 없어야 통과. 값이 escape되어 들어갔는지, 들어가지 않았는지 확인한다. 러너가 지우고 보낸다. `task_sendmail_check` 세트에서만 쓴다 (4.12) |
| `"test_build": "debug"` / `"release"` | 그 빌드의 manager에만 요청을 보낸다. 다른 빌드면 보내지 않고 `skipped`로 기록한다 (실패 아님). 러너가 지우고 보낸다. 두 빌드에 모두 있지만 동작이 다른 task용이다 (debug 빌드에만 있는 task는 `test_debug_only`) |
| `"test_needs_ipv6": true` | 이 요청은 IPv6 loopback (`::1`)이 있어야 한다. 가짜 SMTP 서버가 `::1`에 뜨지 못한 호스트에서는 요청을 보내지 않고 `skipped`로 기록한다 (실패 아님). 러너가 지우고 보낸다. `task_sendmail_check` 세트에서만 쓴다 (4.12) |
| `"test_file_mode": {"<경로>": "<8진수>", ...}` | 응답을 받은 뒤 이 호스트의 각 파일(링크면 대상)의 모드가 그 값이어야 통과. 러너가 지우고 보낸다. 예: `{"$CUBRID/tmp/a.sh": "0755"}`. 거부된 쓰기가 파일을 그대로 두었는지, 새 파일의 모드를 확인할 때 쓴다. 모드 대신 `"none"`이면 그 경로가 없어야 통과(만들어지면 안 되는 파일). 러너가 CMS 호스트에서 돌 때만 쓸 수 있다. 빈 객체나 8진수도 `"none"`도 아닌 값은 오류로 실행을 멈춘다 |
| `"test_no_wait": true` | 응답이 `"job-status":"running"`이어도 작업을 따라가지 않고 그 응답으로 판정한다. 러너가 지우고 보낸다. 실행 중인 작업에 요청을 보내는 케이스에 쓴다. 작업이 끝나기를 기다리려면 뒤에 이 key 없는 `gettaskstatus`를 둔다 (4.13) |
| `"test_wait_utility": "<유틸리티> <db>"` | 보내기 전에 (`test_sleep`보다 먼저) 이 호스트에서 그 cubrid 유틸리티가 실행될 때까지 최대 120초 (`UTILITY_WAIT_SEC`) 기다린다. 그때까지 실행되지 않으면 요청을 보내지 않고 실패로 기록한다. 러너가 지우고 보낸다. 예: `"unloaddb cancelsrcdb"`. 러너가 CMS 호스트에서 돌 때만 쓸 수 있다 (4.13) |
| `"test_no_utility": "<유틸리티> <db>"` | 응답을 받은 뒤 이 호스트에 그 cubrid 유틸리티가 없어야 통과. 러너가 지우고 보낸다. 취소한 작업이 프로세스를 남기지 않았는지 확인한다. 러너가 CMS 호스트에서 돌 때만 쓸 수 있다 (4.13) |
| `"test_confdata_file": "<경로>"` | 이 호스트의 파일을 읽어 각 줄을 `confdata`로 보낸다. 파일 전체를 다시 쓰는 `broker_setparam`에 쓴다. 응답을 받은 뒤 파일의 줄이 그대로여야 통과하고, 달라졌으면 원래 내용으로 되돌리고 실패로 기록한다. 비교와 복원은 바이트 단위로 한다. 파일이 UTF-8이 아니면 JSON으로 그대로 보낼 수 없으므로, 요청을 보내지 않고 `skipped`로 기록한다 (실패 아님). 러너가 지우고 보낸다. 러너가 CMS 호스트에서 돌 때만 쓸 수 있다. 이 key가 있는 케이스는 `--dump`로 실행할 수 없다 (요청을 보내기 전에 거부). 예: `"$CUBRID/conf/cubrid_broker.conf"` |
| `"test_no_key": "<a.b.c>"` | 응답 JSON에 이 key 경로가 없어야 통과. 러너가 지우고 보낸다. `.`으로 key를 잇고, 경로 중간의 배열은 모든 원소를 찾는다(예: `userlist.user.@passwd`). 값이 무엇이든 key가 있으면 실패하므로 암호문 형태의 유출도 잡는다 |
| `"test_value": {"<a.b.c>": <값>, ...}` | 응답 JSON의 각 key 경로 값이 `<값>`과 같아야 통과. 러너가 지우고 보낸다. 경로는 `test_no_key`와 같고, 경로 중간의 배열은 원소 하나라도 같으면 통과. JSON 타입까지 비교한다(`2`와 `"2"`, `true`와 `1`은 다르다). 기대값이 배열·객체이면 원소와 key까지 같은 방식으로 비교한다. 빈 객체(`{}`)는 아무것도 비교하지 않으므로 오류로 실행을 멈춘다. 예: `{"closed_sessions": 2}` |

판정 값은 `success`, `failure` 외에 다음을 쓸 수 있다.

| 판정 | 통과 조건 |
| --- | --- |
| `denied` | 권한 검사가 거부함 (`status` failure, `note`가 `The user don't have authority to execute the task`로 시작) |
| `allowed` | 권한 검사가 거부하지 않음. task 자체는 실패해도 된다 |
| `any` | 판정하지 않음 (실패할 수 있는 사전 정리) |

실제로 실행되면 안 되는 task(`createdb`, `runscript`, `deletebroker` 등)는 **필수
파라미터를 빼고** 보낸다. 권한 검사가 잘못 통과시켜도 task가 `ERR_PARAM_MISSING`으로
멈추므로 아무것도 바뀌지 않고, `denied`가 아니므로 케이스는 실패한다. `allowed`도 같은
방법으로 권한 검사 통과만 확인한다.

| 케이스 | 사용자 | 확인하는 것 |
| --- | --- | --- |
| `auth_legacy_none` | 기존 API, 세 권한 모두 none | AU_ANY 조회는 성공, `createdb`·`adddbmtuser`(DBC)·`runscript`·`getserverstatus`(ADMIN) 거부, 기본 부여된 DBO로 `removestatustemplate` 통과 |
| `auth_legacy_dbcreate` | 기존 API, `dbcreate=admin` | `createdb` 통과, `getserverstatus`와 사용자 관리 task 5개(AU_ADMIN) 거부 |
| `auth_new_mon` | `_new` API, `mon`만 yes | MON task 통과, DBO·JOB 기본 부여 없음(`deletebroker`·`createdb`·`runsqlstatement`·`readprivatedata` 거부). `plandump`는 되지만 `plandrop: y`는 거부 |
| `auth_mixed_update` | `_new` API로 만든 뒤 기존 API로 변경 | 변경한 항목만 `user_auth`에 반영, `user_auth=0`이면 AU_ANY task만 실행 |
| `auth_deleted_user` | 기존 API | 사용자를 지우면 남은 토큰으로 task를 실행할 수 없음 |
| `auth_setdbmtpasswd` | 기존 API 계정, `_new` API dbc만 yes | 자기 비밀번호는 변경, 다른 사용자 것은 거부, admin은 변경 가능, 변경 후에도 세션 유지, 새 비밀번호로만 로그인 |
| `auth_new_admin` | `_new` API, `admin:yes` | 사용자 관리 task, `getserverstatus`, 다른 사용자 비밀번호 변경 가능 |
| `file_protected_read` | admin | 보호 파일(cm.pass, cmdb.pass, conlist, autojobs.conf, autoexecquery.conf, SSL 키·인증서)을 `viewlog`·`getfiletotallinenum`·`errortrace`·`runsqlstatement`·`readprivatedata`·`getallsysparam`·`copyfolder`(src)로 읽지 못함. `./`, `//`, `..` 변형 포함. 옆의 일반 파일은 읽힘 |
| `file_protected_write` | admin | `resetlog`·`writeandsaveconf`·`writeprivatedata`·`removelog`·`copyfolder`(dest)로 보호 파일을 쓰지 못함 |
| `file_exec_write` | admin | `writeandsaveconf`가 실행 권한이 있는 기존 파일(0755, 0700, 그리고 owner·group·others 비트 하나씩만 있는 0744·0654·0645)과 실행 파일을 가리키는 심볼릭 링크를 `writing to an executable file is not allowed`로 거부하고, 파일의 내용(`viewlog`)과 모드(`test_file_mode`)가 그대로임. 실행 권한이 없는 기존 파일(0640)은 쓰이고 모드가 유지되며, 새 파일은 0644로 만들어짐. 새 파일의 모드는 CMS의 umask가 022(기본)라고 전제한다. umask 0에서 실행 권한 없이 만들어지는 것은 단위 테스트(`unit/test_file_write`)가 확인한다. 거부된 요청은 백업(`.bak`)을 만들지 않고, 0640 파일의 새 백업은 0640에 원래 내용을 가짐. 파일은 `build_env()`가 `$CUBRID/tmp`에 만든다(CBRD-27831) |
| `file_exec_backup` | admin | 실행 권한이 없는 파일(0640)이라도 그 백업 `<file>.bak`이 실행 파일(0755)이면 `writeandsaveconf`가 백업 경로를 담은 `writing to an executable file is not allowed: <file>.bak`로 거부하고, 파일과 백업의 내용·모드가 그대로임(CBRD-27831) |
| `file_exec_copy` | admin | `copyfolder`가 대상 디렉터리의 실행 파일(0755 `job.sh`)을 덮어쓰지 않고 `writing to an executable file is not allowed: <file>`로 실패하며, 그 파일의 내용·모드가 그대로임. 실행 파일(0755)을 새 위치로 복사하면 실행 비트가 빠진 0644가 되고(원본은 0755 그대로), 일반 파일은 기존처럼 복사됨. 새 복사본의 모드는 CMS의 umask가 022(기본)라고 전제한다(CBRD-27831) |
| `file_exec_createdb` | admin | `createdb`가 `genvolpath`의 실행 가능한 `cubrid.conf`(0755)와, `overwrite_config_file: NO`일 때 실행 가능한 `extvol.spec`(0755)에 쓰지 않고 `writing to an executable file is not allowed: <file>`로 실패하며, 파일의 내용·모드가 그대로임. 디렉터리는 `build_env()`가 `$CUBRID_DATABASES`에 만든다. `numpage`·`logsize` 1이라 회귀해도 DB가 만들어지지 않음(CBRD-27831) |
| `file_exec_private` | admin | `writeprivatedata`(`confname: ../../tmp/...`)가 `file_exec_write`와 같은 실행 파일과 링크를 거부하고 내용·모드가 그대로임. 실행 권한이 없는 파일(0600)은 쓰이고 모드가 유지되며, 새 파일은 0644로 만들어짐(CBRD-27831) |
| `script_path` | admin | `runscript`가 `$CUBRID/conf` 바로 아래의 0700 스크립트는 실행하고, 하위 디렉터리·`$CUBRID/tmp`·`$CUBRID_DATABASES`·`$CUBRID/bin`의 파일과 바깥을 가리키는 `$CUBRID/conf` 안의 링크(`only a script directly under`), 디렉터리(`not a regular file`), 없는 파일, group·others 쓰기 가능(0775, 0757) 스크립트를 사유별 문구로 거부. `writeandsaveconf`로 `$CUBRID/conf`에 만든 스크립트는 0644라 `the script is not executable`로 거부. 다른 소유자와 `$CUBRID/conf` 디렉터리 검사는 대상 서버를 바꿔야 해서 단위 테스트(`unit/test_script_path`)가 확인한다. 러너가 CMS와 같은 사용자로 돌고, `$CUBRID/conf`와 그 위의 디렉터리가 CMS 사용자나 root 소유이며 group/others 쓰기 권한이 없다고(sticky bit는 예외) 전제한다. `runscript`는 디버그 빌드 전용이라 요청마다 `test_debug_only`가 있고, release 빌드(CI)에서는 모두 `Undefined request - runscript`로 실패해야 통과한다(CBRD-27831) |
| `file_cubrid_bin` | admin | `writeandsaveconf`·`writeprivatedata`·`copyfolder`(dest)로 `$CUBRID/bin` 아래에 쓰지 못하고, `resetlog`·`removelog`로 비우거나 지우지 못함. 회귀해도 bin 아래 파일이 생기거나 지워지지 않도록 없는 경로를 쓴다 |
| `file_admin_conf` | admin | admin이라도 `writeandsaveconf`·`writeprivatedata`·`resetlog`·`removelog`로 `cm.conf`·`databases.txt`를 쓰거나 비우거나 지우지 못하고(`..`, `//` 변형 포함), `copyfolder`(dest)로 그 파일이 있는 `$CUBRID_DATABASES`에 쓰지 못함. `getallsysparam`으로는 두 파일을 읽을 수 있음 |
| `auth_admin_conf` | `_new` API, dbc·dbo yes | `setsysparam`으로 `cm.conf`를 쓰지 못하고(ADMIN 필요), `writeandsaveconf`도 거부. `getallsysparam`으로는 `cm.conf`·`databases.txt`를 읽을 수 있음 |
| `path_db_backup` | admin | `backupdb`(`backupdir`, 환경 변수가 든 `backupdir`, `volname`의 `..`), `restoredb`(`pathname`, `recoverypath`, `\`가 섞인 `recoverypath`), `backupvolinfo`(`pathname`)가 `allowed_db_dirs` 밖, `$CUBRID/bin`, 상대 경로를 거부. 없는 DB(`authtest_nodb`)를 써서 회귀해도 백업·복구가 실제로 일어나지 않음 |
| `path_db_volume` | admin | `createdb`(`genvolpath`, `logvolpath`(Linux에서 `\`를 `/`로 바꾼 뒤 벗어나는 `new\..\..\..` 포함), `exvol`의 PATH와 NAME의 `..`), `copydb`(`destdbpath`·`exvolpath`, advanced `volume`), `renamedb`(`exvolpath`, advanced `volume`)가 `allowed_db_dirs` 밖을 거부. 새 DB는 `numpage`·`logsize` 1로, copydb·renamedb는 없는 DB(`authtest_nodb`)로 보내 회귀해도 DB가 만들어지지 않게 함. `addvoldb`는 실제 DB가 필요해 넣지 않음 |
| `path_db_unload` | admin | `unloaddb`가 `targetdir`(환경 변수 포함, `allowed_db_dirs` 밖, `..`), `hashdir`, 디렉터리가 섞인 `prefix`를 거부하고, `targetdir: "+D"`(웹 매니저 경로, 기본 `$CUBRID/share/webmanager/files/`)도 같은 규칙으로 거부하는지 확인. 없는 DB(`authtest_nodb`)라 회귀해도 unload가 실행되지 않음 |
| `path_db_load` | admin | `loaddb`가 환경 변수가 든 `schema`와 `allowed_db_dirs` 밖의 `schema`, `object`, `index`(`$CUBRID/tmp` 포함), `errorcontrolfile`, `ignoreclassfile`, `schema-file-list`를 실행 전에 거부. 없는 DB와 `delete_orignal_files: n`이라 회귀해도 아무것도 지우지 않음. 목록 파일 안의 항목 검사와 삭제 직전 재검사는 파일을 미리 만들어야 해서 넣지 않음 |
| `file_auto_conf` | admin | 자동 작업 설정 파일(`autobackupdb.conf`, `autoaddvoldb.conf`, `autohistory.conf`)을 `writeandsaveconf`, `setsysparam`(`confname`, 응답은 기존 `file_protected_read`와 같은 `conf path is not authorized`)으로 쓰지 못하고 `viewlog`로 읽지 못함. 전용 task(`getautoaddvol`)는 그대로 동작. 쓰기 케이스는 경로 끝 `/`로 회귀해도 파일이 바뀌지 않음 |
| `auth_autojobconf` | `_new` API 권한 하나씩 (mon, brk, var, dbc, dbo, job, admin)과 권한 없음 (`_new`로 mon만 준 뒤 `updatedbmtuser`로 `statusmonitorauth: none`, `auth_mixed_update`와 같은 방법. `_new`는 모두 no를 거부한다), 기존 API (세 권한 모두 none) | `getautojobconf` (`service: mail_config` 와 전체 조회)가 권한 없음·MON·BRK·VAR 사용자는 거부하고, DBC·DBO·JOB·ADMIN 사용자는 성공. 기존 API 사용자는 DBO·JOB이 기본 부여되므로 성공 (CBRD-27830) |
| `auth_getenvvarbyname` | `_new` API, admin 외 권한 모두 yes | `getenvvarbyname`이 거부되고 응답에 값이 없음. admin은 성공 (CBRD-29005) |
| `auth_automail` | `auth_autojobconf`와 같은 사용자 구성 | `automail`을 권한 없음·MON·BRK·VAR 사용자는 거부하고, DBC·DBO·JOB·ADMIN 사용자와 기존 API 사용자 (DBO·JOB 기본 부여)는 성공 (CBRD-28492). 먼저 admin으로 `mail_report`를 비워 automail 이 메일을 보내지 않게 한다. 대상 서버의 `mail_report`를 덮어쓴다 |
| `auth_broker_control` | `_new` API 권한 하나씩 (dbc, dbo, brk, admin), 기존 API (`casauth`가 none, monitor, admin) | broker 제어 task 10개를 BRK가 없는 사용자는 거부하고, BRK·ADMIN 사용자는 통과 (CBRD-29402). `stopbroker`와 `startbroker`의 통과는 `brk` 사용자로 한 번만 실제로 실행해 확인하고, `broker_setparam`은 현재 `cubrid_broker.conf`의 내용을 그대로 다시 써서 확인 (아래 참고) |
| `auth_broker_conf` | admin, `_new` API (dbc, dbo, brk, dbo와 brk, admin), 기존 API (`casauth`가 none, admin) | BRK가 없는 DBC·DBO 사용자는 `setsysparam`으로 `cubrid_broker.conf`를 쓰지 못하고, BRK도 있거나 ADMIN이면 쓸 수 있음. `writeandsaveconf`·`writeprivatedata`·`resetlog`·`removelog`는 admin이라도 거부. `getallsysparam`으로는 읽을 수 있음 (CBRD-29402). `setsysparam`은 `test_confdata_file`로 현재 내용을 그대로 보내고, 나머지는 경로 끝에 `/`를 붙여 회귀해도 파일이 바뀌지 않음 |
| `auth_db_operation` | `_new` API 권한 하나씩 (dbc, dbo, mon, brk, job) | `createuser`, `deleteuser`, `updateuser`, `killtransaction`, `executecasrunner`, `removecasrunnertmpfile`을 DBC·DBO 사용자는 통과, MON·BRK·JOB 사용자는 거부. `setautoaddvol`은 JOB 사용자도 통과 (CBRD-29402) |
| `auth_admin_only` | `_new` API (admin 외 권한 모두 yes, mon만 yes, admin), 기존 API (세 권한 모두 admin) | `setloglevel`, `kill_process`, `set_mon_interval`은 ADMIN만 통과. `getadminloginfo`는 모든 사용자가 성공 (CBRD-29402) |
| `auth_execautostart` | `_new` API (dbc, dbo, brk, dbo와 brk, admin), 기존 API (`casauth`가 none, admin) | BRK가 없는 DBC·DBO 사용자가 실행하면 등록된 broker를 건너뛴 이유가 응답의 `auto_start.brokers`에 있고, BRK도 있거나 ADMIN이면 없음. BRK만 있으면 거부 (CBRD-29402). 없는 broker (`authtest_nobroker`)를 등록해 broker가 실제로 시작되지 않음. 대상 서버의 `auto_start`를 덮어쓰고 마지막에 비운다 |
| `path_db_autobackup` | admin | `addbackupinfo`, `setbackupinfo`가 `allowed_db_dirs` 밖과 `$CUBRID/bin`의 `path`를 거부. 없는 DB(`authtest_nodb`)의 계획이라 회귀해 등록되더라도 백업은 실행되지 않고, 앞뒤의 `deletebackupinfo`가 지움. 실행 시점 재검사(`aj_backupdb ()`)는 실행 시각을 기다려야 해서 넣지 않음 |
| `resp_no_user_password` | admin | `getdbmtuserinfo`·`getdbmtuserinfo_new`와 사용자 관리 task 응답에 CMS 사용자 비밀번호(`@passwd`, 평문)가 없음 |
| `resp_no_mail_password` | admin | `getautojobconf` 응답에 메일 비밀번호 key가 없음(`jobconf.password`, 전체 조회 시 `jobconf.mail_config.password`), 비밀번호 없이 `setautojobconf` 저장 가능. 대상 서버의 `mail_config`를 덮어쓴다(메일 off) |
| `auth_internal_keys` | 기존 API, 권한 none | 최상위·중첩 객체·배열 안에 `_ID: admin`을 넣어 보내도 `getenvvarbyname`이 거부됨 |
| `auth_nested_task` | 기존 API, 권한 none | 최상위 `task`(`getcmsenv`, `login`, `keepalive`) 옆 중첩 객체에 `task: deletedbmtuser`를 넣어도 최상위 task만 실행되고 사용자는 지워지지 않음. 문자열이 아닌 `task`는 거부 |
| `session_multi` | 기존 API | 같은 ID로 두 번 로그인하면 두 토큰 모두 동작, logout은 그 세션만 닫음, 사용자 삭제 시 남은 세션도 닫힘 |
| `session_nested_token` | 기존 API | 세션 1의 토큰으로 보내는 `logout`의 중첩 객체 `a.token`에 세션 2의 토큰을 넣어도, 닫히는 것은 검증된 세션 1이고 세션 2는 계속 동작 |
| `session_limit` | 기존 API | 17번 로그인하면 가장 오래 쓰지 않은 첫 세션이 닫히고 나머지는 동작. `max_sessions_per_user`=16(기본)을 전제로 한다 |
| `force_admin_only` | 기존 API 계정, `_new` API로 admin 외 권한 모두 yes | 두 사용자 모두 `force_logout`이 거부되고, 대상 사용자의 세션은 그대로 동작 |
| `force_two_sessions` | 기존 API | 같은 ID로 두 번 로그인한 뒤 admin이 `force_logout`: `closed_sessions` 2, 두 토큰 모두 `keepalive` 거부. 다른 사용자와 admin(러너) 세션은 동작 |
| `force_no_session` | 기존 API | 세션이 없는 사용자: 성공, `closed_sessions` 0 |
| `force_bad_param` | 기존 API | 없는 사용자, `targetid` 없음, 빈 값, 중첩 객체에만 있는 `targetid`, 문자열이 아닌 `targetid`(숫자·배열·객체)가 각각 정해진 note로 실패. 중첩 객체가 가리킨 사용자의 세션은 그대로 동작 |
| `force_self` | `_new` API, `admin:yes` | 자기 자신 대상: 응답은 성공(`closed_sessions` 1), 같은 토큰의 다음 요청은 거부. 러너 토큰이 끊기지 않도록 케이스에서 만든 admin 사용자로 실행 |
| `force_relogin` | 기존 API | 강제 로그아웃 뒤 같은 비밀번호로 다시 로그인할 수 있고, 새 토큰이 동작 |

보호 파일 쓰기 케이스는 검사가 회귀하면 실제로 쓰게 되므로, 대상은 지워져도 문제없는 `conlist`만 쓴다.
`copyfolder`는 존재하지 않는 원본을 주어 회귀해도 아무것도 복사되지 않게 한다. `deletefolder`는
안전하게 검증할 방법이 없어 넣지 않았다.
`cm.conf`·`databases.txt` 케이스는 경로 끝에 `/`를 붙여(`$CUBRID/conf/cm.conf/`) 보낸다. 검사는
같은 파일로 판정해 거부하고, 검사가 회귀해도 파일을 열 수 없어(`ENOTDIR`) 두 파일이 바뀌지 않는다.
같은 이유로 `setsysparam`의 `confname: cmconf`·`databases`는 보내지 않는다(회귀하면 실제로 덮어씀).

파라미터가 없어도 실행되는 task는 다음과 같이 보낸다 (CBRD-29402).

- `stopbroker`, `startbroker`: 이 순서로 보내 broker를 다시 실행 상태로 돌린다. 앞뒤로 broker가 실행 중이라고 전제한다.
- `shard_start`, `shard_stop`: `shardname`이 없으면 전체가 대상이므로 없는 이름 (`authtest_noshard`)을 넣는다.
- `setloglevel`: `log_level`이 없으면 기본값으로 바뀌므로 범위를 벗어난 값 (99)을 넣는다.
- `broker_setparam`: `confdata`가 없으면 `cubrid_broker.conf`를 빈 파일로 만들므로, `test_confdata_file`로 현재 내용을 그대로 보낸다. 거부를 확인하는 요청도 같으므로 권한 검사가 회귀해도 내용이 바뀌지 않는다.

환경 변수 케이스는 `${CUBRID_DATABASES}` 형식으로 보낸다. 러너는 요청을 보내기 전에 `$CUBRID_DATABASES`, `$CUBRID`를 실제 경로로 바꾸지만 `${...}`는 바꾸지 않으므로, 이 형식만 서버에 그대로 도달한다.
`/`로 끝나는 경로는 Linux 기준이며, admin의 `setsysparam` 성공은 수동으로 확인한다.

케이스가 중간에 멈춰 사용자가 남아도, 다음 실행의 첫 요청(`deletedbmtuser`, `any`)이
지운다. 사용자 이름은 `authtest_`로 시작한다.

---

### 4.9 문서 일치 검사 (`--check-docs`)

`docs/api`의 task별 필요 권한(각 문서의 "Permissions required to run this task" 줄과 README 표)은
소스의 task 표에서 `docs/api/tools/gen_task_authority.py`로 생성한다. task 표를 바꾸고 문서를
다시 생성하지 않으면 다음 명령이 실패한다. 서버 없이 돈다.

```sh
./run_tests.sh --check-docs
```

### 4.10 요청 IP 검사 세트 (`task_session_ip_check`)

cm.conf의 `session_ip_check`(CBRD-27861)에 따라, 로그인한 곳과 다른 주소에서 온 요청을 처리하거나
거부하는지 확인한다. 케이스는 `127.0.0.1`에서 로그인하고, 일부 요청을 `"test_source_ip":
"127.0.0.2"`로 보낸다. 그래서 `cmsip`가 `127.0.0.1`이고 Linux 호스트여야 한다. 모드는 목록의
`cm_conf` 줄로 바꾼다(4.4). 줄마다 manager를 다시 시작하므로 몇 분 걸린다.

이 조건을 갖추지 않은 환경에서 실패하지 않도록, 이 세트는 **이름을 지정했을 때만 실행한다.**
`--all`은 이 세트를 건너뛰고(`run_tests.sh`의 `NAMED_ONLY_SETS`), CI에서도 돌지 않는다.

```sh
./run_tests.sh task_session_ip_check.txt
```

| 케이스 | 모드 | 확인하는 것 |
| --- | --- | --- |
| `session_ip_off` | `off` | 다른 주소의 요청(`keepalive`, `dbmtuserlogin`)이 처리되고, 그 뒤 로그인한 주소에서도 같은 토큰이 동작. `logout` 뒤에는 토큰이 거부됨 |
| `session_ip_log` | `log` | `off`와 같은 결과(요청 처리, 세션 유지). 경고 로그는 확인하지 않는다 |
| `session_ip_enforce` | `enforce` | 로그인한 주소의 요청은 처리. 다른 주소의 요청은 `invalid token`으로 거부되고, 그 뒤 로그인한 주소에서도 같은 토큰이 거부됨(세션 삭제). 다른 주소에서 새로 로그인한 세션은 그 주소에서만 동작 |
| `session_ip_default` | 항목 없음 | 기본값이 `log`처럼 동작. 이 줄이 세트가 바꾼 cm.conf를 되돌린다 |

케이스마다 CMS 사용자(`iptest_`로 시작)를 만들고 지운다. 중간에 멈춰 남은 사용자는 다음 실행의
첫 요청(`deletedbmtuser`, `any`)이 지운다.

**DB 로그인 삭제는 세션이 없어졌는지로 확인한다.** `dbmtuserlogin`으로 저장한 DB 로그인은
그 세션 객체 안에만 있고(디스크에 쓰지 않음), 세션을 지우는 함수가 함께 지운다. 이를 조회하는
API는 없으므로, `enforce` 케이스는 DB 로그인을 저장한 세션이 거부 후 어디서도 쓸 수 없는지를 본다.

같은 주소의 다른 표기(IPv4-mapped IPv6, IPv6의 0 생략과 대소문자, scope)는 CMS가 IPv4로만
listen하므로 이 세트로 만들 수 없다. 이것과 모드별 처리 표는 단위 테스트(`unit/test_session_ip.cpp`)가
확인한다. `off`와 `log`는 경고 로그만 다르므로, 둘을 구분하는 것도 단위 테스트다.

### 4.11 로그 파일 이름 매칭 (CBRD-26446)

`getlogfileinfo`, `getloginfo`, `getdberrorlog`는 broker나 DB의 로그를 **이름이 정확히 일치할
때만** 돌려줘야 한다. broker 이름과 DB 이름에는 `_`를 쓸 수 있는데, `_`는 로그 파일 이름에서
이름 뒤에 오는 구분자이기도 하다. 그래서 이름 바로 다음 한 글자만 보면 `<name>_...`이라는
다른 인스턴스의 로그까지 섞인다. 반대로 규칙이 지나치게 엄격하면 `<name>_<숫자>.*`가 아닌
자기 로그(`.access.denied`, 백업, `_qr_rule.err`)가 빠진다. 이를 확인하기 위해 `build_env()`의
`make_name_match_decoys()`가 아래 미끼와 나와야 하는 파일을 만들고, `clean_env()`와 `reset_leftovers()`의
`remove_name_match_decoys()`가 지운다. 미끼의 mtime은 모두 `2001-01-01 12:00`이다.

미끼 경로는 호스트의 실제 로그와 겹칠 수 있다(예: `query_editor_a`라는 broker를 쓰는 호스트).
그래서 **테스트가 쓴 내용 그대로인 것만** 미끼로 보고 덮어쓰거나 지운다. 파일은 내용이
`NAME_MATCH_CONTENT`와 같아야 하고, 디렉터리는 표식 파일 `.cbrd26446_decoy` 하나만 담고
있어야 한다. 그 경로에 다른 것이 있으면 경고만 출력하고 손대지 않는다. 미끼 파일에 나중에
로그가 덧붙은 경우도 실제 로그로 보고 남긴다.

미끼는 임시 이름(`.cbrd26446_decoy_tmp.<pid>.<미끼 이름>`)으로 내용을 다 쓴 뒤 원래 경로로
옮긴다. 실행이 중간에 죽어도 원래 경로에는 덜 쓴 미끼가 남지 않고, 남은 임시 항목은 다음
실행이 지운다. 임시 이름은 `.`으로 시작하므로 어떤 인스턴스의 로그 파일 이름과도 맞지 않는다.

| 경로 (`$CUBRID/` 아래) | 종류 | 속한 인스턴스 |
| --- | --- | --- |
| `log/broker/query_editor_a.access` | 파일 | 다른 broker `query_editor_a` |
| `log/broker/error_log/query_editor_a_1.err` | 파일 | 다른 broker `query_editor_a` |
| `log/broker/sql_log/query_editor_a_1.sql.log` | 파일 | 다른 broker `query_editor_a` |
| `log/broker/sql_log/query_editor_9.sql.log` | 디렉터리 | 로그 파일이 아님 |
| `log/broker/query_editor_7.access` | 파일 | SHARD=ON broker의 proxy access 로그 이름. `query_editor`는 SHARD=OFF |
| `log/broker/sql_log/query_editor_1_0_1.sql.log` | 파일 | SHARD=ON broker의 CAS 로그 이름(`_<proxy>_<shard>_<cas>`). broker `query_editor_1_0`의 로그 이름이기도 하다 |
| `log/broker/query_editor.err` | 파일 | broker 오류 로그 경로. 엔진이 쓰지 않으므로 로그가 아님 |
| `log/broker/query_editor.err.1261117.1030` | 파일 | 그 백업 이름. 로그가 아님 |
| `log/broker/error_log/query_editor_1.err` | 파일 | **query_editor** CAS 1 오류 로그 (나와야 하는 파일). broker `query_editor_1`의 로그는 아님 |
| `log/broker/query_editor.access.20261117103000` | 파일 | **query_editor** access 로그 백업 (나와야 하는 파일) |
| `log/broker/query_editor.access.denied` | 파일 | **query_editor** ACL이 거부한 접속의 access 로그 (나와야 하는 파일) |
| `log/broker/error_log/query_editor_qr_rule.err` | 파일 | **query_editor** query replace 로그 (나와야 하는 파일) |
| `log/server/demodb_20010101_1200.err` | 파일 | **demodb** (나와야 하는 파일) |
| `log/server/demodb_a_20010101_1200.err` | 파일 | 다른 DB `demodb_a` |
| `log/server/demodbx_20010101_1200.err` | 파일 | 다른 DB `demodbx` |
| `log/server/demodb_20010101_1201.err` | 디렉터리 | 로그 파일이 아님 |

| 케이스 | 확인하는 것 |
| --- | --- |
| `getlogfileinfo` (`query_editor`) | 실제 CAS 로그와 나와야 하는 파일 4개가 있고, broker 쪽 미끼는 없어야 한다 |
| `getlogfileinfo_query_editor_1` (`query_editor_1`) | 목록이 비어 있어야 한다. `query_editor`의 CAS 1 로그(`query_editor_1.sql.log`, `error_log/query_editor_1.err` 등)가 broker `query_editor_1`의 로그로 걸리지 않는지 본다 |
| `getlogfileinfo_query` (`query`) | 목록이 비어 있어야 한다. `cubrid broker start`가 만드는 `sql_log/query` 디렉터리와 `query_editor_*` 로그가 걸리지 않는지 본다 |
| `getdberrorlog_name_match` (`demodb`) | `start_time`/`end_time`을 미끼의 날짜(2001-01-01)로 한정해 실제 demodb 로그를 뺀다. `demodb_20010101_1200.err` 하나만 나와야 한다 |

`getloginfo`는 실행마다 목록이 자라서 status만 보므로(4.5), DB 쪽은 같은 이름 규칙을 쓰는
`getdberrorlog`로 확인한다. 수정 전 빌드에서는 세 케이스가 모두 기준값과 달라 실패한다.

API 테스트의 broker는 SHARD=OFF인 `query_editor`뿐이다. SHARD=ON broker의 로그 이름과 이름 규칙
전체는 단위 테스트 `unit/test_log_name.cpp`가 확인한다(`unit/README.md`).

---

### 4.12 sendmail 세트 (`task_sendmail_check`)

`sendmail` (CBRD-27830)이 cm.conf의 `smtp_server`로만 접속하고, 실패하면 원인과 관계없이
`Failed to send mail.`만 돌려주는지 확인한다. 같은 가짜 서버로 자동 작업 메일 보고서 (`automail`)도 cm.conf의 `smtp_server`로만 보내는지 확인한다 (CBRD-28492). 서버는 목록의 `cm_conf smtp_server=...` 줄로 바꾸고
(4.4), 러너가 이 세트를 실행할 때만 루프백에 가짜 SMTP 서버 (`fake_smtp.py`)를 띄운다.

| 포트 | 동작 |
| --- | --- |
| 25251 | 메일을 받는다. 인증 없음, AUTH LOGIN, AUTH PLAIN (아무 계정)을 모두 받는다. `127.0.0.1`과, 호스트에 있으면 `::1` |
| 25252 | 인사말로 554를 보내고 거부 |
| 25253 | 연결만 받고 아무것도 보내지 않음 (timeout) |
| 25254 | 아무도 listen하지 않음 (연결 거부) |

케이스마다 응답과 함께, 요청 동안 가짜 서버가 받은 연결 수 (`"test_smtp_connections"`, 4.8의 요청 키 표)를 본다.
CMS 로그에 남는 실패 원인은 확인하지 않는다.

조건: 러너가 CMS와 같은 호스트에서 돌아야 하고 (`cm_conf`), 위 포트가 비어 있어야 한다
(`127.0.0.1`의 포트가 사용 중이면 실행을 멈춘다). `::1`이 없는 호스트 (`lo`의 IPv6가 꺼진 경우 등)에서는
가짜 서버가 `::1`에 뜨지 못하고, IPv6 케이스 (`sendmail_sent_ipv6`)는 요청을 보내지 않고 건너뛴다
(`"test_needs_ipv6"`). 건너뛴 케이스는 실패가 아니며, 끝에 따로 표시되고 JUnit XML에는 `<skipped>`로 남는다.
`cm_conf` 줄마다 manager를 다시 시작하고 timeout 케이스는 30초를 기다리므로 몇 분 걸린다. 그래서
이 세트도 **이름을 지정했을 때만 실행한다** (`NAMED_ONLY_SETS`).

```sh
./run_tests.sh task_sendmail_check.txt
```

| 케이스 | cm.conf `smtp_server` | 확인하는 것 |
| --- | --- | --- |
| `sendmail_unset` | 없음, `[::1]:70000`, `bad!host:25251` | 요청에 `smtp_server`가 있어도 `smtp_server is not configured in cm.conf.`로 실패하고 연결 0. 잘못된 값이어도 manager가 시작함 |
| `sendmail_sent` | `127.0.0.1:25251`, `localhost:25251` | 성공, `note`는 `none`, 응답에 `response`가 없음, 연결 1 |
| `sendmail_sent_ipv6` | `[::1]:25251` | `sendmail_sent`와 같음. `::1`이 없는 호스트에서는 건너뜀 |
| `sendmail_request_server_ignored` | `127.0.0.1:25251` | 요청의 `smtp_server` (없는 호스트)를 무시하고 성공, 연결 1 |
| `sendmail_auth` | `127.0.0.1:25251` | AUTH PLAIN (`authtype` 2)과 AUTH LOGIN (1)으로 성공. 응답에 비밀번호가 없음 |
| `sendmail_html_utf8` | `127.0.0.1:25251` | 한글 제목과 HTML 본문 (`body_type` 1)으로 성공 |
| `sendmail_no_account` | `127.0.0.1:25251` | `username`, `password` 없이 성공 (인증 없음) |
| `sendmail_local_receiver` | `127.0.0.1:25251` | `@` 없는 로컬 주소 (`root`)로 성공. 받은 메일에 `To: root`. jwSMTP와 같은 동작 |
| `sendmail_bad_receiver` | `127.0.0.1:25251` | CR/LF가 든 수신자: `Failed to send mail.`, 연결 0 |
| `sendmail_missing_receiver` | `127.0.0.1:25251` | `receiver` 없음: `Parameter(receiver) missing`, 연결 0 |
| `sendmail_rejected` | `127.0.0.1:25252` | `Failed to send mail.`, 응답에 `554`가 없음, 연결 1 |
| `sendmail_timeout` | `127.0.0.1:25253` | 30초 뒤 `Failed to send mail.`, 연결 1 |
| `sendmail_refused` | `127.0.0.1:25254` | `Failed to send mail.`, 연결 0 |
| `sendmail_unresolved` | `no-such-host.invalid:25251` | `Failed to send mail.`, 연결 0 |
| `automail_unset` | 없음 | 두 빌드. `mail_config`에 받는 가짜 서버 (`127.0.0.1:25251`)를 넣어도 접속하지 않고 수신자별 `Failed to send mail.`, 연결 0 |
| `automail_legacy_unset` | 없음 | 두 빌드. `automail_legacy_prepare`로 `mail_config`와 `mail_report`를 저장한 뒤 `autojobs_conf`로 파일에 직접 넣은 `mail_config.smtp_server` (받는 가짜 서버 `127.0.0.1:25251`, 이전 버전이 남긴 값)가 있어도 접속하지 않고 `Failed to send mail.`, 연결 0. `getautojobconf` 응답 (`service: mail_config`와 전체 조회)에 그 값이 없음 |
| `automail_sent` | `127.0.0.1:25251` | 두 빌드. 수신자별 `Mail sent.`, 연결 1. 받은 메일에 복호화한 비밀번호로 한 로그인 (AUTH PLAIN), From/To, 제목 `Log Report for CUBRID`, `text/html; charset=UTF-8`, base64, 보고서 본문과 `url_prefix`. 응답에 비밀번호가 없음. 다시 실행하면 `next_exec`가 지나지 않아 보내지 않음 |
| `automail_server_ignored` | `127.0.0.1:25251` | 두 빌드. `mail_config.smtp_server`에 거부하는 서버 (`127.0.0.1:25252`)를 넣어도 cm.conf의 서버로 보내 `Mail sent.`, 연결 1 |
| `automail_legacy_server` | `127.0.0.1:25251` | 두 빌드. 파일에 직접 넣은 `mail_config.smtp_server` (거부하는 가짜 서버 `127.0.0.1:25252`)를 쓰지 않고 cm.conf 서버로 `Mail sent.`, 연결 1. `getautojobconf` 응답에 그 값이 없음 |
| `automail_config_check` | `127.0.0.1:25251` | 두 빌드. `setautojobconf`는 `mail_config.smtp_server`가 어떤 값이든 (다른 포트, 잘못된 형식, 문자열 아님) 받고 저장하지 않음. `getautojobconf` 응답 (`service: mail_config`와 전체 조회)에 `smtp_server`가 없음 |
| `automail_password` | `127.0.0.1:25251` | 두 빌드. 저장된 비밀번호는 같은 `username`일 때만 유지됨: `username`만 바꾸고 `password`가 없거나 빈 값이면 거부 (`password must be provided when changing username`)되고 automail 은 기존 계정으로 로그인. 같은 `username`이면 기존 비밀번호로 로그인. 새 `username`과 `password`를 함께 보내면 새 계정으로 로그인. 문자열이 아닌 `username`은 거부. 빈 `username`으로 저장하면 비밀번호가 지워져 다음 `username`은 `password` 없이 저장됨 |
| `automail_escape` | `127.0.0.1:25251` | 두 빌드. `"`와 태그가 든 `url_prefix`, 태그가 든 `prev_exec`가 받은 메일에 escape되어 들어가고 (`&quot;`, `&lt;`, `&gt;`) 원래 문자열은 없음. `javascript:` 같은 http, https가 아닌 `url_prefix`는 링크 (`See More Detail Log`)가 없음. 로그 줄의 escape는 단위 테스트 (`test_smtp_client`)가 확인 |
| `automail_auth_login` | `localhost:25251` | 두 빌드. AUTH LOGIN (`authtype` 1)과 `@` 없는 로컬 수신자 (`root`)로 `Mail sent.`, 로그인과 `To: root` 확인 |
| `automail_rejected` | `127.0.0.1:25252` | 두 빌드. 수신자별 `Failed to send mail.`, 응답에 `554`가 없음, 연결 1 |
| `automail_refused` | `127.0.0.1:25254` | 두 빌드. 수신자별 `Failed to send mail.`, 응답에 `refused`가 없음, 연결 0 |
| `automail_off` | (`onoff` 0) | 보내지 않음, 연결 0. `mail_report`를 비워 세트가 남긴 설정을 정리 |

`sendmail`은 디버그 빌드 전용이라 (CBRD-27830) sendmail 요청마다 `"test_debug_only": true`가 있다.
release 빌드에 대해 이 세트를 돌리면 모든 sendmail 요청이 `Undefined request - sendmail`로 실패해야
통과하고, 연결 수를 포함한 다른 검사는 하지 않는다.

`automail_*` 케이스는 `setautojobconf`로 `mail_config`와 `mail_report`를 바꾸고 `automail`을 호출한다.
automail은 두 빌드에 모두 있고 cm.conf의 `smtp_server`로만 보내므로 (CBRD-28492) 이 케이스들은 release 빌드에서도
그대로 실행된다. `mail_config`에 다른 서버를 넣는 케이스 (`automail_unset`, `automail_server_ignored`)는
그 값이 쓰이지 않는 것을 연결 수와 결과로 확인한다. `setautojobconf`는 그 값을 저장하지 않으므로, 이전 버전이 남긴
`autojobs.conf`는 `autojobs_conf` 줄 (4.4)로 파일에 직접 만든다 (`automail_legacy_*`).

실패 네 경우 (`rejected`, `timeout`, `refused`, `unresolved`)는 `status`와 `note`가 모두 같은지를
`test_value`로 본다. 포트를 생략했을 때의 25는 root 권한이 필요해 이 세트로 확인하지 않고, 단위
테스트 (`unit/test_smtp_client.cpp`)가 확인한다. 목록의 마지막 줄이 세트가 바꾼 cm.conf를 되돌린다.

### 4.13 작업 취소 세트 (`task_cancel_check`)

`"async":"yes"`로 시작한 작업을 실행 중에 `canceltask`로 취소하고, `gettaskstatus`의 결과와 취소 뒤의
상태를 확인한다 (CBRD-29220). 유틸리티가 도는 동안 취소해야 하므로 2 GB 볼륨의 DB와 100만 행의 테이블을
만든다. `$CUBRID_DATABASES`에 약 7 GB의 빈 공간이 필요하고, 러너와 manager가 같은 호스트 (Linux) 에
있어야 한다. 그래서 **이름을 지정했을 때만 실행한다** (`run_tests.sh`의 `NAMED_ONLY_SETS`).

```sh
./run_tests.sh task_cancel_check.txt
```

| 케이스 | 확인하는 것 |
| --- | --- |
| `cancel_createdb` | 실행 중 `cancellable`이 `yes`. 취소하면 `error`가 `cancelled`인 실패로 끝나고 프로세스가 남지 않음. 다시 취소하면 거부. 새 DB가 cmdb.pass에 등록되지 않음 |
| `createdb_after_cancel` | 취소 직후 같은 이름의 DB를 다른 폴더에 생성할 수 있음 |
| `cancel_owner` | 다른 사용자의 취소와 `gettaskstatus` 조회는 `invalid uuid`. 시작한 사용자와 admin은 취소하고 결과를 조회할 수 있음. 시작 직후 취소이므로 유틸리티가 시작되기 전이거나 후이고, 둘 다 통과 |
| `cancel_loaddb` | `delete_orignal_files`가 `y`여도 취소하면 입력 파일이 남음 |
| `cancel_restoredb`, `restoredb_after_cancel` | 취소 뒤 같은 백업으로 다시 복구할 수 있음 |
| `cancel_backupdb`, `cancel_unloaddb`, `cancel_copydb`와 각 `*_after_cancel` | 취소 뒤 같은 요청을 다시 실행하면 성공함 |
| `cancel_backupdb_running`, `backupdb_running_after_cancel` | 실행 중인 DB의 백업 (`--CS-mode`)도 취소되고, 5초 뒤 같은 백업을 다시 실행하면 성공함. 백업 볼륨을 `cub_server`가 쓰므로 서버가 백업을 정리하기 전에 다시 실행하면 `Backup is already running`으로 실패할 수 있음 |
| `cancel_copydb_move` | `move`가 `y`여도 원본 DB가 남음 |
| `cancel_unsupported` | 취소를 지원하지 않는 `checkdb`는 거부되고 정상 종료함 |

`*_src`, `deletedb_*`는 준비와 정리다. 목록의 순서가 곧 시나리오이므로 케이스를 따로 떼어 실행할 수 없다.
작업이 없는 `uuid`의 거부 (`canceltask_*`) 는 기존 두 세트에서 확인한다.

케이스의 흐름은 다음과 같다.

```
backupdb (async, test_no_wait)              작업을 시작하고 즉시 응답으로 판정
gettaskstatus (test_no_wait)                실행 중인 상태 확인
canceltask (test_wait_utility, test_sleep)  유틸리티가 뜬 뒤 취소
gettaskstatus                               끝날 때까지 폴링하고 최종 응답으로 판정
```

- 취소 요청이 `the job is already finished`로 실패하면 디스크가 빨라 유틸리티가 먼저 끝난 것이다.
  `createdb_src`의 `numpage`나 `test_tasks.py`의 `CANCEL_INPUT_ROWS`를 늘린다.
- `unloaddb`는 유틸리티보다 먼저 `csql`로 비밀번호를 확인한다. 정지된 DB는 `csql`이 standalone 모드로 직접
  열기 때문에 느린 디스크에서는 이 단계만 10초 넘게 걸릴 수 있다. 그래서 `cancel_unloaddb`는 `test_sleep`만으로
  취소 시점을 맞추지 않고 `test_wait_utility`로 유틸리티가 뜨기를 기다린다.
- 취소 뒤의 케이스가 `Database(...) is running in standalone mode`로 실패하면 끝난 유틸리티의 프로세스가
  zombie로 남은 것이다. CMS는 잠금 파일의 pid가 있으면 DB가 사용 중이라고 본다. pid 1이 zombie를 거두지
  않는 컨테이너에서 일어나므로 `docker run --init`으로 띄운다.
- SIGKILL까지 가는 취소와 `cancel_failed`는 이 세트로 만들 수 없다. 앞의 것은 단위 테스트
  `unit/test_cancel_child`가 확인한다.

---

## 5. API를 추가하거나 변경할 때

새 CMS task를 추가/변경했다면 아래를 갱신한다.

### 5.1 새 API 추가

1. **요청 케이스 작성** — `task_test_case/<세트>/<task>` (확장자 없음)
   ```json
   {
     "task": "<task>",
     "token": "",
     "...": "필요한 파라미터. 경로는 $CUBRID / $CUBRID_DATABASES 사용"
   }
   ```
2. **시나리오 등록** — 그 세트의 목록 파일 알맞은 위치에 한 줄 추가
   - 성공 기대: `<task>`
   - 부정 케이스도 있으면 별도 파일(`<task>_nullxxx.txt`)을 만들고 `<task>_nullxxx,failure` 추가
   - **선후 관계 주의**: 선행 상태(예: DB 생성)가 필요하면 그 뒤에 배치하고,
     스스로 만든 자원은 뒤에서 정리하는 케이스도 함께 넣는다.
3. **검증** — `./run_tests.sh --dump <task>` 로 실제 응답 확인 후,
   `./run_tests.sh`로 목록 전체가 여전히 통과하는지 확인.
   `task_result_check`에도 넣었다면 `-a <버전>`으로 그 버전의 `.answer`를 만든다.

### 5.2 optional 파라미터 커버리지 (`_optional` 케이스)

기본 케이스는 필수 파라미터만 보내는 경우가 많다. 문서(`docs/api/<task>.md`)의
Request 표에는 있는데 케이스가 보내지 않는 선택 파라미터가 있으면,
**기존 케이스 이름 뒤에 `_optional`을 붙인 케이스**를 따로 만들어 그 값들을 모두 채운다.
기존 케이스는 그대로 둔다 — 필수 파라미터만으로도 동작하는지가 별도의 검증이기 때문이다.

```
task_test_case/task_status_check/unloaddb           # 기본
task_test_case/task_status_check/unloaddb_optional  # as-dba 등 선택 파라미터까지
```

목록 파일에는 기본 케이스 바로 다음 줄에 등록한다.

상태를 만드는 task는 자기 DB를 따로 쓴다. `createdb_optional` / `loaddb_optional`은
`optionaldb`를 만들어 쓰고 `deletedb_for_optional`로 지운다. 새 DB 이름은
`TEST_DBS`에 추가해야 중단된 실행의 잔재가 다음 실행에서 정리된다.

적용할 수 없는 값은 이 목록의 다른 케이스처럼 `"none"`으로 채워 키 자체는 보낸다
(예: `loaddb_optional`의 `trigger`, `schema-file-list` — demodb 덤프에는 해당 파일이 없다).

### 5.3 새 테스트 세트 추가

1. 목록 파일 `task_test_case/<이름>.txt` 생성
2. 같은 이름의 케이스 디렉터리 `task_test_case/<이름>/` 생성, 요청 JSON을 확장자 없이 배치
3. 실행: `./run_tests.sh <이름>.txt`
4. 리포트는 `log/<이름>.xml`, `log/<이름>_detail.xml`로 나온다

기준값을 쓰고 싶으면 `-a`로 만든다. 세트 이름과는 무관하다(4.5 참고).

---

## 6. 관련 파일

- 서버측 task 등록표: `server/src/cm_server_util.cpp`의 `task_info[]`,
  `server/src/cm_server_extend_interface.cpp`의 `ext_task_info[]`
- API 문서: `docs/api/<task>.md` (요청/응답 규격)
- 실행 스크립트: `run_tests.sh`
- 가짜 SMTP 서버: `fake_smtp.py` (`task_sendmail_check`, 4.12)
- 단위 테스트: `unit/` (CUBRID 빌드 없이 도는 서버 소스 테스트, `unit/README.md` 참고)

