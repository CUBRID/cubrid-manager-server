# ha_task.sh 입력 파일 (--input-file)

대화형(`--interactive`)에서 묻는 답을 파일에 미리 적어 두고 실행하는 방법.

```
$CUBRID/share/scripts/ha/ha_task.sh --input-file=<파일> [작업 옵션]
```

- `--input-file <파일>`, `--interactive --input-file=<파일>`도 같음
- 파일이 주는 키는 그 질문의 답으로 쓰고, 파일에 없는 키만 화면에서 물음
- 파일에 없는 노드 값과 옵션은 1단계 뒤에 한꺼번에 묻고, 노드와 옵션 값을 표 하나로 보여 줌. 번호를 넣으면 그 값을 다시 묻고, Enter를 누르면 점검을 시작하고, n을 넣으면 멈춤(아무것도 바뀌지 않음). 비밀번호는 입력됨·입력 안 됨만 보여 줌. 2·3단계 점검이 실패해 값을 바꾸면 4단계 점검 전에 표를 한 번 더 보여 줌
- 화면에서 계속 묻는 것: 노드의 SSH 호스트 키 지문 확인, 실행 동의(재시작·전체 정지 등), "지금 실행할까요", 점검이 실패했을 때 다음에 할 일
- 1~5단계(아무것도 바꾸지 않는 점검)의 "계속할까요"는 묻지 않음
- 터미널에서 실행해야 함(입력·출력 리디렉션 불가)

## 형식

- 한 줄에 `키 = 값` 하나. 첫 `=` 앞이 키, 뒤가 값
- 값은 앞뒤 공백만 지우고 그대로 씀(비밀번호에 `=`, `#`, 공백을 넣을 수 있음. 앞뒤 공백은 넣을 수 없음)
- `#`으로 시작하는 줄과 빈 줄은 건너뜀. 줄 끝 CR(윈도에서 만든 파일)은 지움
- `키 =`처럼 값을 비우면 "빈 값으로 답함", 키가 없으면 "화면에서 물음"
- 파일은 실행하지 않고(source 아님) 읽기만 함
- 비밀번호가 없는 파일은 권한을 보지 않음. 그래도 파일의 값이 그대로 작업에 쓰이므로 다른 계정이 쓸 수 없게 둘 것

## 키

| 키 | 값 | 비운 값 |
|---|---|---|
| `db` | HA에 넣을 DB 이름(공백으로 구분). 이 서버가 아직 HA가 아닐 때 | 쓸 수 없음 |
| `pk_user.<DB>` | 기본키 점검에 쓸 DB 사용자 | 점검하지 않음 |
| `pk_password.<DB>` | 그 사용자의 비밀번호. `pk_user.<DB>`가 있어야 함 | 비밀번호 없음 |
| `new_nodes` | 새 노드의 호스트명(공백으로 구분, 이 순서로 점검) | 쓸 수 없음 |
| `node.<호스트명>.role` | `slave` 또는 `replica`. 새 노드만 | 쓸 수 없음 |
| `node.<호스트명>.port` | SSH 포트(1~65535) | 쓸 수 없음 |
| `node.<호스트명>.user` | SSH로 로그인할 OS 계정 | 쓸 수 없음 |
| `node.<호스트명>.address` | IPv4 주소 | 호스트명으로 접속 |
| `node.<호스트명>.password` | OS 비밀번호 | 비밀번호 없음 |
| `name_resolution` | `auto` 또는 `cubrid_hosts` | 쓸 수 없음 |
| `start_ha` | `yes` 또는 `no`(마지막에 새 노드에서 HA를 시작할지) | 쓸 수 없음 |
| `transfer_limit_mb` | 백업 전송 하나의 최대 속도(MB/초), 0은 제한 없음 | 쓸 수 없음 |
| `backup_path` | 이 서버에서 백업을 만들 폴더(절대 경로) | `$CUBRID_DATABASES` |
| `remote_backup_path` | 새 노드에서 백업을 둘 폴더(절대 경로) | 각 노드의 `$CUBRID_DATABASES` |
| `dba_password.<DB>` | 실행 직전에 묻는 dba 비밀번호 | 비밀번호 없음 |

- `node.<호스트명>.*` 중 `new_nodes`에 없는 호스트명은 기존 노드의 값으로 씀. 1단계 점검 뒤 그 호스트명이 이 서버의 HA 그룹에 없으면 멈춤
- `pk_user.<DB>`·`pk_password.<DB>`·`dba_password.<DB>`의 DB가 이번 작업의 DB가 아니면 멈춤
- 명령 줄 옵션과 파일이 같은 값을 주면 거절함: `db`와 `--db`, `new_nodes`와 `--new`, 같은 호스트의 `node.*`와 `--existing`·`--new`, `node.<호스트명>.address`와 `--node-ip`, `name_resolution`과 `--name-resolution`, `start_ha`와 `--no-start-ha`, `transfer_limit_mb`와 `--transfer-limit-mb`, `backup_path`와 `--backup-path`, `remote_backup_path`와 `--remote-backup-path`
  - `--existing`·`--new`로 준 호스트는 `node.<호스트명>.password`도 파일에 쓸 수 없음(그 호스트의 비밀번호는 화면에서 물음)

## 예시

기존 노드 haslave·harep가 있는 HA 그룹에 haxn을 slave로 추가함.

```
# HA 노드 추가 입력 파일
new_nodes = haxn
node.haxn.role = slave
node.haxn.port = 22
node.haxn.user = cubrid
node.haxn.address = 192.168.2.53
node.haxn.password = <haxn의 cubrid 비밀번호>
node.haslave.port = 22
node.haslave.user = cubrid
node.haslave.password = <haslave의 cubrid 비밀번호>
node.harep.port = 22
node.harep.user = cubrid
node.harep.password = <harep의 cubrid 비밀번호>
name_resolution = cubrid_hosts
start_ha = yes
transfer_limit_mb = 20
backup_path =
remote_backup_path =
pk_user.hadb = dba
pk_password.hadb =
```

## 비밀번호가 든 파일

- 키에 `password`가 든 줄이 하나라도 있으면 다음 조건을 모두 만족할 때만 받음
  - 일반 파일(링크면 링크가 가리키는 파일)
  - 실행 계정 소유
  - 그룹·다른 사용자 권한이 없음(600 또는 400)
- 조건은 실제로 읽는 열린 파일로 확인함
- 조건에 맞지 않으면 값을 쓰지 않고 거절함(종료 코드 2). 메시지에 소유자와 권한이 나옴
- 받은 비밀번호는 화면에서 입력한 비밀번호와 같이 이 셸의 메모리에만 둠. 명령 인자, 환경 변수, 로그, 작업 폴더에 남지 않음
- 파일의 OS 비밀번호는 한 번만 씀. 로그인이 거절되면 화면에서 물음(같은 틀린 비밀번호로 여러 번 로그인하면 계정이 잠길 수 있음)

## 파일 검사

- 1단계 전, 노드에 로그인하기 전에 파일 전체를 검사함
- 문제가 있으면 모두 줄 순서대로 보여 주고 종료 코드 2로 끝남. 메시지에는 줄 번호와 키만 나오고 값은 나오지 않음

```
ha_task.sh: the input file ./ha-input.txt has these problems:
  line 2: node.haxn.port: the value is not valid. Enter a port number from 1 to 65535, for example 22.
  line 5: node.haxn.port is given again (first on line 2). Give each key once.
  line 6: there is no '=' in this line. Write each value as key = value.
Fix the input file and run the command again.
```

- 값 검사는 화면에서 입력한 답과 같음
- 1단계 뒤의 검사(HA 그룹에 없는 호스트명, 이번 작업에 없는 DB)도 같은 형식으로 보여 주고 종료 코드 2로 끝남
