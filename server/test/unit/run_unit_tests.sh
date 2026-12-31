#!/bin/bash
#
#  Copyright 2016 CUBRID Corporation
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
#
# Build and run the unit tests of server/src that need no CUBRID build.
# Each test is one test_<name>.cpp here, linked with the server sources it
# names below. Exits non-zero if a test fails to build or fails.
#
#   ./run_unit_tests.sh            g++ by default; CXX=clang++ to change it

set -eu

here=$(cd "$(dirname "$0")" && pwd)
src="$here/../../src"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

cxx=${CXX:-g++}
flags="-std=gnu++11 -Wall -W -I$src -I$src/../external/jsoncpp/include"

# test name and the server sources it needs
tests=(
  "test_session_ip:cm_session_ip.cpp"
  "test_os_release:cm_os_release.cpp"
  "test_log_name:cm_log_name.cpp"
  "test_file_write:cm_task_file.cpp"
  "test_script_path:cm_task_file.cpp"
  "test_smtp_client:cm_smtp_client.cpp"
  "test_db_user_sql:cm_db_user_sql.cpp"
  "test_arg_limit:cm_arg_limit.cpp"
  "test_win_command_line:cm_win_command_line.cpp cm_arg_limit.cpp"
  "test_ha_task_args:cm_ha_task_args.cpp ../external/jsoncpp/src/json_value.cpp ../external/jsoncpp/src/json_reader.cpp ../external/jsoncpp/src/json_writer.cpp"
)

status=0
for entry in "${tests[@]}"; do
  name=${entry%%:*}
  sources=()
  for s in ${entry#*:}; do
    sources+=("$src/$s")
  done

  echo "== $name"
  # shellcheck disable=SC2086
  if ! $cxx $flags -o "$out/$name" "$here/$name.cpp" "${sources[@]}"; then
    echo "$name: build failed"
    status=1
    continue
  fi
  if ! "$out/$name"; then
    status=1
  fi
done

exit $status
