#!/bin/bash
#
# Copyright 2008 Search Solution Corporation
# Copyright 2016 CUBRID Corporation
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
#

srcdir=`dirname $0`
test -z "$srcdir" && srcdir=.

run ()
{
  echo "** Running $1"
  (cd $srcdir && eval $*)
  if test $? -ne 0 ; then
    echo "** ERROR: while running '$*'"
    return 1
  fi
}

{
  run libtoolize --automake --copy
} &&
{
  run aclocal -I config
} &&
{
  run autoheader
} &&
{
  run autoconf --force
} &&
{
  run automake --add-missing --copy
}

if test $? -eq 0 ; then
  echo "** SUCCESS: $0 completed"

else
  echo "** ERROR: $0 failed"
  exit 1
fi