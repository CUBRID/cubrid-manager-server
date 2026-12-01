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

############################
CRT_PATH=`pwd`

########## set env #############
#source set_hudson_env.sh

chmod +x autogen.sh
##########build#############
./autogen.sh
./configure --enable-64bit --enable-coverage

make clean
make -j
make install
if [ $? = 0 ] 
then
echo "build success"
else
echo "build error"
fi


######### run test #############
case  x$1 in 
xtest)
cp $CUBRID/conf/cubrid.conf $CRT_PATH/test/task_test_config/orign/
#cp $CRT_PATH/test/task_test_config/ha_conf/cubrid.conf $CUBRID/conf/
cp -f $CRT_PATH/test/task_test_config/cm_conf/*.conf $CUBRID/conf/

cubrid service restart
cubrid server start demodb

cd test/
./hudsonbuild.sh
cubrid service stop

#cp  $CRT_PATH/test/task_test_config/orign/cubrid.conf $CUBRID/conf/
echo "test done!"

;;
xclean)
make clean
;;
*)
echo "invalid option! Valid option: [test]"
;;  

esac
