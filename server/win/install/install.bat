@echo off
REM
REM Copyright 2008 Search Solution Corporation
REM Copyright 2016 CUBRID Corporation
REM
REM  Licensed under the Apache License, Version 2.0 (the "License");
REM  you may not use this file except in compliance with the License.
REM  You may obtain a copy of the License at
REM
REM      http://www.apache.org/licenses/LICENSE-2.0
REM
REM  Unless required by applicable law or agreed to in writing, software
REM  distributed under the License is distributed on an "AS IS" BASIS,
REM  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
REM  See the License for the specific language governing permissions and
REM  limitations under the License.
REM

if "%1" == "" goto exit
if "%2" == "" goto exit

set SRC_DIR=%1
set DEST_DIR=%2
set exitcode=0

mkdir %DEST_DIR%
mkdir %DEST_DIR%\bin
mkdir %DEST_DIR%\conf

copy %SRC_DIR%\*.exe %DEST_DIR%\bin || exit /b 1

REM pdb may be absent in some configurations - not fatal
copy %SRC_DIR%\*.pdb %DEST_DIR%\bin

IF NOT EXIST "%DEST_DIR%\bin\cub_manager.exe" exit /b 1
IF NOT EXIST "%DEST_DIR%\bin\cm_admin.exe" exit /b 1

copy %SRC_DIR%\..\..\cmserver\conf\*.conf %DEST_DIR%\conf || exit /b 1
copy %SRC_DIR%\..\..\cmserver\conf\*.pass %DEST_DIR%\conf || exit /b 1
REM the TLS key pair is not installed: cub_manager generates it when it first starts

exit /b %errorlevel%
