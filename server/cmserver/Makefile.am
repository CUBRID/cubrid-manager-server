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

confdir = ${prefix}/conf

SUBDIRS = conf

SRC = $(top_srcdir)/src
DBMT_DIR = $(SRC)

INCLUDES = @SRC_INC@
DEFS += @SYS_DEFS@ @VERSION_DEFS@ @COMMON_DEFS@
LIBS += @SYS_LIBS@

bin_PROGRAMS = cm_admin cub_manager

cm_admin_SOURCES = \
	$(DBMT_DIR)/cm_text_encryption.cpp \
	$(DBMT_DIR)/cm_config.cpp \
	$(DBMT_DIR)/cm_server_util.cpp \
	$(DBMT_DIR)/cm_user.cpp \
	$(DBMT_DIR)/cm_cmd.cpp \
	$(DBMT_DIR)/cm_cmd_util.cpp \
	$(DBMT_DIR)/cm_connect_info.cpp \
	$(DBMT_DIR)/cm_cmd_task.cpp \
	$(DBMT_DIR)/cm_server_status.cpp \
	$(DBMT_DIR)/cm_task_file.cpp \
	$(DBMT_DIR)/cm_arg_limit.cpp \
	$(DBMT_DIR)/cm_win_command_line.cpp
cm_admin_CFLAGS = -D_FILE_OFFSET_BITS=64
cm_admin_CPPFLAGS = $(AM_CPPFLAGS) @EXTERNAL_INC@
cm_admin_LDFLAGS =  @CMDEP_LIB@ -D_FILE_OFFSET_BITS=64

cub_manager_SOURCES = \
        $(DBMT_DIR)/cm_server_util.cpp \
        $(DBMT_DIR)/cm_autojob.cpp \
        $(DBMT_DIR)/cm_text_encryption.cpp \
        $(DBMT_DIR)/cm_config.cpp \
        $(DBMT_DIR)/cm_job_task.cpp \
        $(DBMT_DIR)/cm_cmd_exec.cpp \
        $(DBMT_DIR)/cm_server_status.cpp \
        $(DBMT_DIR)/cm_mem_cpu_stat.cpp \
        $(DBMT_DIR)/cm_connect_info.cpp \
        $(DBMT_DIR)/cm_auto_task.cpp \
        $(DBMT_DIR)/cm_httpd.cpp \
        $(DBMT_DIR)/cm_mon_stat.cpp \
        $(DBMT_DIR)/cm_user.cpp \
        $(DBMT_DIR)/cm_http_server.cpp \
        $(DBMT_DIR)/cm_server_extend_interface.cpp \
        $(DBMT_DIR)/cm_server_interface.cpp \
		$(DBMT_DIR)/cm_server_autoupdate.cpp \
        $(DBMT_DIR)/cm_ssl_cert.cpp \
        $(DBMT_DIR)/cm_session_ip.cpp \
        $(DBMT_DIR)/cm_task_file.cpp \
        $(DBMT_DIR)/cm_os_release.cpp \
        $(DBMT_DIR)/cm_log_name.cpp \
        $(DBMT_DIR)/cm_smtp_client.cpp \
        $(DBMT_DIR)/cm_db_user_sql.cpp \
        $(DBMT_DIR)/cm_arg_limit.cpp \
        $(DBMT_DIR)/cm_win_command_line.cpp
cub_manager_CPPFLAGS = $(AM_CFLAGS) -DFSERVER_SLAVE -DJSON_SUPPORT -DEVENT__HAVE_OPENSSL -D_FILE_OFFSET_BITS=64 @EXTERNAL_INC@
cub_manager_LDFLAGS = -lcubridcs @CMSTAT_LIB@ @CMDEP_LIB@ @EXTERNAL_LIB@ -lrt

# The HA node-adding task is not built on AIX (no forkpty, no sha256sum): there ha_task is an undefined task
if !BUILD_AIX
cub_manager_SOURCES += $(DBMT_DIR)/cm_ha_add_nodes.cpp $(DBMT_DIR)/cm_ha_task_args.cpp
nodist_cub_manager_SOURCES = cm_ha_script_hash.h
cub_manager_LDFLAGS += -lutil

# The HA node-adding script ha_task.sh (one file, its modes chosen by arguments): its sha256 is built into cub_manager
# (cm_ha_script_hash.h, as the CMake build makes it), and it is installed where the manager runs it from (share/cms)
HA_SCRIPT_DIR = $(top_srcdir)/scripts
BUILT_SOURCES = cm_ha_script_hash.h
CLEANFILES = cm_ha_script_hash.h
cm_ha_script_hash.h: $(HA_SCRIPT_DIR)/ha_task.sh
	h=`sha256sum $(HA_SCRIPT_DIR)/ha_task.sh | cut -d' ' -f1` && test -n "$$h" && \
	{ echo '/* generated from the scripts in server/scripts: do not edit */'; \
	  echo '#ifndef _CM_HA_SCRIPT_HASH_H_'; echo '#define _CM_HA_SCRIPT_HASH_H_'; echo; \
	  echo "#define HA_TASK_SHA256 \"$$h\""; echo; echo '#endif /* _CM_HA_SCRIPT_HASH_H_ */'; } > $@.tmp && mv -f $@.tmp $@

hascriptdir = ${prefix}/share/cms
hascript_SCRIPTS = $(HA_SCRIPT_DIR)/ha_task.sh

# The folder and the script writable by the owner only (755, as the CMake build installs them, whatever the umask):
# the manager refuses a script that others can change, or one in a folder they can change
install-data-hook:
	chmod 755 "$(DESTDIR)$(hascriptdir)" "$(DESTDIR)$(hascriptdir)/ha_task.sh"
endif
