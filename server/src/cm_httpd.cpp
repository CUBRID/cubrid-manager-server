/*
 * Copyright 2008 Search Solution Corporation
 * Copyright 2016 CUBRID Corporation
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */

/*
 *  cm_httpd.cpp
 */

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <time.h>
#include <errno.h>
#include <assert.h>
#include <signal.h>
#include <string.h>
#include <stdexcept>
#include <event2/event.h>
#include <evhttp.h>
#include <event2/buffer.h>
#include <event2/http_struct.h>
#include <event2/http.h>
#include <event2/keyvalq_struct.h>
#include <event2/bufferevent_ssl.h>
#include <event2/listener.h>
#include <event2/thread.h>
#include <event2/event_compat.h>

#ifdef WINDOWS
#include <windows.h>
#include "cm_win_wsa.h"
#include <io.h>
#include <direct.h>
#include <process.h>
#else
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/timeb.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <dirent.h>
#endif

#include "cm_log.h"
#include "cm_server_util.h"
#include "cm_config.h"
#include "cm_autojob.h"
#include "cm_auto_task.h"
#include "cm_server_interface.h"
#include "cm_server_stat.h"
#include "cm_server_extend_interface.h"
#include "cm_user.h"
#include "cm_session_ip.h"
#include "cm_mon_stat.h"
#include "cm_http_server.h"
#include "cm_ssl_cert.h"

using namespace std;

#define DEFAULT_THRD_NUM                      24
#define DEFAULT_HTTP_TIMEOUT                  6 * 60    //second
#define NUM_OF_FILES_IN_URL                   3
#define STAT_MONITOR_INTERVAL                 1        // seconds
#define TASK_FILE_PREFIX                      "dbmt_task_"

static THREAD_FUNC automation_start (void *ud);
static THREAD_FUNC aj_thread_r (void *aj);
static void start_auto_thread (void);
static bool is_task_file_name (const char *name);
static void remove_left_task_files (void);

#ifdef WINDOWS
T_THREAD auto_task_tid = NULL;
#else
T_THREAD auto_task_tid = 0;
#endif

typedef struct aj_thread_info_t
{
  T_THREAD thread_id;
  time_t cur_time;
  time_t prev_check_time;
  ajob *ajob_list;
  time_t stime;
  int is_running;
} aj_thread_info;

aj_thread_info aj_tinfo;

MUTEX_T aj_thread_mutex;

struct worker_context
{
  struct event_base *base;
  struct evhttp *httpd;
  struct event *timer;
  bool first;
#ifdef WINDOWS
  HANDLE ths;
#else
  pthread_t ths;
#endif
};

/*
 * When the CMS starts, it gets the currently installed engine version.
 * if this fails, it sets the default value to 11.4.
 * This value is used in APIs such as dbspaceinfo.
 */
int cubrid_version_major = 11;
int cubrid_version_minor = 4;
char cubrid_version_build[CUBRID_VERSION_BUILD_LEN] = "";

int
bind_socket (int port)
{
  int r;
  int nfd;
  struct sockaddr_in addr;
  int one = 1;
  int flags = 1;

#ifdef WINDOWS
  nfd = (int) socket (AF_INET, SOCK_STREAM, 0);
#else
  nfd = (int) socket (AF_INET, SOCK_STREAM|O_CLOEXEC, 0);
#endif

  if (nfd < 0)
    {
      return -1;
    }

  setsockopt (nfd, SOL_SOCKET, SO_REUSEADDR, (char *) &one, sizeof (int));

  memset (&addr, 0, sizeof (addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons (port);
  /* ::bind, because Visual Studio takes std::bind of <functional> without it */
  r = ::bind (nfd, (struct sockaddr *) &addr, sizeof (addr));
  if (r < 0)
    {
      close (nfd);
      return -1;
    }
  r = listen (nfd, 10240);
  if (r < 0)
    {
      close (nfd);
      return -1;
    }
#ifdef WINDOWS
  ioctlsocket (nfd, FIONBIO, (unsigned long *) &flags);
#else
  if ((flags = fcntl (nfd, F_GETFL, 0)) != -1)
    {
      fcntl (nfd, F_SETFL, flags | O_NONBLOCK);
    }
#endif

  return nfd;
}

#ifdef WINDOWS
DWORD WINAPI
dispatch_thread (void *arg)
#else
void *
dispatch_thread (void *arg)
#endif
{
  struct worker_context *work_ctx = (struct worker_context *) arg;
  event_base_dispatch ((struct event_base *) work_ctx->base);

  if (work_ctx->timer)
    {
      event_free (work_ctx->timer);
    }
  if (work_ctx->httpd)
    {
      evhttp_free (work_ctx->httpd);
    }
  if (work_ctx->base)
    {
      event_base_free (work_ctx->base);
    }
#ifdef WINDOWS
  return 0;
#else
  return NULL;
#endif
}

/*
 * cub_strip_internal_keys () - remove every member whose name starts with '_'
 *   from the request JSON, recursively (nested objects and array elements).
 *
 * Keys beginning with '_' are reserved for values the server injects
 * (_ID, _IP, _PORT, _TOKEN, _TASK, _DBID, _DBPASSWD, _DBNAME, _CLIENTIP, ...). A client must
 * not be able to supply them. json_to_nv () flattens nested objects into one
 * nvplist and nv_get_val () returns the first match, so stripping only the top
 * level would let a client smuggle an internal key inside a nested object and
 * have it win over the value the server sets. Strip them at every level.
 */
static void
cub_strip_internal_keys (Json::Value &node)
{
  if (node.isObject ())
    {
      Json::Value::Members members (node.getMemberNames ());
      for (Json::Value::Members::iterator it = members.begin ();
	   it != members.end (); ++it)
	{
	  if (!it->empty () && (*it)[0] == '_')
	    {
	      node.removeMember (*it);
	    }
	  else
	    {
	      cub_strip_internal_keys (node[*it]);
	    }
	}
    }
  else if (node.isArray ())
    {
      for (Json::Value::ArrayIndex i = 0; i < node.size (); ++i)
	{
	  cub_strip_internal_keys (node[i]);
	}
    }
}

/*
 * cub_accept_legacy_db_keys () - compatibility for clients that still send
 *   the DB login as internal keys.
 *
 * CUBRID Admin sends loaddb with _DBID/_DBPASSWD and killtransaction with
 * _DBPASSWD. Internal keys are stripped from every request, so take these
 * over as the public keys dbuser/dbpasswd first; the request processing then
 * hands them to the task as before. Only top-level string values of these
 * two tasks are taken, a public key the request already has wins, and
 * nothing else is accepted: internal keys anywhere else are still dropped.
 *
 * TODO: remove in the next release, once CUBRID Admin sends dbuser/dbpasswd.
 */
static void
cub_accept_legacy_db_key (Json::Value &root, const char *legacy_key,
			  const char *public_key)
{
  if (root.isMember (legacy_key) && root[legacy_key].isString ()
      && !root.isMember (public_key))
    {
      root[public_key] = root[legacy_key].asString ();
    }
}

static void
cub_accept_legacy_db_keys (Json::Value &root)
{
  if (!root.isObject () || !root.isMember ("task") || !root["task"].isString ())
    {
      return;
    }

  const std::string task = root["task"].asString ();

  if (task == "loaddb")
    {
      cub_accept_legacy_db_key (root, "_DBID", "dbuser");
      cub_accept_legacy_db_key (root, "_DBPASSWD", "dbpasswd");
    }
  else if (task == "killtransaction")
    {
      cub_accept_legacy_db_key (root, "_DBPASSWD", "dbpasswd");
    }
}

void
cub_add_private_param (struct evhttp_request *req, Json::Value &root)
{
  char client_ip[DBMT_USER_IP_LEN];

  /*
   * _CLIENTIP is the address of the connection this request came on, in the
   * standard form of ut_normalize_ip (): login stores it in the session, and
   * the access and error logs write it. An address that cannot be
   * normalized is kept as it is, so that the logs show what was received.
   */
  if (ut_normalize_ip (req->remote_host, client_ip, sizeof (client_ip)))
    {
      root["_CLIENTIP"] = client_ip;
    }
  else
    {
      root["_CLIENTIP"] = req->remote_host;
    }
  root["_CLIENTPORT"] = req->remote_port;
  root["_STAMP"] = 1;
  root["_PROGNAME"] = CMS_NAME;
}

void
cub_generic_request_handler (struct evhttp_request *req, void *arg)
{
  struct evbuffer *input;
  struct evkeyvalq *headers;
  char *body;
  //    char *inustr, *outustr;
  string task_name;
  int len;
  struct evbuffer *evb;
  Json::Value root, response;
  Json::Reader reader;
  Json::StyledWriter writer;
  char *data = NULL;

  input = evhttp_request_get_input_buffer (req);
  if (input == NULL)
    {
      evhttp_send_reply (req, HTTP_BADREQUEST, "", NULL);
      return;
    }

  len = (int) evbuffer_get_length (input);
  if (len <= 0)
    {
      evhttp_send_reply (req, HTTP_BADREQUEST, "", NULL);
      return;
    }

  data = (char *) evbuffer_pullup (input, len);
  if (data == NULL)
    {
      evhttp_send_reply (req, HTTP_BADREQUEST, "", NULL);
      return;
    }


  body = (char *) malloc (len + 1);
  if (body == NULL)
    {
      evhttp_send_reply (req, HTTP_BADREQUEST, "", NULL);
      return;
    }

  memset (body, 0x00, len+1);
  memcpy (body, data, len);

  if (evbuffer_drain (input, len) < 0)
    {
      free (body);
      evhttp_send_reply (req, HTTP_BADREQUEST, "", NULL);
      return;
    }

  /*
   * A request is a JSON object. Anything else is refused here: the code
   * below indexes the root by key, which throws for an array or a scalar,
   * and nothing on this path would catch it.
   */
  if (!reader.parse (body, root) || !root.isObject ())
    {
      free (body);
      //utf8_clean(inustr);
      evhttp_send_reply (req, HTTP_BADREQUEST, "Error JSON format", NULL);
      return;
    }

  /*
   * Take over the DB login keys older clients send for loaddb and
   * killtransaction before they are dropped below (compatibility).
   */
  cub_accept_legacy_db_keys (root);

  /*
   * Drop any '_'-prefixed key the client sent (at any nesting level) before
   * the server injects its own. After this point every '_' key is server-set.
   */
  cub_strip_internal_keys (root);

  cub_add_private_param (req, root);

  if (strcmp ((char *) arg, "cm_api") != 0)
    {
      free (body);
      return evhttp_send_reply (req, HTTP_BADREQUEST, "", NULL);
    }

  try
    {
      cub_cm_request_handler (root, response);
    }
  catch (const std::exception &e)
    {
      LOG_ERROR ("cub_generic_request_handler : unhandled exception while "
		 "processing request: %s", e.what ());
      response = Json::Value (Json::objectValue);
      build_server_header (response, ERR_WITH_MSG, e.what ());
    }
  catch (...)
    {
      LOG_ERROR ("cub_generic_request_handler : unhandled non-standard "
		 "exception while processing request.");
      response = Json::Value (Json::objectValue);
      build_server_header (response, ERR_WITH_MSG, "internal server error");
    }

  evb = evbuffer_new ();
  if (NULL == evb)
    {
      free (body);
      return evhttp_send_reply (req, HTTP_BADREQUEST, "", NULL);
    }

  headers = evhttp_request_get_output_headers (req);
  if (headers)
    {
      evhttp_add_header (headers, "Content-Type", "text/plain;charset=utf-8");
    }

  evbuffer_add_printf (evb, "%s", writer.write (response).c_str ());
  evhttp_send_reply (req, HTTP_OK, "OK", evb);
  evbuffer_free (evb);
  free (body);

  return;
}

void
cub_reject_request_handler (struct evhttp_request *req, void *arg)
{
  struct evbuffer *evb = evbuffer_new ();

  if (evb)
    {
      evhttp_add_header (evhttp_request_get_output_headers (req),
			 "Content-Type", "application/json;charset=utf-8");
      evbuffer_add_printf (evb, "{ \"error\" : \"Not Found\" }");
    }

  evhttp_send_reply (req, HTTP_NOTFOUND, "Not Found", evb);

  if (evb)
    {
      evbuffer_free (evb);
    }

  return;
}

#if !defined (NDEBUG)
void
cub_post_request_handler (struct evhttp_request *req, void *arg)
{
  string post_msg = "{ \"success\" : true }";
  string req_uri (req->uri);
  std::string cookie;
  char token[TOKEN_ENC_LENGTH];
  size_t token_pos;
  int code;
  string reason;
  size_t fname_pos = 0;
  size_t tmp_pos = 0;
  struct evbuffer *evb = evbuffer_new();
  const char *cookie_header = evhttp_find_header (req->input_headers, "COOKIE");

  code = HTTP_OK;
  reason = "OK";
  token[0] = '\0';
  token_pos = 0;

  if (cookie_header == NULL || strlen (cookie_header) == 0)
    {
      goto send_nok_reply;
    }

  cookie = cookie_header;
  token_pos = cookie.find ("token=");
  if (token_pos == string::npos)
    {
      goto send_nok_reply;
    }

  cookie.copy (token, TOKEN_ENC_LENGTH - 1, token_pos + strlen ("token="));
  token[TOKEN_ENC_LENGTH - 1] = '\0';
  /* remote_host: the address of this connection, as for _CLIENTIP */
  if (!ext_ut_validate_token (token, req->remote_host))
    {
      goto send_nok_reply;
    }
  for (int index = 0; index < NUM_OF_FILES_IN_URL; ++index)
    {
      char fname[PATH_MAX];
      std::string fname_path = string (sco.dbmt_tmp_dir) + "/";
      std::string path = fname_path;
      fname[0] = '\0';
      fname_pos = req_uri.find ("fname=", tmp_pos);
      if (fname_pos == string::npos && index == 0)
	{
	  goto send_nok_reply;
	}
      else if (fname_pos == string::npos)
	{
	  goto send_reply;
	}

      fname_pos += strlen ("fname=");
      tmp_pos = req_uri.find ("&", fname_pos);
      if (tmp_pos == string::npos)
	{
	  tmp_pos = req_uri.length();
	}

      if ((tmp_pos - fname_pos) >= PATH_MAX)
	{
	  goto send_nok_reply;
	}

      req_uri.copy (fname, tmp_pos - fname_pos + 1, fname_pos);
      fname[tmp_pos - fname_pos] = '\0';

      if (strcmp (fname, "") != 0 || strcmp (fname, "&") != 0)
	{
	  path += fname;
	  if (!is_valid_filename (fname) || !is_subpath (sco.dbmt_tmp_dir, path.c_str ()))
	    {
	      goto send_nok_reply;
	    }

	  fname_path += fname;
	  unlink (fname_path.c_str());
	}
    }

send_nok_reply:
  post_msg = "{ \"failure\" : true }";
  code = HTTP_NOTFOUND;
  reason = "NOK";

send_reply:
  if (evb)
    {
      evbuffer_add_printf (evb, "%s", post_msg.c_str());
    }
  evhttp_send_reply (req, code, reason.c_str(), evb);
  if (evb)
    {
      evbuffer_free (evb);
    }
  return;
}

#endif

/**
 * @brief callback function to gather monitoring data
 */
void
start_monitor_stat_cb (evutil_socket_t fd, short event, void *arg)
{
  struct timeval stat_tv = { STAT_MONITOR_INTERVAL, 0 };

  struct worker_context *work_ctx = (struct worker_context *) arg;

  // [CUBRIDSUS-11917]sleep the thread for a while when the CUBRID is starting
  if (work_ctx->first)
    {
      SLEEP_SEC (MIN_INTERVAL - 1);
      work_ctx->first = false;
    }

  if (sco.iSupportMonStat == TRUE)
    {
      (cm_mon_stat::get_instance())->gather_mon_data();
    }

  evtimer_add (work_ctx->timer, &stat_tv);
}

void
start_monitor_auto_jobs_cb (evutil_socket_t fd, short event, void *arg)
{
  struct timeval auto_task_tv = { sco.iMonitorInterval, 0 };
  struct worker_context *work_ctx = (struct worker_context *) arg;

#ifdef WINDOWS
  unsigned long thread_status;
  GetExitCodeThread ((HANDLE) auto_task_tid, &thread_status);

  if (thread_status != STILL_ACTIVE)
    {
      auto_task_tid = NULL;
      LOG_WARN ("Restart auto jobs thread when exit abnormally.");
      start_auto_thread ();
    }
#else
  int pthread_kill_err = ESRCH;
  /* ESRCH   - Thread is not exist.
     EINVAL  - Signal is invalid.
  */
  pthread_kill_err = pthread_kill (auto_task_tid, 0);
  if (pthread_kill_err == ESRCH)
    {
      auto_task_tid = 0;
      LOG_WARN ("Restart auto jobs thread when exit abnormally.");
      start_auto_thread ();
    }
#endif

  /*
   * Expired sessions are otherwise removed only when a request uses one or a
   * new login comes in; drop them here too, every cm_process_monitor_interval
   * seconds, so that their DB passwords do not stay in memory.
   */
  dbmt_user_purge_expired_sessions (time (NULL));

  evtimer_add (work_ctx->timer, &auto_task_tv);
}

/*
 * write end of the pipe on which the daemon reports its start to the parent
 * of ut_daemon_start (), which waits for it; -1 once reported or when none
 */
static int daemon_ready_fd = -1;

int
start_service ()
{
  struct worker_context *start_ctx[DEFAULT_THRD_NUM];
  char tmpstrbuf[DBMT_ERROR_MSG_SIZE];
  char ssl_err[DBMT_ERROR_MSG_SIZE];
  int nfd, err, i = 0;

  tmpstrbuf[0] = '\0';
  ssl_err[0] = '\0';
#ifdef WINDOWS
  wsa_initialize ();
#endif

  thread_setup_SSL ();

  /*
   * Keep, generate or replace the key pair before TLS loads it. On failure
   * print why, and do not start; what to do is in the error log.
   */
  if (cm_ssl_cert_ensure (sco.szSSLCertificate, sco.szSSLKey, sco.iSSLCertAutoGenerate == TRUE, sco.szSSLCertSan, ssl_err,
			  sizeof (ssl_err)) != 0)
    {
      snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE, "CUBRID Manager Server : %s. See %s for what to do.\n", ssl_err,
		sco.szErrorLog);
      ut_record_cubrid_utility_log_stderr (tmpstrbuf);
      return -1;
    }

  SSL_CTX *ctx = init_SSL (sco.szSSLCertificate, sco.szSSLKey);
  if (ctx == NULL)
    {
      snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server : cannot initialize SSL context");
      ut_record_cubrid_utility_log_stderr (tmpstrbuf);
      return -1;
    }

  nfd = bind_socket (sco.iCMS_port);

  if (nfd < 0)
    {
      snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server : The port %d is still used by other process.\n",
		sco.iCMS_port);
      ut_record_cubrid_utility_log_stderr (tmpstrbuf);
      return -1;
    }

  for (i = 0; i < DEFAULT_THRD_NUM; i++)
    {
      start_ctx[i] = (struct worker_context *) malloc (sizeof (struct worker_context));
      if (start_ctx[i] == NULL)
	{
	  continue;
	}

      start_ctx[i]->base = event_base_new ();
      if (start_ctx[i]->base == NULL)
	{
	  continue;
	}

      start_ctx[i]->first = true;
#ifndef WINDOWS
      start_ctx[i]->ths = 0;
#endif

      if (i > 1)        /* DEFAULT_THRD_NUM - 1 for request handler */
	{
	  start_ctx[i]->timer = NULL;

	  start_ctx[i]->httpd = evhttp_new (start_ctx[i]->base);
	  if (start_ctx[i]->httpd == NULL)
	    {
	      continue;
	    }

	  err = evhttp_accept_socket (start_ctx[i]->httpd, nfd);
	  if (err != 0)
	    {
	      continue;
	    }

	  evhttp_set_timeout (start_ctx[i]->httpd, DEFAULT_HTTP_TIMEOUT);
	  /* This is the magic that lets evhttp use SSL. */
	  evhttp_set_bevcb (start_ctx[i]->httpd, create_sslconn_cb, ctx);
	  evhttp_set_cb (start_ctx[i]->httpd, "/cm_api", cub_generic_request_handler, (void *) "cm_api");
#if defined (NDEBUG)
	  evhttp_set_gencb (start_ctx[i]->httpd, cub_reject_request_handler, NULL);
#else
	  evhttp_set_cb (start_ctx[i]->httpd, "/upload", cub_post_request_handler, NULL);
	  evhttp_set_gencb (start_ctx[i]->httpd, cub_reject_request_handler, NULL);
#endif
	}
      else if (i == 1)
	{
	  /* index 1 for starting monitor of auto jobs */
	  start_ctx[i]->timer = event_new (start_ctx[i]->base, -1, EV_TIMEOUT, start_monitor_auto_jobs_cb,
					   (void *) start_ctx[i]);
	  if (start_ctx[i]->timer == NULL)
	    {
	      ut_record_cubrid_utility_log_stderr ("CUBRID Manager Server : Failed to start monitor of auto job.\n");
	      return -1;
	    }
	  start_ctx[i]->httpd = NULL;
	}
      else
	{
	  /* index 0 for monitoring status job */
	  start_ctx[i]->timer = event_new (start_ctx[i]->base, -1, EV_TIMEOUT, start_monitor_stat_cb,
					   (void *) start_ctx[i]);
	  if (start_ctx[i]->timer == NULL)
	    {
	      ut_record_cubrid_utility_log_stderr (
		      "CUBRID Manager Server : Failed to start monitoring state job.\n");
	      return -1; /* Start monitor status job failed */
	    }
	  start_ctx[i]->httpd = NULL;
	}
      if (i == 0)
	{
	  struct timeval stat_tv = { 1, 0 };
	  evtimer_add (start_ctx[i]->timer, &stat_tv);
	}
      else if (i == 1)
	{
	  struct timeval auto_task_tv = { sco.iMonitorInterval, 0 };
	  evtimer_add (start_ctx[i]->timer, &auto_task_tv);
	}
#ifdef WINDOWS
      start_ctx[i]->ths =
	      CreateThread (NULL, 0, dispatch_thread, start_ctx[i], 0, NULL);
#else
      pthread_create (& (start_ctx[i]->ths), NULL, dispatch_thread,
		      (void *) start_ctx[i]);
#endif
    }

  /* the server serves: let the parent of ut_daemon_start () exit with 0 */
  ut_daemon_started (&daemon_ready_fd);

  for (i = 0; i < DEFAULT_THRD_NUM; i++)
    {
#ifdef WINDOWS
      if (start_ctx[i]->ths != INVALID_HANDLE_VALUE)
	{
	  WaitForSingleObject (start_ctx[i]->ths, INFINITE);
	}
#else
      if (start_ctx[i]->ths != 0)
	{
	  pthread_join (start_ctx[i]->ths, NULL);
	}
#endif
      if (start_ctx[i] != NULL)
	{
	  free (start_ctx[i]);
	}
    }

  thread_cleanup_SSL ();

#ifdef WINDOWS
  WSACleanup ();
#endif

  return 0;
}

void
stop_service ()
{
  FILE *pidfile = NULL;
  int pidnum = -1;
  char cub_manager_pid_file[PATH_MAX];
  char connect_list_file[PATH_MAX];

  cub_manager_pid_file[0] = '\0';
  connect_list_file[0] = '\0';

  conf_get_dbmt_file (FID_CMSERVER_PID, cub_manager_pid_file);
  if (access (cub_manager_pid_file, F_OK) < 0)
    {
      ut_record_cubrid_utility_log_stderr ("CUBRID Manager Server : The server is not running.\n");
    }
  else
    {
      pidfile = fopen (cub_manager_pid_file, "rt");
      if (pidfile != NULL)
	{
	  fscanf (pidfile, "%d", &pidnum);
	  fclose (pidfile);
	}

      if ((pidfile == NULL) || ((kill (pidnum, SIGTERM)) < 0))
	{
	  ut_record_cubrid_utility_log_stderr ("CUBRID Manager Server : Failed to stop the server.\n");
	}
      else
	{
	  unlink (conf_get_dbmt_file (FID_CMSERVER_PID, cub_manager_pid_file));
	  unlink (conf_get_dbmt_file (FID_CONN_LIST, connect_list_file));
	}
    }

  return;
}

static int
get_processid ()
{
  FILE *pidfile = NULL;
  int pidnum = -1;
  char pid_file_name[512];

  conf_get_dbmt_file (FID_CMSERVER_PID, pid_file_name);

  if (access (pid_file_name, F_OK) < 0)
    {
      return 0;
    }

  pidfile = fopen (pid_file_name, "rt");
  if (pidfile != NULL)
    {
      fscanf (pidfile, "%d", &pidnum);
      fclose (pidfile);
    }
  if (pidfile == NULL || ((kill (pidnum, 0) < 0) && (errno == ESRCH))
      || (is_cmserver_process (pidnum, UTIL_CM_SERVER) == 0))
    {
      unlink (pid_file_name);
      return 0;
    }

  return pidnum;
}

static void
print_usage (char *pname)
{
  printf ("Usage: %s [command]\n", pname);
  printf ("commands are :\n");
  printf ("   start      -  start the server.\n");
  printf ("   stop       -  stop the server.\n");
}

static void
init_files ()
{
  char strbuf[PATH_MAX];
  strbuf[0] = '\0';

  /* remove any temporary files from previous run */
  unlink (conf_get_dbmt_file (FID_CONN_LIST, strbuf));
  unlink (conf_get_dbmt_file (FID_PSVR_DBINFO_TEMP, strbuf));
  unlink (conf_get_dbmt_file (FID_CMSERVER_PID, strbuf));
  remove_left_task_files ();
}

/*
 * is_task_file_name () - whether name is that of a temporary file of a task,
 * dbmt_task_<task code>_... (gen_tempfile_path () with the prefix
 * "dbmt_task"). The case is compared too: the files of the prefix
 * "DBMT_task" are not these, and FindFirstFile () of Windows matches without
 * case.
 */
static bool
is_task_file_name (const char *name)
{
  return strncmp (name, TASK_FILE_PREFIX, strlen (TASK_FILE_PREFIX)) == 0;
}

/*
 * remove_left_task_files () - remove the temporary files of tasks left in
 * dbmt_tmp_dir by a previous run of cub_manager.
 *
 * A task removes its file when it ends, but not when cub_manager stops while
 * it runs (kill, crash, reboot). Some of the files hold passwords: the input
 * file of csql of createuser and updateuser (run_db_user_sql ()) has the new
 * password of the user. They are 0600, but stay until removed.
 *
 * It is called once at start, after the lock of the process
 * (cm_ssl_cert_lock_process ()) and before any task or automation thread, so
 * no file it removes is in use. Only the files of is_task_file_name () are
 * removed: dbmt_tmp_dir is CUBRID_TMPDIR in some builds (cm_config.h), where
 * other files may be.
 */
static void
remove_left_task_files (void)
{
  char path[PATH_MAX];
  const char *name;
#if defined(WINDOWS)
  char find_file[PATH_MAX];
  WIN32_FIND_DATA data;
  HANDLE handle;
  int found;

  snprintf (find_file, sizeof (find_file), "%s/%s*", sco.dbmt_tmp_dir, TASK_FILE_PREFIX);
  handle = FindFirstFile (find_file, &data);
  if (handle == INVALID_HANDLE_VALUE)
    {
      return;
    }
  for (found = 1; found; found = FindNextFile (handle, &data))
    {
      name = data.cFileName;
      if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 || !is_task_file_name (name))
	{
	  continue;
	}
      snprintf (path, sizeof (path), "%s/%s", sco.dbmt_tmp_dir, name);
      unlink (path);
    }
  FindClose (handle);
#else
  DIR *dp;
  struct dirent *dirp;
  struct stat statbuf;

  dp = opendir (sco.dbmt_tmp_dir);
  if (dp == NULL)
    {
      return;
    }
  while ((dirp = readdir (dp)) != NULL)
    {
      name = dirp->d_name;
      if (!is_task_file_name (name))
	{
	  continue;
	}
      snprintf (path, sizeof (path), "%s/%s", sco.dbmt_tmp_dir, name);
      /* lstat (): a link is removed, not followed */
      if (lstat (path, &statbuf) != 0 || S_ISDIR (statbuf.st_mode))
	{
	  continue;
	}
      unlink (path);
    }
  closedir (dp);
#endif
}

static THREAD_FUNC
automation_start (void *ud)
{
  ajob ajob_list[AUTOJOB_SIZE];
  int i;
  time_t prev_check_time, cur_time;
  char strbuf[512];

  strbuf[0] = '\0';

  aj_tinfo.is_running = 0;
  MUTEX_INIT (aj_thread_mutex);

  /* set up automation list */
  aj_initialize (ajob_list, ud);
  for (i = 0; i < AUTOJOB_SIZE; ++i)
    {
      if (ajob_list[i].ajob_loader)
	{
	  ajob_list[i].ajob_loader (& (ajob_list[i]));
	}
    }

  prev_check_time = time (NULL);
  for (;;)
    {
      SLEEP_SEC (sco.iMonitorInterval);
      cur_time = time (NULL);

      MUTEX_LOCK (aj_thread_mutex);
      if (0 != aj_tinfo.is_running)
	{
	  if (cur_time - aj_tinfo.stime > sco.iAutoJobTimeout)
	    {
	      THREAD_CANCEL (aj_tinfo.thread_id);
	      snprintf (strbuf, sizeof (strbuf), "%s - - -", ACCESS_LOG);
	      write_manager_access_log (strbuf,
					"Auto jobs execute too long, Cancel the thread");
	      aj_tinfo.is_running = 0;
	    }
	}
      if (0 == aj_tinfo.is_running)
	{
	  T_THREAD tid;
	  aj_thread_info *ptr_aj_tinfo;
	  aj_tinfo.ajob_list = ajob_list;
	  aj_tinfo.cur_time = cur_time;
	  aj_tinfo.prev_check_time = prev_check_time;
	  ptr_aj_tinfo = &aj_tinfo;
	  THREAD_BEGIN (tid, aj_thread_r, ptr_aj_tinfo);
	  aj_tinfo.is_running = 1;
	  aj_tinfo.thread_id = tid;
	  aj_tinfo.stime = cur_time;
	  prev_check_time = cur_time;
	}
      MUTEX_UNLOCK (aj_thread_mutex);
    }

#if defined(WINDOWS)
  return;
#else
  return NULL;
#endif
}

static THREAD_FUNC
aj_thread_r (void *aj)
{
  struct stat statbuf;
  aj_thread_info *aj_tinfo_local = (aj_thread_info *) aj;
  ajob *ajob_list = aj_tinfo_local->ajob_list;
  time_t cur_time = aj_tinfo_local->cur_time;
  time_t prev_check_time = aj_tinfo_local->prev_check_time;
  int i;

  for (i = 0; i < AUTOJOB_SIZE; ++i)
    {
      /* check automation configure file and see if it has changed since last access */
      stat (ajob_list[i].config_file, &statbuf);
      if (ajob_list[i].last_modi != statbuf.st_mtime)
	{
	  ajob_list[i].last_modi = statbuf.st_mtime;
	  if (ajob_list[i].ajob_loader)
	    {
	      ajob_list[i].ajob_loader (& (ajob_list[i]));
	    }
	}

      /* if unchanged, go ahead and check value */
      if (ajob_list[i].is_on && ajob_list[i].ajob_handler)
	{
	  ajob_list[i].ajob_handler (ajob_list[i].hd, prev_check_time, cur_time);
	}
    }

  MUTEX_LOCK (aj_thread_mutex);
  if (aj_tinfo_local->stime == cur_time)
    {
      aj_tinfo_local->is_running = 0;
    }
  MUTEX_UNLOCK (aj_thread_mutex);

#if defined(WINDOWS)
  return;
#else
  return NULL;
#endif
}

static void
start_auto_thread (void)
{
  int i = 0;
  userdata *ud = NULL;

  if ((ud = (userdata *) calloc (1, sizeof (userdata))) == NULL)
    {
      exit (1);
    }
  /* initialize memory for active databases information */
  for (i = 0; i < MAX_INSTALLED_DB; ++i)
    {
      ud->dbvect[i] = 0;
    }

  THREAD_BEGIN (auto_task_tid, automation_start, ud);
}

int
main (int argc, char **argv)
{
  char dbmt_file[PATH_MAX];
  char tmpstrbuf[DBMT_ERROR_MSG_SIZE];
  int pidnum = 0;

  tmpstrbuf[0] = '\0';

  cub_cm_init_env ();
  if (argc >= 2)
    {
      if (strcmp (argv[1], "stop") == 0)
	{
	  stop_service ();
	  exit (0);
	}
      else if (strcmp (argv[1], "--version") == 0)
	{
	  fprintf (stdout, "CUBRID Manager Server ver : %s\n",
		   makestring (BUILD_NUMBER));
	  exit (0);
	}
      else if (strcmp (argv[1], "getpid") == 0)
	{
	  pidnum = get_processid ();
	  if (pidnum > 0)
	    {
	      fprintf (stdout, "%d\n", pidnum);
	    }
	  exit (0);
	}
      else if (strcmp (argv[1], PRINT_CMD_START) != 0)
	{
	  snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE, "CUBRID Manager Server : Invalid command - %s\n", argv[1]);
	  ut_record_cubrid_utility_log_stderr (tmpstrbuf);
	  print_usage (argv[0]);
	  exit (1);
	}
    }

  if ((pidnum = get_processid ()) > 0)
    {
      snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server : The [pid=%d] process has been running.\n", pidnum);
      ut_record_cubrid_utility_log_stderr (tmpstrbuf);
      return 0;
    }

  ut_daemon_start (&daemon_ready_fd);

  /* One cub_manager per configuration. Take the lock before touching any shared file. */
  if (cm_ssl_cert_lock_process (sco.szSSLKey, tmpstrbuf, sizeof (tmpstrbuf)) != 0)
    {
      char msg[DBMT_ERROR_MSG_SIZE];

      snprintf (msg, DBMT_ERROR_MSG_SIZE, "CUBRID Manager Server : %s.\n", tmpstrbuf);
      ut_record_cubrid_utility_log_stderr (msg);
      exit (1);
    }

  init_files ();

#ifndef WINDOWS
  signal (SIGPIPE, SIG_IGN);
#endif

  if (ut_write_pid (conf_get_dbmt_file (FID_CMSERVER_PID, dbmt_file)) < 0)
    {
      snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server : Fail to store the pid file in (%s).\n", dbmt_file);
      ut_record_cubrid_utility_log_stderr (tmpstrbuf);
      exit (1);
    }

  /* before any thread that serves requests or runs auto jobs starts */
  restore_statdump_entries ();

  start_auto_thread ();

  find_and_parse_cub_admin_version (cubrid_version_major, cubrid_version_minor, cubrid_version_build,
				    sizeof (cubrid_version_build));
  LOG_INFO ("started '%s' with Engine Version: %d.%d (%s)", argv[0], cubrid_version_major, cubrid_version_minor,
	    cubrid_version_build);
  ext_load_smtp_server_conf ();

  if (start_service () < 0)
    {
      snprintf (tmpstrbuf, DBMT_ERROR_MSG_SIZE,
		"CUBRID Manager Server : Fail to start service");
      ut_record_cubrid_utility_log_stderr (tmpstrbuf);
      exit (1);
    }

  return 0;
}
