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
 *  cm_http_server.h
 */

#include <fcntl.h>

#ifdef WINDOWS
#ifndef S_ISDIR
# define S_ISDIR(m) (((m) & (_S_IFMT)) == (_S_IFDIR))
#endif
#include <winsock2.h>
#include <windows.h>
#include <io.h>
#include <direct.h>
#include <process.h>
#else
#include <sys/stat.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <dirent.h>
#endif

#include <openssl/ssl.h>
#include <openssl/err.h>

#ifdef _EVENT_HAVE_NETINET_IN_H
#include <netinet/in.h>
# ifdef _XOPEN_SOURCE_EXTENDED
#  include <arpa/inet.h>
# endif
#endif
#ifndef O_BINARY
#define O_BINARY 0x8000  //used for open  files that contains some unicodes
#endif

/**
 * @brief create_sslconn_cb
 * This callback is responsible for creating a new SSL connection
 * and wrapping it in an OpenSSL bufferevent.  This is the way
 * we implement an https server instead of a plain old http server.
 * @param base
 * See also: struct event_base and bufferevent_openssl_socket_new
 * @param arg
 * It must be struct SSL_CTX,
 * See also: SSL_CTX
 * @return bufferevent
 */
struct bufferevent *create_sslconn_cb (struct event_base *base, void *arg);

/**
 * @brief init_SSL
 * init the ssl methods,loading key and crt files,
 * return ctx that used to create ssl connections.
 * See also: create_sslconn_cb
 * @param certificate_chain
 * certificate chain file. It can be full path,also can be the name of file.
 * @param private_key
 * private key file. It can be full path,also can be the name of file.
 * @return SSL_CTX
 */
SSL_CTX *init_SSL (const char *certificate_chain,const char *private_key);

/**
 * @brief thread_setup_SSL
 * Setup the necessary resources to ensure that OpenSSL can safely
 * be used in multi-threaded environment.
 * @return
 */
void thread_setup_SSL (void);

/**
 * @brief thread_cleanup_SSL
 * Cleanup the allocated resources which is used for OpenSSL thread safety.
 * @return
 */
void thread_cleanup_SSL (void);
