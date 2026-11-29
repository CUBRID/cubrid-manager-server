/*
 *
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
 * cm_ssl_cert.h - the TLS certificate and private key of the manager server
 *
 *   The key pair is not shipped. cub_manager generates one (RSA 2048,
 *   self-signed) when it starts without one, and replaces a key pair that an
 *   earlier version shipped (its private key is public). The rest of the
 *   manager uses only the four functions below.
 */

#ifndef _CM_SSL_CERT_H_
#define _CM_SSL_CERT_H_

#include <stddef.h>

/*
 * T_CM_SSL_CERT_OPTS - subject and validity of a generated certificate
 *
 *   A NULL or empty field is left out of the subject. When every subject field
 *   is left out (or opts is NULL), the default subject is used: CN is the host
 *   name, the other fields keep the values of the certificate shipped before.
 */
typedef struct
{
  const char *country;		/* C, two letters */
  const char *state;		/* ST */
  const char *locality;		/* L */
  const char *organization;	/* O */
  const char *org_unit;		/* OU */
  const char *common_name;	/* CN */
  const char *email;		/* emailAddress */
  int days;			/* validity in days, 0 = default (10 years) */
  const char *extra_san;	/* ssl_cert_san of cm.conf: "DNS:<name>,IP:<address>,..." added to the
				 * default subject alternative names (host name, localhost, loopback),
				 * NULL or empty for none */
} T_CM_SSL_CERT_OPTS;

extern int cm_ssl_cert_ensure (const char *cert_path, const char *key_path, bool auto_generate, const char *extra_san,
			       char *err_buf, size_t err_size);

extern int cm_ssl_cert_generate (const char *cert_path, const char *key_path, const T_CM_SSL_CERT_OPTS *opts,
				 char *err_buf, size_t err_size);

extern int cm_ssl_cert_lock_process (const char *key_path, char *err_buf, size_t err_size);

extern bool cm_ssl_cert_shipped_key_in_use (void);

#endif /* _CM_SSL_CERT_H_ */
