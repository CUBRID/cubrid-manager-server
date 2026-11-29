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
 * cm_text_encryption.h -
 */

#ifndef _CM_TEXT_ENCRYPTION_H_
#define _CM_TEXT_ENCRYPTION_H_
#ifdef __cplusplus
extern "C"
{
#endif
#ident "$Id$"

void uEncrypt (int len, const char *src, char *trg);
void uDecrypt (int len, const char *src, char *trg);
#ifdef __cplusplus
}
#endif
#endif				/* _CM_TEXT_ENCRYPTION_H_ */
