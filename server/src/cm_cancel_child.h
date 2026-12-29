/*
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
 * cm_cancel_child.h - run a utility that another thread can cancel
 *   (CBRD-29220).
 *
 *   No CUBRID or CMS dependency, so that it can be tested on its own
 *   (server/test/unit/test_cancel_child.cpp).
 */

#ifndef _CM_CANCEL_CHILD_H_
#define _CM_CANCEL_CHILD_H_

#include <mutex>

/* how long a cancelled utility may take to end by SIGTERM before SIGKILL */
#define CANCEL_CHILD_GRACE_MSEC     10000

typedef enum
{
  CANCEL_CHILD_EXITED = 0,      /* it ended by itself; see exit_status */
  CANCEL_CHILD_CANCELLED,       /* a cancel ended it and no process of it is left */
  CANCEL_CHILD_NOT_STARTED,     /* a cancel was accepted before it was started */
  CANCEL_CHILD_START_FAILED,    /* it could not be started */
  CANCEL_CHILD_WAIT_FAILED      /* it was started, but its end cannot be known */
} CANCEL_CHILD_RESULT;

typedef enum
{
  CANCEL_PHASE_STARTING = 0,    /* the utility is not started yet */
  CANCEL_PHASE_RUNNING,         /* the utility is running */
  CANCEL_PHASE_FINISHING        /* the utility ended; a cancel is not accepted any more */
} CANCEL_PHASE;

typedef enum
{
  CANCEL_REQUEST_ACCEPTED = 0,
  CANCEL_REQUEST_ALREADY_ACCEPTED,
  CANCEL_REQUEST_TOO_LATE       /* CANCEL_PHASE_FINISHING */
} CANCEL_REQUEST_RESULT;

/* what a cancel has sent to the processes of the utility so far */
typedef enum
{
  CANCEL_SIGNAL_NONE = 0,
  CANCEL_SIGNAL_TERM,           /* SIGTERM; not used on Windows */
  CANCEL_SIGNAL_KILL            /* SIGKILL, or TerminateJobObject () on Windows */
} CANCEL_SIGNAL;

typedef struct
{
  CANCEL_PHASE phase;
  bool cancel_requested;
  bool cancel_dropped;          /* a cancel was accepted, but the utility had ended by itself */
  CANCEL_SIGNAL sent_signal;
  int remaining_pid;            /* a process that outlived SIGKILL, or 0 */
} CANCEL_CHILD_STATUS;

/* shared by the thread that runs a utility and those that cancel it or ask about it */
class cancel_child_control
{
  public:
    cancel_child_control (void);

    CANCEL_REQUEST_RESULT request_cancel (void);
    CANCEL_CHILD_STATUS get_status (void) const;

    /* only for the thread that runs the utility */
    bool begin_running (void);
    bool begin_finishing (void);
    void drop_cancel_and_begin_finishing (void);
    void set_sent_signal (CANCEL_SIGNAL sent_signal);
    void set_remaining_pid (int pid);

  private:
    mutable std::mutex m_mutex;
    CANCEL_CHILD_STATUS m_status;

    cancel_child_control (const cancel_child_control &);
    cancel_child_control &operator= (const cancel_child_control &);
};

CANCEL_CHILD_RESULT run_cancellable_child (const char *const argv[], const char *stdin_file, const char *stdout_file,
    const char *stderr_file, cancel_child_control &control, int grace_msec, int *exit_status);

#endif /* _CM_CANCEL_CHILD_H_ */
