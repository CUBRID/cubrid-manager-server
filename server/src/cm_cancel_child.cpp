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
 * cm_cancel_child.cpp - see cm_cancel_child.h
 *
 * A utility is two processes: the cubrid command, which CMS starts, and
 * cub_admin, which the cubrid command starts and which does the work. The
 * cubrid command does not pass a signal on to cub_admin, so both are put in
 * a process group of their own (a job object on Windows), and a cancel ends
 * the group.
 *
 * Only the thread that runs the utility sends the signals. It leaves the
 * cubrid command unreaped until no other process of the group is alive:
 *   - the cubrid command ends at once on SIGTERM while cub_admin may still
 *     be working on the database, so its end is not the end of the utility;
 *   - the pid of an unreaped process is not given to another process, and
 *     it is also the id of the group, so a signal cannot reach a process
 *     that is not of this utility.
 */

#if defined (WINDOWS) || defined (_WIN32)
#define CANCEL_CHILD_WINDOWS
#endif

#include <string.h>

#if defined (CANCEL_CHILD_WINDOWS)
#include <windows.h>

#include <string>
#include <vector>

#include "cm_win_command_line.h"
#else
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#endif

#include "cm_cancel_child.h"

/* how often a running utility is checked for its end and for a cancel */
#define CANCEL_CHILD_POLL_MSEC      100

cancel_child_control::cancel_child_control (void)
{
  m_status.phase = CANCEL_PHASE_STARTING;
  m_status.cancel_requested = false;
  m_status.cancel_dropped = false;
  m_status.sent_signal = CANCEL_SIGNAL_NONE;
  m_status.remaining_pid = 0;
}

/*
 * request_cancel () - ask for the utility to be ended. Returns at once: the
 *   thread that runs the utility ends it.
 *
 *   return: CANCEL_REQUEST_ACCEPTED, CANCEL_REQUEST_ALREADY_ACCEPTED, or
 *           CANCEL_REQUEST_TOO_LATE when the utility has ended. After
 *           CANCEL_REQUEST_ACCEPTED begin_running () or begin_finishing ()
 *           tells the running thread, so an accepted cancel is never lost;
 *           if the utility had already ended by itself, cancel_dropped of
 *           the status tells it.
 */
CANCEL_REQUEST_RESULT
cancel_child_control::request_cancel (void)
{
  std::lock_guard<std::mutex> lock (m_mutex);

  if (m_status.cancel_requested)
    {
      return CANCEL_REQUEST_ALREADY_ACCEPTED;
    }
  if (m_status.phase == CANCEL_PHASE_FINISHING)
    {
      return CANCEL_REQUEST_TOO_LATE;
    }
  m_status.cancel_requested = true;
  return CANCEL_REQUEST_ACCEPTED;
}

/*
 * get_status () - a copy of the current status
 */
CANCEL_CHILD_STATUS
cancel_child_control::get_status (void) const
{
  std::lock_guard<std::mutex> lock (m_mutex);

  return m_status;
}

/*
 * begin_running () - enter CANCEL_PHASE_RUNNING, just before the utility is
 *   started.
 *
 *   return: true, or false when a cancel was accepted: the utility must not
 *           be started
 */
bool
cancel_child_control::begin_running (void)
{
  std::lock_guard<std::mutex> lock (m_mutex);

  if (m_status.cancel_requested)
    {
      m_status.phase = CANCEL_PHASE_FINISHING;
      return false;
    }
  m_status.phase = CANCEL_PHASE_RUNNING;
  return true;
}

/*
 * begin_finishing () - enter CANCEL_PHASE_FINISHING, in which no cancel is
 *   accepted.
 *
 *   return: true, or false when a cancel was accepted: what follows the
 *           utility must not be done
 */
bool
cancel_child_control::begin_finishing (void)
{
  std::lock_guard<std::mutex> lock (m_mutex);

  m_status.phase = CANCEL_PHASE_FINISHING;
  m_status.remaining_pid = 0;
  return !m_status.cancel_requested;
}

/*
 * drop_cancel_and_begin_finishing () - enter CANCEL_PHASE_FINISHING after the
 *   utility ended by itself. A cancel accepted since its end was too late: it
 *   is taken back, so that what follows the utility is done.
 */
void
cancel_child_control::drop_cancel_and_begin_finishing (void)
{
  std::lock_guard<std::mutex> lock (m_mutex);

  m_status.phase = CANCEL_PHASE_FINISHING;
  m_status.remaining_pid = 0;
  m_status.cancel_dropped = m_status.cancel_requested;
  m_status.cancel_requested = false;
}

/*
 * set_sent_signal () - record what was sent to the processes of the utility
 */
void
cancel_child_control::set_sent_signal (CANCEL_SIGNAL sent_signal)
{
  std::lock_guard<std::mutex> lock (m_mutex);

  m_status.sent_signal = sent_signal;
}

/*
 * set_remaining_pid () - record a process that is still alive after it was
 *   killed
 */
void
cancel_child_control::set_remaining_pid (int pid)
{
  std::lock_guard<std::mutex> lock (m_mutex);

  m_status.remaining_pid = pid;
}

/*
 * finish_ended_child () - decide how a run whose processes have all ended is
 *   reported, and enter CANCEL_PHASE_FINISHING.
 *
 *   return: CANCEL_CHILD_CANCELLED if the cancel ended the utility, or
 *           CANCEL_CHILD_EXITED if it ended by itself
 *   is_signal_sent(in): the processes were signalled or terminated
 *   is_left_process_signalled(in): that was done to a process that outlived
 *           argv[], so the exit status of argv[] does not tell its end
 *   is_exit_ok(in): argv[] ended with 0. It then had done its work before
 *           the signal reached it: a process ended by the signal, or whose
 *           child was, does not end with 0.
 */
static CANCEL_CHILD_RESULT
finish_ended_child (cancel_child_control &control, bool is_signal_sent, bool is_left_process_signalled,
		    bool is_exit_ok)
{
  if (is_signal_sent && (is_left_process_signalled || !is_exit_ok))
    {
      control.begin_finishing ();
      return CANCEL_CHILD_CANCELLED;
    }
  control.drop_cancel_and_begin_finishing ();
  return CANCEL_CHILD_EXITED;
}

#if defined (CANCEL_CHILD_WINDOWS)

/* closes the handle when the function that opened it returns */
class handle_guard
{
  public:
    handle_guard (void)
      : m_handle (NULL)
    {
    }

    ~handle_guard (void)
    {
      close ();
    }

    void close (void)
    {
      if (is_open ())
	{
	  CloseHandle (m_handle);
	}
      m_handle = NULL;
    }

    /* the functions that open a handle fail with either of the two values */
    bool is_open (void) const
    {
      return m_handle != NULL && m_handle != INVALID_HANDLE_VALUE;
    }

    HANDLE m_handle;

  private:
    handle_guard (const handle_guard &);
    handle_guard &operator= (const handle_guard &);
};

/*
 * open_inheritable_file () - open a file for the child to inherit
 *
 *   return: true, or false if it cannot be opened
 *   handle(out): the file
 *   path(in): its path
 *   for_write(in): create or empty it for writing; otherwise read it
 */
static bool
open_inheritable_file (handle_guard &handle, const char *path, bool for_write)
{
  handle.m_handle = CreateFileA (path, for_write ? GENERIC_WRITE : GENERIC_READ,
				 for_write ? (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE) : FILE_SHARE_READ,
				 NULL, for_write ? CREATE_ALWAYS : OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  return handle.is_open () && SetHandleInformation (handle.m_handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
}

/*
 * find_process_of_job () - a process of the job object that has not ended
 *
 *   return: its pid, 0 when there is none, or -1 when it cannot be known
 */
static int
find_process_of_job (HANDLE job)
{
  JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting;
  JOBOBJECT_BASIC_PROCESS_ID_LIST pids;

  if (!QueryInformationJobObject (job, JobObjectBasicAccountingInformation, &accounting, sizeof (accounting), NULL))
    {
      return -1;
    }
  if (accounting.ActiveProcesses == 0)
    {
      return 0;
    }

  /* the list has room for one pid; ERROR_MORE_DATA still fills that one */
  memset (&pids, 0, sizeof (pids));
  if (!QueryInformationJobObject (job, JobObjectBasicProcessIdList, &pids, sizeof (pids), NULL)
      && GetLastError () != ERROR_MORE_DATA)
    {
      return -1;
    }
  /* none, if the last one ended after the first query */
  return (pids.NumberOfProcessIdsInList > 0) ? (int) pids.ProcessIdList[0] : 0;
}

/*
 * run_cancellable_child () - run argv[] and wait until it and every process
 *   it started have ended, or end them when control gets a cancel.
 *
 *   The parameters and the results are those of the POSIX one below, except
 *   that Windows has no SIGTERM: a cancel ends the processes at once, and
 *   grace_msec is only how long they may take to disappear before
 *   control tells one of them as remaining_pid.
 */
CANCEL_CHILD_RESULT
run_cancellable_child (const char *const argv[], const char *stdin_file, const char *stdout_file,
		       const char *stderr_file, cancel_child_control &control, int grace_msec, int *exit_status)
{
  STARTUPINFOA start_info;
  PROCESS_INFORMATION proc_info;
  handle_guard job, process, thread, file_in, file_out, file_err;
  std::string command_line;
  std::vector<char> command_buffer;
  bool terminated = false;
  bool is_left_process_terminated = false;
  DWORD terminated_at = 0;
  DWORD exit_code = 0;

  *exit_status = 0;

  if (!control.begin_running ())
    {
      return CANCEL_CHILD_NOT_STARTED;
    }

  /* as run_child_env (): what is not redirected is that of this process */
  GetStartupInfoA (&start_info);
  start_info.dwFlags = 0;

  job.m_handle = CreateJobObjectA (NULL, NULL);
  if (!job.is_open ()
      || build_win_command_line (argv, command_line) != WIN_CMDLINE_OK
      || (stdin_file != NULL && !open_inheritable_file (file_in, stdin_file, false))
      || (stdout_file != NULL && !open_inheritable_file (file_out, stdout_file, true))
      || (stderr_file != NULL && !open_inheritable_file (file_err, stderr_file, true)))
    {
      control.begin_finishing ();
      return CANCEL_CHILD_START_FAILED;
    }

  if (stdin_file != NULL)
    {
      start_info.dwFlags = STARTF_USESTDHANDLES;
      start_info.hStdInput = file_in.m_handle;
    }
  if (stdout_file != NULL)
    {
      start_info.dwFlags = STARTF_USESTDHANDLES;
      start_info.hStdOutput = file_out.m_handle;
    }
  if (stderr_file != NULL)
    {
      start_info.dwFlags = STARTF_USESTDHANDLES;
      start_info.hStdError = file_err.m_handle;
    }

  /* CreateProcess () may write to the command line */
  command_buffer.assign (command_line.begin (), command_line.end ());
  command_buffer.push_back ('\0');

  /*
   * The process is started suspended, so that it is in the job object before
   * it can start another process, which then is in the job object as well.
   */
  if (!CreateProcessA (argv[0], &command_buffer[0], NULL, NULL,
		       start_info.dwFlags == STARTF_USESTDHANDLES, CREATE_NO_WINDOW | CREATE_SUSPENDED, NULL,
		       NULL, &start_info, &proc_info))
    {
      control.begin_finishing ();
      return CANCEL_CHILD_START_FAILED;
    }
  process.m_handle = proc_info.hProcess;
  thread.m_handle = proc_info.hThread;

  /* the child has its own handles now, and later children must not inherit these */
  file_in.close ();
  file_out.close ();
  file_err.close ();

  if (!AssignProcessToJobObject (job.m_handle, process.m_handle)
      || ResumeThread (thread.m_handle) == (DWORD) -1)
    {
      /* it has not run a single instruction */
      TerminateProcess (process.m_handle, 1);
      control.begin_finishing ();
      return CANCEL_CHILD_START_FAILED;
    }

  while (true)
    {
      int remaining_pid;
      DWORD wait_result = WaitForSingleObject (process.m_handle, CANCEL_CHILD_POLL_MSEC);

      if (wait_result == WAIT_OBJECT_0)
	{
	  remaining_pid = find_process_of_job (job.m_handle);
	  if (remaining_pid == 0)
	    {
	      break;
	    }
	  if (remaining_pid < 0)
	    {
	      control.begin_finishing ();
	      return CANCEL_CHILD_WAIT_FAILED;
	    }
	  /* the wait above does not wait any more */
	  Sleep (CANCEL_CHILD_POLL_MSEC);
	}
      else if (wait_result != WAIT_TIMEOUT)
	{
	  control.begin_finishing ();
	  return CANCEL_CHILD_WAIT_FAILED;
	}

      if (!control.get_status ().cancel_requested)
	{
	  continue;
	}

      /* repeated, in case it failed */
      TerminateJobObject (job.m_handle, 1);
      if (wait_result == WAIT_OBJECT_0)
	{
	  is_left_process_terminated = true;
	}
      control.set_sent_signal (CANCEL_SIGNAL_KILL);
      if (!terminated)
	{
	  terminated = true;
	  terminated_at = GetTickCount ();
	}
      else if (GetTickCount () - terminated_at >= (DWORD) grace_msec)
	{
	  remaining_pid = find_process_of_job (job.m_handle);
	  control.set_remaining_pid (remaining_pid > 0 ? remaining_pid : 0);
	}
    }

  if (!GetExitCodeProcess (process.m_handle, &exit_code))
    {
      /* the exit code is lost: 0 would be taken for a success */
      control.begin_finishing ();
      return CANCEL_CHILD_WAIT_FAILED;
    }
  *exit_status = (int) exit_code;
  return finish_ended_child (control, terminated, is_left_process_terminated, exit_code == 0);
}

#else /* CANCEL_CHILD_WINDOWS */

/* what the child ends with when it cannot run the program, as in a shell */
#define CHILD_EXIT_REDIRECT_FAILED  126
#define CHILD_EXIT_EXEC_FAILED      127

/* the first descriptor that is not stdin, stdout or stderr, and one past the last */
#define FIRST_CLOSED_FD             3
#define MAX_CLOSED_FD               1024

typedef enum
{
  CHILD_RUNNING = 0,
  CHILD_ENDED,                  /* it ended and is not reaped */
  CHILD_UNKNOWN
} CHILD_STATE;

typedef enum
{
  GROUP_EMPTY = 0,              /* every process of it ended */
  GROUP_ALIVE,
  GROUP_UNKNOWN                 /* /proc cannot be read */
} GROUP_STATE;

/*
 * get_monotonic_msec () - milliseconds of a clock that is never set
 */
static long long
get_monotonic_msec (void)
{
  struct timespec now;

  clock_gettime (CLOCK_MONOTONIC, &now);
  return (long long) now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/*
 * sleep_msec () - sleep for msec milliseconds; a signal may end it early
 */
static void
sleep_msec (int msec)
{
  struct timespec duration;

  duration.tv_sec = msec / 1000;
  duration.tv_nsec = (long) (msec % 1000) * 1000000;
  nanosleep (&duration, NULL);
}

/*
 * redirect_or_exit () - in the child, open path as target_fd. Only
 *   async-signal-safe functions are used: other threads of the parent may
 *   have held any lock at the fork ().
 *
 *   path(in): the file, or NULL to leave target_fd as it is
 *   flags(in): the flags of open ()
 */
static void
redirect_or_exit (const char *path, int flags, int target_fd)
{
  int fd;

  if (path == NULL)
    {
      return;
    }

  fd = open (path, flags, 0666);
  if (fd < 0)
    {
      _exit (CHILD_EXIT_REDIRECT_FAILED);
    }
  if (fd != target_fd)
    {
      if (dup2 (fd, target_fd) < 0)
	{
	  _exit (CHILD_EXIT_REDIRECT_FAILED);
	}
      close (fd);
    }
}

/*
 * start_child_in_new_group () - start argv[] as the leader of a new process
 *   group.
 *
 *   return: its pid, which is also the id of the group, or -1
 */
static pid_t
start_child_in_new_group (const char *const argv[], const char *stdin_file, const char *stdout_file,
			  const char *stderr_file)
{
  pid_t pid = fork ();

  if (pid == 0)
    {
      int fd;

      setpgid (0, 0);

      for (fd = FIRST_CLOSED_FD; fd < MAX_CLOSED_FD; fd++)
	{
	  close (fd);
	}
      redirect_or_exit (stdin_file, O_RDONLY, STDIN_FILENO);
      redirect_or_exit (stdout_file, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, STDOUT_FILENO);
      redirect_or_exit (stderr_file, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, STDERR_FILENO);

      execv (argv[0], (char *const *) argv);
      _exit (CHILD_EXIT_EXEC_FAILED);
    }

  if (pid > 0)
    {
      /*
       * Done by both, so that the group exists whichever runs first. It
       * fails here if the child is already past its execv (), and then the
       * child has done it.
       */
      setpgid (pid, pid);
    }
  return pid;
}

/*
 * check_child () - see if the child has ended, without reaping it
 */
static CHILD_STATE
check_child (pid_t pid)
{
  siginfo_t info;
  int rc;

  /* si_pid stays 0 when the child is still running */
  memset (&info, 0, sizeof (info));
  do
    {
      rc = waitid (P_PID, (id_t) pid, &info, WEXITED | WNOWAIT | WNOHANG);
    }
  while (rc < 0 && errno == EINTR);

  if (rc < 0)
    {
      return CHILD_UNKNOWN;
    }
  return (info.si_pid == pid) ? CHILD_ENDED : CHILD_RUNNING;
}

/*
 * is_live_process_of_group () - true if pid is in the group pgid and has not
 *   ended. A process that ended but is not reaped has not left the group,
 *   so kill (-pgid, 0) cannot tell this.
 */
static bool
is_live_process_of_group (pid_t pid, pid_t pgid)
{
  char path[64];
  char buf[1024];
  char *fields;
  FILE *fp;
  char state;
  int pgrp;
  long num_threads;
  bool is_read;

  snprintf (path, sizeof (path), "/proc/%d/stat", (int) pid);
  fp = fopen (path, "r");
  if (fp == NULL)
    {
      return false;		/* it is gone */
    }
  is_read = (fgets (buf, sizeof (buf), fp) != NULL);
  fclose (fp);
  if (!is_read)
    {
      return false;
    }

  /* the name in field 2 may hold spaces and ')': read on from its last ')' */
  fields = strrchr (buf, ')');
  if (fields == NULL
      /* fields 3 (state), 5 (pgrp) and 20 (num_threads) */
      || sscanf (fields + 1, " %c %*d %d %*d %*d %*d %*u %*u %*u %*u %*u %*u %*u %*d %*d %*d %*d %ld", &state, &pgrp,
		 &num_threads) != 3)
    {
      return false;
    }

  if (pgrp != (int) pgid)
    {
      return false;
    }
  /* 'Z' is also a process whose main thread ended before its other threads */
  return (state != 'Z' && state != 'X') || num_threads > 1;
}

/*
 * check_group () - see if a process of the group pgid is alive
 *
 *   live_pid(in/out): one of them, for GROUP_ALIVE, otherwise 0. The one that
 *           the last call found, or 0, is given: while it is alive, the other
 *           processes of the host are not read.
 */
static GROUP_STATE
check_group (pid_t pgid, int *live_pid)
{
  GROUP_STATE state = GROUP_EMPTY;
  struct dirent *entry;
  DIR *dir;

  if (*live_pid != 0 && is_live_process_of_group ((pid_t) *live_pid, pgid))
    {
      return GROUP_ALIVE;
    }
  *live_pid = 0;

  dir = opendir ("/proc");
  if (dir == NULL)
    {
      return GROUP_UNKNOWN;
    }

  while (state == GROUP_EMPTY && (entry = readdir (dir)) != NULL)
    {
      if (isdigit ((unsigned char) entry->d_name[0]))
	{
	  int pid = atoi (entry->d_name);

	  if (is_live_process_of_group ((pid_t) pid, pgid))
	    {
	      *live_pid = pid;
	      state = GROUP_ALIVE;
	    }
	}
    }

  closedir (dir);
  return state;
}

/*
 * run_cancellable_child () - run argv[] and wait until it and every process
 *   of its group have ended, or end them when control gets a cancel:
 *   SIGTERM, and SIGKILL after grace_msec.
 *
 *   return: CANCEL_CHILD_RESULT. control is in CANCEL_PHASE_FINISHING then.
 *           A cancel that finds the utility already ended is dropped, and
 *           the result is CANCEL_CHILD_EXITED.
 *   argv(in): the program, a full path, and its arguments, ending with NULL
 *   stdin_file, stdout_file, stderr_file(in): the files to redirect to, or
 *           NULL to share those of this process
 *   control(in/out): as made; it is for one utility only
 *   grace_msec(in): normally CANCEL_CHILD_GRACE_MSEC. If a process is alive
 *           for as long again after SIGKILL, control tells it as
 *           remaining_pid, and the wait goes on until it ends.
 *   exit_status(out): what waitpid () gives for argv[], as run_child_env ()
 *           does; for ut_child_exited_ok (). Set for CANCEL_CHILD_EXITED
 *           and CANCEL_CHILD_CANCELLED, otherwise 0.
 */
CANCEL_CHILD_RESULT
run_cancellable_child (const char *const argv[], const char *stdin_file, const char *stdout_file,
		       const char *stderr_file, cancel_child_control &control, int grace_msec, int *exit_status)
{
  pid_t pid;
  pid_t reaped_pid;
  int sent_signal = 0;
  bool is_left_process_signalled = false;
  int live_pid = 0;
  long long sent_at = 0;

  *exit_status = 0;

  if (!control.begin_running ())
    {
      return CANCEL_CHILD_NOT_STARTED;
    }

  pid = start_child_in_new_group (argv, stdin_file, stdout_file, stderr_file);
  if (pid < 0)
    {
      control.begin_finishing ();
      return CANCEL_CHILD_START_FAILED;
    }

  while (true)
    {
      CHILD_STATE child = check_child (pid);

      if (child == CHILD_UNKNOWN)
	{
	  /* pid may be of another process now: send nothing to it */
	  control.begin_finishing ();
	  return CANCEL_CHILD_WAIT_FAILED;
	}
      if (child == CHILD_ENDED)
	{
	  GROUP_STATE group = check_group (pid, &live_pid);

	  /* without /proc, the group is taken as ended only after SIGKILL or without a cancel */
	  if (group == GROUP_EMPTY
	      || (group == GROUP_UNKNOWN && (sent_signal == SIGKILL || !control.get_status ().cancel_requested)))
	    {
	      break;
	    }
	}

      if (control.get_status ().cancel_requested)
	{
	  long long now = get_monotonic_msec ();

	  if (sent_signal == 0)
	    {
	      kill (-pid, SIGTERM);
	      control.set_sent_signal (CANCEL_SIGNAL_TERM);
	      sent_signal = SIGTERM;
	      sent_at = now;
	    }
	  else if (now - sent_at >= grace_msec)
	    {
	      if (sent_signal == SIGKILL && check_group (pid, &live_pid) == GROUP_ALIVE)
		{
		  control.set_remaining_pid (live_pid);
		}
	      kill (-pid, SIGKILL);
	      control.set_sent_signal (CANCEL_SIGNAL_KILL);
	      sent_signal = SIGKILL;
	      sent_at = now;
	    }
	  if (child == CHILD_ENDED)
	    {
	      is_left_process_signalled = true;
	    }
	}

      sleep_msec (CANCEL_CHILD_POLL_MSEC);
    }

  do
    {
      reaped_pid = waitpid (pid, exit_status, 0);
    }
  while (reaped_pid < 0 && errno == EINTR);

  if (reaped_pid != pid)
    {
      /* the exit status is lost: 0 would be taken for a success */
      *exit_status = 0;
      control.begin_finishing ();
      return CANCEL_CHILD_WAIT_FAILED;
    }
  return finish_ended_child (control, sent_signal != 0, is_left_process_signalled,
			     WIFEXITED (*exit_status) && WEXITSTATUS (*exit_status) == 0);
}

#endif /* CANCEL_CHILD_WINDOWS */
