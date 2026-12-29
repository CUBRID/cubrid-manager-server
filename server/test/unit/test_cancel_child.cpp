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
 * test_cancel_child.cpp - unit tests of server/src/cm_cancel_child.cpp, which
 *   runs a utility that another thread can cancel (CBRD-29220).
 *
 *   The test runs itself as the utility: "cubrid" starts "cub_admin" and
 *   waits for it, as the cubrid command does, and cub_admin does what its
 *   mode says. cub_admin writes its pid to a file when it is ready.
 *
 *   Build and run with run_unit_tests.sh in this directory; it needs no
 *   CUBRID build. The Windows code is not tested here.
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <string>
#include <thread>

#include "cm_cancel_child.h"

#define SHORT_GRACE_MSEC        600
#define LONG_GRACE_MSEC         20000
#define SLOW_END_MSEC           700
#define READY_TIMEOUT_MSEC      10000
#define RACE_ROUNDS             60
#define LATE_ROUNDS             10
#define LATE_CANCEL_MSEC        60

static int failures = 0;
static int checks = 0;

static std::string self_path;
static std::string work_dir;

static void
check (bool ok, const char *name)
{
  checks++;
  if (!ok)
    {
      failures++;
      printf ("FAIL %s\n", name);
    }
}

static long long
now_msec (void)
{
  struct timespec now;

  clock_gettime (CLOCK_MONOTONIC, &now);
  return (long long) now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* makes waitpid () fail as if another thread had reaped the child */
static volatile bool is_waitpid_failing = false;

/* used by cm_cancel_child.cpp too, instead of that of the C library */
extern "C" pid_t
waitpid (pid_t pid, int *status, int options)
{
  pid_t reaped = wait4 (pid, status, options, NULL);

  if (is_waitpid_failing && reaped > 0)
    {
      if (status != NULL)
	{
	  *status = 0;
	}
      errno = ECHILD;
      return -1;
    }
  return reaped;
}

/* ------------------------------------------------------------ the utility */

static volatile sig_atomic_t got_sigterm = 0;

static void
note_sigterm (int)
{
  got_sigterm = 1;
}

static void
write_pid_file (const char *path)
{
  std::string tmp = std::string (path) + ".tmp";
  FILE *fp = fopen (tmp.c_str (), "w");

  if (fp == NULL)
    {
      _exit (99);
    }
  fprintf (fp, "%d", (int) getpid ());
  fclose (fp);
  rename (tmp.c_str (), path);
}

static void *
run_other_thread (void *)
{
  usleep (SLOW_END_MSEC * 1000);
  _exit (0);
  return NULL;
}

/* mode: how cub_admin behaves; see the tests for each */
static int
run_cub_admin (const char *mode, const char *pid_file)
{
  if (strcmp (mode, "slow_end") == 0)
    {
      signal (SIGTERM, note_sigterm);
      write_pid_file (pid_file);
      while (!got_sigterm)
	{
	  usleep (10000);
	}
      usleep (SLOW_END_MSEC * 1000);
      return 1;
    }
  if (strcmp (mode, "ignore_sigterm") == 0)
    {
      signal (SIGTERM, SIG_IGN);
    }
  if (strcmp (mode, "orphan") == 0)
    {
      write_pid_file (pid_file);
      usleep (SLOW_END_MSEC * 1000);
      return 0;
    }
  if (strcmp (mode, "main_thread_ends") == 0)
    {
      pthread_t thread;

      pthread_create (&thread, NULL, run_other_thread, NULL);
      write_pid_file (pid_file);
      pthread_exit (NULL);
    }

  write_pid_file (pid_file);
  while (true)
    {
      pause ();
    }
}

static int
run_cubrid (const char *mode, const char *pid_file)
{
  int status;
  pid_t pid;

  if (strcmp (mode, "exit_3") == 0)
    {
      return 3;
    }
  if (strcmp (mode, "quick") == 0)
    {
      usleep (20000);
      return 0;
    }
  if (strcmp (mode, "die_by_signal") == 0)
    {
      raise (SIGTERM);
    }
  if (strcmp (mode, "copy_stdin") == 0)
    {
      char buf[64];
      ssize_t len = read (0, buf, sizeof (buf));

      if (len <= 0 || write (1, buf, (size_t) len) != len || write (2, "err", 3) != 3)
	{
	  return 1;
	}
      return 0;
    }
  if (strcmp (mode, "done_at_sigterm") == 0)
    {
      signal (SIGTERM, note_sigterm);
      write_pid_file (pid_file);
      while (!got_sigterm)
	{
	  usleep (1000);
	}
      return 0;
    }
  if (strcmp (mode, "is_group_leader") == 0)
    {
      return getpgrp () == getpid () ? 0 : 1;
    }

  pid = fork ();
  if (pid == 0)
    {
      _exit (run_cub_admin (mode, pid_file));
    }
  if (strcmp (mode, "orphan") == 0 || strcmp (mode, "main_thread_ends") == 0)
    {
      while (access (pid_file, F_OK) != 0)
	{
	  usleep (1000);
	}
      return 0;
    }
  while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
    ;
  return WIFEXITED (status) ? WEXITSTATUS (status) : 254;
}

/* --------------------------------------------------------------- the tests */

/* one run of the utility, on a thread of its own */
class utility_run
{
  public:
    utility_run (const char *mode, int grace_msec)
      : m_result (CANCEL_CHILD_WAIT_FAILED), m_exit_status (-1), m_ended_at (0), m_mode (mode),
	m_pid_file (work_dir + "/pid"), m_grace_msec (grace_msec)
    {
      unlink (m_pid_file.c_str ());
    }

    void start (void)
    {
      m_thread = std::thread (&utility_run::run, this);
    }

    void join (void)
    {
      m_thread.join ();
    }

    /* the pid of cub_admin once it is ready, or -1 */
    int wait_for_cub_admin (void)
    {
      long long limit = now_msec () + READY_TIMEOUT_MSEC;

      while (now_msec () < limit)
	{
	  FILE *fp = fopen (m_pid_file.c_str (), "r");

	  if (fp != NULL)
	    {
	      int pid = -1;
	      int count = fscanf (fp, "%d", &pid);

	      fclose (fp);
	      return count == 1 ? pid : -1;
	    }
	  usleep (2000);
	}
      return -1;
    }

    cancel_child_control m_control;
    CANCEL_CHILD_RESULT m_result;
    int m_exit_status;
    long long m_ended_at;

  private:
    void run (void)
    {
      const char *argv[] = { self_path.c_str (), "cubrid", m_mode, m_pid_file.c_str (), NULL };

      m_result = run_cancellable_child (argv, NULL, NULL, NULL, m_control, m_grace_msec, &m_exit_status);
      m_ended_at = now_msec ();
    }

    const char *m_mode;
    std::string m_pid_file;
    int m_grace_msec;
    std::thread m_thread;
};

/* true if pid does not exist or is a zombie that init has yet to reap */
static bool
is_ended (int pid)
{
  char path[64];
  char buf[512];
  char *state;
  FILE *fp;
  bool is_read;

  snprintf (path, sizeof (path), "/proc/%d/stat", pid);
  fp = fopen (path, "r");
  if (fp == NULL)
    {
      return true;
    }
  is_read = (fgets (buf, sizeof (buf), fp) != NULL);
  fclose (fp);
  state = is_read ? strrchr (buf, ')') : NULL;
  return state == NULL || state[2] == 'Z' || state[2] == 'X';
}

static std::string
read_file (const std::string &path)
{
  char buf[256];
  FILE *fp = fopen (path.c_str (), "r");
  size_t len;

  if (fp == NULL)
    {
      return "(no file)";
    }
  len = fread (buf, 1, sizeof (buf), fp);
  fclose (fp);
  return std::string (buf, len);
}

static void
test_end_without_cancel (void)
{
  utility_run exit_3 ("exit_3", LONG_GRACE_MSEC);
  utility_run by_signal ("die_by_signal", LONG_GRACE_MSEC);
  utility_run leader ("is_group_leader", LONG_GRACE_MSEC);

  exit_3.start ();
  exit_3.join ();
  check (exit_3.m_result == CANCEL_CHILD_EXITED, "exit 3: result");
  check (WIFEXITED (exit_3.m_exit_status) && WEXITSTATUS (exit_3.m_exit_status) == 3, "exit 3: exit status");
  check (exit_3.m_control.get_status ().phase == CANCEL_PHASE_FINISHING, "exit 3: phase");
  check (exit_3.m_control.get_status ().sent_signal == CANCEL_SIGNAL_NONE, "exit 3: no signal is recorded");
  check (exit_3.m_control.request_cancel () == CANCEL_REQUEST_TOO_LATE, "exit 3: cancel is too late");
  check (!exit_3.m_control.get_status ().cancel_requested, "exit 3: a refused cancel is not recorded");

  by_signal.start ();
  by_signal.join ();
  check (by_signal.m_result == CANCEL_CHILD_EXITED, "ended by a signal of others: result");
  check (WIFSIGNALED (by_signal.m_exit_status) && WTERMSIG (by_signal.m_exit_status) == SIGTERM,
	 "ended by a signal of others: exit status");

  leader.start ();
  leader.join ();
  check (leader.m_exit_status == 0, "runs in a process group of its own");
}

static void
test_redirect (void)
{
  const std::string in = work_dir + "/in", out = work_dir + "/out", err = work_dir + "/err";
  const std::string none = work_dir + "/none";
  const char *argv[] = { self_path.c_str (), "cubrid", "copy_stdin", "-", NULL };
  const char *no_program[] = { none.c_str (), NULL };
  int exit_status = -1;
  FILE *fp = fopen (in.c_str (), "w");

  fputs ("input", fp);
  fclose (fp);

  {
    cancel_child_control control;
    check (run_cancellable_child (argv, in.c_str (), out.c_str (), err.c_str (), control, LONG_GRACE_MSEC,
				  &exit_status) == CANCEL_CHILD_EXITED && exit_status == 0, "redirect: result");
    check (read_file (out) == "input", "redirect: stdin to stdout");
    check (read_file (err) == "err", "redirect: stderr");
  }
  {
    cancel_child_control control;
    run_cancellable_child (argv, none.c_str (), NULL, NULL, control, LONG_GRACE_MSEC, &exit_status);
    check (WIFEXITED (exit_status) && WEXITSTATUS (exit_status) == 126, "no stdin file: 126");
  }
  {
    cancel_child_control control;
    run_cancellable_child (no_program, NULL, NULL, NULL, control, LONG_GRACE_MSEC, &exit_status);
    check (WIFEXITED (exit_status) && WEXITSTATUS (exit_status) == 127, "no program: 127");
  }
}

static void
test_cancel_before_start (void)
{
  utility_run run ("wait", LONG_GRACE_MSEC);

  check (run.m_control.get_status ().phase == CANCEL_PHASE_STARTING, "before start: phase");
  check (run.m_control.request_cancel () == CANCEL_REQUEST_ACCEPTED, "before start: accepted");
  run.start ();
  run.join ();
  check (run.m_result == CANCEL_CHILD_NOT_STARTED, "before start: result");
  check (access ((work_dir + "/pid").c_str (), F_OK) != 0, "before start: the utility did not run");
  check (run.m_control.request_cancel () == CANCEL_REQUEST_ALREADY_ACCEPTED, "before start: second cancel");
}

static void
test_cancel_while_running (void)
{
  utility_run run ("wait", LONG_GRACE_MSEC);
  pid_t bystander = fork ();
  long long requested_at;
  int cub_admin;

  if (bystander == 0)
    {
      while (true)
	{
	  pause ();
	}
    }

  run.start ();
  cub_admin = run.wait_for_cub_admin ();
  check (cub_admin > 0 && !is_ended (cub_admin), "running: cub_admin runs");
  check (run.m_control.get_status ().phase == CANCEL_PHASE_RUNNING, "running: phase");
  requested_at = now_msec ();
  check (run.m_control.request_cancel () == CANCEL_REQUEST_ACCEPTED, "running: accepted");
  check (run.m_control.request_cancel () == CANCEL_REQUEST_ALREADY_ACCEPTED, "running: second cancel");
  run.join ();
  check (run.m_result == CANCEL_CHILD_CANCELLED, "running: result");
  check (WIFSIGNALED (run.m_exit_status) && WTERMSIG (run.m_exit_status) == SIGTERM, "running: ended by SIGTERM");
  check (run.m_control.get_status ().sent_signal == CANCEL_SIGNAL_TERM, "running: SIGTERM is recorded");
  check (is_ended (cub_admin), "running: cub_admin ended");
  check (run.m_ended_at - requested_at < LONG_GRACE_MSEC / 2, "running: did not wait for the grace time");
  check (run.m_control.get_status ().remaining_pid == 0, "running: nothing remains");

  check (kill (bystander, 0) == 0 && !is_ended (bystander), "running: a process out of the group is not ended");
  kill (bystander, SIGKILL);
  waitpid (bystander, NULL, 0);
}

static void
test_cub_admin_ends_after_cubrid (void)
{
  utility_run run ("slow_end", LONG_GRACE_MSEC);
  long long requested_at;
  int cub_admin;

  run.start ();
  cub_admin = run.wait_for_cub_admin ();
  requested_at = now_msec ();
  run.m_control.request_cancel ();
  usleep (SLOW_END_MSEC / 2 * 1000);
  check (!is_ended (cub_admin) && run.m_control.get_status ().phase == CANCEL_PHASE_RUNNING,
	 "slow end: still running while cub_admin ends");
  run.join ();
  check (run.m_result == CANCEL_CHILD_CANCELLED, "slow end: result");
  check (WIFSIGNALED (run.m_exit_status), "slow end: cubrid ended by the signal");
  check (is_ended (cub_admin), "slow end: cub_admin ended");
  check (run.m_ended_at - requested_at >= SLOW_END_MSEC, "slow end: waited for cub_admin");
}

static void
test_sigkill_after_grace (void)
{
  utility_run run ("ignore_sigterm", SHORT_GRACE_MSEC);
  long long requested_at;
  int cub_admin;

  run.start ();
  cub_admin = run.wait_for_cub_admin ();
  requested_at = now_msec ();
  run.m_control.request_cancel ();
  run.join ();
  check (run.m_result == CANCEL_CHILD_CANCELLED, "SIGKILL: result");
  check (run.m_control.get_status ().sent_signal == CANCEL_SIGNAL_KILL, "SIGKILL: it is recorded");
  check (is_ended (cub_admin), "SIGKILL: cub_admin ended");
  check (run.m_ended_at - requested_at >= SHORT_GRACE_MSEC, "SIGKILL: not before the grace time");
  check (run.m_ended_at - requested_at < LONG_GRACE_MSEC / 2, "SIGKILL: soon after the grace time");
}

/* cubrid ends without a cancel and leaves cub_admin behind */
static void
test_wait_for_left_process (const char *mode, bool cancel)
{
  utility_run run (mode, LONG_GRACE_MSEC);
  std::string name = std::string (mode) + (cancel ? " with cancel" : "");
  int cub_admin;

  run.start ();
  cub_admin = run.wait_for_cub_admin ();
  if (cancel)
    {
      check (run.m_control.request_cancel () == CANCEL_REQUEST_ACCEPTED, (name + ": accepted").c_str ());
    }
  run.join ();
  check (run.m_result == (cancel ? CANCEL_CHILD_CANCELLED : CANCEL_CHILD_EXITED), (name + ": result").c_str ());
  check (WIFEXITED (run.m_exit_status) || cancel, (name + ": exit status").c_str ());

  check (is_ended (cub_admin), (name + ": cub_admin ended").c_str ());
}

static void
test_wait_for_other_threads (void)
{
  utility_run run ("main_thread_ends", LONG_GRACE_MSEC);
  long long ready_at;

  run.start ();
  run.wait_for_cub_admin ();
  ready_at = now_msec ();
  run.join ();
  check (run.m_result == CANCEL_CHILD_EXITED, "main thread ends: result");
  check (run.m_ended_at - ready_at >= SLOW_END_MSEC - 100, "main thread ends: waited for the other thread");
}

/*
 * The utility ends by itself between two looks of the running thread, and the
 * cancel comes before the next look: it ended without the cancel.
 */
static void
test_cancel_after_end (const char *mode, int expected_exit)
{
  const std::string name = std::string ("cancel after ") + mode;
  int unsent = 0, wrong = 0;

  for (int i = 0; i < LATE_ROUNDS; i++)
    {
      utility_run run (mode, LONG_GRACE_MSEC);
      CANCEL_REQUEST_RESULT request;

      run.start ();
      /* it has ended by now, and the next look is at 100 ms */
      usleep (LATE_CANCEL_MSEC * 1000);
      request = run.m_control.request_cancel ();
      run.join ();

      if (request != CANCEL_REQUEST_ACCEPTED || run.m_control.get_status ().sent_signal != CANCEL_SIGNAL_NONE)
	{
	  continue;		/* a slow machine missed the time between the looks */
	}
      unsent++;
      if (run.m_result != CANCEL_CHILD_EXITED || !WIFEXITED (run.m_exit_status)
	  || WEXITSTATUS (run.m_exit_status) != expected_exit || run.m_control.get_status ().cancel_requested
	  || !run.m_control.get_status ().cancel_dropped
	  || run.m_control.request_cancel () != CANCEL_REQUEST_TOO_LATE)
	{
	  wrong++;
	}
    }
  check (unsent > 0, (name + ": it happened").c_str ());
  check (wrong == 0, (name + ": the end of the utility is kept").c_str ());
}

/* the signal is sent, but the utility had done its work: it ends with 0 and nothing is left */
static void
test_signal_after_work (void)
{
  utility_run run ("done_at_sigterm", LONG_GRACE_MSEC);

  run.start ();
  run.wait_for_cub_admin ();
  check (run.m_control.request_cancel () == CANCEL_REQUEST_ACCEPTED, "signal after work: accepted");
  run.join ();
  check (run.m_control.get_status ().sent_signal == CANCEL_SIGNAL_TERM, "signal after work: SIGTERM is recorded");
  check (run.m_result == CANCEL_CHILD_EXITED && run.m_exit_status == 0, "signal after work: result");
  check (run.m_control.get_status ().cancel_dropped, "signal after work: the cancel is dropped");
}

/* the utility failed, but its exit status is lost: that must not be taken for a success */
static void
test_lost_exit_status (void)
{
  utility_run run ("exit_3", LONG_GRACE_MSEC);

  is_waitpid_failing = true;
  run.start ();
  run.join ();
  is_waitpid_failing = false;
  check (run.m_result == CANCEL_CHILD_WAIT_FAILED, "lost exit status: result");
  check (run.m_control.get_status ().phase == CANCEL_PHASE_FINISHING, "lost exit status: phase");
}

/* whenever the cancel comes, what the request got and how the run ended must agree */
static void
test_cancel_races_with_end (void)
{
  int accepted = 0, too_late = 0, disagreed = 0;

  for (int i = 0; i < RACE_ROUNDS; i++)
    {
      utility_run run ("quick", LONG_GRACE_MSEC);
      CANCEL_REQUEST_RESULT request;

      run.start ();
      usleep ((useconds_t) (i * 160000 / RACE_ROUNDS));
      request = run.m_control.request_cancel ();
      run.join ();

      if (request == CANCEL_REQUEST_ACCEPTED)
	{
	  accepted++;
	  CANCEL_CHILD_STATUS status = run.m_control.get_status ();
	  bool is_ended_by_itself = (run.m_result == CANCEL_CHILD_EXITED);

	  if (status.cancel_dropped != is_ended_by_itself || status.cancel_requested == is_ended_by_itself
	      || (is_ended_by_itself && run.m_exit_status != 0)
	      || (run.m_result == CANCEL_CHILD_CANCELLED && status.sent_signal == CANCEL_SIGNAL_NONE)
	      || (!is_ended_by_itself && run.m_result != CANCEL_CHILD_CANCELLED
		  && run.m_result != CANCEL_CHILD_NOT_STARTED))
	    {
	      disagreed++;
	    }
	}
      else
	{
	  too_late++;
	  if (request != CANCEL_REQUEST_TOO_LATE || run.m_result != CANCEL_CHILD_EXITED)
	    {
	      disagreed++;
	    }
	}
    }
  check (disagreed == 0, "race: the result, the status and what the request got agree");
  check (accepted > 0 && too_late > 0, "race: both cases happened");
}

int
main (int argc, char **argv)
{
  char dir[] = "/tmp/test_cancel_child.XXXXXX";
  char path[4096];
  ssize_t len;

  if (argc == 4 && strcmp (argv[1], "cubrid") == 0)
    {
      return run_cubrid (argv[2], argv[3]);
    }

  len = readlink ("/proc/self/exe", path, sizeof (path) - 1);
  if (len <= 0 || mkdtemp (dir) == NULL)
    {
      printf ("cannot prepare the test\n");
      return 1;
    }
  self_path.assign (path, (size_t) len);
  work_dir = dir;

  test_end_without_cancel ();
  test_redirect ();
  test_cancel_before_start ();
  test_cancel_while_running ();
  test_cub_admin_ends_after_cubrid ();
  test_sigkill_after_grace ();
  test_wait_for_left_process ("orphan", false);
  test_wait_for_left_process ("orphan", true);
  test_wait_for_other_threads ();
  test_cancel_after_end ("quick", 0);
  test_cancel_after_end ("exit_3", 3);
  test_signal_after_work ();
  test_lost_exit_status ();
  test_cancel_races_with_end ();

  check (waitpid (-1, NULL, WNOHANG) < 0 && errno == ECHILD, "no child or zombie is left");

  static const char *const files[] = { "pid", "in", "out", "err" };
  for (size_t i = 0; i < sizeof (files) / sizeof (files[0]); i++)
    {
      unlink ((work_dir + "/" + files[i]).c_str ());
    }
  rmdir (work_dir.c_str ());

  printf ("%d of %d checks failed\n", failures, checks);
  return failures == 0 ? 0 : 1;
}
