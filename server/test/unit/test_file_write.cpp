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
 * test_file_write.cpp - unit tests of server/src/cm_task_file.cpp, how
 *   writeandsaveconf, setsysparam and writeprivatedata open the file they
 *   rewrite, and how a file is copied (ut_copy_file (): the backup of
 *   writeandsaveconf, each file of copyfolder) (CBRD-27831).
 *
 *   An executable file is refused and left as it was, whichever execute bit
 *   it has, also through a symbolic link; a file that is not executable is
 *   rewritten and keeps its mode; a new file is never created executable,
 *   even with umask 0, which the API test cannot set for a running CMS.
 *   A copy is written under the same rules: never into an executable file,
 *   and a new copy gets the mode of the original without its execute bits.
 *
 *   copyfolder does not copy a directory onto itself or into a directory
 *   under it (ut_check_copy_dirs ()), and no file is copied onto itself
 *   (CBRD-29376).
 *
 *   Build and run with run_unit_tests.sh in this directory; it needs no
 *   CUBRID build.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>

#include "cm_task_file.h"

#define FIXTURE_TEXT "#!/bin/sh\necho fixture\n"
#define NEW_TEXT "new contents\n"

static int failures = 0;
static int checks = 0;
static char work_dir[] = "/tmp/test_file_write.XXXXXX";

static void
check (bool ok, const char *what)
{
  checks++;
  if (!ok)
    {
      failures++;
      printf ("FAIL  %s\n", what);
    }
}

static std::string
work_path (const char *name)
{
  return std::string (work_dir) + "/" + name;
}

static void
make_file (const char *name, mode_t mode)
{
  std::string path = work_path (name);
  FILE *fp = fopen (path.c_str (), "w");

  if (fp == NULL)
    {
      perror (path.c_str ());
      exit (2);
    }
  fputs (FIXTURE_TEXT, fp);
  fclose (fp);
  chmod (path.c_str (), mode);
}

static std::string
file_text (const std::string &path)
{
  std::string text;
  char buf[256];
  FILE *fp = fopen (path.c_str (), "r");

  if (fp == NULL)
    {
      return "(cannot read)";
    }
  while (fgets (buf, sizeof (buf), fp) != NULL)
    {
      text += buf;
    }
  fclose (fp);
  return text;
}

static mode_t
file_mode (const std::string &path)
{
  struct stat st;

  if (stat (path.c_str (), &st) != 0)
    {
      return (mode_t) -1;
    }
  return st.st_mode & 07777;
}

/* ut_open_for_content_write () on `name`, writing NEW_TEXT when it opens */
static T_CONTENT_WRITE_RESULT
write_new_text (const char *name, char *err_buf, size_t err_size)
{
  std::string path = work_path (name);
  FILE *fp;
  T_CONTENT_WRITE_RESULT result;

  result = ut_open_for_content_write (path.c_str (), &fp, err_buf, err_size);
  if (result == CONTENT_WRITE_OK)
    {
      fputs (NEW_TEXT, fp);
      fclose (fp);
    }
  else
    {
      check (fp == NULL, "no FILE is returned when the file is not opened");
    }
  return result;
}

/* an executable file `name` (mode `mode`, possibly through a link) is refused and left as it was */
static void
refused (const char *name, const char *target, mode_t mode)
{
  char err[512] = "";
  char what[1024];
  std::string target_path = work_path (target);
  std::string expect_err = "writing to an executable file is not allowed: " + work_path (name);
  T_CONTENT_WRITE_RESULT result = write_new_text (name, err, sizeof (err));

  snprintf (what, sizeof (what), "%s (%04o) is refused", name, (unsigned int) mode);
  check (result == CONTENT_WRITE_EXECUTABLE, what);
  snprintf (what, sizeof (what), "%s: the reason is given (got \"%s\")", name, err);
  check (expect_err == err, what);
  snprintf (what, sizeof (what), "%s: the contents are not changed", name);
  check (file_text (target_path) == FIXTURE_TEXT, what);
  snprintf (what, sizeof (what), "%s: the mode is not changed", name);
  check (file_mode (target_path) == mode, what);
}

static void
test_executable_mode (void)
{
  check (!ut_is_executable_mode (S_IFREG | 0644), "0644 is not executable");
  check (!ut_is_executable_mode (S_IFREG | 0666), "0666 is not executable");
  check (ut_is_executable_mode (S_IFREG | 0755), "0755 is executable");
  check (ut_is_executable_mode (S_IFREG | 0700), "0700 is executable");
  check (ut_is_executable_mode (S_IFREG | 0744), "0744 (owner only) is executable");
  check (ut_is_executable_mode (S_IFREG | 0654), "0654 (group only) is executable");
  check (ut_is_executable_mode (S_IFREG | 0645), "0645 (others only) is executable");
}

static void
test_executable_extension (void)
{
  check (ut_has_executable_extension ("C:\\CUBRID\\conf\\a.bat"), "a.bat");
  check (ut_has_executable_extension ("C:\\CUBRID\\conf\\a.CMD"), "a.CMD, any case");
  check (ut_has_executable_extension ("C:/CUBRID/conf/a.ps1"), "a.ps1");
  check (ut_has_executable_extension ("C:\\CUBRID\\a.exe"), "a.exe");
  check (ut_has_executable_extension ("C:\\CUBRID\\conf\\a.bat."), "a.bat. opens a.bat");
  check (ut_has_executable_extension ("C:\\CUBRID\\conf\\a.bat . ."), "a.bat . . opens a.bat");
  check (ut_has_executable_extension ("\\\\?\\C:\\CUBRID\\conf\\ABCDEF~1.BAT"), "a final path");
  check (!ut_has_executable_extension ("C:\\CUBRID\\conf\\cubrid.conf"), "cubrid.conf");
  check (!ut_has_executable_extension ("C:\\CUBRID\\conf\\a.bat.txt"), "a.bat.txt");
  check (!ut_has_executable_extension ("C:\\CUBRID\\conf\\a.batx"), "a.batx");
  check (!ut_has_executable_extension ("C:\\CUBRID\\x.bat\\a"), "an executable directory name only");
  check (!ut_has_executable_extension ("C:\\CUBRID\\conf\\bat"), "no extension");
  check (!ut_has_executable_extension ("C:\\CUBRID\\conf\\..."), "dots only");
  check (!ut_has_executable_extension (NULL), "NULL");
  /* bytes of a non-ASCII name are negative as a char; they go to tolower () as unsigned char */
  check (!ut_has_executable_extension ("C:\\CUBRID\\conf\\a.\xed\x95\x9c\xea\xb8\x80"), "a non-ASCII extension");
  check (ut_has_executable_extension ("C:\\CUBRID\\\xed\x95\x9c\xea\xb8\x80\\a.BAT"), "a.BAT in a non-ASCII directory");
}

static void
test_refused (void)
{
  make_file ("exec_0755.sh", 0755);
  refused ("exec_0755.sh", "exec_0755.sh", 0755);
  make_file ("exec_0700.sh", 0700);
  refused ("exec_0700.sh", "exec_0700.sh", 0700);
  make_file ("exec_0744.sh", 0744);
  refused ("exec_0744.sh", "exec_0744.sh", 0744);
  make_file ("exec_0654.sh", 0654);
  refused ("exec_0654.sh", "exec_0654.sh", 0654);
  make_file ("exec_0645.sh", 0645);
  refused ("exec_0645.sh", "exec_0645.sh", 0645);

  /* a link is judged by its target, which is left as it was */
  make_file ("link_target.sh", 0755);
  if (symlink (work_path ("link_target.sh").c_str (), work_path ("link.conf").c_str ()) != 0)
    {
      perror ("symlink");
      exit (2);
    }
  refused ("link.conf", "link_target.sh", 0755);
}

static void
test_written (void)
{
  char err[512] = "";
  std::string path;

  /* not executable: rewritten, the mode stays */
  make_file ("plain_0640.conf", 0640);
  path = work_path ("plain_0640.conf");
  check (write_new_text ("plain_0640.conf", err, sizeof (err)) == CONTENT_WRITE_OK, "0640 is written");
  check (file_text (path) == NEW_TEXT, "0640: the contents are replaced, not appended");
  check (file_mode (path) == 0640, "0640: the mode is not changed");
  check (err[0] == '\0', "0640: no reason is set");

  /* a link to a file that is not executable writes the target */
  make_file ("plain_target.conf", 0644);
  if (symlink (work_path ("plain_target.conf").c_str (), work_path ("plain_link.conf").c_str ()) != 0)
    {
      perror ("symlink");
      exit (2);
    }
  check (write_new_text ("plain_link.conf", err, sizeof (err)) == CONTENT_WRITE_OK, "a link to 0644 is written");
  check (file_text (work_path ("plain_target.conf")) == NEW_TEXT, "a link to 0644: the target is written");

  /* new file: never executable, even with umask 0 */
  umask (0);
  path = work_path ("new.conf");
  check (write_new_text ("new.conf", err, sizeof (err)) == CONTENT_WRITE_OK, "a new file is created");
  check (file_text (path) == NEW_TEXT, "a new file: the contents are written");
  check (file_mode (path) == 0644, "a new file is created 0644 with umask 0");
  umask (022);

  /* cannot be opened: no reason, so the caller keeps its own message */
  check (write_new_text ("no_such_dir/a.conf", err, sizeof (err)) == CONTENT_WRITE_OPEN_FAIL,
	 "a path under a missing directory is not opened");
  check (err[0] == '\0', "an open failure sets no reason");
}

static void
test_executable_file (void)
{
  char err[512] = "";
  std::string expect_err = "writing to an executable file is not allowed: " + work_path ("exec_0755.sh");

  /* the files test_refused () laid */
  check (ut_is_executable_file (work_path ("exec_0755.sh").c_str (), err, sizeof (err)), "0755 is an executable file");
  check (expect_err == err, "an executable file: the reason is given");
  check (ut_is_executable_file (work_path ("exec_0645.sh").c_str (), NULL, 0), "0645 is an executable file");
  check (ut_is_executable_file (work_path ("link.conf").c_str (), NULL, 0), "a link to 0755 is an executable file");

  err[0] = '\0';
  make_file ("plain_check.conf", 0640);
  check (!ut_is_executable_file (work_path ("plain_check.conf").c_str (), err, sizeof (err)), "0640 is not executable");
  check (err[0] == '\0', "not executable: no reason is set");
  check (!ut_is_executable_file (work_path ("no_such_file").c_str (), NULL, 0), "a missing file is not executable");
  check (!ut_is_executable_file (work_dir, NULL, 0), "a directory is not an executable file");
  check (!ut_is_executable_file (NULL, NULL, 0), "NULL is not an executable file");
}

/* ut_copy_file () from `src` to `dest`, both under work_dir */
static T_CONTENT_WRITE_RESULT
copy_file (const char *src, const char *dest, char *err_buf, size_t err_size)
{
  return ut_copy_file (work_path (src).c_str (), work_path (dest).c_str (), err_buf, err_size);
}

static void
test_copy_file (void)
{
  char err[512] = "";
  std::string expect_err;
  std::string src = work_path ("bak_src.conf");
  FILE *fp;

  /* bytes as they are: no trailing newline added, none dropped */
  fp = fopen (src.c_str (), "w");
  fputs ("line 1\nline 2 without newline", fp);
  fclose (fp);
  chmod (src.c_str (), 0600);

  umask (0);
  check (copy_file ("bak_src.conf", "bak_new.conf.bak", err, sizeof (err)) == CONTENT_WRITE_OK,
	 "a new backup is written");
  check (file_text (work_path ("bak_new.conf.bak")) == "line 1\nline 2 without newline",
	 "a new backup has the same bytes");
  check (file_mode (work_path ("bak_new.conf.bak")) == 0600, "a new backup of 0600 is 0600 (umask 0)");

  /* the original is executable: the new backup is not */
  make_file ("bak_exec_src.sh", 0755);
  check (copy_file ("bak_exec_src.sh", "bak_exec_src.sh.bak", err, sizeof (err)) == CONTENT_WRITE_OK,
	 "a backup of 0755 is written");
  check (file_mode (work_path ("bak_exec_src.sh.bak")) == 0644, "a new backup of 0755 is 0644, not executable");
  umask (022);

  /* an existing backup that is not executable is replaced and keeps its mode */
  make_file ("bak_old.conf.bak", 0640);
  check (copy_file ("bak_src.conf", "bak_old.conf.bak", err, sizeof (err)) == CONTENT_WRITE_OK,
	 "an existing 0640 backup is written");
  check (file_text (work_path ("bak_old.conf.bak")) == "line 1\nline 2 without newline",
	 "an existing backup is replaced, not appended to");
  check (file_mode (work_path ("bak_old.conf.bak")) == 0640, "an existing backup keeps its mode");
  check (err[0] == '\0', "a written backup sets no reason");

  /* an executable backup is refused and left as it was */
  make_file ("bak_exec.conf.bak", 0755);
  expect_err = "writing to an executable file is not allowed: " + work_path ("bak_exec.conf.bak");
  check (copy_file ("bak_src.conf", "bak_exec.conf.bak", err, sizeof (err)) == CONTENT_WRITE_EXECUTABLE,
	 "an executable backup is refused");
  check (expect_err == err, "an executable backup: the reason names the backup");
  check (file_text (work_path ("bak_exec.conf.bak")) == FIXTURE_TEXT, "an executable backup: contents not changed");
  check (file_mode (work_path ("bak_exec.conf.bak")) == 0755, "an executable backup: mode not changed");

  /* a backup that is a link to an executable file is refused too */
  make_file ("bak_link_target.sh", 0700);
  if (symlink (work_path ("bak_link_target.sh").c_str (), work_path ("bak_link.conf.bak").c_str ()) != 0)
    {
      perror ("symlink");
      exit (2);
    }
  check (copy_file ("bak_src.conf", "bak_link.conf.bak", NULL, 0) == CONTENT_WRITE_EXECUTABLE,
	 "a backup linked to 0700 is refused");
  check (file_text (work_path ("bak_link_target.sh")) == FIXTURE_TEXT, "a backup linked to 0700: target not changed");

  /* nothing to copy: no backup is made, no reason is set */
  err[0] = '\0';
  check (copy_file ("no_such_file", "bak_missing.bak", err, sizeof (err)) == CONTENT_WRITE_OPEN_FAIL,
	 "a missing original fails");
  check (access (work_path ("bak_missing.bak").c_str (), F_OK) != 0, "a missing original: no backup is created");
  check (err[0] == '\0', "a missing original: no reason is set");
}

/* a copy of same_src.conf to `dest`, the same file, is refused and the file is left as it was */
static void
check_same_file (const char *dest, const char *what)
{
  char err[512] = "";
  std::string expect_err = "source and destination are the same file: " + work_path (dest);

  check (copy_file ("same_src.conf", dest, err, sizeof (err)) == CONTENT_WRITE_SAME_FILE, what);
  check (expect_err == err, what);
  check (file_text (work_path ("same_src.conf")) == FIXTURE_TEXT, what);
  check (file_mode (work_path ("same_src.conf")) == 0640, what);
}

/* a file is not copied onto itself, which would empty it (CBRD-29376) */
static void
test_copy_same_file (void)
{
  make_file ("same_src.conf", 0640);
  if (link (work_path ("same_src.conf").c_str (), work_path ("same_hard.conf").c_str ()) != 0
      || symlink (work_path ("same_src.conf").c_str (), work_path ("same_sym.conf").c_str ()) != 0)
    {
      perror (work_dir);
      exit (2);
    }

  check_same_file ("same_src.conf", "a copy to the same name is refused");
  check_same_file ("same_hard.conf", "a copy to a hard link of the source is refused");
  check_same_file ("same_sym.conf", "a copy to a symbolic link to the source is refused");
  check (copy_file ("same_src.conf", "same_src.conf", NULL, 0) == CONTENT_WRITE_SAME_FILE,
	 "a copy to the same name without a buffer for the reason is refused");

  /* another file with the same contents is not the same file */
  make_file ("same_other.conf", 0640);
  check (copy_file ("same_src.conf", "same_other.conf", NULL, 0) == CONTENT_WRITE_OK,
	 "a copy to another file with the same contents is written");
  check (file_text (work_path ("same_other.conf")) == FIXTURE_TEXT, "another file with the same contents: copied");
}

/* ut_check_copy_dirs () on `src` and `dest`, both under work_dir */
static void
check_copy_dirs (const char *src, const char *dest, bool allowed, const char *what)
{
  char err[512] = "";
  std::string expect_err;

  if (!allowed)
    {
      expect_err = "a directory cannot be copied to itself or to a directory under it: " + work_path (dest);
    }
  check (ut_check_copy_dirs (work_path (src).c_str (), work_path (dest).c_str (), err, sizeof (err)) == allowed, what);
  check (expect_err == err, what);
}

/* copyfolder: not onto the source itself nor into a directory under it (CBRD-29376) */
static void
test_copy_dirs (void)
{
  if (mkdir (work_path ("tree").c_str (), 0755) != 0 || mkdir (work_path ("tree/sub").c_str (), 0755) != 0
      || mkdir (work_path ("tree2").c_str (), 0755) != 0
      || symlink (work_path ("tree").c_str (), work_path ("tree_link").c_str ()) != 0)
    {
      perror (work_dir);
      exit (2);
    }

  check_copy_dirs ("tree", "tree", false, "the same directory is refused");
  check_copy_dirs ("tree", "tree/", false, "the same directory with a trailing slash is refused");
  check_copy_dirs ("tree", "tree/.", false, "the same directory through . is refused");
  check_copy_dirs ("tree", "tree2/../tree", false, "the same directory through .. is refused");
  check_copy_dirs ("tree", "tree_link", false, "a link to the source is refused");
  check_copy_dirs ("tree_link", "tree", false, "a source that is a link to the destination is refused");
  check_copy_dirs ("tree", "tree/sub", false, "a directory under the source is refused");
  check_copy_dirs ("tree", "tree/new", false, "a new directory under the source is refused");
  check_copy_dirs ("tree", "tree/new/deep", false, "a new directory deep under the source is refused");
  check_copy_dirs ("tree", "tree_link/new", false, "a new directory under a link to the source is refused");
  check_copy_dirs ("tree", "new/../tree/new", false, "a new directory under the source through a missing one is refused");

  check_copy_dirs ("tree", "tree2", true, "a directory whose name starts with the source name is allowed");
  check_copy_dirs ("tree", "tree_new", true, "a new directory next to the source is allowed");
  check_copy_dirs ("tree", "tree/../new", true, "a new directory reached through the source is allowed");
  check_copy_dirs ("tree/sub", "tree", true, "the parent of the source is allowed");
  check_copy_dirs ("no_such_dir", "no_such_dir", true, "a missing source is left to the copy");
}

int
main (void)
{
  if (mkdtemp (work_dir) == NULL)
    {
      perror ("mkdtemp");
      return 2;
    }

  test_executable_mode ();
  test_executable_extension ();
  test_refused ();
  test_written ();
  test_executable_file ();
  test_copy_file ();
  test_copy_same_file ();
  test_copy_dirs ();

  if (failures == 0)
    {
      std::string cmd = std::string ("rm -rf ") + work_dir;
      if (system (cmd.c_str ()) != 0)
	{
	  printf ("warning: %s was not removed\n", work_dir);
	}
    }
  else
    {
      printf ("files left in %s\n", work_dir);
    }

  printf ("%d of %d checks failed\n", failures, checks);
  return (failures == 0) ? 0 : 1;
}
