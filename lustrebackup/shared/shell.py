#!/usr/bin/python3
# -*- coding: utf-8 -*-
#
# --- BEGIN_HEADER ---
#
# shell - lustre backup shell helpers
# Copyright (C) 2020-2024  The lustrebackup Project by the Science HPC Center at UCPH
#
# This file is part of lustrebackup.
#
# lustrebackup is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# lustrebackup is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
#
# -- END_HEADER ---
#

"""shell operations"""

import shlex
import subprocess

from lustrebackup.shared.base import force_unicode


def shellexec(configuration,
              command,
              args=None,
              stdout_filepath=None,
              stderr_filepath=None,
              logger=None):
    """Executes command
    Returns (exit_code, stdout, stderr) of subprocess"""
    if logger is None:
        logger = configuration.logger
    __args = shlex.split(command)
    if args:
        __args.extend(args)

    stdout_handle = stderr_handle = None
    try:
        stdout_handle = open(stdout_filepath, "w+") \
            if stdout_filepath is not None else subprocess.PIPE
        stderr_handle = open(stderr_filepath, "w+") \
            if stderr_filepath is not None else subprocess.PIPE

        with subprocess.Popen(__args,
                              stdout=stdout_handle,
                              stderr=stderr_handle,
                              stdin=subprocess.DEVNULL,
                              close_fds=True) as process:
            stdout, stderr = process.communicate()
            rc = process.returncode
    except OSError as err:
        rc = -1
        logger.error("shellexec: failed to run %s: %s" % (__args, err))
    finally:
        for handle in (stdout_handle, stderr_handle):
            if handle not in (None, subprocess.PIPE):
                handle.close()

    if stdout_filepath:
        stdout = stdout_filepath
    if stderr_filepath:
        stderr = stderr_filepath
    if stdout:
        stdout = force_unicode(stdout)
    if stderr:
        stderr = force_unicode(stderr)

    if rc != 0:
        logger.error("shellexec: %s: rc: %s, stdout: %s, error: %s"
                     % (" ".join(__args), rc, stdout, stderr))

    return (rc, stdout, stderr)
