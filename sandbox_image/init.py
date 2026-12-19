"""PID 1 of the sandbox: inert, reaps orphaned children, never exits on its own."""
import ctypes
import os
import signal


def _reap(signum, frame):
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return


try:  # PR_SET_DUMPABLE=0: the agent uid cannot read /proc/1/{mem,environ,fd,...}
    ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)
except OSError:
    pass
signal.signal(signal.SIGCHLD, _reap)
while True:
    signal.pause()
