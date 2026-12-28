"""Commands that end when their time is over, with everything that they have started."""

import os
import signal
import subprocess


def run(command, cwd, env, prompt=None, timeout=None):
    """Run a command in a process group of its own, and return what it has written.

    If it takes too long, or if we are interrupted, the whole group is killed: a compiler or a
    test that went on would get in the way of the next attempt. Raises `TimeoutExpired`, with
    what there was of the output, and `OSError` if the command cannot be started."""
    child = subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        # Without a prompt there is nothing to read, instead of whatever we would read ourselves.
        stdin=subprocess.DEVNULL if prompt is None else subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        start_new_session=True,
    )
    try:
        out, err = child.communicate(prompt, timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_group(child)
        try:
            out, err = child.communicate(timeout=10)
        except subprocess.TimeoutExpired as still:
            # Somebody has left the group and has our pipes. Do not wait for them.
            out, err = still.stdout, still.stderr
            for pipe in (child.stdout, child.stderr):
                pipe.close()
        raise subprocess.TimeoutExpired(command, timeout, text(out), text(err)) from None
    except BaseException:
        kill_group(child)
        raise
    return subprocess.CompletedProcess(command, child.returncode, out, err)


def kill_group(child):
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait()


def text(output):
    return output.decode("utf-8", "replace") if isinstance(output, bytes) else output or ""
