import atexit
import os
import pickle
import queue
import subprocess
import sys
import threading
from pathlib import Path

WORKER = Path(__file__).with_name("specworker.py")


class EngineError(Exception):
    pass


def operations(args):
    target = None
    ops = []
    position = 0
    while position < len(args):
        flag = args[position]
        if flag == "--target":
            target = args[position + 1]
        elif flag == "--define":
            name, _, body = args[position + 1].partition(" ")
            ops.append(("define", name, body))
        elif flag == "--undefine":
            ops.append(("undefine", args[position + 1]))
        elif flag in ("--with", "--without"):
            word = flag[2:]
            ops.append(("define", "_%s_%s" % (word, args[position + 1]), "--%s-%s" % (word, args[position + 1])))
        elif flag == "--load":
            ops.append(("load", args[position + 1]))
        else:
            raise EngineError("unsupported rpm option " + flag)
        position += 2
    return target, tuple(ops)


class Engine:
    def __init__(self, workers):
        self.count = max(1, workers)
        self.idle = queue.Queue()
        self.procs = []
        self.lock = threading.Lock()
        self.started = False

    def spawn(self):
        proc = subprocess.Popen([sys.executable, str(WORKER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        with self.lock:
            self.procs.append(proc)
        return proc

    def start(self):
        with self.lock:
            if self.started:
                return
            self.started = True
            atexit.register(self.close)
        for _ in range(self.count):
            self.idle.put(self.spawn())

    def query(self, target, ops, path, kind, fmt=None):
        self.start()
        proc = self.idle.get()
        try:
            pickle.dump((target, ops, str(path), kind, fmt), proc.stdin)
            proc.stdin.flush()
            ok, text = pickle.load(proc.stdout)
        except (EOFError, OSError, pickle.PickleError) as exc:
            proc.kill()
            self.idle.put(self.spawn())
            raise EngineError("rpm worker died") from exc
        self.idle.put(proc)
        if not ok:
            raise EngineError(text[:300])
        return text

    def close(self):
        for proc in self.procs:
            try:
                proc.stdin.close()
            except OSError:
                pass
        for proc in self.procs:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        self.procs = []
        self.started = False


def default_workers():
    return os.cpu_count() or 4
