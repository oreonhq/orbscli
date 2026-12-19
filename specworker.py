import os
import pickle
import selectors
import signal
import sys

import rpm

TIMEOUT = 180
BR_FORMAT = "[%{REQUIRENAME}\x1c%{REQUIREFLAGS:depflags}\x1c%{REQUIREVERSION}\x1d]"


def apply_ops(ops):
    for op in ops:
        kind = op[0]
        if kind == "define":
            rpm.addMacro(op[1], op[2])
        elif kind == "undefine":
            rpm.expandMacro("%undefine " + op[1])
        elif kind == "load":
            rpm.expandMacro("%{load:" + op[1] + "}")
        else:
            raise ValueError("unknown macro operation " + kind)


def render(spec, kind, fmt):
    if kind == "expand":
        return spec.parsed
    if kind == "srpm":
        return spec.sourceHeader.format(fmt)
    if kind == "binaries":
        return "".join(package.header.format(fmt) for package in spec.packages)
    if kind == "buildrequires":
        lines = []
        for item in spec.sourceHeader.format(BR_FORMAT).split("\x1d"):
            parts = item.split("\x1c")
            if len(parts) != 3 or not parts[0]:
                continue
            name, flags, version = parts[0], parts[1].strip(), parts[2].strip()
            lines.append(" ".join([name, flags, version]) if version else name)
        return "".join(line + "\n" for line in lines)
    raise ValueError("unknown query " + kind)


def evaluate(request, out_fd):
    target, ops, path, kind, fmt = request
    try:
        apply_ops(ops)
        spec = rpm.spec(path, rpm.RPMSPEC_ANYARCH | rpm.RPMSPEC_FORCE)
        payload = (True, render(spec, kind, fmt))
    except Exception as exc:
        payload = (False, str(exc))
    with os.fdopen(out_fd, "wb") as stream:
        pickle.dump(payload, stream)


configured = []


def configure(target):
    if not configured or configured[0] != target:
        if target:
            rpm.reloadConfig(target)
        else:
            rpm.reloadConfig()
        configured[:] = [target]


def serve(request):
    configure(request[0])
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(out_r)
            os.close(err_r)
            os.dup2(err_w, 1)
            os.dup2(err_w, 2)
            os.close(err_w)
            evaluate(request, out_w)
        finally:
            os._exit(0)
    os.close(out_w)
    os.close(err_w)
    chunks = {out_r: [], err_r: []}
    selector = selectors.DefaultSelector()
    for fd in chunks:
        selector.register(fd, selectors.EVENT_READ)
    timed_out = False
    while selector.get_map():
        events = selector.select(TIMEOUT)
        if not events:
            timed_out = True
            os.kill(pid, signal.SIGKILL)
            break
        for key, _ in events:
            data = os.read(key.fd, 65536)
            if data:
                chunks[key.fd].append(data)
            else:
                selector.unregister(key.fd)
    selector.close()
    os.close(out_r)
    os.close(err_r)
    os.waitpid(pid, 0)
    if timed_out:
        return False, "rpm query timed out"
    try:
        ok, text = pickle.loads(b"".join(chunks[out_r]))
    except Exception:
        lines = [line for line in b"".join(chunks[err_r]).decode("utf-8", "replace").splitlines() if line.strip()]
        return False, lines[-1] if lines else "rpm query failed"
    if ok:
        return True, text
    lines = [line for line in b"".join(chunks[err_r]).decode("utf-8", "replace").splitlines() if line.strip()]
    return False, lines[-1] if lines else text


def main():
    stream = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)
    source = sys.stdin.buffer
    while True:
        try:
            request = pickle.load(source)
        except EOFError:
            return
        pickle.dump(serve(request), stream)
        stream.flush()


if __name__ == "__main__":
    main()
