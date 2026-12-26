"""Fixed short AF_UNIX endpoint path inside owned disposable business work.
No directory creation, socket, role, permission, provider or production.
"""
from pathlib import Path
import os,re
SOCKET_FILENAME=".s.PGSQL.5432"
UNIX_PATH_MAX=107
def endpoint_bytes(path):
    return len(os.fsencode(str(Path(path)/SOCKET_FILENAME)))
def short_socket_path(work):
    p=Path(work)
    if not (p.is_absolute() and p.resolve()==p and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",p.name) is not None):
        raise ValueError("continued private socket work path HOLD")
    socket=p/"p"/"s"
    if not (socket.resolve()==socket and endpoint_bytes(socket)<=UNIX_PATH_MAX):
        raise ValueError("continued private socket endpoint path HOLD")
    return socket
