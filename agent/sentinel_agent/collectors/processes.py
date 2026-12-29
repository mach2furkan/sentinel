import socket

import psutil

ATTRS = ["pid", "ppid", "name", "username", "exe", "create_time", "memory_info", "status", "num_threads"]


class ProcessCollector:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.cores = psutil.cpu_count(logical=True) or 1
        self.total = 0
        self._prime()

    def _prime(self) -> None:
        # The first cpu_percent call per process only sets its reference point.
        for proc in psutil.process_iter():
            try:
                proc.cpu_percent(interval=None)
            except psutil.Error:
                continue

    def collect(self) -> list[dict]:
        total_memory = psutil.virtual_memory().total or 1
        rows = []
        for proc in psutil.process_iter(ATTRS):
            info = proc.info
            try:
                cpu = proc.cpu_percent(interval=None) / self.cores
            except psutil.Error:
                cpu = 0.0
            rss = info["memory_info"].rss if info.get("memory_info") else 0
            rows.append({
                "pid": info["pid"],
                "ppid": info.get("ppid"),
                "name": info.get("name") or "",
                "user": info.get("username") or "",
                "exe": info.get("exe") or "",
                "status": info.get("status") or "",
                "threads": info.get("num_threads") or 0,
                "started": info.get("create_time"),
                "cpu": round(cpu, 1),
                "mem_bytes": rss,
                "mem": round(rss / total_memory * 100, 1),
            })
        self.total = len(rows)
        # Rank by combined pressure so both CPU heavy and memory heavy processes are kept.
        rows.sort(key=lambda r: r["cpu"] + r["mem"], reverse=True)
        return rows[: self.limit]


class ConnectionCollector:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.total = 0

    def collect(self) -> tuple[list[dict], list[dict]]:
        names: dict[int, str] = {}
        raw = []
        try:
            for conn in psutil.net_connections(kind="inet"):
                raw.append((conn, conn.pid))
        except (psutil.AccessDenied, PermissionError):
            # Without elevated rights some platforms only expose per process sockets.
            for proc in psutil.process_iter(["pid", "name"]):
                try:
                    for conn in proc.net_connections(kind="inet"):
                        raw.append((conn, proc.info["pid"]))
                    names[proc.info["pid"]] = proc.info["name"] or ""
                except (psutil.Error, AttributeError, OSError):
                    continue

        def process_name(pid: int | None) -> str:
            if not pid:
                return ""
            if pid not in names:
                try:
                    names[pid] = psutil.Process(pid).name()
                except psutil.Error:
                    names[pid] = ""
            return names[pid]

        connections, listening, seen = [], [], set()
        for conn, pid in raw:
            protocol = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
            local_ip, local_port = (conn.laddr.ip, conn.laddr.port) if conn.laddr else ("", 0)
            if conn.raddr:
                connections.append({
                    "protocol": protocol,
                    "local_ip": local_ip,
                    "local_port": local_port,
                    "remote_ip": conn.raddr.ip,
                    "remote_port": conn.raddr.port,
                    "status": conn.status if conn.status != psutil.CONN_NONE else "",
                    "pid": pid,
                    "process": process_name(pid),
                })
            elif conn.status == psutil.CONN_LISTEN or (protocol == "UDP" and local_port):
                key = (protocol, local_ip, local_port)
                if key in seen:
                    continue
                seen.add(key)
                listening.append({
                    "protocol": protocol, "ip": local_ip, "port": local_port, "pid": pid, "process": process_name(pid),
                })
        self.total = len(connections)
        listening.sort(key=lambda s: (s["port"], s["protocol"]))
        return connections[: self.limit], listening[: self.limit]
