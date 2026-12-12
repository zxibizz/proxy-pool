"""Threaded HTTP server for the API and metrics ports, safe against slow and numerous clients.

Threads are a shared resource (asyncio resolves names in a thread pool), so both the number of
connections and the time to send a request are bounded."""

import io
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .config import HTTP_REQUEST_DEADLINE


class Server(ThreadingHTTPServer):
    """At most `max_connections` at once, the rest are closed right away. An address with ':' is IPv6."""

    daemon_threads = True

    def __init__(self, address, handler, max_connections):
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        self.request_deadline = HTTP_REQUEST_DEADLINE  # seconds from accept to the end of the request
        self.deadlines = {}  # accepted socket -> monotonic time
        self.slots = threading.BoundedSemaphore(max_connections)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)  # no thread for it
            return
        self.deadlines[request] = time.monotonic() + self.request_deadline
        try:
            super().process_request(request, client_address)
        except BaseException:  # the thread did not start
            del self.deadlines[request]
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.deadlines.pop(request, None)
            self.slots.release()


class _DeadlineReader(io.RawIOBase):
    """Reads a socket until a fixed moment: a timeout per read would restart with every byte received."""

    def __init__(self, sock, deadline, write_timeout):
        self.sock, self.deadline, self.write_timeout = sock, deadline, write_timeout

    def readable(self):
        return True

    def readinto(self, buffer):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("request deadline exceeded")
        self.sock.settimeout(left)
        try:
            return self.sock.recv_into(buffer)
        finally:
            self.sock.settimeout(self.write_timeout)


class Handler(BaseHTTPRequestHandler):
    """For Server only."""

    timeout = 10  # for writing the reply
    # Python 3.12 rejects some request lines while this still applies, and its default, HTTP/0.9,
    # would send the error without a status line and headers
    default_request_version = ""

    def setup(self):
        super().setup()
        self.rfile.close()
        deadline = self.server.deadlines[self.connection]
        self.rfile = io.BufferedReader(_DeadlineReader(self.connection, deadline, self.timeout))

    def version_string(self):
        return "proxy-pool"  # the default tells the Python version
