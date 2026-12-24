#!/usr/bin/env python3
"""A name server that knows no name, for isolate.sh: what looks one up gets an
answer at once and does not wait for a server that cannot be reached.

Comes back when it answers on 127.0.0.1, port 53, and goes on in the background.
Standard library only.
"""

import os
import socket
import socketserver
import struct


def unknown(question):
    """NXDOMAIN, or nothing for what is no question."""
    if len(question) < 12 or question[2] & 0x80:
        return b""
    end = 12
    while end < len(question) and question[end]:
        end += question[end] + 1
    asked = question[12:end + 5]
    if end + 5 > len(question):
        return b""
    # An answer, recursion as asked for and available, with the one question.
    return question[:2] + bytes([0x80 | question[2] & 0x79, 0x83]) + struct.pack(">4H", 1, 0, 0, 0) + asked


class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if answer := unknown(data):
            sock.sendto(answer, self.client_address)


class Stream(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self):
        while len(size := self.rfile.read(2)) == 2:
            answer = unknown(self.rfile.read(struct.unpack(">H", size)[0]))
            if not answer:
                return
            self.wfile.write(struct.pack(">H", len(answer)) + answer)


class Streams(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        """Whoever asked has gone, or took too long."""


def main():
    address = ("127.0.0.1", 53)
    datagrams = socketserver.UDPServer(address, Datagram)
    streams = Streams(address, Stream)
    if os.fork():
        os._exit(0)
    if os.fork():
        streams.serve_forever()
    datagrams.serve_forever()


if __name__ == "__main__":
    main()
