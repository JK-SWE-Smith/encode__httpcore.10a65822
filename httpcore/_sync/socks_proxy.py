from __future__ import annotations

import logging
import ssl

import socksio

from .._backends.sync import SyncBackend
from .._backends.base import NetworkBackend, NetworkStream
from .._exceptions import ConnectionNotAvailable, ProxyError
from .._models import URL, Origin, Request, Response, enforce_bytes, enforce_url
from .._ssl import default_ssl_context
from .._synchronization import Lock
from .._trace import Trace
from .connection_pool import ConnectionPool
from .http11 import HTTP11Connection
from .interfaces import ConnectionInterface

logger = logging.getLogger("httpcore.socks")


AUTH_METHODS = {
    b"\x00": "NO AUTHENTICATION REQUIRED",
    b"\x01": "GSSAPI",
    b"\x02": "USERNAME/PASSWORD",
    b"\xff": "NO ACCEPTABLE METHODS",
}

REPLY_CODES = {
    b"\x00": "Succeeded",
    b"\x01": "General SOCKS server failure",
    b"\x02": "Connection not allowed by ruleset",
    b"\x03": "Network unreachable",
    b"\x04": "Host unreachable",
    b"\x05": "Connection refused",
    b"\x06": "TTL expired",
    b"\x07": "Command not supported",
    b"\x08": "Address type not supported",
}


def _init_socks5_connection(stream: NetworkStream, *, host: bytes, port:
    int, auth: (tuple[bytes, bytes] | None)=None) ->None:
    # Step 1: Send greeting
    # VER: 0x05, NMETHODS: number of methods, METHODS: supported auth methods
    if auth is not None:
        # Support both NO AUTHENTICATION (0x00) and USERNAME/PASSWORD (0x02)
        methods = b"\x05\x02\x00\x02"
    else:
        # Only support NO AUTHENTICATION (0x00)
        methods = b"\x05\x01\x00"
    
    stream.write(methods)
    
    # Step 2: Read server's response
    version_method = stream.read(2)
    server_version = version_method[0:1]
    server_method = version_method[1:2]
    
    if server_version != b"\x05":
        raise ProxyError("Invalid SOCKS version")
    
    if server_method == b"\xff":
        raise ProxyError("No acceptable authentication methods")
    
    # Step 3: Perform authentication if required
    if server_method == b"\x02" and auth is not None:
        username, password = auth
        # Build auth packet: VER (0x01), ULEN, UNAME, PLEN, PASSWD
        auth_packet = b"\x01" + bytes([len(username)]) + username + bytes([len(password)]) + password
        stream.write(auth_packet)
        
        # Read auth response
        auth_response = stream.read(2)
        if auth_response[1:] != b"\x00":
            raise ProxyError("SOCKS5 authentication failed")
    
    # Step 4: Send connect request
    # VER: 0x05, CMD: 0x01 (connect), RSV: 0x00
    # ATYP: 0x01 (IPv4), 0x03 (domain name), 0x04 (IPv6)
    if len(host) == 4:
        # IPv4 address
        atyp = b"\x01"
        dst_addr = host
    elif host.startswith(b"["):
        # IPv6 address (remove brackets)
        atyp = b"\x04"
        dst_addr = host[1:-1]
    else:
        # Domain name
        atyp = b"\x03"
        dst_addr = bytes([len(host)]) + host
    
    # Port in network byte order (big endian)
    port_bytes = bytes([(port >> 8) & 0xFF, port & 0xFF])
    
    connect_request = b"\x05\x01\x00" + atyp + dst_addr + port_bytes
    stream.write(connect_request)
    
    # Step 5: Read server's response
    response = stream.read(10)
    server_version = response[0:1]
    reply_code = response[1:2]
    
    if server_version != b"\x05":
        raise ProxyError("Invalid SOCKS version")
    
    if reply_code != b"\x00":
        error_message = REPLY_CODES.get(reply_code, "Unknown error")
        raise ProxyError(f"SOCKS5 connection failed: {error_message}")


class SOCKSProxy(ConnectionPool):  # pragma: nocover
    """
    A connection pool that sends requests via an HTTP proxy.
    """

    def __init__(
        self,
        proxy_url: URL | bytes | str,
        proxy_auth: tuple[bytes | str, bytes | str] | None = None,
        ssl_context: ssl.SSLContext | None = None,
        max_connections: int | None = 10,
        max_keepalive_connections: int | None = None,
        keepalive_expiry: float | None = None,
        http1: bool = True,
        http2: bool = False,
        retries: int = 0,
        network_backend: NetworkBackend | None = None,
    ) -> None:
        """
        A connection pool for making HTTP requests.

        Parameters:
            proxy_url: The URL to use when connecting to the proxy server.
                For example `"http://127.0.0.1:8080/"`.
            ssl_context: An SSL context to use for verifying connections.
                If not specified, the default `httpcore.default_ssl_context()`
                will be used.
            max_connections: The maximum number of concurrent HTTP connections that
                the pool should allow. Any attempt to send a request on a pool that
                would exceed this amount will block until a connection is available.
            max_keepalive_connections: The maximum number of idle HTTP connections
                that will be maintained in the pool.
            keepalive_expiry: The duration in seconds that an idle HTTP connection
                may be maintained for before being expired from the pool.
            http1: A boolean indicating if HTTP/1.1 requests should be supported
                by the connection pool. Defaults to True.
            http2: A boolean indicating if HTTP/2 requests should be supported by
                the connection pool. Defaults to False.
            retries: The maximum number of retries when trying to establish
                a connection.
            local_address: Local address to connect from. Can also be used to
                connect using a particular address family. Using
                `local_address="0.0.0.0"` will connect using an `AF_INET` address
                (IPv4), while using `local_address="::"` will connect using an
                `AF_INET6` address (IPv6).
            uds: Path to a Unix Domain Socket to use instead of TCP sockets.
            network_backend: A backend instance to use for handling network I/O.
        """
        super().__init__(
            ssl_context=ssl_context,
            max_connections=max_connections,
            max_keepalive_connections=max_keepalive_connections,
            keepalive_expiry=keepalive_expiry,
            http1=http1,
            http2=http2,
            network_backend=network_backend,
            retries=retries,
        )
        self._ssl_context = ssl_context
        self._proxy_url = enforce_url(proxy_url, name="proxy_url")
        if proxy_auth is not None:
            username, password = proxy_auth
            username_bytes = enforce_bytes(username, name="proxy_auth")
            password_bytes = enforce_bytes(password, name="proxy_auth")
            self._proxy_auth: tuple[bytes, bytes] | None = (
                username_bytes,
                password_bytes,
            )
        else:
            self._proxy_auth = None

    def create_connection(self, origin: Origin) -> ConnectionInterface:
        return Socks5Connection(
            proxy_origin=self._proxy_url.origin,
            remote_origin=origin,
            proxy_auth=self._proxy_auth,
            ssl_context=self._ssl_context,
            keepalive_expiry=self._keepalive_expiry,
            http1=self._http1,
            http2=self._http2,
            network_backend=self._network_backend,
        )


class Socks5Connection(ConnectionInterface):

    def __init__(self, proxy_origin: Origin, remote_origin: Origin,
        proxy_auth: (tuple[bytes, bytes] | None)=None, ssl_context: (ssl.
        SSLContext | None)=None, keepalive_expiry: (float | None)=None,
        http1: bool=True, http2: bool=False, network_backend: (
        NetworkBackend | None)=None) ->None:
        self._proxy_origin = proxy_origin
        self._remote_origin = remote_origin
        self._proxy_auth = proxy_auth
        self._ssl_context = ssl_context
        self._keepalive_expiry = keepalive_expiry
        self._http1 = http1
        self._http2 = http2
        self._network_backend = network_backend
        self._connection: ConnectionInterface | None = None
        self._connected = False

    def handle_request(self, request: Request) -> Response:
        if not self._connected:
            self._connect()
        assert self._connection is not None
        return self._connection.handle_request(request)

    def _connect(self) -> None:
        # Connect to the proxy
        proxy_host = self._proxy_origin.host.encode("utf-8")
        proxy_port = self._proxy_origin.port

        # Create stream to proxy
        stream = self._network_backend.connect(
            host=proxy_host,
            port=proxy_port,
        )

        # Get remote host and port
        remote_host = self._remote_origin.host.encode("utf-8")
        remote_port = self._remote_origin.port

        # Perform SOCKS5 handshake
        _init_socks5_connection(
            stream,
            host=remote_host,
            port=remote_port,
            auth=self._proxy_auth,
        )

        # Create SSL context if needed
        ssl_context = self._ssl_context
        if self._remote_origin.scheme == "https":
            ssl_context = default_ssl_context()

        # Create the underlying HTTP connection
        self._connection = HTTP11Connection(
            origin=self._remote_origin,
            stream=stream,
            ssl_context=ssl_context,
            keepalive_expiry=self._keepalive_expiry,
            network_backend=self._network_backend,
        )
        self._connected = True

    def can_handle_request(self, origin: Origin) -> bool:
        return origin == self._remote_origin

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None
        self._connected = False

    def is_available(self) -> bool:
        if self._connection is not None:
            return self._connection.is_available()
        return True

    def has_expired(self) -> bool:
        if self._connection is not None:
            return self._connection.has_expired()
        return False

    def is_idle(self) -> bool:
        if self._connection is not None:
            return self._connection.is_idle()
        return False

    def is_closed(self) -> bool:
        return not self._connected

    def info(self) -> str:
        return f"Socks5Connection({self._remote_origin!s})"

    def __repr__(self) -> str:
        return f"<Socks5Connection [{self.info()}]>"
