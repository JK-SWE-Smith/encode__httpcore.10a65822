import contextlib
import typing

ExceptionMapping = typing.Mapping[typing.Type[Exception], typing.Type[Exception]]


@contextlib.contextmanager
@contextlib.contextmanager
def map_exceptions(map: ExceptionMapping) -> typing.Iterator[None]:
    """TODO: Implement this function"""
    try:
        yield
    except Exception as e:
        exc_type = type(e)
        
        # Check the exception type and its bases in MRO order
        # to find the most specific mapping
        for cls in exc_type.__mro__:
            if cls in map:
                raise map[cls](e.args).with_traceback(e.__traceback__)
        
        # No mapping found, re-raise the original exception
        raise


class ConnectionNotAvailable(Exception):
    pass


class ProxyError(BaseException):
    pass


class UnsupportedProtocol(Exception):
    pass


class ProtocolError(Exception):
    pass


class RemoteProtocolError(ProtocolError):
    pass


class LocalProtocolError(ProtocolError):
    pass


# Timeout errors


class TimeoutException(Exception):
    pass


class PoolTimeout(TimeoutException):
    pass


class ConnectTimeout(TimeoutException):
    pass


class ReadTimeout(TimeoutException):
    pass


class WriteTimeout(TimeoutException):
    pass


# Network errors


class NetworkError(Exception):
    pass


class ConnectError(NetworkError):
    pass


class ReadError(NetworkError):
    pass


class WriteError(NetworkError):
    pass
