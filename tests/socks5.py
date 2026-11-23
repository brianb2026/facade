"""A minimal SOCKS5 server (no auth, CONNECT only) for testing FACADE's proxy path. Not for real use."""
import asyncio
import ipaddress
import struct


async def _pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        writer.close()


async def _handle(reader, writer, seen: list):
    try:
        _, n = await reader.readexactly(2)            # version, number of auth methods
        await reader.readexactly(n)
        writer.write(b"\x05\x00")                     # no authentication
        _, cmd, _, atyp = await reader.readexactly(4)
        if atyp == 3:                                 # domain name: resolved here, as WARP does with rdns
            host = (await reader.readexactly((await reader.readexactly(1))[0])).decode()
        elif atyp == 1:
            host = str(ipaddress.IPv4Address(await reader.readexactly(4)))
        else:
            host = str(ipaddress.IPv6Address(await reader.readexactly(16)))
        port = struct.unpack("!H", await reader.readexactly(2))[0]
        seen.append((host, port))
        up_r, up_w = await asyncio.open_connection(host, port)
        writer.write(b"\x05\x00\x00\x01" + bytes(4) + bytes(2))
        await writer.drain()
        await asyncio.gather(_pipe(reader, up_w), _pipe(up_r, writer))
    except Exception:
        writer.close()


async def serve(port: int = 0, seen: list | None = None):
    """Starts the server; returns (server, port). Every requested (host, port) is appended to seen."""
    seen = seen if seen is not None else []
    server = await asyncio.start_server(lambda r, w: _handle(r, w, seen), "127.0.0.1", port)
    return server, server.sockets[0].getsockname()[1]


if __name__ == "__main__":  # python tests/socks5.py 40000  -> stands in for WARP's local proxy
    import sys

    async def main():
        server, port = await serve(int(sys.argv[1]) if len(sys.argv) > 1 else 0)
        print(f"SOCKS5 test server on 127.0.0.1:{port}", flush=True)
        async with server:
            await server.serve_forever()
    asyncio.run(main())
