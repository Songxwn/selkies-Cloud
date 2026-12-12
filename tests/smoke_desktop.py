"""Tiny desktop used by the GitHub Actions smoke test.

Modes:
  server  - HTTP index + WebSocket echo on :8080, under any path prefix
  client  - connect through the Selkies Cloud web gateway and verify echo
"""

import asyncio
import os
import sys

from aiohttp import ClientSession, TCPConnector, WSMsgType, web


async def handler(request):
    if request.headers.get("Upgrade", "").lower() == "websocket":
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for message in ws:
            if message.type == WSMsgType.TEXT:
                await ws.send_str("echo:" + message.data)
        return ws
    return web.Response(
        text="<html><body>smoke-desktop</body></html>",
        content_type="text/html",
    )


async def run_server():
    app = web.Application()
    app.router.add_get("/{tail:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", 8080)
    await site.start()
    await asyncio.Event().wait()


async def run_client():
    port = int(os.environ["PORT"])
    cookie = os.environ["COOKIE"]
    # The gateway path looks like /d/<instance-id>/; Selkies serves its
    # WebSocket under the same prefix (the test gives it "/ws").
    path = os.environ.get("WS_PATH", "/ws")
    cookie_name = f"sc_d_{os.environ['INSTANCE']}" if os.environ.get("INSTANCE") else "sc_desktop"
    connector = TCPConnector(ssl=False)
    async with ClientSession(connector=connector) as session:
        async with session.ws_connect(
            f"https://127.0.0.1:{port}{path}",
            headers={"Cookie": f"{cookie_name}={cookie}"},
        ) as ws:
            await ws.send_str("hello")
            message = await ws.receive(timeout=10)
            if message.type != WSMsgType.TEXT or message.data != "echo:hello":
                raise SystemExit(f"unexpected websocket reply: {message!r}")
    print("websocket gateway smoke test passed")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "server":
        asyncio.run(run_server())
    else:
        asyncio.run(run_client())