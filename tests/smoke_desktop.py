"""Tiny desktop used by the GitHub Actions smoke test.

Modes:
  server  - HTTP index + WebSocket echo on :8080 (inside the test container)
  client  - connect through the Selkies Cloud desktop proxy and verify echo
"""

import asyncio
import os
import sys

from aiohttp import ClientSession, TCPConnector, WSMsgType, web


async def index(_request):
    return web.Response(
        text="<html><body>smoke-desktop</body></html>",
        content_type="text/html",
    )


async def ws_handler(request):
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    async for message in ws:
        if message.type == WSMsgType.TEXT:
            await ws.send_str("echo:" + message.data)
    return ws


async def run_server():
    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/ws", ws_handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", 8080)
    await site.start()
    await asyncio.Event().wait()


async def run_client():
    port = int(os.environ["PORT"])
    cookie = os.environ["COOKIE"]
    connector = TCPConnector(ssl=False)
    async with ClientSession(connector=connector) as session:
        async with session.ws_connect(
            f"https://127.0.0.1:{port}/ws",
            headers={"Cookie": f"sc_desktop={cookie}"},
        ) as ws:
            await ws.send_str("hello")
            message = await ws.receive(timeout=10)
            if message.type != WSMsgType.TEXT or message.data != "echo:hello":
                raise SystemExit(f"unexpected websocket reply: {message!r}")
    print("websocket proxy smoke test passed")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "server":
        asyncio.run(run_server())
    else:
        asyncio.run(run_client())