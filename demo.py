"""Local synthetic telemetry only. Never connects to a broker or response service."""
import asyncio
import os
import random
import time
import webbrowser
from datetime import datetime, timezone
from threading import Thread
from uuid import uuid4

from detection import Process

HOSTS = ["edge-web-01", "prod-api-02", "data-node-04", "dev-linux-07", "auth-srv-02",
         "ops-build-03", "core-db-01", "gateway-02", "worker-08", "cache-03", "staging-04", "files-01"]
SIGNALS = [("bash", "nginx"), ("curl", "apache2"), ("ifconfig", "bash"),
           ("crontab", "sh"), ("unshadow", "bash"), ("wget", "nginx")]
NORMAL = [("python3", "systemd"), ("git", "bash"), ("ls", "sh"), ("node", "systemd")]


def sample(epoch, pair):
    image, parent = pair
    return Process(endpoint=random.choice(HOSTS), timestamp=datetime.fromtimestamp(epoch, timezone.utc),
                   Image="/usr/bin/" + image, ParentName=parent, ProcessId=random.randrange(200, 30000),
                   UserId=33 if parent in ("nginx", "apache2") else 1000, event_id=uuid4())


def populate(ledger):
    now = int(time.time())
    for i in range(60):
        volume = random.randint(12, 42) + (55 if i in (9, 10, 26, 38, 39, 53) else 0)
        received = now - (59 - i) * 60
        for _ in range(volume):
            ledger.record(sample(received, random.choice(NORMAL)), received)
        if i % 3 == 0 or i > 54:
            pair = SIGNALS[59 - i] if i > 54 else random.choice(SIGNALS)
            ledger.record(sample(received, pair), received)


async def stream(ledger):
    while True:
        await asyncio.sleep(2)
        ledger.record(sample(time.time(), random.choice(SIGNALS if random.random() < 0.06 else NORMAL)))


def launch():
    import socket
    import uvicorn
    os.environ["EDR_DEMO"] = "1"
    with socket.socket() as listener:
        try:
            listener.bind(("127.0.0.1", 8765))
        except OSError:
            listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        url = f"http://127.0.0.1:{port}/"
        server = uvicorn.Server(uvicorn.Config("app:app", host="127.0.0.1", port=port))

        def open_when_ready():
            while not server.started:
                time.sleep(0.1)
            print(f"Open {url} and keep this window open while using the demo.", flush=True)
            if not os.getenv("EDR_NO_BROWSER"):
                webbrowser.open(url)

        Thread(target=open_when_ready, daemon=True).start()
        server.run(sockets=[listener])


if __name__ == "__main__":
    launch()
