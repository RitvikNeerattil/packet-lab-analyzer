from ipaddress import IPv6Address, IPv6Network, ip_address

from fastapi import HTTPException, Request
from redis import Redis
from rq import Queue
from rq.serializers import JSONSerializer
from sqlalchemy import Engine

from .schema import analyses
from .settings import Settings

RATE_SCRIPT = """
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], 60) end
if n > tonumber(ARGV[1]) then return redis.call('TTL', KEYS[1]) end
return -1
"""


def client_ip(request: Request, settings: Settings) -> str:
    peer = request.client.host if request.client else "unknown"
    try:
        address = ip_address(peer)
    except ValueError:
        return peer
    if settings.trusted_proxy and address in settings.trusted_proxy:
        try:
            forwarded = request.headers.getlist("x-forwarded-for")
            if forwarded:
                address = ip_address(forwarded[-1].rsplit(",", 1)[-1].strip())
        except ValueError:
            pass
    if isinstance(address, IPv6Address):
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(IPv6Network((address, 64), strict=False))
    return str(address)


class Admission:
    def __init__(self, settings: Settings, engine: Engine):
        self.settings = settings
        self.engine = engine
        self.redis = Redis.from_url(
            settings.redis_url.get_secret_value(), socket_connect_timeout=2, socket_timeout=2
        )
        self.queue = Queue(
            "parse",
            default_timeout=settings.parse_budget + 30,
            connection=self.redis,
            serializer=JSONSerializer,
        )

    def check(self, ip: str) -> None:
        retry = self.redis.eval(RATE_SCRIPT, 1, "uploads:" + ip, self.settings.rate_limit_uploads)
        if isinstance(retry, int) and retry >= 0:
            raise HTTPException(429, headers={"Retry-After": str(max(1, retry))})
        self.capacity()

    def capacity(self) -> None:
        if self.queue.count >= self.settings.max_queue_depth:
            raise HTTPException(503)

    def enqueue(self, id: str) -> None:
        self.queue.enqueue(
            "packetlab_backend.worker.parse",
            id,
            description="Parse capture",
            result_ttl=0,
            failure_ttl=300,
        )

    def submit(self, row: dict[str, object]) -> None:
        # Serialize the final capacity check and enqueue across API replicas.
        committed = False
        try:
            with self.redis.lock("parse:admission", timeout=30, blocking_timeout=3):
                self.capacity()
                with self.engine.begin() as conn:
                    conn.execute(analyses.insert().values(**row))
                committed = True
                self.enqueue(str(row["id"]))
        except Exception:
            # After commit the janitor owns recovery, including ambiguous Redis writes.
            if not committed:
                raise
