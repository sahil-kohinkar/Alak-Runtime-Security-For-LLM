import redis.asyncio as redis

from app.config import settings


class AsyncRedisClient:
    _instance: "AsyncRedisClient | None" = None

    def __init__(self):
        self.client: redis.Redis | None = None

    @classmethod
    async def get_instance(cls) -> "AsyncRedisClient":
        if cls._instance is None:
            cls._instance = cls()
            await cls._instance.connect()
        return cls._instance

    @classmethod
    def reset_instance(cls):
        cls._instance = None

    async def connect(self):
        if self.client is None:
            try:
                self.client = redis.from_url(
                    settings.redis_url, decode_responses=True, socket_connect_timeout=2
                )
                await self.client.ping()
            except Exception:
                self.client = None

    async def close(self):
        if self.client:
            try:
                await self.client.close()
            except Exception:
                pass
            self.client = None
            AsyncRedisClient._instance = None

    async def ping(self) -> bool:
        try:
            if self.client:
                return await self.client.ping()
        except Exception:
            return False
        return False


async def get_redis() -> redis.Redis | None:
    try:
        client = await AsyncRedisClient.get_instance()
        return client.client
    except Exception:
        return None
