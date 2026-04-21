from datetime import datetime
from app.infrastructure.cache.redis_client import redis_client

class RateLimiter:
    @staticmethod
    def hit(key: str, limit: int, ttl_seconds: int = 60) -> bool:
        pipe = redis_client.pipeline()
        pipe.incr(key)
        pipe.expire(key, ttl_seconds)
        count, _ = pipe.execute()
        return int(count) <= limit