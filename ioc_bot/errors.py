class RateLimitError(Exception):
    """Raised when an API rejects a request because the rate limit was hit (HTTP 429)."""
    