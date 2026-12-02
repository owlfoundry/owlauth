"""One error type for failed Runtime operations."""


class OwlAuthError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        status: int | None = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.request_id = request_id
        self.retryable = (
            code in {"timeout", "network_error"}
            or status in {408, 429}
            or (status is not None and 500 <= status <= 599)
        )
