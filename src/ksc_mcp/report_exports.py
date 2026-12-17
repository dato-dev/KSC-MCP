import re
from dataclasses import dataclass
from secrets import token_hex
from time import monotonic

EXPORT_TTL_SECONDS = 600
EXPORT_PATH = "/exports"
EXPORT_ROUTE = f"{EXPORT_PATH}/{{token}}"
XLSX_MIME_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
MAX_EXPORTS = 32
MAX_EXPORT_BYTES = 32 * 1024 * 1024
EXPORT_TOKEN_BYTES = 32
EXPORT_PATH_PATTERN = re.compile(rf"{EXPORT_PATH}/[0-9a-f]{{{EXPORT_TOKEN_BYTES * 2}}}")


@dataclass(frozen=True, slots=True)
class ExportFile:
    filename: str
    content: bytes
    expires_at: float


class ReportExports:
    def __init__(self) -> None:
        self.files: dict[str, ExportFile] = {}

    def discard_expired(self, now: float) -> None:
        expired = [token for token, file in self.files.items() if file.expires_at <= now]
        for token in expired:
            del self.files[token]

    def save(self, filename: str, content: bytes) -> str:
        now = monotonic()
        self.discard_expired(now)
        if len(content) > MAX_EXPORT_BYTES:
            raise ValueError("The Excel report exceeds the download size limit")
        used = sum(len(file.content) for file in self.files.values())
        if len(self.files) >= MAX_EXPORTS or used + len(content) > MAX_EXPORT_BYTES:
            raise ValueError(
                "Excel download storage is full. Retry after an existing link expires."
            )
        token = token_hex(EXPORT_TOKEN_BYTES)
        self.files[token] = ExportFile(filename, content, now + EXPORT_TTL_SECONDS)
        return token

    def get(self, token: str) -> ExportFile | None:
        self.discard_expired(monotonic())
        return self.files.get(token)
