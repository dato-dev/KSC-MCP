import ssl
from base64 import b64encode
from pathlib import Path
from typing import Literal, Self

from pydantic import AnyHttpUrl, BaseModel, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def base64_utf8(value: str) -> str:
    return b64encode(value.encode()).decode("ascii")


class KscScope(BaseModel):
    server_url: str
    virtual_server: str | None


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_ignore_empty=True, hide_input_in_errors=True
    )

    ksc_software_products: dict[str, list[str]] = {}

    @field_validator("ksc_software_products")
    @classmethod
    def validate_products(cls, products: dict[str, list[str]]) -> dict[str, list[str]]:
        for key, aliases in products.items():
            if not aliases or any(not any(c.isalnum() for c in name) for name in [key, *aliases]):
                raise ValueError("Each product needs a valid key and at least one search term")
        return products

    ksc_url: AnyHttpUrl
    ksc_username: str | None = None
    ksc_password: SecretStr | None = None
    ksc_token: SecretStr | None = None
    ksc_internal: bool = True
    ksc_domain: str | None = None
    ksc_virtual_server: str | None = None
    ksc_ca_file: Path | None = None
    ksc_verify_tls: bool = True
    ksc_timeout_seconds: float = Field(default=20, gt=0, le=120)
    mcp_bearer_token: SecretStr
    mcp_allowed_hosts: list[str] = [
        "localhost",
        "localhost:*",
        "127.0.0.1",
        "127.0.0.1:*",
        "[::1]",
        "[::1]:*",
    ]
    mcp_allowed_origins: list[str] = []
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    @model_validator(mode="after")
    def validate_connection(self) -> Self:
        url = self.ksc_url
        if (
            url.scheme != "https"
            or url.username
            or url.password
            or url.query is not None
            or url.fragment is not None
            or url.path not in ("", "/")
        ):
            raise ValueError(
                "KSC_URL must be an HTTPS origin such as https://ksc.example.org:13299"
            )
        if self.ksc_token is None:
            if not self.ksc_username or not self.ksc_password:
                raise ValueError("Configure KSC_TOKEN or both KSC_USERNAME and KSC_PASSWORD")
        elif self.ksc_username or self.ksc_password:
            raise ValueError("Choose either KSC_TOKEN or username/password authentication")
        if self.ksc_domain and (self.ksc_internal or self.ksc_token):
            raise ValueError("KSC_DOMAIN requires username/password and KSC_INTERNAL=false")
        token = self.mcp_bearer_token.get_secret_value()
        if len(token) < 32 or not token.isascii() or not token.isalnum():
            raise ValueError("MCP_BEARER_TOKEN must contain at least 32 ASCII letters or digits")
        return self

    def login_headers(self) -> dict[str, str]:
        if self.ksc_token is not None:
            authorization = f"KSCT {self.ksc_token.get_secret_value()}"
        else:
            assert self.ksc_username and self.ksc_password
            user = base64_utf8(self.ksc_username)
            password = base64_utf8(self.ksc_password.get_secret_value())
            authorization = f'KSCBasic user="{user}", pass="{password}"'
            if self.ksc_domain:
                authorization += f', domain="{base64_utf8(self.ksc_domain)}"'
            authorization += f', internal="{int(self.ksc_internal)}"'
        headers = {"Authorization": authorization}
        if self.ksc_virtual_server:
            headers["X-KSC-VServer"] = base64_utf8(self.ksc_virtual_server)
        return headers

    def tls_context(self) -> ssl.SSLContext:
        context = ssl.create_default_context()
        if not self.ksc_verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        elif self.ksc_ca_file:
            context.load_verify_locations(cafile=str(self.ksc_ca_file))
        return context
