from datetime import UTC
from typing import Annotated

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator


class UtcPeriod(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start_time: Annotated[AwareDatetime, Field(description="Inclusive start time in UTC")]
    end_time: Annotated[AwareDatetime, Field(description="Exclusive end time in UTC")]

    @model_validator(mode="after")
    def validate_period(self) -> UtcPeriod:
        self.start_time = self.start_time.astimezone(UTC)
        self.end_time = self.end_time.astimezone(UTC)
        if self.start_time.microsecond or self.end_time.microsecond:
            raise ValueError("The period must use whole seconds supported by KSC")
        if self.start_time >= self.end_time:
            raise ValueError("start_time must precede end_time")
        return self

    def period_filters(self, field: str) -> list[str]:
        start = self.start_time.isoformat(sep=" ", timespec="seconds").removesuffix("+00:00")
        end = self.end_time.isoformat(sep=" ", timespec="seconds").removesuffix("+00:00")
        return [
            f'(|({field}=T"{start}")({field}>T"{start}"))',
            f'({field}<T"{end}")',
        ]
