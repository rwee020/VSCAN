from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..auth import get_current_user
from ..services import device_service


router = APIRouter()


class DeviceCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)

    @field_validator("name", mode="before")
    @classmethod
    def normalize_name(cls, value: Any) -> Any:
        if isinstance(value, str):
            value = value.strip()
            if not value:
                raise ValueError("Device name must not be blank")
        return value


class DeviceCreateResponse(BaseModel):
    oid: int
    cid: int
    name: str


@router.post(
    "/api/devices",
    status_code=201,
    response_model=DeviceCreateResponse,
)
def create_device(
    request: DeviceCreateRequest,
    member: dict[str, Any] = Depends(get_current_user),
) -> DeviceCreateResponse:
    try:
        device = device_service.create_device(
            member_oid=member["id"],
            personal_cid=member["personal_cid"],
            name=request.name,
        )
    except device_service.DeviceMemberNotFoundError as error:
        raise HTTPException(
            status_code=401,
            detail="Member no longer exists",
            headers={"WWW-Authenticate": "Bearer"},
        ) from error
    except device_service.DeviceNameValidationError as error:
        raise HTTPException(
            status_code=422,
            detail="Device name must contain 1 to 100 characters",
        ) from error
    except device_service.DeviceParentClassError as error:
        raise HTTPException(
            status_code=503,
            detail="Member Device class is missing or ambiguous",
        ) from error
    except device_service.DeviceClassCreationError as error:
        raise HTTPException(status_code=503, detail="Class creation failed") from error
    except device_service.DeviceCreationError as error:
        raise HTTPException(status_code=503, detail="Device creation failed") from error
    except device_service.DeviceAlreadyExistsError as error:
        raise HTTPException(
            status_code=409,
            detail="A device with this name already exists",
        ) from error
    except device_service.DeviceClassAlreadyAssociatedError as error:
        raise HTTPException(
            status_code=409,
            detail="Device class is already associated with an object",
        ) from error
    except device_service.DeviceDatabaseError as error:
        raise HTTPException(status_code=503, detail="Device database operation failed") from error

    return DeviceCreateResponse(**device)
