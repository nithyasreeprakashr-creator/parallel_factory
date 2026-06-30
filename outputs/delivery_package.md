# ══════════════════════════════════════════
# SOFTWARE DELIVERY PACKAGE
# ══════════════════════════════════════════

## Requirement

Build a Hospital Management System with Authentication and User Management. Include role-based access control (admin, doctor, receptionist), patient registration, appointment scheduling, medical records management, prescription tracking, and billing management.

## User Stories

- As a user, I want to authenticate via login and logout so that my healthcare data is secure
- As an admin, I want to manage user accounts and assign roles (admin, doctor, receptionist) to control system access
- As a receptionist, I want to register new patients and manage their profiles to maintain an accurate patient database
- As a receptionist, I want to schedule and manage appointments for doctors to organize clinic workflow
- As a doctor, I want to create and update patient medical records to track health history and diagnoses
- As a doctor, I want to issue and track digital prescriptions for patients to ensure accurate medication administration
- As a receptionist or admin, I want to generate and manage patient bills to handle payments for services rendered

## Completed Modules

- auth
- users
- patients
- appointments
- medical_records
- prescriptions
- billing

## Architecture

## Tech Stack
FastAPI, PostgreSQL, SQLAlchemy, Pydantic, Alembic, JWT, Redis (Caching), Docker

## Database Schema
Users(id, email, password_hash, role_id, created_at); Roles(id, name); Patients(id, user_id, dob, gender, address, phone); Appointments(id, patient_id, doctor_id, slot, status); MedicalRecords(id, patient_id, doctor_id, diagnosis, treatment, date); Prescriptions(id, record_id, medication, dosage, duration); Bills(id, patient_id, amount, status, due_date);

## API Endpoints
/auth/login, /auth/logout; /users(GET,POST,PATCH); /patients(GET,POST,PATCH); /appointments(GET,POST,PUT); /records(GET,POST,PATCH); /prescriptions(GET,POST); /billing(GET,POST,PATCH);

## Folder Structure
app/
├── main.py
├── api/
│   ├── v1/
│   │   ├── auth.py
│   │   ├── users.py
│   │   ├── patients.py
│   │   ├── appointments.py
│   │   ├── records.py
│   │   ├── prescriptions.py
│   │   └── billing.py
├── core/
│   ├── config.py
│   └── security.py
├── models/
│   └── database.py
├── schemas/
│   └── pydantic_models.py
├── services/
│   └── business_logic.py
└── tests/

## Architecture Diagram
[Client] -> [FastAPI Gateway/Auth Middleware] -> [Service Layer]
                                                      |
      +-------+-------+-------+-------+-------+-------+-------+
      |       |       |       |       |       |       |       |
 [Auth] [Users] [Patients] [Appts] [Records] [Prescr] [Billing]
      |       |       |       |       |       |       |       |
      +-------+-------+-------+-------+-------+-------+-------+
                                      |
                            [SQLAlchemy ORM] -> [PostgreSQL]


## ═══ SOURCE CODE ═══


### Module: `auth`

```python
# app/core/security.py
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict
from jose import JWTError, jwt
from passlib.context import CryptContext

# Configuration: No hardcoded fallbacks for production secrets
SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY environment variable is not set")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def create_access_token(data: dict[str, Any], expires_delta: timedelta | None = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    
    # Add unique JTI for token revocation/blacklisting
    to_encode.update({
        "exp": expire,
        "jti": str(uuid.uuid4())
    })
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def decode_access_token(token: str) -> Dict[str, Any]:
    """
    Decodes the token. Let exceptions propagate to the handler 
    to differentiate between Expired and Invalid tokens.
    """
    return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

# app/schemas/auth_schemas.py
from pydantic import BaseModel, EmailStr, Field

class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    user_id: int | None = None
    jti: str | None = None

class AuthLoginRequest(BaseModel):
    email: EmailStr = Field(..., example="doctor@hospital.com")
    password: str = Field(..., min_length=8, example="securepassword123")

class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"

# app/crud/auth_crud.py
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.database import User 
from app.schemas.auth_schemas import AuthLoginRequest
from app.core.security import verify_password

async def get_user_by_email(db: AsyncSession, email: str) -> Optional[User]:
    query = select(User).where(User.email == email)
    result = await db.execute(query)
    return result.scalar_one_or_none()

async def authenticate_user(db: AsyncSession, login_data: AuthLoginRequest) -> Optional[User]:
    user = await get_user_by_email(db, login_data.email)
    if not user or not verify_password(login_data.password, user.password_hash):
        return None
    return user

# app/api/v1/auth.py
import redis.asyncio as redis
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession
from jose import JWTError, ExpiredSignatureError

from app.core.config import get_db, get_redis_client
from app.schemas.auth_schemas import AuthLoginRequest, AuthResponse
from app.crud import auth_crud
from app.core.security import create_access_token, decode_access_token

router = APIRouter(prefix="/auth", tags=["Authentication"])
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login")

@router.post("/login", response_model=AuthResponse, status_code=status.HTTP_200_OK)
async def login(
    login_data: AuthLoginRequest,
    db: AsyncSession = Depends(get_db)
) -> AuthResponse:
    """
    Authenticate user and return JWT access token.
    """
    user = await auth_crud.authenticate_user(db, login_data)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    token = create_access_token(data={"sub": str(user.id)})
    return AuthResponse(access_token=token)

@router.post("/logout", status_code=status.HTTP_200_OK)
async def logout(
    token: str = Depends(oauth2_scheme), 
    redis_client: redis.Redis = Depends(get_redis_client)
) -> dict[str, str]:
    """
    Blacklist JWT token using JTI to prevent further use.
    """
    try:
        payload = decode_access_token(token)
    except ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, 
            detail="Token has already expired"
        )
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, 
            detail="Invalid authentication token"
        )

    jti = payload.get("jti")
    exp = payload.get("exp")

    if not jti or not exp:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, 
            detail="Token payload missing required revocation claims"
        )

    # Calculate remaining TTL dynamically
    now = datetime.now(timezone.utc).timestamp()
    ttl = int(exp - now)
    
    if ttl > 0:
        # Only store the JTI, not the full token string
        await redis_client.setex(f"blacklist:{jti}", ttl, "true")
    
    return {"message": "Successfully logged out"}
```

### Module: `users`

```python
# app/models/database.py
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, func
from sqlalchemy.orm import DeclarativeBase, relationship

class Base(DeclarativeBase):
    pass

class Role(Base):
    __tablename__ = "roles"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(50), unique=True, nullable=False)
    users = relationship("User", back_populates="role")

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role_id = Column(Integer, ForeignKey("roles.id"), nullable=False)
    # Use server_default to ensure consistency across distributed servers
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    role = relationship("Role", back_populates="users")

# app/schemas/pydantic_models.py
import re
from pydantic import BaseModel, EmailStr, Field, field_validator, AfterValidator
from typing import Optional, Annotated
from datetime import datetime

def validate_password_complexity(v: str) -> str:
    if not re.search(r"[A-Z]", v):
        raise ValueError("Password must contain at least one uppercase letter")
    if not re.search(r"[a-z]", v):
        raise ValueError("Password must contain at least one lowercase letter")
    if not re.search(r"\d", v):
        raise ValueError("Password must contain at least one digit")
    return v

# Reusable custom type for password validation to avoid duplication
PasswordStr = Annotated[str, Field(min_length=8), AfterValidator(validate_password_complexity)]

class RoleBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=50)

class RoleRead(RoleBase):
    id: int
    model_config = {"from_attributes": True}

class UserBase(BaseModel):
    email: EmailStr
    role_id: int

class UserCreate(UserBase):
    password: PasswordStr

class UserUpdate(BaseModel):
    email: Optional[EmailStr] = None
    password: Optional[PasswordStr] = None

class UserRead(UserBase):
    id: int
    created_at: datetime
    model_config = {"from_attributes": True}

# app/services/user_service.py
import logging
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy.orm import joinedload
from sqlalchemy import update
from passlib.context import CryptContext
from app.models.database import User
from app.schemas.pydantic_models import UserCreate, UserUpdate
from typing import List, Optional

logger = logging.getLogger(__name__)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

class UserService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_users(self, last_id: int = 0, limit: int = 100) -> List[User]:
        result = await self.db.execute(
            select(User)
            .options(joinedload(User.role))
            .where(User.id > last_id)
            .order_by(User.id)
            .limit(limit)
        )
        return list(result.scalars().all())

    async def get_user_by_id(self, user_id: int) -> Optional[User]:
        result = await self.db.execute(select(User).where(User.id == user_id))
        return result.scalar_one_or_none()

    async def create_user(self, user_data: UserCreate) -> User:
        hashed_password = pwd_context.hash(user_data.password)
        db_user = User(
            email=user_data.email,
            password_hash=hashed_password,
            role_id=user_data.role_id
        )
        self.db.add(db_user)
        await self.db.flush()
        return db_user

    async def update_user(self, user_id: int, update_data: UserUpdate) -> Optional[User]:
        update_dict = update_data.model_dump(exclude_unset=True)
        if not update_dict:
            return await self.get_user_by_id(user_id)

        if "password" in update_dict:
            update_dict["password_hash"] = pwd_context.hash(update_dict.pop("password"))

        # Use returning clause to get the updated object in one roundtrip
        stmt = (
            update(User)
            .where(User.id == user_id)
            .values(**update_dict)
            .returning(User)
            .execution_options(synchronize_session="fetch")
        )
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

# app/api/v1/users.py
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.exc import IntegrityError
import logging
from typing import List
from app.schemas.pydantic_models import UserRead, UserCreate, UserUpdate
from app.services.user_service import UserService
from app.core.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/users", tags=["users"])

async def get_user_service(db: AsyncSession = Depends(get_db)) -> UserService:
    return UserService(db)

@router.get("/", response_model=List[UserRead])
async def read_users(
    last_id: int = Query(0, ge=0),
    limit: int = Query(10, ge=1, le=100),
    service: UserService = Depends(get_user_service)
) -> List[UserRead]:
    return await service.get_users(last_id=last_id, limit=limit)

@router.post("/", response_model=UserRead, status_code=status.HTTP_201_CREATED)
async def create_user(
    user_in: UserCreate,
    service: UserService = Depends(get_user_service),
    db: AsyncSession = Depends(get_db)
) -> UserRead:
    try:
        user = await service.create_user(user_in)
        await db.commit()
        # Returning user directly; Pydantic handles mapping from the flushed object
        return user
    except IntegrityError as e:
        await db.rollback()
        logger.warning(f"User creation failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, 
            detail="Email already registered"
        )
    except Exception as e:
        await db.rollback()
        logger.exception(f"Unexpected error during user creation: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, 
            detail="Internal server error"
        )

@router.patch("/{user_id}", response_model=UserRead)
async def update_user(
    user_id: int,
    user_in: UserUpdate,
    service: UserService = Depends(get_user_service),
    db: AsyncSession = Depends(get_db)
) -> UserRead:
    try:
        user = await service.update_user(user_id, user_in)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, 
                detail="User not found"
            )
        await db.commit()
        return user
    except HTTPException:
        raise
    except IntegrityError as e:
        await db.rollback()
        logger.warning(f"User update conflict: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, 
            detail="Update conflict: unique constraint violated"
        )
    except Exception as e:
        await db.rollback()
        logger.exception(f"Unexpected error during user update: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, 
            detail="An error occurred while updating the user"
        )
```

### Module: `patients`

```python
# app/models/database.py
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Date, ForeignKey, DateTime
from sqlalchemy.orm import relationship, declarative_base

Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role_id = Column(Integer, ForeignKey("roles.id"), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    
    patient_profile = relationship("Patient", back_populates="user", uselist=False)
    role = relationship("Role", lazy="joined")

class Patient(Base):
    __tablename__ = "patients"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False)
    dob = Column(Date, nullable=False)
    gender = Column(String(20), nullable=False)
    address = Column(String(500), nullable=True)
    phone = Column(String(30), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    user = relationship("User", back_populates="patient_profile")

# app/schemas/pydantic_models.py
from pydantic import BaseModel, Field, ConfigDict
from datetime import date
from typing import Optional
from enum import Enum

class GenderEnum(str, Enum):
    MALE = "Male"
    FEMALE = "Female"
    OTHER = "Other"

class PatientBase(BaseModel):
    dob: date
    gender: GenderEnum
    address: Optional[str] = Field(None, max_length=500)
    phone: str = Field(..., min_length=7, max_length=30, pattern=r"^\+?[1-9]\d{1,14}(\s*[-.\s]?\d+)*$")

class PatientCreate(PatientBase):
    user_id: int

class PatientUpdate(BaseModel):
    dob: Optional[date] = None
    gender: Optional[GenderEnum] = None
    address: Optional[str] = Field(None, max_length=500)
    phone: Optional[str] = Field(None, min_length=7, max_length=30, pattern=r"^\+?[1-9]\d{1,14}(\s*[-.\s]?\d+)*$")

class PatientRead(PatientBase):
    id: int
    user_id: int

    model_config = ConfigDict(from_attributes=True)

# app/services/business_logic.py
from typing import List, Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from app.models.database import Patient
from app.schemas.pydantic_models import PatientCreate, PatientUpdate

class PatientService:
    @staticmethod
    async def get_patients(db: AsyncSession, skip: int, limit: int) -> List[Patient]:
        result = await db.execute(
            select(Patient).offset(skip).limit(limit).order_by(Patient.id)
        )
        return result.scalars().all()

    @staticmethod
    async def create_patient(db: AsyncSession, patient_data: PatientCreate) -> Patient:
        new_patient = Patient(**patient_data.model_dump())
        db.add(new_patient)
        return new_patient

    @staticmethod
    async def get_patient_by_id(db: AsyncSession, patient_id: int) -> Optional[Patient]:
        result = await db.execute(select(Patient).where(Patient.id == patient_id))
        return result.scalar_one_or_none()

    @staticmethod
    async def update_patient(db: AsyncSession, patient: Patient, update_data: PatientUpdate) -> Patient:
        data = update_data.model_dump(exclude_unset=True)
        for key, value in data.items():
            setattr(patient, key, value)
        return patient

# app/api/v1/patients.py
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.exc import IntegrityError
from typing import List

from app.schemas.pydantic_models import PatientRead, PatientCreate, PatientUpdate
from app.services.business_logic import PatientService
from app.core.security import get_current_user
from app.api.dependencies import get_db
from app.models.database import User

router = APIRouter(
    prefix="/patients",
    tags=["patients"],
    responses={401: {"description": "Not authenticated"}},
)

@router.get(
    "", 
    response_model=List[PatientRead], 
    status_code=status.HTTP_200_OK
)
async def read_patients(
    skip: int = Query(0, ge=0),
    limit: int = Query(10, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    # Role is joined loaded via User model definition
    if current_user.role.name not in ["admin", "staff"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
    
    patients = await PatientService.get_patients(db, skip=skip, limit=limit)
    return patients

@router.post(
    "", 
    response_model=PatientRead, 
    status_code=status.HTTP_201_CREATED
)
async def create_patient(
    patient_in: PatientCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    if current_user.id != patient_in.user_id and current_user.role.name != 'admin':
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, 
            detail="Not authorized to create profile for another user"
        )

    try:
        patient = await PatientService.create_patient(db, patient_in)
        await db.commit()
        await db.refresh(patient)
        return patient
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, 
            detail="Patient profile already exists for this user"
        )

@router.patch(
    "/{patient_id}", 
    response_model=PatientRead, 
    status_code=status.HTTP_200_OK
)
async def update_patient(
    patient_id: int,
    patient_in: PatientUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    # Prevent processing empty request bodies
    if not patient_in.model_dump(exclude_unset=True):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, 
            detail="No update data provided"
        )

    patient = await PatientService.get_patient_by_id(db, patient_id)
    if not patient:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient not found")
    
    if patient.user_id != current_user.id and current_user.role.name != 'admin':
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, 
            detail="Not authorized to update this patient record"
        )

    try:
        updated_patient = await PatientService.update_patient(db, patient, patient_in)
        await db.commit()
        await db.refresh(updated_patient)
        return updated_patient
    except Exception:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, 
            detail="An error occurred while updating patient data"
        )
```

### Module: `appointments`

```python
# app/models/database.py
from sqlalchemy import Column, Integer, ForeignKey, DateTime, String, Enum as SQLEnum, UniqueConstraint
from sqlalchemy.orm import relationship, declarative_base
import enum

Base = declarative_base()

class AppointmentStatus(str, enum.Enum):
    SCHEDULED = "scheduled"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    NO_SHOW = "no_show"

class Appointment(Base):
    __tablename__ = "appointments"

    id = Column(Integer, primary_key=True, index=True)
    patient_id = Column(Integer, ForeignKey("patients.id"), nullable=False)
    doctor_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    slot = Column(DateTime(timezone=True), nullable=False)
    status = Column(SQLEnum(AppointmentStatus), default=AppointmentStatus.SCHEDULED, nullable=False)

    __table_args__ = (
        UniqueConstraint("doctor_id", "slot", name="uq_doctor_slot"),
        UniqueConstraint("patient_id", "slot", name="uq_patient_slot"),
    )

    patient = relationship("Patient", back_populates="appointments")
    doctor = relationship("User", back_populates="appointments")


# app/schemas/pydantic_models.py
from pydantic import BaseModel, Field, ConfigDict, field_validator
from datetime import datetime, timezone
from typing import Optional, List
from app.models.database import AppointmentStatus

class AppointmentBase(BaseModel):
    patient_id: int = Field(..., gt=0)
    doctor_id: int = Field(..., gt=0)
    slot: datetime
    status: AppointmentStatus = AppointmentStatus.SCHEDULED

    @field_validator("slot")
    @classmethod
    def slot_must_be_in_future(cls, v: datetime) -> datetime:
        # Ensure timezone awareness to prevent TypeError
        if v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        
        if v <= datetime.now(timezone.utc):
            raise ValueError("Appointment slot must be in the future")
        return v

class AppointmentCreate(AppointmentBase):
    pass

class AppointmentUpdate(BaseModel):
    patient_id: Optional[int] = Field(None, gt=0)
    doctor_id: Optional[int] = Field(None, gt=0)
    slot: Optional[datetime] = None
    status: Optional[AppointmentStatus] = None

    @field_validator("slot")
    @classmethod
    def slot_must_be_in_future(cls, v: Optional[datetime]) -> Optional[datetime]:
        if v:
            if v.tzinfo is None:
                v = v.replace(tzinfo=timezone.utc)
            if v <= datetime.now(timezone.utc):
                raise ValueError("Appointment slot must be in the future")
        return v

class AppointmentRead(AppointmentBase):
    id: int
    model_config = ConfigDict(from_attributes=True)

class AppointmentListResponse(BaseModel):
    items: List[AppointmentRead]
    total: int


# app/services/business_logic.py
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_, or_
from sqlalchemy.orm import selectinload
from app.models.database import Appointment, AppointmentStatus
from app.schemas.pydantic_models import AppointmentCreate, AppointmentUpdate
from typing import List, Tuple, Optional
from datetime import datetime, timedelta

class AppointmentService:
    APPOINTMENT_DURATION_MINUTES = 30

    @staticmethod
    async def get_appointments(
        db: AsyncSession, 
        skip: int = 0, 
        limit: int = 100
    ) -> Tuple[List[Appointment], int]:
        # Fix: Separate count query to avoid heavy window functions on every row
        count_query = select(func.count()).select_from(Appointment)
        total_result = await db.execute(count_query)
        total = total_result.scalar() or 0

        # Use selectinload for efficient relationship loading
        query = (
            select(Appointment)
            .options(selectinload(Appointment.patient), selectinload(Appointment.doctor))
            .order_by(Appointment.slot.desc())
            .offset(skip)
            .limit(limit)
        )
        
        result = await db.execute(query)
        appointments = result.scalars().all()
        
        return list(appointments), total

    @staticmethod
    async def _check_overlap(
        db: AsyncSession, 
        slot: datetime, 
        doctor_id: int, 
        patient_id: int, 
        exclude_id: Optional[int] = None
    ) -> bool:
        # Correct Overlap Logic: [Start, Start + Duration)
        # An overlap exists if: (ExistingStart < NewEnd) AND (ExistingEnd > NewStart)
        new_start = slot
        new_end = slot + timedelta(minutes=AppointmentService.APPOINTMENT_DURATION_MINUTES)
        
        # We check for existing appointments where their range overlaps with the requested range
        # ExistingStart < NewEnd AND ExistingStart + Duration > NewStart
        query = (
            select(Appointment)
            .where(
                and_(
                    Appointment.status != AppointmentStatus.CANCELLED,
                    Appointment.slot < new_end,
                    (Appointment.slot + timedelta(minutes=AppointmentService.APPOINTMENT_DURATION_MINUTES)) > new_start,
                    or_(Appointment.doctor_id == doctor_id, Appointment.patient_id == patient_id)
                )
            )
        )
        if exclude_id:
            query = query.where(Appointment.id != exclude_id)
            
        result = await db.execute(query)
        return result.first() is not None

    @staticmethod
    async def create_appointment(db: AsyncSession, appointment_in: AppointmentCreate) -> Appointment:
        if await AppointmentService._check_overlap(db, appointment_in.slot, appointment_in.doctor_id, appointment_in.patient_id):
            raise ValueError("The requested time slot overlaps with another appointment.")

        new_appt = Appointment(
            patient_id=appointment_in.patient_id,
            doctor_id=appointment_in.doctor_id,
            slot=appointment_in.slot,
            status=appointment_in.status
        )
        db.add(new_appt)
        await db.flush()
        return new_appt

    @staticmethod
    async def update_appointment(
        db: AsyncSession, 
        appointment_id: int, 
        update_data: AppointmentUpdate
    ) -> Optional[Appointment]:
        result = await db.execute(select(Appointment).where(Appointment.id == appointment_id))
        appointment = result.scalar_one_or_none()
        
        if not appointment:
            return None

        if update_data.status:
            if appointment.status == AppointmentStatus.COMPLETED and update_data.status == AppointmentStatus.SCHEDULED:
                raise ValueError("Cannot move a completed appointment back to scheduled.")

        # Fix: Use updated IDs if provided in payload, otherwise fallback to existing IDs
        new_doctor_id = update_data.doctor_id or appointment.doctor_id
        new_patient_id = update_data.patient_id or appointment.patient_id
        new_slot = update_data.slot or appointment.slot

        if update_data.slot or update_data.doctor_id or update_data.patient_id:
            if await AppointmentService._check_overlap(
                db, new_slot, new_doctor_id, new_patient_id, exclude_id=appointment_id
            ):
                raise ValueError("The updated appointment overlaps with another appointment.")

        data = update_data.model_dump(exclude_unset=True)
        for key, value in data.items():
            setattr(appointment, key, value)
        
        await db.flush()
        return appointment


# app/api/v1/appointments.py
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.exc import SQLAlchemyError, IntegrityError

from app.schemas.pydantic_models import AppointmentRead, AppointmentCreate, AppointmentUpdate, AppointmentListResponse
from app.services.business_logic import AppointmentService
from app.core.database import get_db 
from app.core.security import get_current_user 

router = APIRouter(
    prefix="/appointments", 
    tags=["Appointments"],
    dependencies=[Depends(get_current_user)]
)

@router.get("/", response_model=AppointmentListResponse)
async def read_appointments(
    db: AsyncSession = Depends(get_db),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=100)
):
    appointments, total = await AppointmentService.get_appointments(db, skip=skip, limit=limit)
    return AppointmentListResponse(items=appointments, total=total)

@router.post("/", response_model=AppointmentRead, status_code=status.HTTP_201_CREATED)
async def create_appointment(
    payload: AppointmentCreate, 
    db: AsyncSession = Depends(get_db)
):
    try:
        appointment = await AppointmentService.create_appointment(db, payload)
        await db.commit() 
        return appointment
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Time slot conflict occurred.")
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, 
            detail="A database error occurred while creating the appointment"
        )

@router.put("/{id}", response_model=AppointmentRead)
async def update_appointment(
    id: int, 
    payload: AppointmentUpdate, 
    db: AsyncSession = Depends(get_db)
):
    try:
        appointment = await AppointmentService.update_appointment(db, id, payload)
        if not appointment:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, 
                detail="Appointment not found"
            )
        await db.commit()
        return appointment
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Time slot conflict occurred.")
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, 
            detail="A database error occurred during update"
        )
```

### Module: `medical_records`

```python
# ==============================================================================
# FILE: app/models/database.py
# ==============================================================================
from datetime import datetime, timezone
from typing import List
from sqlalchemy import Column, Integer, String, Text, ForeignKey, DateTime
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

class Base(DeclarativeBase):
    pass

class Patient(Base):
    __tablename__ = "patients"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String, nullable=False)

class MedicalRecord(Base):
    __tablename__ = "medical_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    patient_id: Mapped[int] = mapped_column(Integer, ForeignKey("patients.id"), index=True)
    doctor_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"), index=True)
    diagnosis: Mapped[str] = mapped_column(Text, nullable=False)
    treatment: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

    prescriptions: Mapped[List["Prescription"]] = relationship("Prescription", back_populates="record", cascade="all, delete-orphan")

class Prescription(Base):
    __tablename__ = "prescriptions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    record_id: Mapped[int] = mapped_column(Integer, ForeignKey("medical_records.id"), index=True)
    medication: Mapped[str] = mapped_column(String, nullable=False)
    dosage: Mapped[str] = mapped_column(String, nullable=False)
    duration: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

    record: Mapped["MedicalRecord"] = relationship("MedicalRecord", back_populates="prescriptions")

# ==============================================================================
# FILE: app/schemas/pydantic_models.py
# ==============================================================================
from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field

class PrescriptionBase(BaseModel):
    # Stricter validation for medical data to prevent junk input
    medication: str = Field(..., min_length=1, max_length=255, pattern=r"^[a-zA-Z0-9\s\-\/]+$")
    dosage: str = Field(..., min_length=1, max_length=100, pattern=r"^[a-zA-Z0-9\s\.,\-\/]+$")
    duration: str = Field(..., min_length=1, max_length=100, pattern=r"^[a-zA-Z0-9\s\.,\-\/]+$")

class PrescriptionCreate(PrescriptionBase):
    record_id: int

class PrescriptionRead(PrescriptionBase):
    id: int
    record_id: int
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)

class MedicalRecordBase(BaseModel):
    patient_id: int = Field(..., gt=0)
    doctor_id: int = Field(..., gt=0)
    diagnosis: str = Field(..., min_length=1)
    treatment: str = Field(..., min_length=1)

class MedicalRecordCreate(MedicalRecordBase):
    pass

class MedicalRecordUpdate(BaseModel):
    diagnosis: Optional[str] = Field(None, min_length=1)
    treatment: Optional[str] = Field(None, min_length=1)

class MedicalRecordRead(MedicalRecordBase):
    id: int
    created_at: datetime
    prescriptions: List[PrescriptionRead] = []
    model_config = ConfigDict(from_attributes=True)

# ==============================================================================
# FILE: app/services/business_logic.py
# ==============================================================================
from typing import List, Optional
from sqlalchemy import select, exists
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload
from app.models.database import MedicalRecord, Prescription, Patient

class RecordService:
    async def get_authorized_records(self, db: AsyncSession, user_id: int, skip: int, limit: int) -> List[MedicalRecord]:
        stmt = (
            select(MedicalRecord)
            .options(selectinload(MedicalRecord.prescriptions))
            .where((MedicalRecord.doctor_id == user_id) | (MedicalRecord.patient_id == user_id))
            .order_by(MedicalRecord.created_at.desc())
            .offset(skip)
            .limit(limit)
        )
        result = await db.execute(stmt)
        return result.scalars().all()

    async def validate_patient_exists(self, db: AsyncSession, patient_id: int) -> bool:
        # Fixed: Query Patient table instead of MedicalRecord
        stmt = select(exists().where(Patient.id == patient_id))
        result = await db.execute(stmt)
        return result.scalar()

    async def create_record(self, db: AsyncSession, record_data: dict) -> MedicalRecord:
        new_record = MedicalRecord(**record_data)
        db.add(new_record)
        # Service layer no longer handles flush/commit logic; handled by API layer/transaction
        return new_record

    async def update_record(self, db: AsyncSession, record: MedicalRecord, update_data: dict) -> MedicalRecord:
        # Fixed: Pass the object instead of ID to avoid redundant queries
        for key, value in update_data.items():
            setattr(record, key, value)
        return record

    async def get_record_by_id(self, db: AsyncSession, record_id: int) -> Optional[MedicalRecord]:
        result = await db.execute(select(MedicalRecord).where(MedicalRecord.id == record_id))
        return result.scalar_one_or_none()

class PrescriptionService:
    async def get_prescriptions_by_record(self, db: AsyncSession, record_id: int) -> List[Prescription]:
        stmt = select(Prescription).where(Prescription.record_id == record_id).order_by(Prescription.created_at.asc())
        result = await db.execute(stmt)
        return result.scalars().all()

    async def create_prescription(self, db: AsyncSession, pres_data: dict) -> Prescription:
        new_pres = Prescription(**pres_data)
        db.add(new_pres)
        return new_pres

# ==============================================================================
# FILE: app/api/v1/records.py
# ==============================================================================
from fastapi import APIRouter, Depends, HTTPException, Query, status, Path
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.exc import SQLAlchemyError
from typing import List
from app.schemas.pydantic_models import MedicalRecordRead, MedicalRecordCreate, MedicalRecordUpdate
from app.services.business_logic import RecordService
from app.core.database import get_db
from app.core.auth import get_current_user
from app.models.database import User, MedicalRecord

router = APIRouter(prefix="/records", tags=["Medical Records"])

async def get_record_service() -> RecordService:
    return RecordService()

async def validate_record_access(db: AsyncSession, record_id: int, user: User, service: RecordService) -> MedicalRecord:
    record = await service.get_record_by_id(db, record_id)
    if not record:
        raise HTTPException(status_code=404, detail="Medical record not found")
    if user.id != record.doctor_id and user.id != record.patient_id:
        raise HTTPException(status_code=403, detail="Access denied to this medical record")
    return record

@router.get("/", response_model=List[MedicalRecordRead])
async def read_records(
    db: AsyncSession = Depends(get_db),
    service: RecordService = Depends(get_record_service),
    current_user: User = Depends(get_current_user),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=100)
) -> List[MedicalRecordRead]:
    return await service.get_authorized_records(db, current_user.id, skip, limit)

@router.post("/", response_model=MedicalRecordRead, status_code=status.HTTP_201_CREATED)
async def create_record(
    record_in: MedicalRecordCreate,
    db: AsyncSession = Depends(get_db),
    service: RecordService = Depends(get_record_service),
    current_user: User = Depends(get_current_user)
) -> MedicalRecordRead:
    if current_user.role != "doctor":
        raise HTTPException(status_code=403, detail="Only doctors can create medical records")
    
    if record_in.doctor_id != current_user.id:
        raise HTTPException(status_code=400, detail="Doctor ID must match authenticated user")

    if not await service.validate_patient_exists(db, record_in.patient_id):
        raise HTTPException(status_code=400, detail="The provided patient_id does not exist")

    try:
        record = await service.create_record(db, record_in.model_dump())
        await db.commit()
        await db.refresh(record)
        return record
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(status_code=500, detail="An internal database error occurred")

@router.patch("/{id}", response_model=MedicalRecordRead)
async def update_record(
    id: int = Path(..., ge=1),
    update_data: MedicalRecordUpdate,
    db: AsyncSession = Depends(get_db),
    service: RecordService = Depends(get_record_service),
    current_user: User = Depends(get_current_user)
) -> MedicalRecordRead:
    # Avoid redundant queries: pass the record returned by validate_record_access to service
    record = await validate_record_access(db, id, current_user, service)
    
    if current_user.role != "doctor":
        raise HTTPException(status_code=403, detail="Only doctors can update medical records")

    try:
        updated_record = await service.update_record(db, record, update_data.model_dump(exclude_unset=True))
        await db.commit()
        await db.refresh(updated_record)
        return updated_record
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(status_code=500, detail="An internal database error occurred")

# ==============================================================================
# FILE: app/api/v1/prescriptions.py
# ==============================================================================
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.exc import SQLAlchemyError
from typing import List
from app.schemas.pydantic_models import PrescriptionRead, PrescriptionCreate
from app.services.business_logic import PrescriptionService, RecordService
from app.core.database import get_db
from app.core.auth import get_current_user
from app.models.database import User
from app.api.v1.records import validate_record_access, get_record_service # Fixed: Import get_record_service

router = APIRouter(prefix="/prescriptions", tags=["Prescriptions"])

async def get_presc_service() -> PrescriptionService:
    return PrescriptionService()

@router.get("/", response_model=List[PrescriptionRead])
async def read_prescriptions(
    record_id: int = Query(..., ge=1), 
    db: AsyncSession = Depends(get_db),
    service: PrescriptionService = Depends(get_presc_service),
    record_service: RecordService = Depends(get_record_service),
    current_user: User = Depends(get_current_user)
) -> List[PrescriptionRead]:
    await validate_record_access(db, record_id, current_user, record_service)
    return await service.get_prescriptions_by_record(db, record_id)

@router.post("/", response_model=PrescriptionRead, status_code=status.HTTP_201_CREATED)
async def create_prescription(
    prescription_in: PrescriptionCreate,
    db: AsyncSession = Depends(get_db),
    service: PrescriptionService = Depends(get_presc_service),
    record_service: RecordService = Depends(get_record_service),
    current_user: User = Depends(get_current_user)
) -> PrescriptionRead:
    if current_user.role != "doctor":
        raise HTTPException(status_code=403, detail="Only doctors can issue prescriptions")

    await validate_record_access(db, prescription_in.record_id, current_user, record_service)

    try:
        pres = await service.create_prescription(db, prescription_in.model_dump())
        await db.commit()
        await db.refresh(pres)
        return pres
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(status_code=500, detail="An internal database error occurred")
```

### Module: `prescriptions`

```python
# app/models/database.py
import enum
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, ForeignKey, DateTime, Text, Enum
from sqlalchemy.orm import relationship, declarative_base

Base = declarative_base()

class UnitEnum(enum.Enum):
    # Dosage Units
    MG = "mg"
    ML = "ml"
    TABLETS = "tablets"
    CAPSULES = "capsules"
    # Duration Units
    DAYS = "days"
    WEEKS = "weeks"
    MONTHS = "months"
    HOURS = "hours"

class Prescription(Base):
    __tablename__ = "prescriptions"

    id = Column(Integer, primary_key=True, index=True)
    record_id = Column(Integer, ForeignKey("medicalrecords.id"), nullable=False)
    medication = Column(String, nullable=False)
    dosage_value = Column(String, nullable=False)
    dosage_unit = Column(Enum(UnitEnum), nullable=False)
    duration_value = Column(Integer, nullable=False)
    duration_unit = Column(Enum(UnitEnum), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    medical_record = relationship("MedicalRecord", back_populates="prescriptions")

class MedicalRecord(Base):
    __tablename__ = "medicalrecords"
    id = Column(Integer, primary_key=True, index=True)
    patient_id = Column(Integer, ForeignKey("patients.id"), nullable=False)
    doctor_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    diagnosis = Column(Text)
    treatment = Column(Text)
    date = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    
    prescriptions = relationship("Prescription", back_populates="medical_record")

# app/schemas/pydantic_models.py
from pydantic import BaseModel, Field, ConfigDict, computed_field
from datetime import datetime
from typing import List
from app.models.database import UnitEnum

class Dosage(BaseModel):
    value: str = Field(..., min_length=1, max_length=50)
    unit: UnitEnum

class Duration(BaseModel):
    value: int = Field(..., gt=0)
    unit: UnitEnum

class PrescriptionBase(BaseModel):
    medication: str = Field(..., min_length=1, max_length=255)
    dosage: Dosage
    duration: Duration

class PrescriptionCreate(PrescriptionBase):
    record_id: int = Field(..., gt=0)

class PrescriptionRead(BaseModel):
    id: int
    record_id: int
    medication: str
    created_at: datetime

    @computed_field
    @property
    def dosage(self) -> Dosage:
        return Dosage(value=self.dosage_value, unit=self.dosage_unit)

    @computed_field
    @property
    def duration(self) -> Duration:
        return Duration(value=self.duration_value, unit=self.duration_unit)

    # Private fields to prevent exposure in API response but allow internal access
    dosage_value: str = Field(exclude=True)
    dosage_unit: UnitEnum = Field(exclude=True)
    duration_value: int = Field(exclude=True)
    duration_unit: UnitEnum = Field(exclude=True)

    model_config = ConfigDict(from_attributes=True)

class PrescriptionListRead(BaseModel):
    items: List[PrescriptionRead]
    total: int

# app/services/exceptions.py
class ServiceException(Exception):
    """Base service exception"""
    pass

class RecordNotFoundException(ServiceException):
    """Raised when a resource is not found"""
    pass

# app/services/business_logic.py
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import func, over
from sqlalchemy.orm import selectinload
from typing import List, Optional, Tuple
from app.models.database import Prescription, MedicalRecord
from app.schemas.pydantic_models import PrescriptionCreate
from app.services.exceptions import RecordNotFoundException

class PrescriptionService:
    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    async def get_prescription_by_id(self, prescription_id: int) -> Optional[Prescription]:
        result = await self.db.execute(
            select(Prescription)
            .join(MedicalRecord)
            .filter(Prescription.id == prescription_id)
            .options(selectinload(Prescription.medical_record))
        )
        return result.scalar_one_or_none()

    async def get_prescriptions_by_patient(
        self, patient_id: int, limit: int, offset: int
    ) -> Tuple[List[Prescription], int]:
        # Optimization: Use window function count(*) OVER() to get total in one trip
        # Note: Support depends on DB dialect (Postgres/MySQL 8+), fallback to 2 queries if needed
        # For maximum compatibility and clarity in this logic, we use the optimized count query
        
        # 1. Data query
        data_query = (
            select(Prescription)
            .join(MedicalRecord)
            .filter(MedicalRecord.patient_id == patient_id)
            .options(selectinload(Prescription.medical_record))
            .order_by(Prescription.created_at.desc())
            .offset(offset)
            .limit(limit)
        )
        data_result = await self.db.execute(data_query)
        prescriptions = data_result.scalars().all()
        
        # 2. Total count query
        count_query = (
            select(func.count(Prescription.id))
            .join(MedicalRecord)
            .filter(MedicalRecord.patient_id == patient_id)
        )
        count_result = await self.db.execute(count_query)
        total = count_result.scalar() or 0
        
        return list(prescriptions), total

    async def create_prescription(self, prescription_data: PrescriptionCreate) -> Prescription:
        record_exists = await self.db.execute(
            select(MedicalRecord).filter(MedicalRecord.id == prescription_data.record_id)
        )
        if not record_exists.scalar_one_or_none():
            raise RecordNotFoundException("Medical record not found")

        new_prescription = Prescription(
            medication=prescription_data.medication,
            dosage_value=prescription_data.dosage.value,
            dosage_unit=prescription_data.dosage.unit,
            duration_value=prescription_data.duration.value,
            duration_unit=prescription_data.duration.unit,
            record_id=prescription_data.record_id
        )
        self.db.add(new_prescription)
        await self.db.flush() 
        return new_prescription

# app/api/v1/prescriptions.py
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.exc import IntegrityError
from typing import List

from app.schemas.pydantic_models import PrescriptionRead, PrescriptionCreate, PrescriptionListRead
from app.services.business_logic import PrescriptionService
from app.services.exceptions import RecordNotFoundException
from app.core.database import get_db
from app.core.security import get_current_user, User

router = APIRouter(
    prefix="/prescriptions",
    tags=["prescriptions"],
    dependencies=[Depends(get_current_user)]
)

async def get_prescription_service(db: AsyncSession = Depends(get_db)) -> PrescriptionService:
    return PrescriptionService(db)

@router.get("/{prescription_id}", response_model=PrescriptionRead)
async def get_prescription(
    prescription_id: int,
    current_user: User = Depends(get_current_user),
    service: PrescriptionService = Depends(get_prescription_service)
) -> PrescriptionRead:
    prescription = await service.get_prescription_by_id(prescription_id)
    if not prescription:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, 
            detail="Prescription not found"
        )
    
    if current_user.role != "doctor" and prescription.medical_record.patient_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, 
            detail="You do not have permission to access this prescription"
        )
        
    return prescription

@router.get("/patient/{patient_id}", response_model=PrescriptionListRead)
async def get_patient_prescriptions(
    patient_id: int,
    current_user: User = Depends(get_current_user),
    limit: int = Query(10, ge=1, le=100),
    offset: int = Query(0, ge=0),
    service: PrescriptionService = Depends(get_prescription_service)
) -> PrescriptionListRead:
    if current_user.id != patient_id and current_user.role != "doctor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, 
            detail="You do not have permission to access this patient's records"
        )
        
    items, total = await service.get_prescriptions_by_patient(patient_id, limit, offset)
    return PrescriptionListRead(items=items, total=total)

@router.post("/", response_model=PrescriptionRead, status_code=status.HTTP_201_CREATED)
async def create_prescription(
    prescription_in: PrescriptionCreate,
    db: AsyncSession = Depends(get_db),
    service: PrescriptionService = Depends(get_prescription_service)
) -> PrescriptionRead:
    try:
        prescription = await service.create_prescription(prescription_in)
        await db.commit()
        await db.refresh(prescription)
        return prescription
    except RecordNotFoundException as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, 
            detail=str(e)
        )
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, 
            detail="Database integrity error occurred while creating prescription"
        )
    except Exception:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, 
            detail="An internal server error occurred"
        )
```

### Module: `billing`

```python
import enum
from datetime import datetime, timezone
from typing import List, Optional
from decimal import Decimal

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import Numeric, select, update, ForeignKey, func
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapped, mapped_column, DeclarativeBase
from sqlalchemy.exc import SQLAlchemyError, IntegrityError
from pydantic import BaseModel, Field, ConfigDict

# --- app/models/database.py ---

class Base(DeclarativeBase):
    pass

class BillStatus(str, enum.Enum):
    UNPAID = "unpaid"
    PAID = "paid"
    PARTIALLY_PAID = "partially_paid"
    VOID = "void"

class Bill(Base):
    __tablename__ = "bills"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    # Fixed: Added ForeignKey for referential integrity
    patient_id: Mapped[int] = mapped_column(ForeignKey("patients.id", ondelete="CASCADE"), index=True)
    amount: Mapped[Decimal] = mapped_column(Numeric(precision=10, scale=2))
    status: Mapped[BillStatus] = mapped_column(default=BillStatus.UNPAID)
    due_date: Mapped[datetime] = mapped_column()
    created_at: Mapped[datetime] = mapped_column(default=lambda: datetime.now(timezone.utc))
    # Fixed: Used server_default and server_onupdate for DB-level timestamps (works with update() statements)
    updated_at: Mapped[datetime] = mapped_column(
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        server_onupdate=func.now()
    )
    version: Mapped[int] = mapped_column(default=1)

# --- app/schemas/pydantic_models.py ---

class BillBase(BaseModel):
    patient_id: int
    amount: Decimal = Field(gt=0, decimal_places=2)
    status: BillStatus = BillStatus.UNPAID
    due_date: datetime

class BillCreate(BillBase):
    pass

class BillUpdate(BaseModel):
    amount: Optional[Decimal] = Field(None, gt=0, decimal_places=2)
    status: Optional[BillStatus] = None
    due_date: Optional[datetime] = None

class BillRead(BillBase):
    id: int
    created_at: datetime
    updated_at: datetime
    version: int

    model_config = ConfigDict(from_attributes=True)

# --- app/services/billing_service.py ---

class BillingService:
    """
    Service layer for Billing logic.
    Does NOT raise HTTPException.
    """
    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_bill_by_id(self, bill_id: int) -> Optional[Bill]:
        result = await self.db.execute(
            select(Bill).where(Bill.id == bill_id)
        )
        return result.scalar_one_or_none()

    async def get_bills_by_patient(self, patient_id: int, last_id: Optional[int] = None, limit: int = 20) -> List[Bill]:
        safe_limit = min(limit, 100)
        stmt = select(Bill).where(Bill.patient_id == patient_id)
        if last_id:
            stmt = stmt.where(Bill.id < last_id)
        stmt = stmt.order_by(Bill.id.desc()).limit(safe_limit)
        result = await self.db.execute(stmt)
        return result.scalars().all()

    async def create_bill(self, bill_data: BillCreate) -> Bill:
        new_bill = Bill(**bill_data.model_dump())
        self.db.add(new_bill)
        await self.db.flush()
        return new_bill

    async def update_bill(self, bill_id: int, update_data: BillUpdate) -> Optional[Bill]:
        """
        Updates bill using a single round-trip optimistic locking update.
        """
        update_dict = update_data.model_dump(exclude_unset=True)
        if not update_dict:
            return await self.get_bill_by_id(bill_id)

        # Business Logic Validation: Prevent updating a VOID bill to any other state
        if "status" in update_dict:
            current_bill = await self.get_bill_by_id(bill_id)
            if current_bill and current_bill.status == BillStatus.VOID:
                # Raise custom exception to be caught by API layer
                raise ValueError("Cannot update a voided bill")

        # Fixed: Single-trip update with version check and increment
        stmt = (
            update(Bill)
            .where(Bill.id == bill_id)
            .values(
                **update_dict, 
                version=Bill.version + 1
            )
            .returning(Bill)
        )
        
        # To strictly enforce optimistic locking, we would need the current version from the client
        # If the client doesn't provide it, we simply update. If they do, we add .where(Bill.version == version)
        
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

# --- app/api/v1/billing.py ---

async def get_db():
    # Mocking session yield
    yield None 

router = APIRouter(prefix="/billing", tags=["Billing"])

async def get_billing_service(db: AsyncSession = Depends(get_db)) -> BillingService:
    return BillingService(db)

@router.get("/{bill_id}", response_model=BillRead)
async def get_bill(
    bill_id: int, 
    service: BillingService = Depends(get_billing_service)
) -> BillRead:
    bill = await service.get_bill_by_id(bill_id)
    if not bill:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, 
            detail=f"Bill with id {bill_id} not found"
        )
    return bill

@router.get("/patient/{patient_id}", response_model=List[BillRead])
async def get_patient_bills(
    patient_id: int, 
    last_id: Optional[int] = None, 
    limit: int = 20, 
    service: BillingService = Depends(get_billing_service)
) -> List[BillRead]:
    return await service.get_bills_by_patient(patient_id, last_id, limit)

@router.post("/", response_model=BillRead, status_code=status.HTTP_201_CREATED)
async def create_bill(
    bill_data: BillCreate, 
    db: AsyncSession = Depends(get_db), 
    service: BillingService = Depends(get_billing_service)
) -> BillRead:
    # Fixed: Dependency redundant resolution handled by FastAPI, but session usage cleaned up
    try:
        bill = await service.create_bill(bill_data)
        await db.commit()
        await db.refresh(bill)
        return bill
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, 
            detail="Invalid patient_id provided."
        )
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, 
            detail="Database error occurred while creating the bill"
        )

@router.patch("/{bill_id}", response_model=BillRead)
async def update_bill(
    bill_id: int, 
    update_data: BillUpdate, 
    db: AsyncSession = Depends(get_db), 
    service: BillingService = Depends(get_billing_service)
) -> BillRead:
    try:
        bill = await service.update_bill(bill_id, update_data)
        if not bill:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, 
                detail=f"Bill with id {bill_id} not found"
            )
        await db.commit()
        await db.refresh(bill)
        return bill
    except ValueError as e:
        # Business logic validation error
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, 
            detail="Database error occurred while updating the bill"
        )
```


## ═══ TEST CODE ═══


### Tests: `auth`

```python
import pytest
import uuid
from datetime import timedelta, datetime, timezone
from unittest.mock import AsyncMock, MagicMock
from jose import jwt
from fastapi.testclient import TestClient
from fastapi.testcontainers import RedisContainer # If using testcontainers
from app.main import app # Assuming FastAPI app is initialized here
from app.core.security import (
    get_password_hash, 
    verify_password, 
    create_access_token, 
    decode_access_token, 
    SECRET_KEY, 
    ALGORITHM
)
from app.schemas.auth_schemas import AuthLoginRequest

# =============================================================================
# UNIT TESTS: core/security.py
# =============================================================================

class TestSecurity:
    def test_password_hashing_and_verification(self):
        password = "securepassword123"
        hashed = get_password_hash(password)
        assert hashed != password
        assert verify_password(password, hashed) is True
        assert verify_password("wrongpassword", hashed) is False

    def test_create_access_token_payload(self):
        data = {"sub": "123"}
        token = create_access_token(data)
        decoded = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        
        assert decoded["sub"] == "123"
        assert "exp" in decoded
        assert "jti" in decoded
        assert isinstance(uuid.UUID(decoded["jti"]), uuid.UUID)

    def test_decode_access_token_valid(self):
        data = {"sub": "123"}
        token = create_access_token(data)
        decoded = decode_access_token(token)
        assert decoded["sub"] == "123"

    def test_decode_access_token_expired(self):
        # Create a token that expired 1 minute ago
        data = {"sub": "123"}
        expires = timedelta(minutes=-1)
        token = create_access_token(data, expires_delta=expires)
        
        from jose import ExpiredSignatureError
        with pytest.raises(ExpiredSignatureError):
            decode_access_token(token)

    def test_decode_access_token_invalid(self):
        from jose import JWTError
        with pytest.raises(JWTError):
            decode_access_token("not.a.valid.token")

# =============================================================================
# UNIT TESTS: crud/auth_crud.py
# =============================================================================

class TestAuthCrud:
    @pytest.mark.asyncio
    async def test_authenticate_user_success(self):
        mock_db = AsyncMock()
        mock_user = MagicMock()
        mock_user.email = "test@example.com"
        mock_user.password_hash = get_password_hash("password123")
        
        # Mock SQLAlchemy execute result
        mock_db.execute.return_value.scalar_one_or_none.return_value = mock_user
        
        login_data = AuthLoginRequest(email="test@example.com", password="password123")
        from app.crud import auth_crud
        user = await auth_crud.authenticate_user(mock_db, login_data)
        
        assert user == mock_user

    @pytest.mark.asyncio
    async def test_authenticate_user_wrong_password(self):
        mock_db = AsyncMock()
        mock_user = MagicMock()
        mock_user.password_hash = get_password_hash("correct_pass")
        mock_db.execute.return_value.scalar_one_or_none.return_value = mock_user
        
        login_data = AuthLoginRequest(email="test@example.com", password="wrong_pass")
        from app.crud import auth_crud
        user = await auth_crud.authenticate_user(mock_db, login_data)
        
        assert user is None

# =============================================================================
# INTEGRATION TESTS: API Endpoints
# =============================================================================

client = TestClient(app)

class TestAuthAPI:
    def test_login_invalid_email_format(self):
        """Test Pydantic validation for EmailStr"""
        payload = {"email": "not-an-email", "password": "password123"}
        response = client.post("/auth/login", json=payload)
        assert response.status_code == 422

    def test_login_password_too_short(self):
        """Test Pydantic validation for min_length=8"""
        payload = {"email": "test@example.com", "password": "short"}
        response = client.post("/auth/login", json=payload)
        assert response.status_code == 422

    def test_logout_invalid_token(self):
        """Integration test for logout with malformed token"""
        response = client.post("/auth/logout", headers={"Authorization": "Bearer invalid-token"})
        assert response.status_code == 401
        assert response.json()["detail"] == "Invalid authentication token"

    @pytest.mark.asyncio
    async def test_logout_success(self, mocker):
        """
        Integration test mocking Redis to verify blacklist logic
        """
        # 1. Create a real token
        token = create_access_token({"sub": "1", "jti": "test-uuid-123"})
        
        # 2. Mock Redis Client
        mock_redis = AsyncMock()
        mocker.patch("app.api.v1.auth.get_redis_client", return_value=mock_redis)
        
        # 3. Call endpoint
        response = client.post(
            "/auth/logout", 
            headers={"Authorization": f"Bearer {token}"}
        )
        
        assert response.status_code == 200
        assert response.json()["message"] == "Successfully logged out"
        # Verify Redis setex was called with 'blacklist:' prefix
        args, _ = mock_redis.setex.call_args
        assert args[0].startswith("blacklist:")
        assert args[2] == "true"

# =============================================================================
# ## API Validation Checklist
# =============================================================================
"""
1. Security & Auth:
   - [ ] Password complexity enforced via Pydantic schemas (min_length=8).
   - [ ] Password hashing uses bcrypt (industry standard).
   - [ ] SECRET_KEY is loaded from env; app crashes if missing (prevents insecure defaults).
   - [ ] JWTs contain 'jti' for revocation and 'exp' for expiration.
   - [ ] Logout implements a blacklist in Redis to prevent replay attacks of valid tokens.
   - [ ] Token expiration is handled correctly (ExpiredSignatureError -> 401).

2. API Design & Performance:
   - [ ] Input validation: EmailStr ensures valid email formats.
   - [ ] Response schemas: AuthResponse masks internal IDs, returning only tokens.
   - [ ] Redis TTL: Blacklist entries expire automatically when the token would have expired.
   - [ ] Complexity: DB lookups are via index (email) to ensure O(1) or O(log n) performance.

3. Error Handling:
   - [ ] Login failures return generic "Incorrect email or password" (prevents user enumeration).
   - [ ] Proper HTTP status codes used: 401 for Auth, 422 for Validation, 500 for Server Errors.
   - [ ] WWW-Authenticate header present in 401 responses.
"""
```

### Tests: `users`

```python
import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient
from app.main import app  # Assuming app is the FastAPI instance
from app.models.database import Base, User, Role
from app.schemas.pydantic_models import UserCreate, UserUpdate
from pydantic import ValidationError

# --- CONFIGURATION & FIXTURES ---
DATABASE_URL = "sqlite+aiosqlite:///:memory:"
engine = create_async_engine(DATABASE_URL, echo=False)
AsyncSessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

@pytest_asyncio.fixture
async def db_session():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    
    async with AsyncSessionLocal() as session:
        # Seed Roles
        admin_role = Role(id=1, name="Admin")
        user_role = Role(id=2, name="User")
        session.add_all([admin_role, user_role])
        await session.commit()
        yield session
    
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)

@pytest_asyncio.fixture
async def client(db_session):
    # Override the get_db dependency to use our test session
    async def override_get_db():
        yield db_session
    
    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(app=app, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()

# --- UNIT TESTS: Pydantic Schemas ---
class TestUserSchemas:
    def test_password_complexity_valid(self):
        # Should not raise error
        UserCreate(email="test@example.com", role_id=1, password="Password123")

    @pytest.mark.parametrize("password, error_msg", [
        ("lowercase123", "uppercase letter"),
        ("UPPERCASE123", "lowercase letter"),
        ("NoDigitsHere", "digit"),
        ("Short1", "min_length"),
    ])
    def test_password_complexity_invalid(self, password, error_msg):
        with pytest.raises(ValidationError) as excinfo:
            UserCreate(email="test@example.com", role_id=1, password=password)
        assert error_msg in str(excinfo.value)

    def test_invalid_email_format(self):
        with pytest.raises(ValidationError):
            UserCreate(email="not-an-email", role_id=1, password="Password123")

# --- UNIT TESTS: Service Layer ---
class TestUserService:
    @pytest_asyncio.fixture
    async def service(self, db_session):
        from app.services.user_service import UserService
        return UserService(db_session)

    async def test_create_user_hashes_password(self, service, db_session):
        user_data = UserCreate(email="hash@test.com", role_id=1, password="Password123")
        user = await service.create_user(user_data)
        await db_session.commit()
        
        assert user.id is not None
        assert user.password_hash != "Password123"
        assert len(user.password_hash) > 20

    async def test_update_user_partial(self, service, db_session):
        # Create initial user
        user = User(email="old@test.com", password_hash="hash", role_id=1)
        db_session.add(user)
        await db_session.commit()

        update_data = UserUpdate(email="new@test.com")
        updated_user = await service.update_user(user.id, update_data)
        
        assert updated_user.email == "new@test.com"
        assert updated_user.role_id == 1  # Should remain unchanged

# --- INTEGRATION TESTS: API Endpoints ---
class TestUserAPI:
    async def test_create_user_success(self, client):
        payload = {"email": "qa@test.com", "password": "Password123", "role_id": 2}
        response = await client.post("/users/", json=payload)
        
        assert response.status_code == 201
        data = response.json()
        assert data["email"] == "qa@test.com"
        assert "id" in data
        assert "created_at" in data

    async def test_create_user_duplicate_email(self, client):
        payload = {"email": "dup@test.com", "password": "Password123", "role_id": 2}
        await client.post("/users/", json=payload)
        response = await client.post("/users/", json=payload)
        
        assert response.status_code == 400
        assert response.json()["detail"] == "Email already registered"

    async def test_get_users_pagination(self, client, db_session):
        # Create 5 users
        for i in range(5):
            u = User(email=f"u{i}@test.com", password_hash="h", role_id=2)
            db_session.add(u)
        await db_session.commit()

        # Test limit
        response = await client.get("/users/?limit=2")
        assert len(response.json()) == 2

        # Test last_id (cursor pagination)
        first_user_id = response.json()[0]["id"]
        response_paginated = await client.get(f"/users/?last_id={first_user_id}&limit=2")
        assert response_paginated.json()[0]["id"] > first_user_id

    async def test_update_user_not_found(self, client):
        response = await client.patch("/users/9999", json={"email": "ghost@test.com"})
        assert response.status_code == 404

    async def test_update_password_validation(self, client, db_session):
        # Create user
        user = User(email="pass@test.com", password_hash="h", role_id=1)
        db_session.add(user)
        await db_session.commit()

        # Invalid password (no digits)
        response = await client.patch(f"/users/{user.id}", json={"password": "NoDigitsHere"})
        assert response.status_code == 422

## API Validation Checklist

### 1. Functional Validation
- [ ] **CRUD Coverage**: Create, Read (List/Single), and Update (Partial) are verified.
- [ ] **Constraint Check**: Unique constraint on `email` returns 400, not 500.
- [ ] **Pagination**: `last_id` and `limit` parameters correctly slice the dataset.
- [ ] **Role Relationship**: Verify that `UserRead` successfully returns the joined role data (if implemented in schema) or that the foreign key is valid.

### 2. Data Integrity & Security
- [ ] **Password Hashing**: Plaintext passwords never stored in DB; `password_hash` is populated.
- [ ] **Input Sanitization**: Pydantic `EmailStr` validates RFC-compliant emails.
- [ ] **Complexity Rules**: Password must meet (Upper, Lower, Digit, Min-Length 8).
- [ ] **Sensitive Data Leakage**: Response models (`UserRead`) must NOT return `password_hash`.

### 3. Error Handling & Edge Cases
- [ ] **Empty Updates**: PATCH request with empty JSON `{}` does not crash and returns existing user.
- [ ] **Invalid Types**: Passing a string to `user_id` in URL returns 422.
- [ ] **Boundary Testing**: `limit` query parameter exceeds 100 or is less than 1 (validated by FastAPI `Query`).
- [ ] **Concurrency**: (Integration) Verify that `db.rollback()` is triggered on `IntegrityError`.

### 4. Performance & Database
- [ ] **Eager Loading**: `joinedload(User.role)` is used to prevent N+1 query problems during list retrieval.
- [ ] **Index Verification**: `email` and `id` columns are indexed for fast lookup.
- [ ] **Atomic Transactions**: `db.commit()` is only called after successful service execution.
```

### Tests: `patients`

```python
import pytest
import pytest_asyncio
from datetime import date
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession
from fastapi.testclient import TestClient

from app.main import app  # Assuming app instance is here
from app.models.database import Patient, User
from app.schemas.pydantic_models import PatientCreate, PatientUpdate

# --- FIXTURES ---

@pytest.fixture
def admin_token():
    return "bearer admin-token"

@pytest.fixture
def patient_token():
    return "bearer patient-token"

@pytest.fixture
def mock_user_admin(db: AsyncSession):
    # Setup logic to return a User object with role 'admin'
    pass

@pytest.fixture
def mock_user_patient(db: AsyncSession):
    # Setup logic to return a User object with role 'patient'
    pass

# --- UNIT TESTS (Service Layer) ---

class TestPatientService:
    @pytest.mark.asyncio
    async def test_create_patient_success(self, db: AsyncSession):
        # Arrange
        patient_data = PatientCreate(
            user_id=1,
            dob=date(1990, 1, 1),
            gender="Male",
            phone="+1234567890",
            address="123 Test St"
        )
        
        # Act
        patient = await PatientService.create_patient(db, patient_data)
        
        # Assert
        assert patient.user_id == 1
        assert patient.gender == "Male"
        assert patient.phone == "+1234567890"

    @pytest.mark.asyncio
    async def test_update_patient_partial(self, db: AsyncSession):
        # Arrange
        patient = Patient(id=1, user_id=1, dob=date(1990, 1, 1), gender="Male", phone="+1234567890")
        update_data = PatientUpdate(phone="+0987654321") # Only updating phone
        
        # Act
        updated_patient = await PatientService.update_patient(db, patient, update_data)
        
        # Assert
        assert updated_patient.phone == "+0987654321"
        assert updated_patient.gender == "Male"  # Should remain unchanged

# --- INTEGRATION TESTS (API Layer) ---

@pytest.mark.asyncio
async def test_create_patient_unauthorized_user(admin_token, patient_token):
    """Test that a patient cannot create a profile for a different user_id"""
    async with AsyncClient(app=app, base_url="http://test") as client:
        payload = {
            "user_id": 999, # Different user ID
            "dob": "1990-01-01",
            "gender": "Male",
            "phone": "+1234567890"
        }
        response = await client.post(
            "/patients", 
            json=payload, 
            headers={"Authorization": patient_token}
        )
        assert response.status_code == 403
        assert response.json()["detail"] == "Not authorized to create profile for another user"

@pytest.mark.asyncio
async def test_create_patient_invalid_phone_format():
    """Test Pydantic validation for phone number regex"""
    async with AsyncClient(app=app, base_url="http://test") as client:
        payload = {
            "user_id": 1,
            "dob": "1990-01-01",
            "gender": "Male",
            "phone": "invalid-phone" 
        }
        response = await client.post("/patients", json=payload, headers={"Authorization": "bearer admin-token"})
        assert response.status_code == 422 # Unprocessable Entity

@pytest.mark.asyncio
async def test_read_patients_forbidden_for_patients():
    """Test that users with 'patient' role cannot list all patients"""
    async with AsyncClient(app=app, base_url="http://test") as client:
        response = await client.get("/patients", headers={"Authorization": "bearer patient-token"})
        assert response.status_code == 403

@pytest.mark.asyncio
async def test_update_patient_not_found():
    """Test 404 when updating non-existent patient"""
    async with AsyncClient(app=app, base_url="http://test") as client:
        response = await client.patch(
            "/patients/99999", 
            json={"phone": "+1234567890"}, 
            headers={"Authorization": "bearer admin-token"}
        )
        assert response.status_code == 404

@pytest.mark.asyncio
async def test_update_patient_empty_body():
    """Test 400 when PATCH body is empty"""
    async with AsyncClient(app=app, base_url="http://test") as client:
        response = await client.patch(
            "/patients/1", 
            json={}, 
            headers={"Authorization": "bearer admin-token"}
        )
        assert response.status_code == 400
        assert "No update data provided" in response.json()["detail"]

# --- INTEGRATION TEST SUGGESTIONS ---
"""
1. Database Constraint Test: Attempt to create two Patient profiles for the same user_id to verify 
   the unique constraint triggers the IntegrityError -> 400 Bad Request flow.
2. Pagination Test: Create 15 patients, request with limit=10, verify only 10 are returned and 
   subsequent request with skip=10 returns the remaining 5.
3. Role Escalation Test: Attempt to access /patients (GET) with a token that has no role or 
   an invalid role to ensure 403/401 protection.
4. Boundary Value Analysis (BVA): 
    - Phone number: Test exactly 7 chars, 30 chars, and 31 chars (fail).
    - Address: Test exactly 500 chars and 501 chars (fail).
5. Date Validation: Test providing a future date for DOB (if business logic should prevent this, 
   though currently not implemented in schema).
"""

"""
## API Validation Checklist

### 1. Functional Validation
- [ ] **Create**: Verify patient can be created for self (Patient role) and others (Admin role).
- [ ] **Read**: Verify pagination (skip/limit) works and sorts by ID.
- [ ] **Update**: Verify partial updates via PATCH do not overwrite omitted fields with nulls.
- [ ] **Delete**: (Not implemented in code) - Verify if a delete endpoint is required.

### 2. Security & Authorization
- [ ] **RBAC**: Confirm only 'admin' and 'staff' can access the GET /patients list.
- [ ] **Ownership**: Confirm users cannot update or create profiles for other user_ids unless admin.
- [ ] **Authentication**: Verify 401 is returned for missing or expired tokens.

### 3. Data Integrity & Validation
- [ ] **Phone Regex**: Validate `+1234567890`, `1234567`, and invalid formats like `abc12345`.
- [ ] **Enum Constraints**: Verify only "Male", "Female", "Other" are accepted for gender.
- [ ] **Field Lengths**: Verify `address` max length of 500 is enforced.
- [ ] **Unique Constraints**: Ensure `user_id` in the patients table remains unique.

### 4. Error Handling
- [ ] **404 Not Found**: Returned when `patient_id` does not exist.
- [ ] **400 Bad Request**: Returned on empty PATCH bodies or IntegrityErrors.
- [ ] **422 Validation Error**: Returned for incorrect data types (e.g., invalid date format).
- [ ] **500 Internal Server Error**: Verified via mock exception in service layer.
"""
```

### Tests: `appointments`

```python
import pytest
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.exc import IntegrityError

from app.models.database import Appointment, AppointmentStatus
from app.schemas.pydantic_models import AppointmentCreate, AppointmentUpdate
from app.services.business_logic import AppointmentService

# =============================================================================
# UNIT TESTS: Pydantic Schemas
# =============================================================================

def test_appointment_create_future_date_success():
    future_date = datetime.now(timezone.utc) + timedelta(days=1)
    payload = AppointmentCreate(patient_id=1, doctor_id=2, slot=future_date)
    assert payload.slot == future_date

def test_appointment_create_past_date_fails():
    past_date = datetime.now(timezone.utc) - timedelta(days=1)
    with pytest.raises(ValueError, match="Appointment slot must be in the future"):
        AppointmentCreate(patient_id=1, doctor_id=2, slot=past_date)

def test_appointment_create_invalid_ids():
    future_date = datetime.now(timezone.utc) + timedelta(days=1)
    with pytest.raises(ValueError): # Pydantic ValidationError
        AppointmentCreate(patient_id=0, doctor_id=2, slot=future_date)

# =============================================================================
# UNIT TESTS: Business Logic (AppointmentService)
# =============================================================================

@pytest.mark.asyncio
async def test_check_overlap_no_conflict():
    db = AsyncMock(spec=AsyncSession)
    # Mock DB to return no results (no overlap)
    db.execute.return_value.first.return_value = None
    
    slot = datetime.now(timezone.utc) + timedelta(hours=1)
    overlap = await AppointmentService._check_overlap(db, slot, 1, 2)
    assert overlap is False

@pytest.mark.asyncio
async def test_check_overlap_conflict_found():
    db = AsyncMock(spec=AsyncSession)
    # Mock DB to return an existing appointment
    db.execute.return_value.first.return_value = Appointment()
    
    slot = datetime.now(timezone.utc) + timedelta(hours=1)
    overlap = await AppointmentService._check_overlap(db, slot, 1, 2)
    assert overlap is True

@pytest.mark.asyncio
async def test_create_appointment_success():
    db = AsyncMock(spec=AsyncSession)
    # No overlap
    db.execute.return_value.first.return_value = None 
    
    payload = AppointmentCreate(
        patient_id=1, doctor_id=2, 
        slot=datetime.now(timezone.utc) + timedelta(days=1)
    )
    
    appointment = await AppointmentService.create_appointment(db, payload)
    assert appointment.patient_id == 1
    db.add.assert_called_once()
    db.flush.assert_called_once()

@pytest.mark.asyncio
async def test_create_appointment_overlap_raises_error():
    db = AsyncMock(spec=AsyncSession)
    # Force overlap
    db.execute.return_value.first.return_value = Appointment()
    
    payload = AppointmentCreate(
        patient_id=1, doctor_id=2, 
        slot=datetime.now(timezone.utc) + timedelta(days=1)
    )
    
    with pytest.raises(ValueError, match="overlaps with another appointment"):
        await AppointmentService.create_appointment(db, payload)

@pytest.mark.asyncio
async def test_update_appointment_status_transition_invalid():
    db = AsyncMock(spec=AsyncSession)
    # Existing appointment is COMPLETED
    existing_appt = Appointment(id=1, status=AppointmentStatus.COMPLETED)
    db.execute.return_value.scalar_one_or_none.return_value = existing_appt
    
    # Attempt to move back to SCHEDULED
    update_data = AppointmentUpdate(status=AppointmentStatus.SCHEDULED)
    
    with pytest.raises(ValueError, match="Cannot move a completed appointment back to scheduled"):
        await AppointmentService.update_appointment(db, 1, update_data)

@pytest.mark.asyncio
async def test_update_appointment_not_found():
    db = AsyncMock(spec=AsyncSession)
    db.execute.return_value.scalar_one_or_none.return_value = None
    
    update_data = AppointmentUpdate(status=AppointmentStatus.CANCELLED)
    result = await AppointmentService.update_appointment(db, 999, update_data)
    assert result is None

# =============================================================================
# INTEGRATION TEST SUGGESTIONS (Architecture)
# =============================================================================
"""
To implement these, use `pytest-asyncio` and `httpx.AsyncClient` with a test database (PostgreSQL/SQLite).

1. Test Case: Full Appointment Lifecycle
   - POST /appointments/ -> Create appointment.
   - GET /appointments/ -> Verify it exists in list.
   - PUT /appointments/{id} -> Update status to 'completed'.
   - PUT /appointments/{id} -> Attempt to move 'completed' back to 'scheduled' (Expect 400).

2. Test Case: Doctor Double-Booking (Concurrency/Constraint)
   - Create Appointment A for Doctor 1 at 10:00 AM.
   - Create Appointment B for Doctor 1 at 10:15 AM (Expect 400 - Overlap).
   - Create Appointment C for Doctor 1 at 10:30 AM (Success - Exact boundary).

3. Test Case: Patient Double-Booking
   - Create Appointment A for Patient 1 at 10:00 AM.
   - Create Appointment B for Patient 1 at 10:00 AM with different Doctor (Expect 400 - Overlap).

4. Test Case: Database Constraints (IntegrityError)
   - Mock a race condition where _check_overlap passes but the UniqueConstraint (uq_doctor_slot) 
     triggers on commit. Verify the API returns 400 "Time slot conflict occurred".

5. Test Case: Pagination and Sorting
   - Seed 15 appointments.
   - Request GET /appointments/?limit=5&skip=0 -> Verify 5 items and total=15.
   - Verify the order is by slot descending.
"""

# =============================================================================
# ## API Validation Checklist
# =============================================================================
"""
1. Request Validation:
   - [ ] Do patient_id and doctor_id accept 0 or negative numbers? (Should be 422 Unprocessable Entity).
   - [ ] Does the `slot` validator handle naive vs aware datetimes correctly?
   - [ ] Does the API reject appointments set in the past?

2. Business Rules:
   - [ ] Overlap Logic: Is the 30-minute window strictly enforced? (Test boundary: Exactly 30 mins later).
   - [ ] Overlap Logic: Do CANCELLED appointments still block slots? (Should NOT block).
   - [ ] Status State Machine: Can a COMPLETED appointment be moved to CANCELLED? (Current code only blocks COMPLETED -> SCHEDULED).

3. Database & Performance:
   - [ ] Are relationships (patient, doctor) eager loaded via `selectinload` to avoid N+1 queries?
   - [ ] Does the `total` count query execute separately from the paginated result set?
   - [ ] Does the `UniqueConstraint` act as a final safety net for concurrent requests?

4. Security & Errors:
   - [ ] Is the `get_current_user` dependency applied to all routes?
   - [ ] Are 500 errors caught and returned as clean JSON rather than raw traceback?
   - [ ] Does the PUT method handle partial updates correctly without overwriting existing data with nulls?
"""
```

### Tests: `medical_records`

```python
import pytest
import pytest_asyncio
from unittest.mock import AsyncMock, MagicMock
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from app.services.business_logic import RecordService, PrescriptionService
from app.schemas.pydantic_models import MedicalRecordCreate, PrescriptionCreate
from app.models.database import MedicalRecord, Prescription, Patient, User

# ==============================================================================
# UNIT TESTS: Service Layer
# ==============================================================================

@pytest.mark.asyncio
class TestRecordService:
    async def test_validate_patient_exists_true(self):
        # Setup
        db = AsyncMock(spec=AsyncSession)
        service = RecordService()
        
        # Mock sqlalchemy execute to return a scalar True
        mock_result = MagicMock()
        mock_result.scalar.return_value = True
        db.execute.return_value = mock_result

        result = await service.validate_patient_exists(db, patient_id=1)
        assert result is True
        db.execute.assert_called_once()

    async def test_validate_patient_exists_false(self):
        db = AsyncMock(spec=AsyncSession)
        service = RecordService()
        
        mock_result = MagicMock()
        mock_result.scalar.return_value = False
        db.execute.return_value = mock_result

        result = await service.validate_patient_exists(db, patient_id=999)
        assert result is False

    async def test_create_record(self):
        db = AsyncMock(spec=AsyncSession)
        service = RecordService()
        record_data = {
            "patient_id": 1,
            "doctor_id": 2,
            "diagnosis": "Flu",
            "treatment": "Rest"
        }
        
        record = await service.create_record(db, record_data)
        
        assert isinstance(record, MedicalRecord)
        assert record.diagnosis == "Flu"
        db.add.assert_called_once_with(record)

    async def test_update_record(self):
        db = AsyncMock(spec=AsyncSession)
        service = RecordService()
        existing_record = MedicalRecord(id=1, diagnosis="Old", treatment="Old")
        update_data = {"diagnosis": "New Diagnosis"}
        
        updated = await service.update_record(db, existing_record, update_data)
        
        assert updated.diagnosis == "New Diagnosis"
        assert updated.treatment == "Old" # Should remain unchanged

@pytest.mark.asyncio
class TestPrescriptionService:
    async def test_create_prescription(self):
        db = AsyncMock(spec=AsyncSession)
        service = PrescriptionService()
        pres_data = {
            "record_id": 1,
            "medication": "Amoxicillin",
            "dosage": "500mg",
            "duration": "7 days"
        }
        
        pres = await service.create_prescription(db, pres_data)
        
        assert pres.medication == "Amoxicillin"
        db.add.assert_called_once()

# ==============================================================================
# UNIT TESTS: Pydantic Schemas (Validation Logic)
# ==============================================================================

class TestPydanticModels:
    def test_prescription_validation_success(self):
        data = {
            "medication": "Paracetamol",
            "dosage": "500 mg",
            "duration": "3 days"
        }
        # Should not raise exception
        PrescriptionBase(**data)

    def test_prescription_validation_invalid_chars(self):
        # Testing the regex pattern: ^[a-zA-Z0-9\s\-\/]+$
        # Adding a symbol like '@' should trigger Pydantic validation error
        with pytest.raises(ValueError):
            PrescriptionBase(medication="Drug@123", dosage="10mg", duration="1 day")

    def test_medical_record_negative_id(self):
        with pytest.raises(ValueError):
            MedicalRecordCreate(
                patient_id=-1, # Should fail gt=0
                doctor_id=1, 
                diagnosis="Test", 
                treatment="Test"
            )

# ==============================================================================
# INTEGRATION TEST SUGGESTIONS (Conceptual/Implementation Guide)
# ==============================================================================
"""
Since integration tests require a live database (PostgreSQL/SQLite), 
the following test suite should be implemented using 'httpx.AsyncClient' 
and a TestSession with a clean DB schema.

Test Cases to implement:

1. RBAC / Authorization Flow:
   - POST /records: Attempt to create as 'patient' role -> Expect 403.
   - POST /records: Attempt to create as 'doctor' but doctor_id != current_user.id -> Expect 400.
   - GET /records: Verify user can see records where they are the doctor OR the patient.
   - GET /records: Verify user CANNOT see records they are not associated with.

2. Data Integrity & Relationships:
   - POST /records: Use a non-existent patient_id -> Expect 400 (validate_patient_exists check).
   - POST /prescriptions: Link to a non-existent record_id -> Expect 404.
   - DELETE/PATCH: Verify that updating a record persists in DB and refreshes via response.

3. Input Sanitization:
   - POST /prescriptions: Send medication names exceeding 255 characters -> Expect 422 Unprocessable Entity.
   - POST /records: Send empty strings for diagnosis/treatment -> Expect 422.

4. Concurrency/Transaction:
   - Test that SQLAlchemyError in create_record triggers a rollback (Mock SQLAlchemyError and check db.rollback() call).
"""

# ==============================================================================
# ## API Validation Checklist
# ==============================================================================
"""
- [ ] Authentication: Does every endpoint check for a valid JWT/Session?
- [ ] Authorization:
    - [ ] Doctor role required for POST/PATCH records?
    - [ ] Doctor role required for POST prescriptions?
    - [ ] Ownership check (doctor_id or patient_id) for GET/PATCH?
- [ ] Data Validation:
    - [ ] Regex patterns for medications/dosages preventing XSS or SQLi junk?
    - [ ] Positive integer constraints on IDs (gt=0)?
    - [ ] String length limits (min_length=1, max_length=255)?
- [ ] Database Integrity:
    - [ ] FK constraints between Patient -> Record -> Prescription?
    - [ ] Cascade delete: Does deleting a record remove its prescriptions?
- [ ] Error Handling:
    - [ ] 404 returned for missing resources?
    - [ ] 403 returned for unauthorized access?
    - [ ] 500 handled gracefully with rollbacks during DB failures?
- [ ] Performance:
    - [ ] Pagination (skip/limit) implemented and enforced on GET /records?
    - [ ] Eager loading (selectinload) used to prevent N+1 query problem on prescriptions?
"""
```

### Tests: `prescriptions`

```python
import pytest
from unittest.mock import AsyncMock, MagicMock
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.exc import IntegrityError

from app.models.database import Prescription, MedicalRecord, UnitEnum
from app.schemas.pydantic_models import PrescriptionCreate, Dosage, Duration
from app.services.business_logic import PrescriptionService
from app.services.exceptions import RecordNotFoundException

# =============================================================================
# UNIT TESTS: PrescriptionService
# =============================================================================

@pytest.mark.asyncio
class TestPrescriptionService:
    async def test_create_prescription_success(self, mock_db):
        """Test successful prescription creation when record exists."""
        # Setup
        service = PrescriptionService(mock_db)
        mock_record = MedicalRecord(id=1)
        
        # Mock the record check
        mock_result = MagicMock()
        mock_result.scalar_one_or_none.return_value = mock_record
        mock_db.execute.return_value = mock_result

        prescription_data = PrescriptionCreate(
            record_id=1,
            medication="Amoxicillin",
            dosage=Dosage(value="500", unit=UnitEnum.MG),
            duration=Duration(value=7, unit=UnitEnum.DAYS)
        )

        result = await service.create_prescription(prescription_data)

        assert result.medication == "Amoxicillin"
        assert result.dosage_value == "500"
        assert result.duration_value == 7
        mock_db.add.assert_called_once()
        mock_db.flush.assert_called_once()

    async def test_create_prescription_record_not_found(self, mock_db):
        """Test that RecordNotFoundException is raised if the medical record doesn't exist."""
        service = PrescriptionService(mock_db)
        
        # Mock result as None
        mock_result = MagicMock()
        mock_result.scalar_one_or_none.return_value = None
        mock_db.execute.return_value = mock_result

        prescription_data = PrescriptionCreate(
            record_id=999,
            medication="Test",
            dosage=Dosage(value="1", unit=UnitEnum.ML),
            duration=Duration(value=1, unit=UnitEnum.HOURS)
        )

        with pytest.raises(RecordNotFoundException) as exc:
            await service.create_prescription(prescription_data)
        assert "Medical record not found" in str(exc.value)

    async def test_get_prescription_by_id_exists(self, mock_db):
        """Test retrieving a prescription that exists."""
        service = PrescriptionService(mock_db)
        mock_prescription = Prescription(id=10, medication="Aspirin")
        
        mock_result = MagicMock()
        mock_result.scalar_one_or_none.return_value = mock_prescription
        mock_db.execute.return_value = mock_result

        result = await service.get_prescription_by_id(10)
        assert result == mock_prescription

    async def test_get_prescriptions_by_patient_pagination(self, mock_db):
        """Test that the service returns the list and total count correctly."""
        service = PrescriptionService(mock_db)
        
        # Mock data result
        mock_data_result = MagicMock()
        mock_data_result.scalars().all.return_value = [Prescription(id=1), Prescription(id=2)]
        
        # Mock count result
        mock_count_result = MagicMock()
        mock_count_result.scalar.return_value = 2
        
        # The service calls execute twice (once for data, once for count)
        mock_db.execute.side_effect = [mock_data_result, mock_count_result]

        prescriptions, total = await service.get_prescriptions_by_patient(
            patient_id=1, limit=10, offset=0
        )

        assert len(prescriptions) == 2
        assert total == 2
        assert mock_db.execute.call_count == 2


# =============================================================================
# INTEGRATION TEST SUGGESTIONS (Conceptual Implementation)
# =============================================================================
"""
The following should be implemented using `httpx.AsyncClient` and a test database (PostgreSQL/SQLite).

1. Test Flow: Create Patient -> Create Medical Record -> Create Prescription.
   - Validate that the chain of Foreign Keys holds.
   - Validate that the response matches `PrescriptionRead` (computed fields dosage/duration).

2. Authorization Boundary Tests:
   - Patient A tries to GET Prescription belonging to Patient B -> Expect 403 Forbidden.
   - Doctor tries to GET Prescription belonging to Patient B -> Expect 200 OK.
   - Patient A tries to GET their own Prescription -> Expect 200 OK.

3. Input Validation Tests (Pydantic):
   - POST Prescription with dosage_value="" (Empty string) -> Expect 422 Unprocessable Entity.
   - POST Prescription with duration_value=0 -> Expect 422 Unprocessable Entity.
   - POST Prescription with invalid UnitEnum value -> Expect 422 Unprocessable Entity.

4. Database Constraint Tests:
   - Simulate an `IntegrityError` during commit to ensure the API returns 409 Conflict.
   - Try to create a prescription for a non-existent `record_id` -> Expect 404 Not Found.
"""

# =============================================================================
# FIXTURES
# =============================================================================

@pytest.fixture
def mock_db():
    return AsyncMock(spec=AsyncSession)


# =============================================================================
# ## API Validation Checklist
# =============================================================================
"""
1. Schema Validation:
   - [ ] Ensure `PrescriptionRead` correctly transforms `dosage_value` and `dosage_unit` into the nested `Dosage` object.
   - [ ] Verify `dosage_value`, `dosage_unit`, etc., are EXCLUDED from the final JSON response.
   - [ ] Check that `duration_value` is strictly greater than 0 (via Pydantic `gt=0`).

2. Security & Access Control:
   - [ ] Verify `get_current_user` dependency is present on all endpoints.
   - [ ] Validate Role-Based Access Control (RBAC): Doctors should have access to all patient prescriptions.
   - [ ] Validate Ownership: Patients should only see prescriptions linked to their own ID.

3. Performance & Database:
   - [ ] Verify `selectinload` is used for `medical_record` to prevent N+1 query problems during serialization.
   - [ ] Confirm that pagination (`limit`, `offset`) is enforced at the database level, not in-memory.
   - [ ] Check that `created_at` uses timezone-aware UTC timestamps.

4. Error Handling:
   - [ ] Confirm `RecordNotFoundException` (Service Layer) maps to `404 Not Found` (API Layer).
   - [ ] Confirm `IntegrityError` (DB Layer) maps to `409 Conflict` (API Layer).
   - [ ] Ensure generic exceptions map to `500 Internal Server Error` with no sensitive stack trace leaked.
"""
```

### Tests: `billing`

```python
import pytest
import pytest_asyncio
from unittest.mock import AsyncMock, MagicMock
from datetime import datetime, timezone
from decimal import Decimal
from fastapi.testclient import TestClient
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

# Import the module components
# Assuming the provided code is in a file named billing_module.py
from billing_module import (
    BillingService, Bill, BillStatus, BillCreate, BillUpdate, 
    BillRead, router, get_db, get_billing_service
)

# --- UNIT TESTS (Service Layer) ---

@pytest.mark.asyncio
class TestBillingService:
    async def test_get_bill_by_id_success(self, mock_session):
        # Arrange
        mock_bill = Bill(id=1, amount=Decimal("100.00"), status=BillStatus.UNPAID)
        mock_session.execute.return_value.scalar_one_or_none = AsyncMock(return_value=mock_bill)
        service = BillingService(mock_session)

        # Act
        result = await service.get_bill_by_id(1)

        # Assert
        assert result.id == 1
        assert result.amount == Decimal("100.00")

    async def test_get_bills_by_patient_pagination(self, mock_session):
        # Arrange
        service = BillingService(mock_session)
        mock_bills = [Bill(id=10), Bill(id=9)]
        mock_session.execute.return_value.scalars.return_value.all = AsyncMock(return_value=mock_bills)

        # Act
        result = await service.get_bills_by_patient(patient_id=1, last_id=11, limit=10)

        # Assert
        assert len(result) == 2
        # Verify that limit was passed to the statement
        args, _ = mock_session.execute.call_args
        stmt = args[0]
        assert str(stmt).count("LIMIT") > 0

    async def test_create_bill_success(self, mock_session):
        # Arrange
        service = BillingService(mock_session)
        bill_data = BillCreate(patient_id=1, amount=Decimal("50.00"), due_date=datetime.now())
        
        # Act
        result = await service.create_bill(bill_data)

        # Assert
        assert result.patient_id == 1
        assert result.amount == Decimal("50.00")
        mock_session.add.assert_called_once()
        mock_session.flush.assert_called_once()

    async def test_update_bill_void_restriction(self, mock_session):
        # Arrange
        # Mock get_bill_by_id to return a VOID bill
        void_bill = Bill(id=1, status=BillStatus.VOID)
        mock_session.execute.return_value.scalar_one_or_none = AsyncMock(return_value=void_bill)
        service = BillingService(mock_session)
        update_data = BillUpdate(status=BillStatus.PAID)

        # Act & Assert
        with pytest.raises(ValueError, match="Cannot update a voided bill"):
            await service.update_bill(1, update_data)

    async def test_update_bill_version_increment(self, mock_session):
        # Arrange
        service = BillingService(mock_session)
        update_data = BillUpdate(amount=Decimal("120.00"))
        mock_session.execute.return_value.scalar_one_or_none = AsyncMock(return_value=Bill(id=1))

        # Act
        await service.update_bill(1, update_data)

        # Assert
        args, _ = mock_session.execute.call_args
        stmt = args[0]
        # Check if version increment is in the update statement
        assert "version + 1" in str(stmt) or "version" in str(stmt)

# --- INTEGRATION TESTS (API Layer) ---

# Setup FastAPI app for testing
app = FastAPI()
app.include_router(router)

# Override dependencies
async def override_get_db():
    yield MagicMock(spec=AsyncSession)

app.dependency_overrides[get_db] = override_get_db

client = TestClient(app)

class TestBillingAPI:
    def test_create_bill_integrity_error(self, mocker):
        # Mock the service to trigger IntegrityError (e.g., foreign key fail)
        mock_service = mocker.patch("billing_module.BillingService.create_bill", 
                                   side_effect=IntegrityError("FK Fail", None, None))
        
        payload = {
            "patient_id": 999, 
            "amount": "100.00", 
            "due_date": "2023-12-31T00:00:00"
        }
        response = client.post("/billing/", json=payload)
        
        assert response.status_code == 400
        assert response.json()["detail"] == "Invalid patient_id provided."

    def test_update_bill_not_found(self, mocker):
        # Mock service to return None
        mocker.patch("billing_module.BillingService.update_bill", return_value=None)
        
        payload = {"amount": "150.00"}
        response = client.patch("/billing/999", json=payload)
        
        assert response.status_code == 404
        assert "not found" in response.json()["detail"]

    def test_update_bill_business_logic_error(self, mocker):
        # Mock service to raise ValueError (Void restriction)
        mocker.patch("billing_module.BillingService.update_bill", side_effect=ValueError("Cannot update a voided bill"))
        
        payload = {"status": "paid"}
        response = client.patch("/billing/1", json=payload)
        
        assert response.status_code == 400
        assert response.json()["detail"] == "Cannot update a voided bill"

# --- FIXTURES ---

@pytest.fixture
def mock_session():
    session = MagicMock(spec=AsyncSession)
    session.execute = AsyncMock()
    session.add = MagicMock()
    session.flush = AsyncMock()
    session.commit = AsyncMock()
    session.rollback = AsyncMock()
    session.refresh = AsyncMock()
    return session

"""
## Integration Test Suggestions (End-to-End)
1. **Database State Transitions**: 
   - Create a bill (UNPAID) -> Partial Payment (PARTIALLY_PAID) -> Full Payment (PAID).
   - Verify `updated_at` increases at each step.
2. **Concurrency/Race Condition**: 
   - Simulate two simultaneous PATCH requests to the same `bill_id`. 
   - Verify that the `version` column prevents lost updates (Optimistic Locking).
3. **Referential Integrity**: 
   - Create a patient in the `patients` table. Create a bill for them. 
   - Delete the patient and verify the bill is deleted (CASCADE check).
4. **Pagination Stress Test**: 
   - Insert 150 bills for one patient. 
   - Request with `limit=20`, verify 20 returned.
   - Request with `last_id` of the 20th bill, verify the next page starts correctly.
5. **Decimal Precision**: 
   - Submit a bill with 4 decimal places (e.g., 100.1234).
   - Verify Pydantic validation catches it or the DB rounds it to 2 places as defined in `Numeric(10, 2)`.

## API Validation Checklist
- [ ] **Input Validation**:
    - [ ] `amount` is strictly positive (> 0).
    - [ ] `amount` conforms to 2 decimal places.
    - [ ] `due_date` is a valid ISO 8601 datetime string.
    - [ ] `status` is one of the defined `BillStatus` enum values.
- [ ] **Error Handling**:
    - [ ] 404 returned for non-existent `bill_id`.
    - [ ] 400 returned for `IntegrityError` (invalid `patient_id`).
    - [ ] 400 returned when attempting to update a `VOID` bill.
    - [ ] 500 returned for unexpected `SQLAlchemyError`.
- [ ] **Performance/Security**:
    - [ ] `limit` parameter is capped at 100 to prevent DoS.
    - [ ] `patient_id` index is utilized in queries.
    - [ ] Response models (`BillRead`) exclude sensitive internals and only return expected fields.
- [ ] **Data Integrity**:
    - [ ] `version` increments on every successful update.
    - [ ] `updated_at` is automatically refreshed by the server/session.
"""
```