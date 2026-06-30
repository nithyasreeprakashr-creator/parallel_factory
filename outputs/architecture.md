# Architecture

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
