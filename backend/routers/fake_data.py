from fastapi import APIRouter
from faker import Faker

router = APIRouter(prefix="/generate", tags=["Fake Data"])
fake = Faker("ru_RU")


def fake_password() -> str:
    return fake.password(length=14, special_chars=True, digits=True, upper_case=True, lower_case=True)


def fake_identity() -> dict:
    return {
        "name": fake.name(),
        "email": fake.email(),
        "phone": fake.phone_number(),
        "birthdate": str(fake.date_of_birth(minimum_age=18, maximum_age=60)),
        "address": fake.address(),
        "username": fake.user_name(),
        "password": fake_password(),
    }


@router.get("/identity")
def generate_identity():
    return fake_identity()
