import pytest

from app.core.config import Settings


def test_valid_environment_and_database_url() -> None:
    settings = Settings(environment="staging", database_url="sqlite:///./test.db")
    assert settings.environment == "staging"


def test_invalid_environment_fails_fast() -> None:
    with pytest.raises(ValueError, match="environment must be one of"):
        Settings(environment="production")


def test_invalid_database_url_scheme_fails_fast() -> None:
    with pytest.raises(ValueError, match="database_url scheme must be one of"):
        Settings(database_url="mysql://user:pass@localhost/db")
