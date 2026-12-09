from app.core.config import Settings, startup_problems

GOOD = dict(app_secret_key="x" * 40, vault_encryption_key="somekey", _env_file=None)


def problems(**over):
    return startup_problems(Settings(**{**GOOD, **over}))


def test_safe_configuration_has_no_problems():
    assert problems() == []


def test_default_or_short_secret_is_flagged():
    assert problems(app_secret_key="CHANGE_ME")
    assert problems(app_secret_key="short")


def test_missing_vault_key_is_flagged():
    assert problems(vault_encryption_key="")


def test_food_atlas_url_must_be_https_except_localhost():
    key = "-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"
    assert problems(food_atlas_api_url="http://food.example.com", admin_signing_private_key=key)
    assert problems(food_atlas_api_url="https://food.example.com", admin_signing_private_key=key) == []
    assert problems(food_atlas_api_url="http://localhost:8000", admin_signing_private_key=key) == []


def test_url_without_signing_key_is_flagged():
    assert problems(food_atlas_api_url="https://food.example.com")
