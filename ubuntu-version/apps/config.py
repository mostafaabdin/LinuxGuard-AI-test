import os


def num(name, default):
    try:
        return float(os.getenv(name, default))
    except ValueError:
        return float(default)


def count(name, default):
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return int(default)


def flag(name, default):
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def items(name, default):
    value = os.getenv(name)
    if not value or not value.strip():
        return default
    return tuple(word.strip() for word in value.split(",") if word.strip())
