"""
Django settings for testing permissible app.
"""

import os

# Build paths inside the project like this: os.path.join(BASE_DIR, ...)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# SECURITY WARNING: keep the secret key used in production secret!
SECRET_KEY = "testing-secret-key-for-permissible-tests"

# SECURITY WARNING: don't run with debug turned on in production!
DEBUG = True

ALLOWED_HOSTS = []

# Application definition
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "guardian",  # Required for object-level permissions
    "permissible",
    "tests",  # Registered as an app so test models get their own app_label
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "tests.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

# SQLite in memory by default; DB_VENDOR=postgresql or mysql (with the
# matching uv group) runs the suite on that server, as CI's test-db job does.
_DB_VENDOR = os.environ.get("DB_VENDOR", "sqlite3")
DATABASES = {
    "default": {
        "ENGINE": f"django.db.backends.{_DB_VENDOR}",
        "NAME": os.environ.get(
            "DB_NAME", ":memory:" if _DB_VENDOR == "sqlite3" else "permissible"
        ),
        "HOST": os.environ.get("DB_HOST", "127.0.0.1"),
        "PORT": os.environ.get("DB_PORT", ""),
        "USER": os.environ.get("DB_USER", "permissible"),
        "PASSWORD": os.environ.get("DB_PASSWORD", "permissible"),
    }
}

# Password validation
AUTH_PASSWORD_VALIDATORS = []

# Internationalization
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

# Static files
STATIC_URL = "/static/"

# Default primary key field type
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Guardian settings
AUTHENTICATION_BACKENDS = (
    "django.contrib.auth.backends.ModelBackend",
    "guardian.backends.ObjectPermissionBackend",
)

# Mirror a consumer: permissible's classes as DRF's defaults.
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["permissible.permissions.PermissiblePerms"],
    "DEFAULT_FILTER_BACKENDS": ["permissible.filters.PermissibleFilter"],
}
