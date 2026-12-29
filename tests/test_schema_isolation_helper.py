import os
import secrets
import time
import psycopg
from sqlalchemy import event, text
from sqlalchemy.engine.url import make_url

from app import create_app
from app.config import get_config_for_env
from app.extensions import db

REQUIRED_TEST_ENV = "testing"
REQUIRED_TEST_DB_NAME = "academixtest_db"


def _extract_pg_database_name(raw_url: str, source_label: str) -> str:
    if not raw_url or not isinstance(raw_url, str) or not raw_url.strip():
        raise RuntimeError(
            f"Test database safety guard failed: {source_label} is missing or empty."
        )
    try:
        parsed = make_url(raw_url.strip())
    except Exception as exc:
        raise RuntimeError(
            f"Test database safety guard failed: {source_label} is not a valid SQLAlchemy URL."
        ) from exc

    backend = (parsed.get_backend_name() or "").lower()
    if backend not in ("postgresql", "postgres"):
        raise RuntimeError(
            f"Test database safety guard failed: {source_label} must target PostgreSQL, "
            f"got backend '{backend}'."
        )

    db_name = (parsed.database or "").strip()
    if not db_name:
        raise RuntimeError(
            f"Test database safety guard failed: {source_label} does not specify a database name."
        )
    return db_name


def validate_test_database_environment() -> str:
    """
    Validates environment and URL configuration BEFORE any test database connection,
    app initialization, schema creation, or SQL execution occurs:
    - Requires ACADEMIXHIVE_ENV=testing explicitly.
    - Detects conflicting DATABASE_URL / SQLALCHEMY_DATABASE_URI settings.
    - Rejects academix_db, production databases, and any database other than academixtest_db.
    Returns the validated SQLAlchemy PostgreSQL URL.
    """
    raw_env = os.environ.get("ACADEMIXHIVE_ENV")
    if raw_env is None or raw_env.strip() != REQUIRED_TEST_ENV:
        raise RuntimeError(
            "Test database safety guard refused execution: ACADEMIXHIVE_ENV must be set "
            f"to '{REQUIRED_TEST_ENV}' (got {raw_env!r})."
        )

    env_db_url = os.getenv("DATABASE_URL")
    env_sqla_uri = os.getenv("SQLALCHEMY_DATABASE_URI")
    resolved_cfg = get_config_for_env(REQUIRED_TEST_ENV)
    resolved_cfg_uri = getattr(resolved_cfg, "SQLALCHEMY_DATABASE_URI", None)

    present_sources = []
    for label, val in (
        ("DATABASE_URL", env_db_url),
        ("SQLALCHEMY_DATABASE_URI", env_sqla_uri),
        ("ResolvedConfig.SQLALCHEMY_DATABASE_URI", resolved_cfg_uri),
    ):
        if val is not None and str(val).strip():
            present_sources.append((label, str(val).strip()))

    if not present_sources:
        raise RuntimeError(
            "Test database safety guard failed: neither DATABASE_URL nor "
            "SQLALCHEMY_DATABASE_URI is configured."
        )

    parsed_targets = set()
    for label, uri in present_sources:
        db_name = _extract_pg_database_name(uri, label)
        if db_name != REQUIRED_TEST_DB_NAME:
            raise RuntimeError(
                f"Test database safety guard refused {label}: target database '{db_name}' is not "
                f"permitted (must be strictly '{REQUIRED_TEST_DB_NAME}')."
            )
        u = make_url(uri)
        parsed_targets.add((u.host or "", u.port, u.database))

    if len(parsed_targets) > 1:
        raise RuntimeError(
            "Test database safety guard failed: conflicting DATABASE_URL and "
            "SQLALCHEMY_DATABASE_URI targets detected."
        )

    return present_sources[0][1]


def validate_resolved_sqlalchemy_database(app, engine) -> None:
    """
    Verifies the resolved Flask app config, SQLAlchemy Engine URL/dialect, and the
    live PostgreSQL server current_database() identity BEFORE creating schemas or tables.
    """
    app_env = app.config.get("ACADEMIXHIVE_ENV")
    if app_env != REQUIRED_TEST_ENV or app.config.get("TESTING") is not True:
        raise RuntimeError(
            f"Test database safety guard refused app config: expected ACADEMIXHIVE_ENV='testing' "
            f"and TESTING=True, got ACADEMIXHIVE_ENV={app_env!r}, TESTING={app.config.get('TESTING')!r}."
        )

    app_uri = app.config.get("SQLALCHEMY_DATABASE_URI")
    app_db_name = _extract_pg_database_name(app_uri, "app.config['SQLALCHEMY_DATABASE_URI']")
    if app_db_name != REQUIRED_TEST_DB_NAME:
        raise RuntimeError(
            f"Test database safety guard refused app SQLALCHEMY_DATABASE_URI database '{app_db_name}'; "
            f"must be '{REQUIRED_TEST_DB_NAME}'."
        )

    if engine.dialect.name != "postgresql":
        raise RuntimeError(
            f"Test database safety guard refused SQLAlchemy dialect '{engine.dialect.name}'; "
            "PostgreSQL is required."
        )

    engine_db = (engine.url.database or "").strip()
    if engine_db != REQUIRED_TEST_DB_NAME:
        raise RuntimeError(
            f"Test database safety guard refused SQLAlchemy engine database '{engine_db}'; "
            f"must be '{REQUIRED_TEST_DB_NAME}'."
        )

    with engine.connect() as conn:
        live_db_name = conn.execute(text("SELECT current_database()")).scalar()
        conn.rollback()

    if live_db_name != REQUIRED_TEST_DB_NAME:
        raise RuntimeError(
            f"Test database safety guard refused live PostgreSQL database '{live_db_name}'; "
            f"expected '{REQUIRED_TEST_DB_NAME}'."
        )


def setup_isolated_schema(cls, prefix="test"):
    """
    Sets up an isolated, ephemeral PostgreSQL schema strictly inside academixtest_db
    for the test class. Validates ACADEMIXHIVE_ENV=testing and the resolved SQLAlchemy
    database identity before creating schemas, creating tables, copying RBAC tables,
    or executing any setup SQL.
    """
    # 1. Pre-flight env/config validation BEFORE creating app or touching DB
    raw_db_url = validate_test_database_environment()
    cls.psycopg_conn_str = raw_db_url.replace("postgresql+psycopg://", "postgresql://")

    # 2. Initialize Flask app & verify actual resolved SQLAlchemy engine database
    cls.app = create_app(get_config_for_env(REQUIRED_TEST_ENV))
    cls.app.config["ACADEMIXHIVE_ENV"] = REQUIRED_TEST_ENV
    cls.app.config["TESTING"] = True
    cls.app_context = cls.app.app_context()
    cls.app_context.push()
    cls.client = cls.app.test_client()

    db.engine.dispose()
    try:
        validate_resolved_sqlalchemy_database(cls.app, db.engine)

        candidate_schema = f"{prefix}_{int(time.time())}_{secrets.token_hex(4)}"

        # 3. Create ephemeral schema only after live connection confirms academixtest_db
        raw_conn = psycopg.connect(cls.psycopg_conn_str)
        try:
            raw_conn.autocommit = True
            with raw_conn.cursor() as cur:
                cur.execute("SELECT current_database();")
                raw_db_name = cur.fetchone()[0]
                if raw_db_name != REQUIRED_TEST_DB_NAME:
                    raise RuntimeError(
                        f"Test database safety guard refused raw connection database '{raw_db_name}'; "
                        f"expected '{REQUIRED_TEST_DB_NAME}'."
                    )
                cur.execute(f"CREATE SCHEMA IF NOT EXISTS {candidate_schema};")
        finally:
            raw_conn.close()

        cls.schema_name = candidate_schema
        cls._schema_created_on_academixtest_db = True

        # 4. Connection search_path binding
        def set_search_path_on_connect(dbapi_connection, connection_record):
            with dbapi_connection.cursor() as cursor:
                cursor.execute(f"SET search_path TO {cls.schema_name};")

        def set_search_path_on_checkout(dbapi_connection, connection_record, connection_proxy):
            with dbapi_connection.cursor() as cursor:
                cursor.execute(f"SET search_path TO {cls.schema_name};")

        cls._on_connect = set_search_path_on_connect
        cls._on_checkout = set_search_path_on_checkout
        event.listen(db.engine, "connect", cls._on_connect)
        event.listen(db.engine, "checkout", cls._on_checkout)

        # 5. Create all tables in isolated schema
        db.create_all()

        # 6. Populate reference roles & permissions from public
        copy_reference_rbac_tables(cls.psycopg_conn_str, cls.schema_name)
    except Exception:
        if hasattr(cls, "app_context") and cls.app_context:
            cls.app_context.pop()
            cls.app_context = None
        raise


def teardown_isolated_schema(cls):
    """
    Safely tears down the isolated PostgreSQL schema and releases all database resources.
    """
    try:
        if hasattr(cls, "_on_connect"):
            event.remove(db.engine, "connect", cls._on_connect)
        if hasattr(cls, "_on_checkout"):
            event.remove(db.engine, "checkout", cls._on_checkout)
        db.session.rollback()
        db.session.remove()
        db.engine.dispose()

        if (
            getattr(cls, "_schema_created_on_academixtest_db", False)
            and hasattr(cls, "psycopg_conn_str")
            and hasattr(cls, "schema_name")
        ):
            raw_conn = psycopg.connect(cls.psycopg_conn_str)
            try:
                raw_conn.autocommit = True
                with raw_conn.cursor() as cur:
                    cur.execute("SELECT current_database();")
                    if cur.fetchone()[0] != REQUIRED_TEST_DB_NAME:
                        raise RuntimeError(
                            "Refused schema teardown outside academixtest_db."
                        )
                    cur.execute(f"DROP SCHEMA IF EXISTS {cls.schema_name} CASCADE;")
            finally:
                raw_conn.close()
    except Exception:
        pass
    finally:
        if hasattr(cls, "app_context") and cls.app_context:
            cls.app_context.pop()


def copy_reference_rbac_tables(conn_str, target_schema):
    """
    Copies roles, permissions, and role_permissions from public schema into the isolated test schema.
    """
    if _extract_pg_database_name(conn_str, "copy_reference_rbac_tables") != REQUIRED_TEST_DB_NAME:
        raise RuntimeError(
            f"Refused RBAC copy: connection string must target '{REQUIRED_TEST_DB_NAME}'."
        )

    with psycopg.connect(conn_str, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_database();")
            live_db = cur.fetchone()[0]
            if live_db != REQUIRED_TEST_DB_NAME:
                raise RuntimeError(
                    f"Refused RBAC copy on database '{live_db}'; expected '{REQUIRED_TEST_DB_NAME}'."
                )
            cur.execute(f"""
                INSERT INTO {target_schema}.roles (id, name)
                SELECT id, name FROM public.roles
                ON CONFLICT (id) DO NOTHING;
            """)
            cur.execute(f"""
                INSERT INTO {target_schema}.permissions (id, name, description)
                SELECT id, name, description FROM public.permissions
                ON CONFLICT (id) DO NOTHING;
            """)
            cur.execute(f"""
                INSERT INTO {target_schema}.role_permissions (id, role_id, permission_id)
                SELECT id, role_id, permission_id FROM public.role_permissions
                ON CONFLICT (id) DO NOTHING;
            """)
            # Update sequence values
            cur.execute(f"SELECT setval('{target_schema}.roles_id_seq', COALESCE((SELECT MAX(id) FROM {target_schema}.roles), 1));")
            cur.execute(f"SELECT setval('{target_schema}.permissions_id_seq', COALESCE((SELECT MAX(id) FROM {target_schema}.permissions), 1));")
            cur.execute(f"SELECT setval('{target_schema}.role_permissions_id_seq', COALESCE((SELECT MAX(id) FROM {target_schema}.role_permissions), 1));")


def create_test_school(
    owner_id: int,
    name: str,
    email: str,
    phone: str,
    address: str,
    is_active: bool = True,
    session=None,
):
    """
    Creates a REDEEMED single-use SchoolAccessCode issued by owner_id and provisions
    a School bound to that owner_id and access_code_id. Flushes both records.
    """
    import hashlib
    from datetime import datetime, timezone
    from app.models.school import School
    from app.models.school_access_code import SchoolAccessCode

    active_session = session or db.session
    token = secrets.token_hex(8)
    code = SchoolAccessCode(
        code_prefix=f"ACX-{token[:8].upper()}",
        code_hash=hashlib.sha256(f"{email}:{token}".encode("utf-8")).hexdigest(),
        issuer_id=owner_id,
        status=SchoolAccessCode.STATUS_REDEEMED,
        redeemed_at=datetime.now(timezone.utc),
    )
    active_session.add(code)
    active_session.flush()

    school = School(
        name=name,
        email=email,
        phone=phone,
        address=address,
        owner_id=owner_id,
        access_code_id=code.id,
        is_active=is_active,
    )
    active_session.add(school)
    active_session.flush()
    return school
