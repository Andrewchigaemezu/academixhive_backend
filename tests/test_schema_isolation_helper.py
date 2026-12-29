import os
import secrets
import time
import psycopg
from sqlalchemy import event

from app import create_app
from app.extensions import db


def setup_isolated_schema(cls, prefix="test"):
    """
    Sets up an isolated, ephemeral PostgreSQL schema inside donec_dev for the test class.
    Creates all tables, binds connection search_path to the isolated schema,
    and copies the authentic system roles and permissions from public.
    """
    raw_db_url = os.getenv("DATABASE_URL") or os.getenv("SQLALCHEMY_DATABASE_URI")
    if not raw_db_url:
        from app.config import Config
        raw_db_url = Config.SQLALCHEMY_DATABASE_URI
    if not raw_db_url:
        raise RuntimeError("DATABASE_URL is not set.")

    cls.psycopg_conn_str = raw_db_url.replace("postgresql+psycopg://", "postgresql://")
    cls.schema_name = f"{prefix}_{int(time.time())}_{secrets.token_hex(4)}"

    # 1. Create schema
    raw_conn = psycopg.connect(cls.psycopg_conn_str)
    raw_conn.autocommit = True
    with raw_conn.cursor() as cur:
        cur.execute(f"CREATE SCHEMA IF NOT EXISTS {cls.schema_name};")
    raw_conn.close()

    # 2. Initialize Flask app
    cls.app = create_app()
    cls.app.config["ACADEMIXHIVE_ENV"] = "testing"
    cls.app.config["TESTING"] = True
    cls.app_context = cls.app.app_context()
    cls.app_context.push()
    cls.client = cls.app.test_client()

    db.engine.dispose()

    # 3. Connection search_path binding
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

    # 4. Create all tables in isolated schema
    db.create_all()

    # 5. Populate reference roles & permissions from public
    copy_reference_rbac_tables(cls.psycopg_conn_str, cls.schema_name)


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

        if hasattr(cls, "psycopg_conn_str") and hasattr(cls, "schema_name"):
            raw_conn = psycopg.connect(cls.psycopg_conn_str)
            raw_conn.autocommit = True
            with raw_conn.cursor() as cur:
                cur.execute(f"DROP SCHEMA IF EXISTS {cls.schema_name} CASCADE;")
            raw_conn.close()
    except Exception as e:
        pass
    finally:
        if hasattr(cls, "app_context") and cls.app_context:
            cls.app_context.pop()


def copy_reference_rbac_tables(conn_str, target_schema):
    """
    Copies roles, permissions, and role_permissions from public schema into the isolated test schema.
    """
    with psycopg.connect(conn_str, autocommit=True) as conn:
        with conn.cursor() as cur:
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
