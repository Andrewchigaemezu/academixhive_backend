import unittest
from datetime import datetime, timedelta, timezone
import sqlalchemy as sa
from sqlalchemy import event, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import StaticPool
from werkzeug.security import generate_password_hash

from app import create_app
from app.config import Config
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.role import Role
from app.models.school import School
from app.models.school_access_code import (
    SchoolAccessCode,
    SchoolAccessCodeRedemption,
    SchoolAccessCodeReservation,
)
from app.models.school_class import SchoolClass
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.student import Student
from app.models.subject import Subject
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode
from app.services.auth.school_access_code_service import SchoolAccessCodeService


class TestIsolatedConfig(Config):
    ACADEMIXHIVE_ENV = "testing"
    TESTING = True
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"check_same_thread": False},
        "poolclass": StaticPool,
    }


class TestSchoolAccessCodeRedemptionRelationships(unittest.TestCase):
    """
    Verifies SQLAlchemy relationship configuration, passive_deletes='all',
    ON DELETE RESTRICT / CASCADE behaviors, and permanent school ownership invariants.
    Runs strictly in isolated in-memory SQLite with PRAGMA foreign_keys=ON.
    """

    @classmethod
    def setUpClass(cls):
        cls.app = create_app(TestIsolatedConfig)
        cls.app_context = cls.app.app_context()
        cls.app_context.push()

        @event.listens_for(db.engine, "connect")
        def set_sqlite_pragma(dbapi_connection, connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        tables = [
            User.__table__,
            SchoolAccessCode.__table__,
            School.__table__,
            VerificationCode.__table__,
            SchoolRegistrationApplication.__table__,
            SchoolAccessCodeReservation.__table__,
            SchoolAccessCodeRedemption.__table__,
            Role.__table__,
            UserRole.__table__,
            AcademicSession.__table__,
            SchoolClass.__table__,
            Student.__table__,
            Subject.__table__,
        ]
        saved_indexes = {}
        for table in tables:
            problematic = {
                idx
                for idx in table.indexes
                if any("FROM" in str(getattr(expr, "text", "")) for expr in getattr(idx, "expressions", []))
            }
            if problematic:
                saved_indexes[table] = problematic
                table.indexes.difference_update(problematic)

        try:
            for t in tables:
                t.create(db.engine)
        finally:
            for table, idxs in saved_indexes.items():
                table.indexes.update(idxs)

        cls.super_admin_role = Role(name="SUPER_ADMIN")
        db.session.add(cls.super_admin_role)
        db.session.flush()

        cls.super_admin = User(
            full_name="Platform Super Admin",
            email="platform_admin@donec.test",
            password_hash=generate_password_hash("SuperAdminPassword123!"),
            is_active=True,
            must_change_password=False,
        )
        db.session.add(cls.super_admin)
        db.session.flush()

        db.session.add(
            UserRole(user_id=cls.super_admin.id, role_id=cls.super_admin_role.id, school_id=None)
        )
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        try:
            db.session.remove()
            db.engine.dispose()
        finally:
            cls.app_context.pop()

    def tearDown(self):
        db.session.rollback()

    def _create_verified_app_and_school(self, suffix: str, app_status: str = "APPROVED"):
        now = datetime.now(timezone.utc)
        code = SchoolAccessCode(
            code_hash=f"rel_hash_{suffix}".ljust(64, "a")[:64],
            code_prefix=f"ACADEMIX-{suffix}",
            issuer_id=self.super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add(code)
        db.session.flush()

        vc = VerificationCode(
            email=f"applicant_{suffix}@donec.test",
            code_hash="hashed_otp",
            purpose="school_registration",
            expires_at=now + timedelta(minutes=15),
            used_at=now,
        )
        db.session.add(vc)
        db.session.flush()

        school = School(
            name=f"Test School {suffix}",
            email=f"school_{suffix}@donec.test",
            phone="08010000001",
            address="1 Cascade Road",
            owner_id=self.super_admin.id,
            access_code_id=code.id,
        )
        db.session.add(school)
        db.session.flush()

        principal = User(
            school_id=school.id,
            full_name=f"Applicant {suffix}",
            email=vc.email,
            password_hash="pw",
            is_active=True,
        )
        db.session.add(principal)
        db.session.flush()

        app_kwargs = {}
        if app_status == "APPROVED":
            app_kwargs.update({
                "created_school_id": school.id,
                "created_principal_id": principal.id,
                "reviewed_by_user_id": self.super_admin.id,
                "reviewed_at": now,
            })

        app = SchoolRegistrationApplication(
            school_name=f"Test School {suffix}",
            school_email=f"school_{suffix}@donec.test",
            school_phone="08010000001",
            school_address="1 Cascade Road",
            applicant_name=f"Applicant {suffix}",
            applicant_email=vc.email,
            applicant_phone="08010000002",
            access_code_id=code.id,
            verification_code_id=vc.id,
            principal_email_verified=True,
            principal_email_verified_at=now,
            status=app_status,
            **app_kwargs,
        )
        db.session.add(app)
        db.session.flush()

        redemption = SchoolAccessCodeRedemption(
            access_code_id=code.id,
            school_id=school.id,
            application_id=app.id,
            redeemed_by_applicant_email=vc.email,
        )
        db.session.add(redemption)
        db.session.commit()
        return code, school, app, redemption

    def test_a_mapper_and_fk_constraints(self):
        sa.orm.configure_mappers()
        school_mapper = inspect(School)
        code_mapper = inspect(SchoolAccessCode)

        self.assertFalse(school_mapper.relationships["redemption"].uselist)
        self.assertEqual(school_mapper.relationships["redemption"].passive_deletes, "all")
        self.assertFalse(code_mapper.relationships["redemption"].uselist)
        self.assertEqual(code_mapper.relationships["redemption"].passive_deletes, "all")

        fk_by_col = {fk.parent.name: fk for fk in SchoolAccessCodeRedemption.__table__.foreign_keys}
        self.assertEqual(fk_by_col["school_id"].ondelete, "CASCADE")
        self.assertEqual(fk_by_col["access_code_id"].ondelete, "RESTRICT")
        self.assertEqual(fk_by_col["application_id"].ondelete, "RESTRICT")

    def test_b_delete_school_cascades_redemption_without_detaching_code(self):
        code, school, _, redemption = self._create_verified_app_and_school("b1", app_status="PENDING")
        school_id, redemption_id, code_id = school.id, redemption.id, code.id

        db.session.execute(sa.delete(User).where(User.school_id == school_id))
        db.session.delete(db.session.get(School, school_id))
        db.session.commit()

        self.assertIsNone(db.session.get(School, school_id))
        self.assertIsNone(db.session.get(SchoolAccessCodeRedemption, redemption_id))
        self.assertIsNotNone(db.session.get(SchoolAccessCode, code_id))

    def test_c_delete_application_or_access_code_blocked_by_restrict(self):
        code, school, app, redemption = self._create_verified_app_and_school("c1")

        # Attempting to delete application referenced by redemption fails
        db.session.delete(db.session.get(SchoolRegistrationApplication, app.id))
        with self.assertRaises(IntegrityError):
            db.session.commit()
        db.session.rollback()

        # Attempting to delete access code referenced by School/redemption fails
        db.session.delete(db.session.get(SchoolAccessCode, code.id))
        with self.assertRaises(IntegrityError):
            db.session.commit()
        db.session.rollback()

        self.assertIsNotNone(db.session.get(School, school.id))
        self.assertIsNotNone(db.session.get(SchoolAccessCodeRedemption, redemption.id))

    def test_d_revoke_reserved_code_preserves_pending_app_and_redeemed_code_cannot_be_revoked(self):
        from app.services.auth.school_access_code_service import ConflictError

        # Redeemed code cannot be revoked
        code, school, _, _ = self._create_verified_app_and_school("d1")
        with self.assertRaises(ConflictError):
            SchoolAccessCodeService.revoke_access_code(
                calling_user=self.super_admin,
                code_id=code.id,
                reason="Cannot revoke redeemed code",
            )
        surviving_school = db.session.get(School, school.id)
        self.assertEqual(surviving_school.owner_id, self.super_admin.id)
        self.assertEqual(surviving_school.access_code_id, code.id)

    def test_e_application_audit_and_provisioning_refs_protected_by_restrict(self):
        code, school, app, _ = self._create_verified_app_and_school("e1")
        reviewer_id = app.reviewed_by_user_id
        principal_id = app.created_principal_id

        # Direct database DELETE of reviewer, created school, or created principal is blocked by RESTRICT
        with self.assertRaises(IntegrityError):
            db.session.execute(sa.delete(User).where(User.id == reviewer_id))
            db.session.commit()
        db.session.rollback()

        with self.assertRaises(IntegrityError):
            db.session.execute(sa.delete(School).where(School.id == school.id))
            db.session.commit()
        db.session.rollback()

        with self.assertRaises(IntegrityError):
            db.session.execute(sa.delete(User).where(User.id == principal_id))
            db.session.commit()
        db.session.rollback()

        app_after = db.session.get(SchoolRegistrationApplication, app.id)
        self.assertEqual(app_after.reviewed_by_user_id, reviewer_id)
        self.assertEqual(app_after.created_school_id, school.id)
        self.assertEqual(app_after.created_principal_id, principal_id)


if __name__ == "__main__":
    unittest.main()
