import unittest
from datetime import datetime, timezone
import sqlalchemy as sa
from sqlalchemy import event, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import StaticPool
from werkzeug.security import generate_password_hash

from app import create_app
from app.config import Config
from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode, SchoolAccessCodeRedemption
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode
from app.models.academic_session import AcademicSession
from app.models.school_class import SchoolClass
from app.models.student import Student
from app.models.subject import Subject
from app.services.auth.school_access_code_service import SchoolAccessCodeService


class TestIsolatedConfig(Config):
    """
    Isolated test configuration:
    - Uses in-memory SQLite (sqlite://) with StaticPool.
    - Strictly prevents any connection to or mutation of donec_dev or persistent databases.
    """
    DONEDU_ENV = "testing"
    DONEC_ENV = "testing"
    TESTING = True
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"check_same_thread": False},
        "poolclass": StaticPool,
    }


class TestSchoolAccessCodeRedemptionRelationships(unittest.TestCase):
    """
    Focused test suite verifying SQLAlchemy relationship configuration in app/models/school_access_code.py,
    including passive_deletes="all", database-level foreign-key actions, and preservation of redemption records.

    Uses an isolated in-memory SQLite database with PRAGMA foreign_keys=ON, guaranteeing zero interaction
    with donec_dev or persistent PostgreSQL instances.
    """

    @classmethod
    def setUpClass(cls):
        # 1. Initialize Flask app with isolated in-memory SQLite configuration
        cls.app = create_app(TestIsolatedConfig)
        cls.app_context = cls.app.app_context()
        cls.app_context.push()

        # 2. Enforce foreign key constraints in SQLite
        @event.listens_for(db.engine, "connect")
        def set_sqlite_pragma(dbapi_connection, connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        # 3. Create tables for required models only (avoids PostgreSQL-specific functional index syntax)
        tables = [
            User.__table__,
            SchoolAccessCode.__table__,
            School.__table__,
            SchoolRegistrationApplication.__table__,
            SchoolAccessCodeRedemption.__table__,
            VerificationCode.__table__,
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

        # 4. Verify foreign key enforcement is active
        fk_status = db.session.execute(text("PRAGMA foreign_keys;")).scalar()
        if fk_status != 1:
            raise RuntimeError("SQLite foreign key enforcement (PRAGMA foreign_keys=ON) failed to activate.")

        # 5. Create standard Super Admin role and user
        cls.test_password = "SuperAdminPassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        cls.super_admin_role = Role(name="SUPER_ADMIN")
        db.session.add(cls.super_admin_role)
        db.session.flush()

        cls.super_admin = User(
            full_name="Platform Super Admin",
            email="platform_admin@donec.test",
            password_hash=hashed_password,
            is_active=True,
            must_change_password=False,
        )
        db.session.add(cls.super_admin)
        db.session.flush()

        db.session.add(UserRole(user_id=cls.super_admin.id, role_id=cls.super_admin_role.id, school_id=None))
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        try:
            db.session.remove()
            db.engine.dispose()
        finally:
            cls.app_context.pop()

    def setUp(self):
        # Verify FK enforcement is active on current session connection
        fk_status = db.session.execute(text("PRAGMA foreign_keys;")).scalar()
        self.assertEqual(fk_status, 1, "Foreign key constraints must be actively enforced.")

    def tearDown(self):
        db.session.rollback()

    # =========================================================================
    # Test A — Mapper initialization
    # =========================================================================
    def test_a_mapper_initialization_and_relationship_configuration(self):
        """
        Test A — Mapper initialization:
        Initialize SQLAlchemy mappings and verify:
        - All relevant relationships resolve without mapper errors or conflicting backrefs.
        - School <-> Redemption relationship: uselist=False, passive_deletes="all", no delete-orphan cascade.
        - SchoolAccessCode <-> Redemptions relationship: uselist=True, passive_deletes="all", no delete-orphan cascade.
        - SchoolRegistrationApplication <-> Redemption relationship: uselist=False, passive_deletes=True.
        - Database-level foreign-key actions:
            - school_access_code_redemptions.school_id -> schools.id: ON DELETE CASCADE
            - school_access_code_redemptions.access_code_id -> school_access_codes.id: ON DELETE CASCADE
            - school_access_code_redemptions.application_id -> school_registration_applications.id: ON DELETE SET NULL
        """
        # Configure mappers explicitly to catch any unconfigured relationship warnings or errors
        sa.orm.configure_mappers()

        school_mapper = inspect(School)
        code_mapper = inspect(SchoolAccessCode)
        app_mapper = inspect(SchoolRegistrationApplication)
        redemption_mapper = inspect(SchoolAccessCodeRedemption)

        # 1. School.redemption backref
        self.assertIn("redemption", school_mapper.relationships)
        school_red = school_mapper.relationships["redemption"]
        self.assertFalse(school_red.uselist, "School.redemption must be a one-to-one relationship (uselist=False).")
        self.assertEqual(school_red.passive_deletes, "all", "School.redemption must have passive_deletes='all'.")
        self.assertNotIn("delete", school_red.cascade, "School.redemption must not have ORM delete cascade.")
        self.assertNotIn("delete-orphan", school_red.cascade, "School.redemption must not have delete-orphan cascade.")

        # 2. SchoolAccessCode.redemptions relationship
        self.assertIn("redemptions", code_mapper.relationships)
        code_reds = code_mapper.relationships["redemptions"]
        self.assertTrue(code_reds.uselist, "SchoolAccessCode.redemptions must be a one-to-many relationship.")
        self.assertEqual(code_reds.passive_deletes, "all", "SchoolAccessCode.redemptions must have passive_deletes='all'.")
        self.assertNotIn("delete", code_reds.cascade, "SchoolAccessCode.redemptions must not have ORM delete cascade.")
        self.assertNotIn("delete-orphan", code_reds.cascade, "SchoolAccessCode.redemptions must not have delete-orphan cascade.")

        # 3. SchoolRegistrationApplication.redemption backref
        self.assertIn("redemption", app_mapper.relationships)
        app_red = app_mapper.relationships["redemption"]
        self.assertFalse(app_red.uselist, "SchoolRegistrationApplication.redemption must be uselist=False.")
        self.assertTrue(app_red.passive_deletes, "SchoolRegistrationApplication.redemption must have passive_deletes.")
        self.assertNotIn("delete", app_red.cascade, "SchoolRegistrationApplication.redemption must not have ORM delete cascade.")
        self.assertNotIn("delete-orphan", app_red.cascade, "SchoolRegistrationApplication.redemption must not have delete-orphan cascade.")

        # 4. Foreign keys on school_access_code_redemptions
        redemption_table = SchoolAccessCodeRedemption.__table__
        fk_by_col = {fk.parent.name: fk for fk in redemption_table.foreign_keys}

        self.assertIn("school_id", fk_by_col)
        self.assertEqual(fk_by_col["school_id"].column.table.name, "schools")
        self.assertEqual(fk_by_col["school_id"].ondelete, "CASCADE")

        self.assertIn("access_code_id", fk_by_col)
        self.assertEqual(fk_by_col["access_code_id"].column.table.name, "school_access_codes")
        self.assertEqual(fk_by_col["access_code_id"].ondelete, "RESTRICT")

        self.assertIn("application_id", fk_by_col)
        self.assertEqual(fk_by_col["application_id"].column.table.name, "school_registration_applications")
        self.assertEqual(fk_by_col["application_id"].ondelete, "SET NULL")

    # =========================================================================
    # Test B — Delete a School through SQLAlchemy
    # =========================================================================
    def test_b_delete_school_unloaded_redemption(self):
        """
        Test B (Part 1): Delete School while redemption relationship is UNLOADED.
        Verify:
        - School is deleted.
        - Redemption record is deleted by database cascade.
        - No attempt is made to set non-nullable school_id to NULL.
        - No integrity or stale-session errors occur.
        """
        # Create code
        code = SchoolAccessCode(
            code_hash="hash_test_b1",
            code_prefix="DONEC-TB1-0001",
            issuer_id=self.super_admin.id,
            status=SchoolAccessCode.STATUS_ACTIVE,
        )
        db.session.add(code)
        db.session.flush()

        # Create School
        school = School(
            name="Test School B1",
            email="school_b1@donec.test",
            phone="08010000001",
            address="1 Cascade Road",
            owner_id=self.super_admin.id,
            access_code_id=code.id,
        )
        db.session.add(school)
        db.session.flush()

        # Create Redemption
        redemption = SchoolAccessCodeRedemption(
            access_code_id=code.id,
            school_id=school.id,
            redeemed_by_applicant_email="applicant_b1@donec.test",
        )
        db.session.add(redemption)
        db.session.commit()

        school_id = school.id
        redemption_id = redemption.id

        # In a new session, query School WITHOUT accessing .redemption (remains unloaded)
        school_to_delete = db.session.get(School, school_id)
        self.assertNotIn("redemption", school_to_delete.__dict__, "redemption must be unloaded in ORM instance dict.")

        # Delete the school
        db.session.delete(school_to_delete)
        db.session.commit()

        # Verify School is deleted
        self.assertIsNone(db.session.get(School, school_id))
        # Verify Redemption was cascade-deleted by database foreign key
        self.assertIsNone(db.session.get(SchoolAccessCodeRedemption, redemption_id))
        # Verify AccessCode remains intact
        self.assertIsNotNone(db.session.get(SchoolAccessCode, code.id))

    def test_b_delete_school_loaded_redemption(self):
        """
        Test B (Part 2): Delete School while redemption relationship IS LOADED into SQLAlchemy session.
        Verify:
        - School is deleted.
        - Redemption record is deleted by configured database cascade.
        - passive_deletes='all' prevents SQLAlchemy from attempting to set non-nullable school_id to NULL.
        - No integrity or stale-session errors occur.
        """
        # Create code
        code = SchoolAccessCode(
            code_hash="hash_test_b2",
            code_prefix="DONEC-TB2-0002",
            issuer_id=self.super_admin.id,
            status=SchoolAccessCode.STATUS_ACTIVE,
        )
        db.session.add(code)
        db.session.flush()

        # Create School
        school = School(
            name="Test School B2",
            email="school_b2@donec.test",
            phone="08010000002",
            address="2 Cascade Road",
            owner_id=self.super_admin.id,
            access_code_id=code.id,
        )
        db.session.add(school)
        db.session.flush()

        # Create Redemption
        redemption = SchoolAccessCodeRedemption(
            access_code_id=code.id,
            school_id=school.id,
            redeemed_by_applicant_email="applicant_b2@donec.test",
        )
        db.session.add(redemption)
        db.session.commit()

        school_id = school.id
        redemption_id = redemption.id

        # Query School and actively touch .redemption so it is loaded into the ORM session
        school_to_delete = db.session.get(School, school_id)
        loaded_redemption = school_to_delete.redemption
        self.assertIsNotNone(loaded_redemption)
        self.assertEqual(loaded_redemption.id, redemption_id)
        self.assertIn("redemption", school_to_delete.__dict__, "redemption must be loaded in ORM instance dict.")

        # Delete the school with loaded redemption
        db.session.delete(school_to_delete)
        # Commit must succeed without NOT NULL constraint violation on school_id
        db.session.commit()

        # Verify School is deleted
        self.assertIsNone(db.session.get(School, school_id))
        # Verify Redemption is deleted from database
        self.assertIsNone(db.session.get(SchoolAccessCodeRedemption, redemption_id))
        # Verify AccessCode remains intact
        self.assertIsNotNone(db.session.get(SchoolAccessCode, code.id))

    # =========================================================================
    # Test C — Delete a registration application
    # =========================================================================
    def test_c_delete_registration_application_unloaded(self):
        """
        Test C (Part 1): Delete SchoolRegistrationApplication with redemption UNLOADED.
        Verify:
        - Application is deleted.
        - Redemption record remains in database.
        - application_id becomes NULL by database ON DELETE SET NULL.
        - The redemption's School and access code remain intact.
        """
        code = SchoolAccessCode(
            code_hash="hash_test_c1",
            code_prefix="DONEC-TC1-0001",
            issuer_id=self.super_admin.id,
        )
        db.session.add(code)
        db.session.flush()

        school = School(
            name="Test School C1",
            email="school_c1@donec.test",
            phone="08020000001",
            address="1 App Lane",
            owner_id=self.super_admin.id,
            access_code_id=code.id,
        )
        app = SchoolRegistrationApplication(
            school_name="Test School C1",
            school_email="school_c1@donec.test",
            school_phone="08020000001",
            school_address="1 App Lane",
            applicant_name="Applicant C1",
            applicant_email="applicant_c1@donec.test",
            applicant_phone="08020000001",
            status="APPROVED",
            access_code_id=code.id,
        )
        db.session.add_all([school, app])
        db.session.flush()

        redemption = SchoolAccessCodeRedemption(
            access_code_id=code.id,
            school_id=school.id,
            application_id=app.id,
            redeemed_by_applicant_email="applicant_c1@donec.test",
        )
        db.session.add(redemption)
        db.session.commit()

        app_id = app.id
        redemption_id = redemption.id
        school_id = school.id
        code_id = code.id

        # Query application without touching .redemption
        app_to_delete = db.session.get(SchoolRegistrationApplication, app_id)
        self.assertNotIn("redemption", app_to_delete.__dict__)

        db.session.delete(app_to_delete)
        db.session.commit()

        # Verify application is deleted
        self.assertIsNone(db.session.get(SchoolRegistrationApplication, app_id))
        # Verify redemption remains with application_id set to NULL
        surviving_redemption = db.session.get(SchoolAccessCodeRedemption, redemption_id)
        self.assertIsNotNone(surviving_redemption)
        self.assertIsNone(surviving_redemption.application_id)
        self.assertEqual(surviving_redemption.school_id, school_id)
        self.assertEqual(surviving_redemption.access_code_id, code_id)
        # Verify School and access code remain intact
        self.assertIsNotNone(db.session.get(School, school_id))
        self.assertIsNotNone(db.session.get(SchoolAccessCode, code_id))

    def test_c_delete_registration_application_loaded(self):
        """
        Test C (Part 2): Delete SchoolRegistrationApplication with redemption LOADED.
        Verify:
        - Application is deleted.
        - Redemption record remains in database.
        - application_id becomes NULL.
        - The redemption's School and access code remain intact.
        """
        code = SchoolAccessCode(
            code_hash="hash_test_c2",
            code_prefix="DONEC-TC2-0002",
            issuer_id=self.super_admin.id,
        )
        db.session.add(code)
        db.session.flush()

        school = School(
            name="Test School C2",
            email="school_c2@donec.test",
            phone="08020000002",
            address="2 App Lane",
            owner_id=self.super_admin.id,
            access_code_id=code.id,
        )
        app = SchoolRegistrationApplication(
            school_name="Test School C2",
            school_email="school_c2@donec.test",
            school_phone="08020000002",
            school_address="2 App Lane",
            applicant_name="Applicant C2",
            applicant_email="applicant_c2@donec.test",
            applicant_phone="08020000002",
            status="APPROVED",
            access_code_id=code.id,
        )
        db.session.add_all([school, app])
        db.session.flush()

        redemption = SchoolAccessCodeRedemption(
            access_code_id=code.id,
            school_id=school.id,
            application_id=app.id,
            redeemed_by_applicant_email="applicant_c2@donec.test",
        )
        db.session.add(redemption)
        db.session.commit()

        app_id = app.id
        redemption_id = redemption.id
        school_id = school.id
        code_id = code.id

        # Query application and actively touch .redemption
        app_to_delete = db.session.get(SchoolRegistrationApplication, app_id)
        self.assertIsNotNone(app_to_delete.redemption)
        self.assertIn("redemption", app_to_delete.__dict__)

        db.session.delete(app_to_delete)
        db.session.commit()

        # Verify application is deleted
        self.assertIsNone(db.session.get(SchoolRegistrationApplication, app_id))
        # Verify redemption remains with application_id set to NULL
        surviving_redemption = db.session.get(SchoolAccessCodeRedemption, redemption_id)
        self.assertIsNotNone(surviving_redemption)
        self.assertIsNone(surviving_redemption.application_id)
        self.assertEqual(surviving_redemption.school_id, school_id)
        self.assertEqual(surviving_redemption.access_code_id, code_id)
        # Verify School and access code remain intact
        self.assertIsNotNone(db.session.get(School, school_id))
        self.assertIsNotNone(db.session.get(SchoolAccessCode, code_id))

    # =========================================================================
    # Test D — Disassociate a redemption
    # =========================================================================
    def test_d_disassociate_redemption_from_orm_relationships(self):
        """
        Test D — Disassociate a redemption:
        Remove a redemption from the relevant ORM relationship or collection without deleting its parent.
        Verify that relationship disassociation does not silently delete the redemption or unexpectedly null
        a required foreign key.

        Observed Behaviors:
        1. code.redemptions.remove(redemption):
           - In memory, redemption is detached from code.
           - redemption is NOT added to session.deleted (no silent orphan deletion).
           - When flushed, since access_code_id is NOT NULL, SQLAlchemy raises IntegrityError.
        2. school.redemption = None:
           - In memory, redemption is detached from school.
           - redemption is NOT added to session.deleted (no silent orphan deletion).
           - When flushed, since school_id is NOT NULL, SQLAlchemy raises IntegrityError.
        3. app.redemption = None:
           - In memory, redemption is detached from application.
           - redemption is NOT added to session.deleted.
           - When flushed, since application_id is nullable, application_id becomes NULL in DB,
             and the redemption record survives intact.
        """
        code = SchoolAccessCode(
            code_hash="hash_test_d",
            code_prefix="DONEC-TD-0001",
            issuer_id=self.super_admin.id,
            max_uses=2,
        )
        db.session.add(code)
        db.session.flush()

        school = School(
            name="Test School D",
            email="school_d@donec.test",
            phone="08030000001",
            address="1 Disassociation Blvd",
            owner_id=self.super_admin.id,
            access_code_id=code.id,
        )
        app = SchoolRegistrationApplication(
            school_name="Test School D",
            school_email="school_d@donec.test",
            school_phone="08030000001",
            school_address="1 Disassociation Blvd",
            applicant_name="Applicant D",
            applicant_email="applicant_d@donec.test",
            applicant_phone="08030000001",
            status="APPROVED",
            access_code_id=code.id,
        )
        db.session.add_all([school, app])
        db.session.flush()

        redemption = SchoolAccessCodeRedemption(
            access_code_id=code.id,
            school_id=school.id,
            application_id=app.id,
            redeemed_by_applicant_email="applicant_d@donec.test",
        )
        db.session.add(redemption)
        db.session.commit()

        redemption_id = redemption.id

        # 1. Disassociate from SchoolAccessCode.redemptions collection
        code_obj = db.session.get(SchoolAccessCode, code.id)
        red_obj = db.session.get(SchoolAccessCodeRedemption, redemption_id)
        self.assertIn(red_obj, code_obj.redemptions)

        code_obj.redemptions.remove(red_obj)
        # Must not be marked as a deleted orphan
        self.assertNotIn(red_obj, db.session.deleted)
        # Attempting to flush fails with NOT NULL IntegrityError on access_code_id
        with self.assertRaises(IntegrityError):
            db.session.flush()
        db.session.rollback()

        # 2. Disassociate from School.redemption scalar relationship
        school_obj = db.session.get(School, school.id)
        red_obj2 = db.session.get(SchoolAccessCodeRedemption, redemption_id)
        self.assertEqual(school_obj.redemption.id, red_obj2.id)

        school_obj.redemption = None
        # Must not be marked as a deleted orphan
        self.assertNotIn(red_obj2, db.session.deleted)
        # Attempting to flush fails with NOT NULL IntegrityError on school_id
        with self.assertRaises(IntegrityError):
            db.session.flush()
        db.session.rollback()

        # 3. Disassociate from SchoolRegistrationApplication.redemption scalar relationship
        app_obj = db.session.get(SchoolRegistrationApplication, app.id)
        red_obj3 = db.session.get(SchoolAccessCodeRedemption, redemption_id)
        self.assertEqual(app_obj.redemption.id, red_obj3.id)

        app_obj.redemption = None
        # Must not be marked as a deleted orphan
        self.assertNotIn(red_obj3, db.session.deleted)
        # Flushing succeeds because application_id is nullable
        db.session.flush()
        self.assertIsNone(red_obj3.application_id)
        # Redemption survives in database
        self.assertIsNotNone(db.session.get(SchoolAccessCodeRedemption, redemption_id))
        db.session.rollback()

    # =========================================================================
    # Test E — Revoke or exhaust an access code
    # =========================================================================
    def test_e_revoke_access_code_preserves_redemption_and_school_owner(self):
        """
        Test E (Part 1): Revoke an access code using SchoolAccessCodeService.revoke_access_code.
        Verify:
        - Code is marked REVOKED with revoked_at timestamp.
        - Existing redemption record remains intact.
        - School permanent owner_id remains unchanged.
        - School access_code_id remains unchanged.
        """
        # Generate code via service
        gen_result = SchoolAccessCodeService.generate_access_code(
            calling_user=self.super_admin,
            max_uses=1,
        )
        code_id = gen_result["id"]
        code_obj = db.session.get(SchoolAccessCode, code_id)

        # Create school and redemption
        school = School(
            name="Test School E Revoke",
            email="school_e_rev@donec.test",
            phone="08040000001",
            address="1 Revocation Road",
            owner_id=self.super_admin.id,
            access_code_id=code_obj.id,
        )
        db.session.add(school)
        db.session.flush()

        redemption = SchoolAccessCodeRedemption(
            access_code_id=code_obj.id,
            school_id=school.id,
            redeemed_by_applicant_email="applicant_e_rev@donec.test",
        )
        db.session.add(redemption)
        db.session.commit()

        redemption_id = redemption.id
        school_id = school.id

        # Revoke the code using service method
        revoke_res = SchoolAccessCodeService.revoke_access_code(
            calling_user=self.super_admin,
            code_id=code_id,
            reason="Auditing security revocation test.",
        )
        self.assertEqual(revoke_res["status"], SchoolAccessCode.STATUS_REVOKED)

        # Verify access code state
        revoked_code = db.session.get(SchoolAccessCode, code_id)
        self.assertEqual(revoked_code.status, SchoolAccessCode.STATUS_REVOKED)
        self.assertIsNotNone(revoked_code.revoked_at)
        self.assertEqual(revoked_code.revocation_reason, "Auditing security revocation test.")

        # Verify redemption record survives
        surviving_redemption = db.session.get(SchoolAccessCodeRedemption, redemption_id)
        self.assertIsNotNone(surviving_redemption)
        self.assertEqual(surviving_redemption.school_id, school_id)
        self.assertEqual(surviving_redemption.access_code_id, code_id)

        # Verify School permanent owner_id and access_code_id remain unchanged
        surviving_school = db.session.get(School, school_id)
        self.assertEqual(surviving_school.owner_id, self.super_admin.id)
        self.assertEqual(surviving_school.access_code_id, code_id)

    def test_e_exhaust_access_code_preserves_redemption_and_school_owner(self):
        """
        Test E (Part 2): Exhaust an access code (max_uses reached through redemption).
        Verify:
        - Code status is EXHAUSTED.
        - Existing redemption record remains intact.
        - School permanent owner_id remains unchanged.
        - School access_code_id remains unchanged.
        """
        # Generate code via service
        gen_result = SchoolAccessCodeService.generate_access_code(
            calling_user=self.super_admin,
            max_uses=1,
        )
        code_id = gen_result["id"]
        code_obj = db.session.get(SchoolAccessCode, code_id)

        school = School(
            name="Test School E Exhaust",
            email="school_e_exh@donec.test",
            phone="08040000002",
            address="2 Exhaustion Road",
            owner_id=self.super_admin.id,
            access_code_id=code_obj.id,
        )
        db.session.add(school)
        db.session.flush()

        redemption = SchoolAccessCodeRedemption(
            access_code_id=code_obj.id,
            school_id=school.id,
            redeemed_by_applicant_email="applicant_e_exh@donec.test",
        )
        db.session.add(redemption)
        db.session.flush()

        # Simulate code consumption as performed by registration service
        now = datetime.now(timezone.utc)
        code_obj.times_redeemed += 1
        code_obj.last_redeemed_at = now
        if code_obj.times_redeemed >= code_obj.max_uses:
            code_obj.status = SchoolAccessCode.STATUS_EXHAUSTED

        db.session.commit()

        redemption_id = redemption.id
        school_id = school.id

        # Verify access code state
        exhausted_code = db.session.get(SchoolAccessCode, code_id)
        self.assertEqual(exhausted_code.status, SchoolAccessCode.STATUS_EXHAUSTED)
        self.assertEqual(exhausted_code.times_redeemed, 1)
        self.assertFalse(exhausted_code.is_eligible)

        # Verify redemption record survives
        surviving_redemption = db.session.get(SchoolAccessCodeRedemption, redemption_id)
        self.assertIsNotNone(surviving_redemption)
        self.assertEqual(surviving_redemption.school_id, school_id)
        self.assertEqual(surviving_redemption.access_code_id, code_id)

        # Verify School permanent owner_id and access_code_id remain unchanged
        surviving_school = db.session.get(School, school_id)
        self.assertEqual(surviving_school.owner_id, self.super_admin.id)
        self.assertEqual(surviving_school.access_code_id, code_id)

    # =========================================================================
    # Test F — Access-code deletion behavior with ON DELETE RESTRICT
    # =========================================================================
    def test_f_access_code_deletion_rejected_by_foreign_key_restriction(self):
        """
        Test F — Access-code deletion behavior:
        Verify that a redeemed access code CANNOT be deleted while redemption records reference it.
        Under ON DELETE RESTRICT:
        1. Create valid access code, School, and redemption record in the isolated test database.
        2. Attempt to delete the access code while redemption record exists.
        3. Confirm database rejects deletion with IntegrityError (foreign key constraint failed).
        4. Roll back failed transaction and verify access code, redemption, and School still exist.
        5. Confirm School's owner_id and access_code_id remain unchanged.
        6. Also verify that an unredeemed code (no redemption records) CAN be deleted cleanly.
        """
        code = SchoolAccessCode(
            code_hash="hash_test_f_restrict",
            code_prefix="DONEC-TF-RESTRICT",
            issuer_id=self.super_admin.id,
            status=SchoolAccessCode.STATUS_ACTIVE,
        )
        db.session.add(code)
        db.session.flush()

        school = School(
            name="Test School F Restrict",
            email="school_f_res@donec.test",
            phone="08050000001",
            address="1 Restrict Ave",
            owner_id=self.super_admin.id,
            access_code_id=code.id,
        )
        db.session.add(school)
        db.session.flush()

        redemption = SchoolAccessCodeRedemption(
            access_code_id=code.id,
            school_id=school.id,
            redeemed_by_applicant_email="applicant_f_res@donec.test",
        )
        db.session.add(redemption)
        db.session.commit()

        code_id = code.id
        school_id = school.id
        redemption_id = redemption.id

        # 1 & 2. Attempt to delete the access code while redemption record exists
        code_to_delete = db.session.get(SchoolAccessCode, code_id)
        db.session.delete(code_to_delete)

        # 3. Confirm the database rejects the deletion because of the foreign-key restriction
        with self.assertRaises(IntegrityError):
            db.session.commit()

        # 4. Roll back the failed transaction
        db.session.rollback()

        # Verify that access code, redemption record, and School still exist
        surviving_code = db.session.get(SchoolAccessCode, code_id)
        self.assertIsNotNone(surviving_code, "Access code must still exist after rolled-back deletion attempt.")
        self.assertEqual(surviving_code.id, code_id)

        surviving_redemption = db.session.get(SchoolAccessCodeRedemption, redemption_id)
        self.assertIsNotNone(surviving_redemption, "Redemption record must still exist after rejected deletion.")
        self.assertEqual(surviving_redemption.access_code_id, code_id)
        self.assertEqual(surviving_redemption.school_id, school_id)

        surviving_school = db.session.get(School, school_id)
        self.assertIsNotNone(surviving_school, "School must still exist.")

        # 5. Confirm School's owner_id and access_code_id remain unchanged
        self.assertEqual(surviving_school.owner_id, self.super_admin.id, "School owner_id must remain unchanged.")
        self.assertEqual(surviving_school.access_code_id, code_id, "School access_code_id must remain unchanged.")

        # 6. Verify an unredeemed code (no redemption records referencing it) CAN be deleted
        unredeemed_code = SchoolAccessCode(
            code_hash="hash_unredeemed_test",
            code_prefix="DONEC-TF-UNREDEEMED",
            issuer_id=self.super_admin.id,
            status=SchoolAccessCode.STATUS_ACTIVE,
        )
        db.session.add(unredeemed_code)
        db.session.commit()
        unredeemed_code_id = unredeemed_code.id

        db.session.delete(unredeemed_code)
        db.session.commit()
        self.assertIsNone(db.session.get(SchoolAccessCode, unredeemed_code_id), "Unredeemed code without redemptions can be deleted.")


if __name__ == "__main__":
    unittest.main()

